//! Shares one upstream exchange between the queries asking the same
//! question while that exchange is still in flight.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use hickory_proto::op::Message;
use tokio::sync::broadcast;

use super::cached::CacheKey;

/// One slot is enough: a leading query hands over exactly once, and a
/// waiting query reads that value even once the sender is gone.
const SHARED_REPLIES: usize = 1;

/// The sender the queries waiting on each in-flight question listen to.
type Flights = HashMap<CacheKey, broadcast::Sender<Shared>>;

/// Where a waiting query reads the leading query's outcome from.
pub(super) type Replies = broadcast::Receiver<Shared>;

/// What a leading query hands to the queries waiting on it. `Clone` because
/// the channel hands a copy to each of them.
#[derive(Debug, Clone)]
pub(super) enum Shared {
    /// Its reply, still matched to its own request. Boxed because a
    /// `Message` dwarfs the other variant.
    Reply(Box<Message>),
    /// Its failure, so a waiting query fails with it rather than spending a
    /// second latency budget on the same resolvers.
    Failure,
}

/// What a waiting query got, which is also the label it counts under.
#[derive(Debug, Clone, Copy)]
pub(super) enum Waited {
    /// The leading query's reply.
    Shared,
    /// Its failure.
    Failed,
    /// Nothing, so this query forwards for itself: the leading query was
    /// dropped, or ended with a reply it couldn't hand over.
    Nothing,
}

/// The questions being forwarded right now, so a query asking one of them
/// waits for that answer instead of forwarding its own.
#[derive(Default)]
pub(super) struct InFlight(Mutex<Flights>);

/// Where a query stands in the exchange for its question.
#[derive(Debug)]
pub(super) enum Place<'a> {
    /// No other query was asking, so this one forwards for them all.
    Leading(Leader<'a>),
    /// Another query is already forwarding this question.
    Waiting(Replies),
}

impl InFlight {
    /// Takes the lead for `cache_key`, or joins the query that already
    /// holds it. Deciding and registering happen under one lock, so exactly
    /// one of the queries asking a question at once forwards it.
    pub(super) fn join(&self, cache_key: CacheKey) -> Place<'_> {
        let mut flights = self.lock();
        if let Some(replies) = flights.get(&cache_key) {
            return Place::Waiting(replies.subscribe());
        }
        let (replies, _) = broadcast::channel(SHARED_REPLIES);
        flights.insert(cache_key.clone(), replies.clone());
        drop(flights);

        Place::Leading(Leader {
            in_flight: self,
            cache_key,
            replies,
            shared: None,
        })
    }

    /// How many queries wait on the one leading `cache_key`.
    #[cfg(test)]
    pub(super) fn waiting_on(&self, cache_key: &CacheKey) -> usize {
        self.lock()
            .get(cache_key)
            .map_or(0, broadcast::Sender::receiver_count)
    }

    /// A panic while a question was in flight must not fail every query
    /// after it.
    fn lock(&self) -> MutexGuard<'_, Flights> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Only the count, since which questions are in flight is per-client detail.
impl fmt::Debug for InFlight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("InFlight").field(&self.lock().len()).finish()
    }
}

/// The query the others wait on. It leaves the in-flight set when it ends,
/// however it ends, so a dropped query strands nobody.
#[derive(Debug)]
pub(super) struct Leader<'a> {
    in_flight: &'a InFlight,
    cache_key: CacheKey,
    replies: broadcast::Sender<Shared>,
    shared: Option<Shared>,
}

impl Leader<'_> {
    /// Hands `shared` over once this query ends. What can't be handed over,
    /// such as a truncated reply, is simply never given here.
    pub(super) fn share(&mut self, shared: Shared) {
        self.shared = Some(shared);
    }

    /// Whether a query is waiting on this one, so a costly value isn't
    /// built for a hand-over with nobody to take it. A query that joins
    /// after this leaves with nothing and forwards for itself, as one
    /// joining a truncated reply does.
    pub(super) fn has_waiters(&self) -> bool {
        self.replies.receiver_count() > 0
    }
}

impl Drop for Leader<'_> {
    fn drop(&mut self) {
        // Leaving and handing over under one lock, so no query can join a
        // flight that has already answered and then wait for ever.
        let mut flights = self.in_flight.lock();
        flights.remove(&self.cache_key);
        if let Some(shared) = self.shared.take() {
            let _ = self.replies.send(shared);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use metrics_util::debugging::{DebugValue, DebuggingRecorder};
    use tokio::sync::Semaphore;
    use tokio::task::yield_now;

    use super::*;
    use crate::resolver::tests::{Unavailable, a_record, answered, query, resolver_with};
    use crate::resolver::{Forward, Resolver, ResolverError, Result, Transport};

    const NAME: &str = "example.com.";
    const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    /// Turns a test may take to reach the state it is waiting for. Far more
    /// than the handful it needs, and bounded so that a regression fails a
    /// test rather than hanging it.
    const YIELD_LIMIT: usize = 1000;

    /// Holds every forward until the test hands out permits, so a second
    /// query is sure to find the first still in flight. A permit is taken
    /// per forward, and counting them shows how many there were.
    struct Gated {
        answer: Option<Message>,
        gate: Semaphore,
        calls: AtomicUsize,
    }

    impl Gated {
        fn answering(answer: Message) -> Self {
            Self::new(Some(answer))
        }

        fn failing() -> Self {
            Self::new(None)
        }

        fn new(answer: Option<Message>) -> Self {
            Self {
                answer,
                gate: Semaphore::new(0),
                calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl Forward for Gated {
        type Error = Unavailable;

        fn forward(
            &self,
            _query: &Message,
            _transport: Transport,
        ) -> impl Future<Output = std::result::Result<Message, Self::Error>> + Send {
            self.calls.fetch_add(1, Ordering::Relaxed);
            async {
                // A closed gate is a test giving up on the state it waited
                // for; failing here leaves the assertions to say so.
                let Ok(_permit) = self.gate.acquire().await else {
                    return Err(Unavailable);
                };
                self.answer.clone().ok_or(Unavailable)
            }
        }
    }

    /// Whether `ready` held within [`YIELD_LIMIT`] turns of the runtime.
    async fn yield_until(ready: impl Fn() -> bool) -> bool {
        for _ in 0..YIELD_LIMIT {
            if ready() {
                return true;
            }
            yield_now().await;
        }
        false
    }

    fn answer() -> Message {
        answered(NAME, vec![a_record(NAME, ANSWER)])
    }

    fn key() -> CacheKey {
        CacheKey::of(&query(0, NAME)).unwrap()
    }

    /// Two queries asking `NAME` at once, and the forwards let through once
    /// one has joined the other. Each branch waits for the state it needs,
    /// so the outcome doesn't depend on the order they are polled in.
    async fn ask_together(
        resolver: &Resolver<Gated>,
        permits: usize,
    ) -> (Result<Message>, Result<Message>) {
        let (leading_query, waiting_query) = (query(1, NAME), query(2, NAME));
        let (leading, waiting, ()) = tokio::join!(
            resolver.resolve(&leading_query, Transport::Udp),
            async {
                yield_until(|| resolver.forwarder.calls() > 0).await;
                resolver.resolve(&waiting_query, Transport::Udp).await
            },
            async {
                if yield_until(|| resolver.in_flight.waiting_on(&key()) > 0).await {
                    resolver.forwarder.gate.add_permits(permits);
                } else {
                    resolver.forwarder.gate.close();
                }
            },
        );
        (leading, waiting)
    }

    #[tokio::test]
    async fn one_forward_answers_every_query_asking_at_once() {
        let resolver = resolver_with(Gated::answering(answer()));

        let (leading, waiting) = ask_together(&resolver, 1).await;

        assert_eq!(resolver.forwarder.calls(), 1);
        let leading = leading.unwrap();
        let waiting = waiting.unwrap();
        assert_eq!(leading.answers, answer().answers);
        assert_eq!(waiting.answers, answer().answers);
        // Each reply is matched to the request that asked for it.
        assert_eq!(leading.metadata.id, 1);
        assert_eq!(waiting.metadata.id, 2);
    }

    /// Forwarding again would cost a second full latency budget against
    /// resolvers that just failed, past what a client waits.
    #[tokio::test]
    async fn a_failed_forward_fails_the_queries_waiting_on_it() {
        let resolver = resolver_with(Gated::failing());

        let (leading, waiting) = ask_together(&resolver, 1).await;

        assert_eq!(resolver.forwarder.calls(), 1);
        assert!(matches!(leading, Err(ResolverError::Forward { .. })));
        assert!(matches!(waiting, Err(ResolverError::SharedForward)));
    }

    /// Transport isn't part of the key, so a UDP truncation must not reach
    /// a query that may have arrived over TCP.
    #[tokio::test]
    async fn a_truncated_reply_isnt_shared() {
        let mut truncated = answer();
        truncated.metadata.truncation = true;
        let resolver = resolver_with(Gated::answering(truncated));

        let (leading, waiting) = ask_together(&resolver, 2).await;

        assert_eq!(resolver.forwarder.calls(), 2);
        assert!(leading.unwrap().metadata.truncation);
        assert!(waiting.unwrap().metadata.truncation);
    }

    #[test]
    fn a_waiting_query_is_counted_by_what_it_got() {
        let mut truncated = answer();
        truncated.metadata.truncation = true;
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        ::metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                drop(ask_together(&resolver_with(Gated::answering(answer())), 1).await);
                drop(ask_together(&resolver_with(Gated::failing()), 1).await);
                drop(ask_together(&resolver_with(Gated::answering(truncated)), 2).await);
            });
        });

        let mut counted: Vec<(String, u64)> = snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .filter(|(key, ..)| key.key().name() == "regate53_coalesced_queries_total")
            .map(|(key, _, _, value)| {
                let label = key.key().labels().next().unwrap().value().to_owned();
                let DebugValue::Counter(count) = value else {
                    panic!("{label} isn't a counter");
                };
                (label, count)
            })
            .collect();

        counted.sort_unstable();
        assert_eq!(
            counted,
            [("failed", 1), ("forwarded", 1), ("shared", 1)]
                .map(|(label, count)| (label.to_owned(), count))
        );
    }
}
