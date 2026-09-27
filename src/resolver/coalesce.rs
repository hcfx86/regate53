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
#[path = "tests/coalesce.rs"]
mod tests;
