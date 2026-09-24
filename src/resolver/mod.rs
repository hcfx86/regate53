//! Answers queries on the listener's behalf: serves repeats from the
//! cache, forwards the rest upstream once per question however many ask it
//! at a time, makes each reply match its request, swaps blocked Cloudflare
//! addresses in it for working ones, and keeps recently used Cloudflare
//! answers fresh.

mod cached;
mod coalesce;
mod error;
mod metrics;
mod rewrite;
mod warm;

use std::future::Future;
use std::num::NonZeroUsize;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType};
use tracing::trace;

use crate::cache::{self, Cache};
use crate::policy::{Policy, Verdict};
use cached::{CacheKey, CachedReply};
use coalesce::{InFlight, Leader, Place, Replies, Shared, Waited};

pub(crate) use error::{ResolverError, Result};

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// Upper bound on the TTL of rewritten answers. At least one second.
    pub(crate) rewritten_ttl: Duration,
    /// How many recently queried Cloudflare names are refreshed before they
    /// expire.
    pub(crate) warm_set_size: NonZeroUsize,
}

/// The transport a query is forwarded over: the one it arrived on, with `DoT`
/// and `DoH` as TCP, whose replies aren't truncated either.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) enum Transport {
    Udp,
    Tcp,
}

/// Sends a query to an upstream resolver and returns its answer.
///
/// A trait so tests can use fakes; `app::adapters` implements it for
/// `Upstream`.
pub(crate) trait Forward: Send + Sync + 'static {
    /// Reported as the cause of [`ResolverError::Forward`].
    type Error: std::error::Error + Send + Sync + 'static;

    fn forward(
        &self,
        query: &Message,
        transport: Transport,
    ) -> impl Future<Output = std::result::Result<Message, Self::Error>> + Send;
}

/// The pipeline between the listener and the upstream resolvers.
///
/// Shared through an `Arc` rather than cloned, between the listeners and
/// the warm loop, so the cache stays one.
#[derive(Debug)]
pub(crate) struct Resolver<F> {
    settings: Settings,
    forwarder: F,
    policy: Policy,
    cache: Cache<CacheKey, CachedReply>,
    in_flight: InFlight,
}

/// Who a reply is fetched for, which decides whether its verdict counts.
#[derive(Debug, Clone, Copy)]
enum Requester {
    Client,
    WarmLoop,
}

impl<F: Forward> Resolver<F> {
    pub(crate) fn new(
        settings: Settings,
        cache_settings: &cache::Settings,
        forwarder: F,
        policy: Policy,
    ) -> Self {
        metrics::describe();
        let cache = Cache::new(
            cache_settings,
            settings.warm_set_size,
            warm::WARM_IDLE,
            CachedReply::is_cloudflare,
        );
        Self {
            settings,
            forwarder,
            policy,
            cache,
            in_flight: InFlight::default(),
        }
    }

    /// Answers `query`, which arrived over `transport`, from the cache when
    /// it holds a reply to the same question, and from the query already
    /// forwarding that question when one is in flight.
    ///
    /// # Errors
    ///
    /// Fails only if the query could not be forwarded; answers such as
    /// NXDOMAIN are successes.
    pub(crate) async fn resolve(&self, query: &Message, transport: Transport) -> Result<Message> {
        let Some(cache_key) = CacheKey::of(query) else {
            // Without one question to key on there is nothing to decide,
            // keep or share.
            return self.fetch(query, transport).await;
        };
        if let Some((cached_reply, remaining)) = self.cache.get(&cache_key) {
            trace!("answered from cache");
            let mut reply = cached_reply.replay(remaining);
            match_to_request(&mut reply, query);
            return Ok(reply);
        }

        match self.in_flight.join(cache_key.clone()) {
            Place::Leading(leader) => self.lead(leader, cache_key, query, transport).await,
            Place::Waiting(replies) => self.wait(replies, cache_key, query, transport).await,
        }
    }

    /// Forwards for every query asking this question at once, handing them
    /// the reply it gets.
    async fn lead(
        &self,
        mut leader: Leader<'_>,
        cache_key: CacheKey,
        query: &Message,
        transport: Transport,
    ) -> Result<Message> {
        let resolved = self.forward_and_keep(cache_key, query, transport).await;
        match &resolved {
            // Transport isn't part of the cache key, so a UDP truncation
            // must not reach a query that may have arrived over TCP.
            Ok(reply) if !reply.metadata.truncation => {
                // Cloned only for a query that is waiting: with none, the
                // next one finds the cache filled anyway.
                if leader.has_waiters() {
                    leader.share(Shared::Reply(Box::new(reply.clone())));
                }
            }
            Ok(_) => {}
            Err(_) => leader.share(Shared::Failure),
        }
        resolved
    }

    /// Answers from the query already forwarding this question, or forwards
    /// after all if that query ends with nothing to hand over.
    ///
    /// # Errors
    ///
    /// [`ResolverError::SharedForward`] if that query's forward failed; the
    /// cause was logged where it happened.
    async fn wait(
        &self,
        mut replies: Replies,
        cache_key: CacheKey,
        query: &Message,
        transport: Transport,
    ) -> Result<Message> {
        match replies.recv().await {
            Ok(Shared::Reply(reply)) => {
                metrics::waited(Waited::Shared);
                trace!("answered from a query in flight");
                let mut reply = *reply;
                // Matched to the leading query's request, not to this one's.
                match_to_request(&mut reply, query);
                Ok(reply)
            }
            Ok(Shared::Failure) => {
                metrics::waited(Waited::Failed);
                Err(ResolverError::SharedForward)
            }
            Err(_) => {
                metrics::waited(Waited::Nothing);
                self.forward_and_keep(cache_key, query, transport).await
            }
        }
    }

    /// Forwards `query`, applies the policy to its reply, and keeps the
    /// reply for the queries that ask the same question later.
    async fn forward_and_keep(
        &self,
        cache_key: CacheKey,
        query: &Message,
        transport: Transport,
    ) -> Result<Message> {
        let mut reply = self.fetch(query, transport).await?;
        if let Some(cached_reply) = self.decide(&mut reply, Requester::Client) {
            let ttl = cached_reply.ttl();
            self.cache.insert(cache_key, cached_reply, ttl);
        }
        Ok(reply)
    }

    /// Forwards `query` and returns its reply matched to it, so what is
    /// decided and rewritten follows the client's question rather than
    /// whichever one the upstream echoed back.
    async fn fetch(&self, query: &Message, transport: Transport) -> Result<Message> {
        let mut reply = self
            .forwarder
            .forward(query, transport)
            .await
            .map_err(|source| ResolverError::Forward {
                source: Box::new(source),
            })?;
        match_to_request(&mut reply, query);
        Ok(reply)
    }

    /// Rewrites `reply` as the policy's verdict on it says, and returns the
    /// entry to cache, or `None` if it mustn't be kept.
    fn decide(&self, reply: &mut Message, requester: Requester) -> Option<CachedReply> {
        let mut stripped = false;
        let mut cloudflare = false;
        if let Some(addresses) = rewrite::answer_addresses(reply) {
            let verdict = match requester {
                Requester::Client => self.policy.decide(&addresses),
                Requester::WarmLoop => self.policy.decide_uncounted(&addresses),
            };
            stripped = matches!(verdict, Verdict::Strip);
            // A mixed answer passes through untouched, like any other name's.
            cloudflare = match verdict {
                Verdict::NonCloudflare | Verdict::Mixed => false,
                Verdict::Clean | Verdict::EmptyPool | Verdict::Strip | Verdict::Rewrite(_) => true,
            };
            rewrite::apply(reply, verdict, self.settings.rewritten_ttl);
        }

        let ttl = cached::cache_ttl(reply, stripped, self.settings.rewritten_ttl)?;
        Some(CachedReply::new(reply.clone(), ttl, cloudflare))
    }
}

/// Upstream used its own ID, and the cache replays replies to other
/// requests, so every reply is matched to its request here, not in `server`.
fn match_to_request(reply: &mut Message, query: &Message) {
    reply.metadata.id = query.metadata.id;
    reply.queries.clone_from(&query.queries);
    reply.metadata.recursion_desired = query.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    // `server` encodes this header as it comes, so an upstream answering
    // with QR unset would otherwise reach the client as a query.
    reply.metadata.message_type = MessageType::Response;
}

/// Saturates, since a TTL past `u32::MAX` seconds is as good as forever.
fn whole_seconds(duration: Duration) -> u32 {
    u32::try_from(duration.as_secs()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::error::Error as _;
    use std::future::ready;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hickory_proto::op::{Edns, Query, ResponseCode};
    use hickory_proto::rr::rdata::{A, AAAA, CNAME};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};
    use thiserror::Error;

    use super::*;
    use crate::policy::{AddressSet, Replacements};

    fn settings() -> Settings {
        Settings {
            rewritten_ttl: Duration::from_secs(60),
            warm_set_size: NonZeroUsize::new(512).unwrap(),
        }
    }

    /// Cloudflare's address, and blocked.
    pub(super) const BLOCKED: Ipv4Addr = Ipv4Addr::new(104, 16, 0, 2);
    pub(super) const EDGE: Ipv4Addr = Ipv4Addr::new(104, 17, 0, 1);
    /// Cloudflare's address, and blocked, with no IPv6 replacement.
    const BLOCKED_V6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 2);

    #[derive(Debug)]
    struct Listed([IpAddr; 2]);

    impl AddressSet for Listed {
        fn contains(&self, addr: IpAddr) -> bool {
            self.0.contains(&addr)
        }
    }

    /// Offers `EDGE` for IPv4 and nothing for IPv6.
    #[derive(Debug)]
    struct OneEdge;

    impl Replacements for OneEdge {
        fn pick_v4(&self, _count: usize) -> Vec<Ipv4Addr> {
            vec![EDGE]
        }

        fn pick_v6(&self, _count: usize) -> Vec<Ipv6Addr> {
            Vec::new()
        }
    }

    pub(super) fn resolver_with<F: Forward>(forwarder: F) -> Resolver<F> {
        resolver_with_warm_set(forwarder, 512)
    }

    /// Treats `BLOCKED` and `BLOCKED_V6` as Cloudflare's and blocked, and
    /// every other address as no one's.
    pub(super) fn resolver_with_warm_set<F: Forward>(
        forwarder: F,
        warm_set_size: usize,
    ) -> Resolver<F> {
        let policy = Policy::new(
            Box::new(Listed([BLOCKED.into(), BLOCKED_V6.into()])),
            Box::new(Listed([BLOCKED.into(), BLOCKED_V6.into()])),
            Box::new(OneEdge),
        );
        let cache_settings = cache::Settings {
            size: NonZeroUsize::new(100).unwrap(),
        };
        let settings = Settings {
            warm_set_size: NonZeroUsize::new(warm_set_size).unwrap(),
            ..settings()
        };
        Resolver::new(settings, &cache_settings, forwarder, policy)
    }

    pub(super) fn query(id: u16, name: &str) -> Message {
        query_of_type(id, name, RecordType::A)
    }

    fn query_of_type(id: u16, name: &str, query_type: RecordType) -> Message {
        let mut message = Message::query();
        message.metadata.id = id;
        message.metadata.recursion_desired = true;
        message
            .queries
            .push(Query::query(Name::from_ascii(name).unwrap(), query_type));
        message
    }

    pub(super) fn a_record(name: &str, addr: Ipv4Addr) -> Record {
        Record::from_rdata(Name::from_ascii(name).unwrap(), 60, RData::A(A(addr)))
    }

    /// Answers every query with the same message.
    struct Canned(Message);

    impl Forward for Canned {
        type Error = Infallible;

        fn forward(
            &self,
            _query: &Message,
            _transport: Transport,
        ) -> impl Future<Output = std::result::Result<Message, Self::Error>> + Send {
            ready(Ok(self.0.clone()))
        }
    }

    #[derive(Debug, Error)]
    #[error("no upstream answered")]
    pub(super) struct Unavailable;

    struct Failing;

    impl Forward for Failing {
        type Error = Unavailable;

        fn forward(
            &self,
            _query: &Message,
            _transport: Transport,
        ) -> impl Future<Output = std::result::Result<Message, Self::Error>> + Send {
            ready(Err(Unavailable))
        }
    }

    /// Remembers which transport each query used.
    #[derive(Default)]
    struct Recording(Mutex<Vec<Transport>>);

    impl Forward for Recording {
        type Error = Infallible;

        fn forward(
            &self,
            query: &Message,
            transport: Transport,
        ) -> impl Future<Output = std::result::Result<Message, Self::Error>> + Send {
            self.0.lock().unwrap().push(transport);
            ready(Ok(query.clone()))
        }
    }

    #[tokio::test]
    async fn reply_matches_the_request() {
        // The upstream answer carries a different ID and question, as the
        // real exchange does.
        let mut upstream_answer = query(0xFFFF, "elsewhere.example.");
        upstream_answer.metadata.recursion_desired = false;

        let resolver = resolver_with(Canned(upstream_answer));
        let request = query(0x1234, "example.com.");

        let reply = resolver.resolve(&request, Transport::Udp).await.unwrap();

        assert_eq!(reply.metadata.id, 0x1234);
        assert_eq!(reply.queries, request.queries);
        assert!(reply.metadata.recursion_desired);
        assert!(reply.metadata.recursion_available);
        // `Canned` answers with a query-shaped message, as a broken upstream
        // would.
        assert_eq!(reply.metadata.message_type, MessageType::Response);
    }

    /// The rewrite step must keep this true for every answer it leaves alone.
    #[tokio::test]
    async fn records_pass_through_untouched() {
        let mut upstream_answer = query(0, "example.com.");
        upstream_answer
            .answers
            .push(a_record("example.com.", Ipv4Addr::new(192, 0, 2, 1)));
        upstream_answer
            .authorities
            .push(a_record("ns.example.com.", Ipv4Addr::new(192, 0, 2, 2)));
        upstream_answer
            .additionals
            .push(a_record("extra.example.com.", Ipv4Addr::new(192, 0, 2, 3)));

        let resolver = resolver_with(Canned(upstream_answer.clone()));
        let reply = resolver
            .resolve(&query(9, "example.com."), Transport::Udp)
            .await
            .unwrap();

        assert_eq!(reply.answers, upstream_answer.answers);
        assert_eq!(reply.authorities, upstream_answer.authorities);
        assert_eq!(reply.additionals, upstream_answer.additionals);
    }

    #[tokio::test]
    async fn dns_error_codes_pass_through() {
        let mut upstream_answer = query(0, "example.com.");
        upstream_answer.metadata.response_code = ResponseCode::NXDomain;

        let resolver = resolver_with(Canned(upstream_answer));
        let reply = resolver
            .resolve(&query(7, "example.com."), Transport::Tcp)
            .await
            .unwrap();

        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
    }

    /// Forwarding over UDP instead of the client's TCP would silently
    /// truncate large answers.
    #[tokio::test]
    async fn forwards_over_the_transport_the_query_arrived_on() {
        let resolver = resolver_with(Recording::default());

        for transport in [Transport::Udp, Transport::Tcp] {
            resolver
                .resolve(&query(1, "example.com."), transport)
                .await
                .unwrap();
        }

        assert_eq!(
            *resolver.forwarder.0.lock().unwrap(),
            [Transport::Udp, Transport::Tcp]
        );
    }

    #[tokio::test]
    async fn forward_failure_keeps_its_cause() {
        let resolver = resolver_with(Failing);
        let err = resolver
            .resolve(&query(1, "example.com."), Transport::Udp)
            .await
            .unwrap_err();

        assert!(matches!(err, ResolverError::Forward { .. }));
        assert_eq!(
            err.source().map(ToString::to_string).as_deref(),
            Some("no upstream answered")
        );
    }

    #[tokio::test]
    async fn rewrites_a_blocked_cloudflare_answer() {
        let mut upstream_answer = query(0, "example.com.");
        upstream_answer
            .answers
            .push(a_record("example.com.", BLOCKED));

        let reply = resolver_with(Canned(upstream_answer))
            .resolve(&query(3, "example.com."), Transport::Udp)
            .await
            .unwrap();

        assert_eq!(reply.answers, [a_record("example.com.", EDGE)]);
    }

    #[test]
    fn only_answers_holding_addresses_of_the_question_reach_the_policy() {
        let blocked_answer = |response_code| {
            let mut upstream_answer = query(0, "example.com.");
            upstream_answer.metadata.response_code = response_code;
            upstream_answer
                .answers
                .push(a_record("example.com.", BLOCKED));
            upstream_answer
        };
        let mut bare_cname = query(0, "example.com.");
        bare_cname.answers.push(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            60,
            RData::CNAME(CNAME(Name::from_ascii("cdn.example.net.").unwrap())),
        ));
        let exchanges = [
            (blocked_answer(ResponseCode::NXDomain), RecordType::A),
            (blocked_answer(ResponseCode::NoError), RecordType::MX),
            (bare_cname, RecordType::A),
            (blocked_answer(ResponseCode::NoError), RecordType::A),
        ];

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        ::metrics::with_local_recorder(&recorder, || {
            for (upstream_answer, query_type) in exchanges {
                let request = query_of_type(1, "example.com.", query_type);
                let resolver = resolver_with(Canned(upstream_answer));
                runtime
                    .block_on(resolver.resolve(&request, Transport::Udp))
                    .unwrap();
            }
        });

        let verdicts: Vec<(String, u64)> = snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .filter(|(key, ..)| key.key().name() == "regate53_verdicts_total")
            .map(|(key, _, _, value)| {
                let label = key.key().labels().next().unwrap().value().to_owned();
                let DebugValue::Counter(count) = value else {
                    panic!("{label} isn't a counter");
                };
                (label, count)
            })
            .collect();
        // The last exchange alone.
        assert_eq!(verdicts, [("rewritten".to_owned(), 1)]);
    }

    /// Answers every query with the same message, counting how many it got.
    struct Counting {
        answer: Message,
        calls: AtomicUsize,
    }

    impl Counting {
        fn new(answer: Message) -> Self {
            Self {
                answer,
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl Forward for Counting {
        type Error = Infallible;

        fn forward(
            &self,
            _query: &Message,
            _transport: Transport,
        ) -> impl Future<Output = std::result::Result<Message, Self::Error>> + Send {
            self.calls.fetch_add(1, Ordering::Relaxed);
            ready(Ok(self.answer.clone()))
        }
    }

    pub(super) fn answered(name: &str, records: Vec<Record>) -> Message {
        let mut answer = query(0, name);
        answer.answers = records;
        answer
    }

    async fn forwards_for(resolver: &Resolver<Counting>, requests: &[Message]) -> usize {
        for request in requests {
            resolver.resolve(request, Transport::Udp).await.unwrap();
        }
        resolver.forwarder.calls.load(Ordering::Relaxed)
    }

    #[tokio::test]
    async fn a_repeated_question_is_answered_from_the_cache() {
        let answer = answered(
            "example.com.",
            vec![a_record("example.com.", Ipv4Addr::new(192, 0, 2, 1))],
        );
        let resolver = resolver_with(Counting::new(answer.clone()));
        resolver
            .resolve(&query(1, "example.com."), Transport::Udp)
            .await
            .unwrap();

        let mut request = query(2, "EXAMPLE.com.");
        request.metadata.recursion_desired = false;
        let reply = resolver.resolve(&request, Transport::Tcp).await.unwrap();

        assert_eq!(resolver.forwarder.calls.load(Ordering::Relaxed), 1);
        assert_eq!(reply.answers, answer.answers);
        assert_eq!(reply.metadata.id, 2);
        assert_eq!(reply.queries, request.queries);
        assert!(!reply.metadata.recursion_desired);
        assert!(reply.metadata.recursion_available);
        assert_eq!(reply.metadata.message_type, MessageType::Response);
    }

    #[tokio::test]
    async fn another_question_isnt_answered_from_the_cache() {
        let answer = answered(
            "example.com.",
            vec![a_record("example.com.", Ipv4Addr::new(192, 0, 2, 1))],
        );
        let resolver = resolver_with(Counting::new(answer));
        let mut dnssec_ok = query(1, "example.com.");
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        dnssec_ok.edns = Some(edns);

        let requests = [
            query(1, "example.com."),
            query(1, "example.org."),
            query_of_type(1, "example.com.", RecordType::AAAA),
            dnssec_ok,
        ];

        assert_eq!(forwards_for(&resolver, &requests).await, 4);
    }

    #[tokio::test]
    async fn a_failure_isnt_cached() {
        let mut answer = query(0, "example.com.");
        answer.metadata.response_code = ResponseCode::ServFail;
        let resolver = resolver_with(Counting::new(answer));

        let requests = [query(1, "example.com."), query(2, "example.com.")];

        assert_eq!(forwards_for(&resolver, &requests).await, 2);
    }

    /// The policy isn't asked again: the rewritten answer itself is kept.
    #[tokio::test]
    async fn a_rewritten_answer_is_cached_as_rewritten() {
        let mut blocked = a_record("example.com.", BLOCKED);
        blocked.ttl = 300;
        let resolver = resolver_with(Counting::new(answered("example.com.", vec![blocked])));
        resolver
            .resolve(&query(1, "example.com."), Transport::Udp)
            .await
            .unwrap();

        let reply = resolver
            .resolve(&query(2, "example.com."), Transport::Udp)
            .await
            .unwrap();

        assert_eq!(resolver.forwarder.calls.load(Ordering::Relaxed), 1);
        assert_eq!(reply.answers, [a_record("example.com.", EDGE)]);
        assert!(reply.answers[0].ttl <= 60, "{}", reply.answers[0].ttl);
    }

    /// A strip leaves NODATA without an SOA, which alone wouldn't be cached.
    #[tokio::test]
    async fn a_stripped_answer_is_cached() {
        let blocked = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            300,
            RData::AAAA(AAAA(BLOCKED_V6)),
        );
        let resolver = resolver_with(Counting::new(answered("example.com.", vec![blocked])));
        let request = query_of_type(1, "example.com.", RecordType::AAAA);

        assert_eq!(
            forwards_for(&resolver, &[request.clone(), request]).await,
            1
        );
    }
}
