use std::convert::Infallible;
use std::error::Error as _;
use std::future::ready;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use hickory_proto::op::{Edns, OpCode, Query, ResponseCode};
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

    fn observe_v6(&self, _addr: Ipv6Addr) {}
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
        .push(Query::new(Name::from_ascii(name).unwrap(), query_type));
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

/// An operation this server doesn't perform must not become an upstream
/// query, and `ANY` must not fetch the large answer it is asked for.
#[tokio::test]
async fn what_this_server_answers_itself_is_never_forwarded() {
    let mut update = query(1, "example.com.");
    update.metadata.op_code = OpCode::Update;
    let mut any = query(2, "example.com.");
    any.queries = vec![Query::new(
        Name::from_ascii("example.com.").unwrap(),
        RecordType::ANY,
    )];

    let resolver = resolver_with(Counting::new(answered("example.com.", Vec::new())));

    assert_eq!(forwards_for(&resolver, &[update, any]).await, 0);
}

/// Answered here every time, so nothing of it reaches the cache either.
#[tokio::test]
async fn a_repeated_any_question_is_still_answered_here() {
    let mut any = query(1, "example.com.");
    any.queries = vec![Query::new(
        Name::from_ascii("example.com.").unwrap(),
        RecordType::ANY,
    )];
    let resolver = resolver_with(Counting::new(answered("example.com.", Vec::new())));

    for _ in 0..2 {
        let reply = resolver.resolve(&any, Transport::Udp).await.unwrap();

        assert_eq!(reply.answers.len(), 1);
    }
    assert_eq!(resolver.forwarder.calls.load(Ordering::Relaxed), 0);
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
