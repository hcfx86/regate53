//! Answers queries on the listener's behalf: forwards each one upstream,
//! makes the reply match its request, and swaps blocked Cloudflare
//! addresses in it for working ones.

mod error;
mod rewrite;

use std::future::Future;
use std::num::NonZeroUsize;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType};

use crate::policy::Policy;

pub(crate) use error::{ResolverError, Result};

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// Upper bound on the TTL of rewritten answers. At least one second.
    pub(crate) rewritten_ttl: Duration,
    /// How many recently queried Cloudflare hostnames are kept warm.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "read once the cache and warm loop are built")
    )]
    pub(crate) warm_set_size: NonZeroUsize,
}

/// The transport a query arrived over, which it is also forwarded over.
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
/// Shared between listeners through an `Arc` rather than cloned, so that
/// state held here stays shared however much of it there is.
#[derive(Debug)]
pub(crate) struct Resolver<F> {
    settings: Settings,
    forwarder: F,
    policy: Policy,
}

impl<F: Forward> Resolver<F> {
    pub(crate) fn new(settings: Settings, forwarder: F, policy: Policy) -> Self {
        Self {
            settings,
            forwarder,
            policy,
        }
    }

    /// Answers `query`, which arrived over `transport`.
    ///
    /// # Errors
    ///
    /// Fails only if the query could not be forwarded; answers such as
    /// NXDOMAIN are successes.
    pub(crate) async fn resolve(&self, query: &Message, transport: Transport) -> Result<Message> {
        let mut reply = self
            .forwarder
            .forward(query, transport)
            .await
            .map_err(|source| ResolverError::Forward {
                source: Box::new(source),
            })?;

        // Upstream used its own ID, and the cache will replay answers to other
        // requests, so the reply is matched to its request here, not in `server`.
        reply.metadata.id = query.metadata.id;
        reply.queries.clone_from(&query.queries);
        reply.metadata.recursion_desired = query.metadata.recursion_desired;
        reply.metadata.recursion_available = true;
        // `server` encodes this header as it comes, so an upstream answering
        // with QR unset would otherwise reach the client as a query.
        reply.metadata.message_type = MessageType::Response;

        if let Some(addresses) = rewrite::answer_addresses(&reply) {
            let verdict = self.policy.decide(&addresses);
            rewrite::apply(&mut reply, verdict, self.settings.rewritten_ttl);
        }

        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::error::Error as _;
    use std::future::ready;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;

    use hickory_proto::op::{Query, ResponseCode};
    use hickory_proto::rr::rdata::{A, CNAME};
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
    const BLOCKED: Ipv4Addr = Ipv4Addr::new(104, 16, 0, 2);
    const EDGE: Ipv4Addr = Ipv4Addr::new(104, 17, 0, 1);

    #[derive(Debug)]
    struct Listed(IpAddr);

    impl AddressSet for Listed {
        fn contains(&self, addr: IpAddr) -> bool {
            addr == self.0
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

    /// Treats `BLOCKED` as Cloudflare's and blocked, and every other address
    /// as no one's.
    fn resolver_with<F: Forward>(forwarder: F) -> Resolver<F> {
        let policy = Policy::new(
            Box::new(Listed(BLOCKED.into())),
            Box::new(Listed(BLOCKED.into())),
            Box::new(OneEdge),
        );
        Resolver::new(settings(), forwarder, policy)
    }

    fn query(id: u16, name: &str) -> Message {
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

    fn a_record(name: &str, addr: Ipv4Addr) -> Record {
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
    struct Unavailable;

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
}
