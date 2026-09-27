//! Keeps recently used Cloudflare answers fresh by asking for them again
//! shortly before they expire, so a client asking again finds them cached
//! and decided on the blocklist and pool as they are now.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{StreamExt, stream};
use hickory_proto::op::ResponseCode;
use tokio::time::{self, MissedTickBehavior};
use tracing::{Instrument, debug, info_span, warn};

use super::cached::CacheKey;
use super::{Forward, Requester, Resolver, Transport, metrics};
use crate::error::ErrorChain;

const WARM_TICK: Duration = Duration::from_secs(5);

/// Two ticks, so no entry can expire between them unrefreshed.
const WARM_LEAD: Duration = Duration::from_secs(10);

/// How long a name stays warm after a client last used it.
pub(super) const WARM_IDLE: Duration = Duration::from_hours(1);

/// Bounds a burst of entries expiring together, so it can't flood the
/// upstream resolvers.
const MAX_CONCURRENT_REFRESHES: usize = 16;

/// How a refresh ended, which is also the label it counts under. Only
/// `Stored` replaces the old entry.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(super) enum RefreshOutcome {
    Stored,
    /// Every resolver failed.
    Failed,
    /// An answer about the name, such as NXDOMAIN without an SOA, that
    /// can't be cached.
    Uncacheable,
}

impl<F: Forward> Resolver<F> {
    /// Refreshes recently used Cloudflare answers each tick. Never returns;
    /// dropping it at any `.await` leaves every entry whole.
    pub(crate) async fn warm_loop(self: Arc<Self>) {
        let mut warm_ticker = time::interval(WARM_TICK);
        warm_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            warm_ticker.tick().await;
            let due = self.cache.due_for_refresh(WARM_LEAD);
            // Idle ticks open no span, so they export no trace.
            if due.is_empty() {
                continue;
            }
            self.refresh_all(due)
                .instrument(info_span!("refresh_warm_set", sampling.priority = 1))
                .await;
        }
    }

    async fn refresh_all(&self, due: Vec<CacheKey>) {
        let mut outcomes = stream::iter(due)
            .map(|cache_key| self.refresh(cache_key))
            .buffer_unordered(MAX_CONCURRENT_REFRESHES);
        let (mut refreshed, mut failed, mut uncacheable) = (0_usize, 0_usize, 0_usize);
        while let Some(outcome) = outcomes.next().await {
            match outcome {
                RefreshOutcome::Stored => refreshed += 1,
                RefreshOutcome::Failed => failed += 1,
                RefreshOutcome::Uncacheable => uncacheable += 1,
            }
        }
        debug!(refreshed, failed, uncacheable, "refreshed warm set");
    }

    /// Asks `cache_key`'s question again and stores the answer, rewritten
    /// if blocked, in place of the old one, which otherwise stays until it
    /// expires. An answer no longer Cloudflare's is stored too, and left to
    /// expire on its TTL.
    async fn refresh(&self, cache_key: CacheKey) -> RefreshOutcome {
        // `info`, so a failure's `warn` in the default log names its question.
        let refresh_span = info_span!(
            "refresh_cached_answer",
            name = %cache_key.name(),
            qtype = %cache_key.query_type(),
        );
        async {
            let query = cache_key.query();
            let mut fetched = self.fetch(&query, Transport::Udp).await;
            // A truncated reply is never cached, and TCP has no size limit.
            if fetched
                .as_ref()
                .is_ok_and(|reply| reply.metadata.truncation)
            {
                fetched = self.fetch(&query, Transport::Tcp).await;
            }
            let outcome = match fetched {
                Ok(mut reply) => {
                    let code = reply.metadata.response_code;
                    if let Some(cached_reply) = self.decide(&mut reply, Requester::WarmLoop) {
                        let ttl = cached_reply.ttl();
                        self.cache.refresh(cache_key, cached_reply, ttl);
                        RefreshOutcome::Stored
                    } else if matches!(code, ResponseCode::NoError | ResponseCode::NXDomain) {
                        debug!(?code, "refreshed answer not cacheable");
                        RefreshOutcome::Uncacheable
                    } else {
                        // Every resolver failed, and the first failure came back as the reply.
                        warn!(?code, "warm refresh failed");
                        RefreshOutcome::Failed
                    }
                }
                Err(err) => {
                    warn!(error = %ErrorChain(&err), "warm refresh failed");
                    RefreshOutcome::Failed
                }
            };
            metrics::warm_refresh(outcome);
            outcome
        }
        .instrument(refresh_span)
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::{Debug, Write as _};
    use std::future::ready;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    use hickory_proto::op::Message;
    use hickory_proto::rr::rdata::SOA;
    use hickory_proto::rr::{Name, RData, Record};
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};
    use tracing::field::Field;
    use tracing::subscriber::NoSubscriber;
    use tracing::{Dispatch, Event, Level, Metadata, Subscriber, span};

    use super::*;
    use crate::resolver::tests::{
        BLOCKED, EDGE, Unavailable, a_record, answered, query, resolver_with,
        resolver_with_warm_set,
    };

    const OTHER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    /// Answers with whatever it holds for the transport, failing while it
    /// holds nothing, and records the transport of every query.
    #[derive(Default)]
    struct Switchable {
        udp: Mutex<Option<Message>>,
        tcp: Mutex<Option<Message>>,
        transports: Mutex<Vec<Transport>>,
    }

    impl Switchable {
        fn answering(answer: Message) -> Self {
            let switchable = Self::default();
            switchable.set(Some(answer));
            switchable
        }

        fn set(&self, answer: Option<Message>) {
            self.udp.lock().unwrap().clone_from(&answer);
            *self.tcp.lock().unwrap() = answer;
        }

        fn transports(&self) -> Vec<Transport> {
            self.transports.lock().unwrap().clone()
        }
    }

    impl Forward for Switchable {
        type Error = Unavailable;

        fn forward(
            &self,
            _query: &Message,
            transport: Transport,
        ) -> impl Future<Output = std::result::Result<Message, Self::Error>> + Send {
            self.transports.lock().unwrap().push(transport);
            let answer = match transport {
                Transport::Udp => &self.udp,
                Transport::Tcp => &self.tcp,
            };
            ready(answer.lock().unwrap().clone().ok_or(Unavailable))
        }
    }

    /// A logged warning with the span it fired in, which the default log
    /// shows only if that span is `info` or above.
    #[derive(Debug, PartialEq)]
    struct Warning {
        span: &'static str,
        span_level: Level,
        message: String,
        fields: Vec<&'static str>,
    }

    /// Records every `warn` and `error`. Spans are numbered from 1 in the
    /// order they open, and entered ones stack, as a single thread polls them.
    #[derive(Default)]
    struct WarningRecorder {
        spans: Mutex<Vec<&'static Metadata<'static>>>,
        entered: Mutex<Vec<span::Id>>,
        warnings: Mutex<Vec<Warning>>,
    }

    impl Subscriber for WarningRecorder {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, attributes: &span::Attributes<'_>) -> span::Id {
            let mut spans = self.spans.lock().unwrap();
            spans.push(attributes.metadata());
            span::Id::from_u64(u64::try_from(spans.len()).unwrap())
        }

        fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

        fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

        fn event(&self, event: &Event<'_>) {
            if *event.metadata().level() > Level::WARN {
                return;
            }
            let entered = self.entered.lock().unwrap();
            let span_id = entered.last().expect("a warning outside any span");
            let span_index = usize::try_from(span_id.into_u64()).unwrap() - 1;
            let span_metadata = self.spans.lock().unwrap()[span_index];
            let mut message = String::new();
            let mut fields = Vec::new();
            event.record(&mut |field: &Field, value: &dyn Debug| {
                if field.name() == "message" {
                    write!(message, "{value:?}").unwrap();
                } else {
                    fields.push(field.name());
                }
            });
            self.warnings.lock().unwrap().push(Warning {
                span: span_metadata.name(),
                span_level: *span_metadata.level(),
                message,
                fields,
            });
        }

        fn enter(&self, span: &span::Id) {
            self.entered.lock().unwrap().push(span.clone());
        }

        fn exit(&self, _span: &span::Id) {
            self.entered.lock().unwrap().pop();
        }
    }

    fn key(name: &str) -> CacheKey {
        CacheKey::of(&query(0, name)).unwrap()
    }

    fn a_record_with_ttl(name: &str, addr: Ipv4Addr, ttl: u32) -> Record {
        let mut record = a_record(name, addr);
        record.ttl = ttl;
        record
    }

    async fn ask(resolver: &Resolver<Switchable>, name: &str) -> Message {
        resolver
            .resolve(&query(1, name), Transport::Udp)
            .await
            .unwrap()
    }

    /// The name moved off Cloudflare, so the fresh entry isn't rewritten,
    /// and isn't refreshed again.
    #[tokio::test]
    async fn a_refresh_stores_the_upstream_s_current_answer() {
        let blocked = a_record_with_ttl("example.com.", BLOCKED, 300);
        let resolver = resolver_with(Switchable::answering(answered(
            "example.com.",
            vec![blocked],
        )));
        assert_eq!(
            ask(&resolver, "example.com.").await.answers,
            [a_record("example.com.", EDGE)]
        );
        resolver.forwarder.set(Some(answered(
            "example.com.",
            vec![a_record("example.com.", OTHER)],
        )));
        let ever = Duration::from_hours(1);
        assert_eq!(resolver.cache.due_for_refresh(ever), [key("example.com.")]);

        assert_eq!(
            resolver.refresh(key("example.com.")).await,
            RefreshOutcome::Stored
        );

        assert!(
            resolver.cache.due_for_refresh(ever).is_empty(),
            "a name off Cloudflare expires on its TTL"
        );

        let reply = ask(&resolver, "example.com.").await;
        assert_eq!(reply.answers, [a_record("example.com.", OTHER)]);
        assert_eq!(
            resolver.forwarder.transports().len(),
            2,
            "the last ask hit the cache"
        );
    }

    #[tokio::test]
    async fn a_failed_refresh_keeps_the_old_answer() {
        let answer = answered("example.com.", vec![a_record("example.com.", OTHER)]);
        let resolver = resolver_with(Switchable::answering(answer.clone()));
        ask(&resolver, "example.com.").await;
        resolver.forwarder.set(None);

        assert_eq!(
            resolver.refresh(key("example.com.")).await,
            RefreshOutcome::Failed
        );

        assert_eq!(ask(&resolver, "example.com.").await.answers, answer.answers);
        assert_eq!(resolver.forwarder.transports().len(), 2);
    }

    /// A refresh has failed when no resolver answers, or when every one
    /// answers with a failure, which comes back as the reply. An answer about
    /// the name that can't be cached, such as NXDOMAIN without an SOA, hasn't.
    #[test]
    fn a_refresh_warns_only_when_every_resolver_failed() {
        let recorder = Arc::new(WarningRecorder::default());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let resolver = resolver_with(Switchable::default());
        let mut servfail = answered("example.com.", Vec::new());
        servfail.metadata.response_code = ResponseCode::ServFail;
        let mut nxdomain = answered("example.com.", Vec::new());
        nxdomain.metadata.response_code = ResponseCode::NXDomain;

        let recorder_dispatch = Dispatch::new(Arc::clone(&recorder));
        // With one dispatcher alive, a callsite another test's thread
        // registers first takes that thread's interest, never, for good.
        let _second_dispatch = Dispatch::new(NoSubscriber::default());
        tracing::dispatcher::with_default(&recorder_dispatch, || {
            runtime.block_on(async {
                for (answer, outcome) in [
                    (None, RefreshOutcome::Failed),
                    (Some(servfail), RefreshOutcome::Failed),
                    (Some(nxdomain), RefreshOutcome::Uncacheable),
                ] {
                    resolver.forwarder.set(answer);
                    assert_eq!(resolver.refresh(key("example.com.")).await, outcome);
                }
            });
        });

        let failed = |field| Warning {
            span: "refresh_cached_answer",
            span_level: Level::INFO,
            message: "warm refresh failed".to_owned(),
            fields: vec![field],
        };
        assert_eq!(
            *recorder.warnings.lock().unwrap(),
            [failed("error"), failed("code")]
        );
    }

    #[tokio::test]
    async fn a_truncated_refresh_is_asked_again_over_tcp() {
        let resolver = resolver_with(Switchable::answering(answered(
            "example.com.",
            vec![a_record("example.com.", OTHER)],
        )));
        ask(&resolver, "example.com.").await;
        let mut truncated = answered("example.com.", Vec::new());
        truncated.metadata.truncation = true;
        let full = answered("example.com.", vec![a_record("example.com.", EDGE)]);
        *resolver.forwarder.udp.lock().unwrap() = Some(truncated);
        *resolver.forwarder.tcp.lock().unwrap() = Some(full.clone());

        assert_eq!(
            resolver.refresh(key("example.com.")).await,
            RefreshOutcome::Stored
        );

        assert_eq!(
            resolver.forwarder.transports(),
            [Transport::Udp, Transport::Udp, Transport::Tcp]
        );
        assert_eq!(ask(&resolver, "example.com.").await.answers, full.answers);
    }

    /// Other answers expire on their TTL however soon, and Cloudflare
    /// answers with time left wait for a later tick.
    #[tokio::test]
    async fn only_cloudflare_answers_about_to_expire_are_warmed() {
        let resolver = resolver_with(Switchable::default());
        let soon = answered(
            "soon.example.",
            vec![a_record_with_ttl("soon.example.", BLOCKED, 5)],
        );
        let later = answered(
            "later.example.",
            vec![a_record_with_ttl("later.example.", BLOCKED, 60)],
        );
        let elsewhere = answered(
            "elsewhere.example.",
            vec![a_record_with_ttl("elsewhere.example.", OTHER, 5)],
        );
        let mut missing = answered("missing.example.", Vec::new());
        missing.metadata.response_code = ResponseCode::NXDomain;
        let soa = SOA::new(
            Name::from_ascii("ns.example.").unwrap(),
            Name::from_ascii("admin.example.").unwrap(),
            1,
            3600,
            600,
            86400,
            5,
        );
        missing.authorities.push(Record::from_rdata(
            Name::from_ascii("example.").unwrap(),
            3600,
            RData::SOA(soa),
        ));
        for (name, answer) in [
            ("soon.example.", soon),
            ("later.example.", later),
            ("elsewhere.example.", elsewhere),
            ("missing.example.", missing),
        ] {
            resolver.forwarder.set(Some(answer));
            ask(&resolver, name).await;
        }

        assert_eq!(
            resolver.cache.due_for_refresh(WARM_LEAD),
            [key("soon.example.")]
        );
    }

    /// The first tick fires at once, so a short wait covers one round.
    #[tokio::test]
    async fn the_warm_loop_refreshes_answers_about_to_expire() {
        let resolver = Arc::new(resolver_with(Switchable::answering(answered(
            "example.com.",
            vec![a_record_with_ttl("example.com.", BLOCKED, 5)],
        ))));
        ask(&resolver, "example.com.").await;
        resolver.forwarder.set(Some(answered(
            "example.com.",
            vec![a_record("example.com.", OTHER)],
        )));

        let warming = time::timeout(
            Duration::from_millis(100),
            Arc::clone(&resolver).warm_loop(),
        );
        assert!(warming.await.is_err(), "the warm loop returned");

        assert_eq!(
            ask(&resolver, "example.com.").await.answers,
            [a_record("example.com.", OTHER)]
        );
        assert_eq!(resolver.forwarder.transports().len(), 2);
    }

    #[test]
    fn a_refresh_counts_its_outcome_and_no_verdict() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        ::metrics::with_local_recorder(&recorder, || {
            let blocked = a_record_with_ttl("example.com.", BLOCKED, 300);
            let resolver = resolver_with(Switchable::answering(answered(
                "example.com.",
                vec![blocked],
            )));
            runtime.block_on(async {
                ask(&resolver, "example.com.").await;
                resolver.refresh(key("example.com.")).await;
                resolver.refresh(key("example.com.")).await;
                resolver.forwarder.set(None);
                resolver.refresh(key("example.com.")).await;
                let mut nxdomain = answered("example.com.", Vec::new());
                nxdomain.metadata.response_code = ResponseCode::NXDomain;
                resolver.forwarder.set(Some(nxdomain));
                resolver.refresh(key("example.com.")).await;
            });
        });

        let mut counted: Vec<(String, String, u64)> = snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .filter_map(|(key, _, _, value)| {
                let DebugValue::Counter(count) = value else {
                    return None;
                };
                let name = key.key().name().to_owned();
                let label = key.key().labels().next()?.value().to_owned();
                Some((name, label, count))
            })
            .collect();
        counted.sort_unstable();
        assert_eq!(
            counted,
            [
                (
                    "regate53_cache_requests_total".to_owned(),
                    "miss".to_owned(),
                    1
                ),
                (
                    "regate53_verdicts_total".to_owned(),
                    "rewritten".to_owned(),
                    1
                ),
                (
                    "regate53_warm_refreshes_total".to_owned(),
                    "failed".to_owned(),
                    1
                ),
                (
                    "regate53_warm_refreshes_total".to_owned(),
                    "ok".to_owned(),
                    2
                ),
                (
                    "regate53_warm_refreshes_total".to_owned(),
                    "uncacheable".to_owned(),
                    1
                ),
            ]
        );
    }

    /// Only a client's use keeps a name warm, or every name would stay so
    /// for as long as the loop kept refreshing it.
    #[tokio::test]
    async fn a_refresh_doesnt_keep_a_name_warm() {
        let resolver = resolver_with_warm_set(Switchable::default(), 1);
        for name in ["old.example.", "new.example."] {
            let answer = answered(name, vec![a_record_with_ttl(name, BLOCKED, 5)]);
            resolver.forwarder.set(Some(answer));
            ask(&resolver, name).await;
        }

        assert_eq!(
            resolver.refresh(key("old.example.")).await,
            RefreshOutcome::Stored
        );
        resolver.cache.run_pending_tasks();

        assert_eq!(
            resolver.cache.due_for_refresh(WARM_LEAD),
            [key("new.example.")]
        );
    }
}
