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
#[path = "tests/warm.rs"]
mod tests;
