//! Merged blocklist feeds of IP addresses known to be blocked.

mod error;
mod metrics;
mod parse;

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::time::{self, MissedTickBehavior};
use tracing::{Instrument, Span, debug, info_span, warn};

pub(crate) use error::{BlocklistError, Result};

use crate::error::ErrorChain;
use crate::http::{self, Url};
use metrics::UrlLabel;

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// Feeds listing blocked IPs, one per line. Never empty, all HTTPS.
    pub(crate) feeds: Vec<Url>,
    /// How often to fetch the feeds again. Never zero.
    pub(crate) refresh: Duration,
}

/// Empty until a feed is first fetched, so nothing counts as blocked and
/// every answer passes through. Clones share the published blocklist.
#[derive(Debug, Clone)]
pub(crate) struct Blocklist {
    feeds: Vec<(Url, UrlLabel)>,
    refresh: Duration,
    http_client: http::Client,
    blocked: Arc<ArcSwap<HashSet<IpAddr>>>,
}

impl Blocklist {
    pub(crate) fn new(settings: Settings, http_client: http::Client) -> Self {
        metrics::describe();
        metrics::entries(0);
        Self {
            feeds: metrics::labelled_urls(settings.feeds),
            refresh: settings.refresh,
            http_client,
            blocked: Arc::new(ArcSwap::from_pointee(HashSet::new())),
        }
    }

    pub(crate) fn contains(&self, addr: IpAddr) -> bool {
        self.blocked.load().contains(&addr)
    }

    /// Fetches every feed immediately, then again every `refresh`. Never
    /// returns; dropping it at any `.await` leaves the last published
    /// blocklist intact.
    pub(crate) async fn refresh_loop(self) {
        let mut last_good = vec![None; self.feeds.len()];
        let mut refresh_ticker = time::interval(self.refresh);
        refresh_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            refresh_ticker.tick().await;
            self.refresh(&mut last_good)
                .instrument(refresh_span())
                .await;
        }
    }

    async fn refresh(&self, last_good: &mut [Option<HashSet<IpAddr>>]) {
        let mut fetched = Vec::with_capacity(self.feeds.len());
        for (url, _) in &self.feeds {
            fetched.push(self.fetch(url).await);
        }
        self.publish(last_good, fetched);
    }

    /// Parsing waits for `publish`, unlike `cloudflare`'s fetch, so the
    /// invalid-line gauge is set in one synchronous step a test can wrap.
    async fn fetch(&self, url: &Url) -> Result<String> {
        self.http_client
            .fetch_text(url)
            .await
            .map_err(|source| BlocklistError::Fetch { source })
    }

    /// One failing feed never holds back the others' updates: each keeps its
    /// last good addresses and the published snapshot merges them.
    /// `last_good` and `fetched` hold one entry per feed, in the order of
    /// `self.feeds`.
    fn publish(&self, last_good: &mut [Option<HashSet<IpAddr>>], fetched: Vec<Result<String>>) {
        debug_assert_eq!(last_good.len(), self.feeds.len());
        debug_assert_eq!(fetched.len(), self.feeds.len());

        let mut failures = 0;
        for ((slot, (url, url_label)), fetch_result) in
            last_good.iter_mut().zip(&self.feeds).zip(fetched)
        {
            match fetch_result.and_then(|body| blocked_from(url, url_label, &body)) {
                Ok(blocked) => {
                    metrics::fetched(url_label);
                    *slot = Some(blocked);
                }
                Err(err) => {
                    failures += 1;
                    warn!(error = %ErrorChain(&err), "failed to refresh the blocklist");
                }
            }
        }

        let merged: HashSet<IpAddr> = last_good.iter().flatten().flatten().copied().collect();
        debug!(
            blocked = merged.len(),
            failures,
            of = self.feeds.len(),
            "refreshed the blocklist"
        );
        metrics::entries(merged.len());
        self.blocked.store(merged.into());
    }
}

/// The addresses `body` lists, or why it isn't the list `url` publishes.
/// Invalid lines are skipped, unless no line is valid.
fn blocked_from(url: &Url, url_label: &UrlLabel, body: &str) -> Result<HashSet<IpAddr>> {
    let parsed = parse::blocked_addrs(body);
    metrics::invalid_lines(url_label, parsed.invalid_lines.len());

    if parsed.addrs.is_empty() && !parsed.invalid_lines.is_empty() {
        return Err(BlocklistError::NoValidAddresses { url: url.clone() });
    }
    if let Some(&first_invalid_line) = parsed.invalid_lines.first() {
        warn!(
            %url,
            invalid = parsed.invalid_lines.len(),
            line = first_invalid_line,
            "skipped invalid blocklist lines"
        );
    }
    Ok(parsed.addrs.into_iter().collect())
}

/// The root of each refresh's trace, since the loop runs outside any query.
/// `info`, unlike `upstream`'s spans: refreshes are rare enough to trace by
/// default.
fn refresh_span() -> Span {
    info_span!("refresh_blocklist", sampling.priority = 1)
}

#[cfg(test)]
mod tests;
