//! Cloudflare's published IP ranges: membership checks and address sampling.

mod error;
mod metrics;
mod parse;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use tokio::time::{self, MissedTickBehavior};
use tracing::{Instrument, Span, debug, info_span, warn};

pub(crate) use error::{CloudflareError, Result};

use crate::error::ErrorChain;
use crate::http::{self, Url};
use metrics::UrlLabel;

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// Feeds listing Cloudflare's ranges, one CIDR per line. Never empty,
    /// all HTTPS.
    pub(crate) ranges: Vec<Url>,
    /// How often to fetch the feeds again. Never zero.
    pub(crate) refresh: Duration,
}

/// Empty until a feed is first fetched, so nothing counts as Cloudflare's
/// and every answer passes through. Clones share the published ranges.
#[derive(Debug, Clone)]
pub(crate) struct CloudflareRanges {
    feeds: Vec<(Url, UrlLabel)>,
    refresh: Duration,
    http_client: http::Client,
    ranges: Arc<ArcSwap<Ranges>>,
}

/// Split by family, since each is sampled on its own: an A record can only
/// take an IPv4 replacement, and an AAAA record an IPv6 one.
#[derive(Debug, Default)]
struct Ranges {
    v4: Vec<Ipv4Net>,
    v6: Vec<Ipv6Net>,
}

impl Ranges {
    fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
}

impl CloudflareRanges {
    pub(crate) fn new(settings: Settings, http_client: http::Client) -> Self {
        metrics::describe();
        metrics::entries(0);
        Self {
            feeds: metrics::labelled_urls(settings.ranges),
            refresh: settings.refresh,
            http_client,
            ranges: Arc::new(ArcSwap::from_pointee(Ranges::default())),
        }
    }

    pub(crate) fn contains(&self, addr: IpAddr) -> bool {
        let ranges = self.ranges.load();
        match addr {
            IpAddr::V4(addr) => ranges.v4.iter().any(|range| range.contains(&addr)),
            IpAddr::V6(addr) => ranges.v6.iter().any(|range| range.contains(&addr)),
        }
    }

    /// True until a feed is first fetched: after that a failed fetch keeps
    /// its last good ranges, so they never empty again.
    pub(crate) fn is_empty(&self) -> bool {
        self.ranges.load().len() == 0
    }

    /// `count` random addresses inside the IPv4 ranges, each range equally
    /// likely whatever its size, repeats possible. Empty while there are no
    /// IPv4 ranges.
    pub(crate) fn sample_v4(&self, count: usize) -> Vec<Ipv4Addr> {
        let ranges = &self.ranges.load().v4;
        if ranges.is_empty() {
            return Vec::new();
        }
        (0..count)
            .map(|_| random_v4_in(ranges[rand::random_range(..ranges.len())]))
            .collect()
    }

    /// Fetches every feed immediately, then again every `refresh`. Never
    /// returns; dropping it at any `.await` leaves the last published ranges
    /// intact.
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

    async fn refresh(&self, last_good: &mut [Option<Vec<IpNet>>]) {
        let mut fetched = Vec::with_capacity(self.feeds.len());
        for (url, _) in &self.feeds {
            fetched.push(self.fetch(url).await);
        }
        self.publish(last_good, fetched);
    }

    async fn fetch(&self, url: &Url) -> Result<Vec<IpNet>> {
        let body = self
            .http_client
            .fetch_text(url)
            .await
            .map_err(|source| CloudflareError::Fetch { source })?;
        ranges_from(url, &body)
    }

    /// One failing feed never holds back the others' updates: each keeps its
    /// last good ranges and the published snapshot merges them. `last_good`
    /// and `fetched` hold one entry per feed, in the order of `self.feeds`.
    fn publish(&self, last_good: &mut [Option<Vec<IpNet>>], fetched: Vec<Result<Vec<IpNet>>>) {
        debug_assert_eq!(last_good.len(), self.feeds.len());
        debug_assert_eq!(fetched.len(), self.feeds.len());

        let mut failures = 0;
        for ((slot, (_, url_label)), fetch_result) in
            last_good.iter_mut().zip(&self.feeds).zip(fetched)
        {
            match fetch_result {
                Ok(ranges) => {
                    metrics::fetched(url_label);
                    *slot = Some(ranges);
                }
                Err(err) => {
                    failures += 1;
                    warn!(error = %ErrorChain(&err), "failed to refresh cloudflare ranges");
                }
            }
        }

        let mut merged = Ranges::default();
        for range in last_good.iter().flatten().flatten() {
            match *range {
                IpNet::V4(range) => merged.v4.push(range),
                IpNet::V6(range) => merged.v6.push(range),
            }
        }
        debug!(
            ranges = merged.len(),
            failures,
            of = self.feeds.len(),
            "refreshed cloudflare ranges"
        );
        metrics::entries(merged.len());
        self.ranges.store(merged.into());
    }
}

/// The ranges `body` lists, or why it isn't the list `url` publishes.
fn ranges_from(url: &Url, body: &str) -> Result<Vec<IpNet>> {
    let ranges = parse::ranges(body).map_err(|invalid_line| CloudflareError::Parse {
        url: url.clone(),
        line: invalid_line.line,
        source: invalid_line.source,
    })?;
    if ranges.is_empty() {
        return Err(CloudflareError::Empty { url: url.clone() });
    }
    Ok(ranges)
}

/// The root of each refresh's trace, since the loop runs outside any query.
/// `info`, unlike `upstream`'s spans: refreshes are rare enough to trace by
/// default.
fn refresh_span() -> Span {
    info_span!("refresh_cloudflare_ranges", sampling.priority = 1)
}

/// A uniform pick among the range's addresses, without enumerating them.
fn random_v4_in(range: Ipv4Net) -> Ipv4Addr {
    let host_bits = rand::random::<u32>() & u32::from(range.hostmask());
    Ipv4Addr::from(u32::from(range.network()) | host_bits)
}

#[cfg(test)]
mod tests;
