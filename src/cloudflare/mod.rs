//! Cloudflare's published IP ranges: membership checks and address sampling.

mod error;
mod metrics;
mod parse;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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

    #[cfg_attr(not(test), expect(dead_code, reason = "read once `policy` is built"))]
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
        sample(&self.ranges.load().v4, count, random_v4_in)
    }

    /// As `sample_v4`, inside the IPv6 ranges.
    pub(crate) fn sample_v6(&self, count: usize) -> Vec<Ipv6Addr> {
        sample(&self.ranges.load().v6, count, random_v6_in)
    }

    /// Fetches every feed immediately, then again every `refresh`. Never returns;
    /// dropping it at any `.await` leaves the last published ranges intact.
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
/// `info`, unlike `upstream`'s spans: refreshes are rare enough to trace by default.
fn refresh_span() -> Span {
    info_span!("refresh_cloudflare_ranges", sampling.priority = 1)
}

fn sample<Range: Copy, Addr>(
    ranges: &[Range],
    count: usize,
    random_addr_in: fn(Range) -> Addr,
) -> Vec<Addr> {
    if ranges.is_empty() {
        return Vec::new();
    }
    (0..count)
        .map(|_| random_addr_in(ranges[rand::random_range(..ranges.len())]))
        .collect()
}

/// A uniform pick among the range's addresses, without enumerating them.
fn random_v4_in(range: Ipv4Net) -> Ipv4Addr {
    let host_bits = rand::random::<u32>() & u32::from(range.hostmask());
    Ipv4Addr::from(u32::from(range.network()) | host_bits)
}

/// As `random_v4_in`.
fn random_v6_in(range: Ipv6Net) -> Ipv6Addr {
    let host_bits = rand::random::<u128>() & u128::from(range.hostmask());
    Ipv6Addr::from(u128::from(range.network()) | host_bits)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use metrics_util::CompositeKey;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::*;

    const IPS_V4: &str = "https://www.cloudflare.com/ips-v4";
    const IPS_V6: &str = "https://www.cloudflare.com/ips-v6";

    fn net(cidr: &str) -> IpNet {
        cidr.parse().unwrap()
    }

    fn addr(addr: &str) -> IpAddr {
        addr.parse().unwrap()
    }

    fn cloudflare_ranges(urls: &[&str]) -> CloudflareRanges {
        let settings = Settings {
            ranges: urls.iter().map(|url| url.parse().unwrap()).collect(),
            refresh: Duration::from_secs(60),
        };
        CloudflareRanges::new(settings, http::Client::new().unwrap())
    }

    fn fetch_failure(url: &str) -> CloudflareError {
        CloudflareError::Empty {
            url: url.parse().unwrap(),
        }
    }

    /// Publishes into a recorder of its own, whose snapshot it returns. Taken
    /// once, because taking a snapshot resets every value it reads.
    fn publish_recorded(
        cloudflare_ranges: &CloudflareRanges,
        last_good: &mut [Option<Vec<IpNet>>],
        fetched: Vec<Result<Vec<IpNet>>>,
    ) -> Vec<(CompositeKey, DebugValue)> {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        ::metrics::with_local_recorder(&recorder, || {
            cloudflare_ranges.publish(last_good, fetched);
        });
        snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .map(|(key, _, _, value)| (key, value))
            .collect()
    }

    fn gauge(
        recorded: &[(CompositeKey, DebugValue)],
        name: &str,
        labels: &[(&str, &str)],
    ) -> Option<f64> {
        recorded.iter().find_map(|(key, value)| {
            let key = key.key();
            let has_labels = labels.iter().all(|(label, label_value)| {
                key.labels()
                    .any(|found| found.key() == *label && found.value() == *label_value)
            });
            match value {
                DebugValue::Gauge(gauge) if key.name() == name && has_labels => Some(**gauge),
                _ => None,
            }
        })
    }

    #[test]
    fn contains_nothing_before_the_first_fetch() {
        let cloudflare_ranges = cloudflare_ranges(&[IPS_V4]);

        assert!(!cloudflare_ranges.contains(addr("104.16.0.1")));
        assert!(cloudflare_ranges.sample_v4(4).is_empty());
        assert!(cloudflare_ranges.sample_v6(4).is_empty());
    }

    #[test]
    fn empty_until_a_fetch_succeeds() {
        let cloudflare_ranges = cloudflare_ranges(&[IPS_V4]);
        let mut last_good = vec![None];

        cloudflare_ranges.publish(&mut last_good, vec![Err(fetch_failure(IPS_V4))]);
        assert!(cloudflare_ranges.is_empty());

        cloudflare_ranges.publish(&mut last_good, vec![Ok(vec![net("2606:4700::/32")])]);
        assert!(!cloudflare_ranges.is_empty());
    }

    #[test]
    fn contains_addresses_of_both_families() {
        let cloudflare_ranges = cloudflare_ranges(&[IPS_V4, IPS_V6]);
        let mut last_good = vec![None, None];

        cloudflare_ranges.publish(
            &mut last_good,
            vec![
                Ok(vec![net("104.16.0.0/13")]),
                Ok(vec![net("2606:4700::/32")]),
            ],
        );

        assert!(cloudflare_ranges.contains(addr("104.23.255.255")));
        assert!(cloudflare_ranges.contains(addr("2606:4700:1::1")));
        assert!(!cloudflare_ranges.contains(addr("104.24.0.0")));
        assert!(!cloudflare_ranges.contains(addr("2606:4701::1")));
    }

    #[test]
    fn a_failed_feed_keeps_its_last_good_ranges_while_others_update() {
        let cloudflare_ranges = cloudflare_ranges(&[IPS_V4, IPS_V6]);
        let mut last_good = vec![None, None];
        cloudflare_ranges.publish(
            &mut last_good,
            vec![
                Ok(vec![net("104.16.0.0/13")]),
                Ok(vec![net("2606:4700::/32")]),
            ],
        );

        cloudflare_ranges.publish(
            &mut last_good,
            vec![Ok(vec![net("172.64.0.0/13")]), Err(fetch_failure(IPS_V6))],
        );

        assert!(!cloudflare_ranges.contains(addr("104.16.0.1")));
        assert!(cloudflare_ranges.contains(addr("172.64.0.1")));
        assert!(cloudflare_ranges.contains(addr("2606:4700::1")));
    }

    #[test]
    fn records_each_good_fetch_and_the_merged_count() {
        let cloudflare_ranges = cloudflare_ranges(&[IPS_V4, IPS_V6]);
        let mut last_good = vec![None, Some(vec![net("2606:4700::/32")])];

        let recorded = publish_recorded(
            &cloudflare_ranges,
            &mut last_good,
            vec![
                Ok(vec![net("104.16.0.0/13"), net("172.64.0.0/13")]),
                Err(fetch_failure(IPS_V6)),
            ],
        );

        let feed = ("feed", "cloudflare");
        let last_success = |url| {
            gauge(
                &recorded,
                "regate53_feed_last_success_timestamp_seconds",
                &[feed, ("url", url)],
            )
        };
        assert!(last_success(IPS_V4).is_some_and(|timestamp| timestamp > 0.0));
        assert_eq!(last_success(IPS_V6), None);
        assert_eq!(
            gauge(&recorded, "regate53_feed_entries", &[feed]),
            Some(3.0)
        );
    }

    #[test]
    fn a_bad_line_rejects_the_fetch_by_its_url_and_number() {
        let url: Url = IPS_V4.parse().unwrap();

        let err = ranges_from(&url, "104.16.0.0/13\n<html>").unwrap_err();

        assert!(
            matches!(err, CloudflareError::Parse { url: ref failed, line: 2, .. } if *failed == url)
        );
    }

    /// A truncated or wrong body must never empty the ranges.
    #[test]
    fn a_body_listing_no_ranges_rejects_the_fetch() {
        let url: Url = IPS_V4.parse().unwrap();

        let err = ranges_from(&url, "\n \n").unwrap_err();

        assert!(matches!(err, CloudflareError::Empty { url: failed } if failed == url));
    }

    /// Which of `ranges` each sampled address falls in, `None` for outside
    /// them all.
    fn ranges_hit(sampled: &[IpAddr], ranges: &[IpNet]) -> HashSet<Option<IpNet>> {
        sampled
            .iter()
            .map(|addr| ranges.iter().copied().find(|range| range.contains(addr)))
            .collect()
    }

    #[test]
    fn samples_each_family_inside_its_own_ranges() {
        let cloudflare_ranges = cloudflare_ranges(&[IPS_V4]);
        let v4_ranges = [net("104.16.0.0/12"), net("172.64.0.0/13")];
        let v6_ranges = [net("2606:4700::/32"), net("2803:f800::/32")];
        let all_ranges = [v4_ranges, v6_ranges].concat();
        cloudflare_ranges.publish(&mut [None], vec![Ok(all_ranges)]);

        let sampled_v4: Vec<IpAddr> = cloudflare_ranges
            .sample_v4(200)
            .into_iter()
            .map(IpAddr::V4)
            .collect();
        let sampled_v6: Vec<IpAddr> = cloudflare_ranges
            .sample_v6(200)
            .into_iter()
            .map(IpAddr::V6)
            .collect();

        assert_eq!(sampled_v4.len(), 200);
        assert_eq!(sampled_v6.len(), 200);
        let every_range = |ranges: &[IpNet]| ranges.iter().copied().map(Some).collect();
        assert_eq!(ranges_hit(&sampled_v4, &v4_ranges), every_range(&v4_ranges));
        assert_eq!(ranges_hit(&sampled_v6, &v6_ranges), every_range(&v6_ranges));
    }

    #[test]
    fn a_family_without_ranges_samples_nothing() {
        let cloudflare_ranges = cloudflare_ranges(&[IPS_V4]);
        cloudflare_ranges.publish(&mut [None], vec![Ok(vec![net("104.16.0.0/12")])]);

        assert_eq!(cloudflare_ranges.sample_v4(4).len(), 4);
        assert!(cloudflare_ranges.sample_v6(4).is_empty());
    }

    #[test]
    fn samples_spread_across_a_range() {
        let range = "104.16.0.0/12".parse().unwrap();

        let sampled: HashSet<Ipv4Addr> = (0..64).map(|_| random_v4_in(range)).collect();

        assert!(sampled.len() > 60, "{} distinct of 64", sampled.len());
    }

    #[test]
    fn a_single_address_range_samples_itself() {
        assert_eq!(
            random_v4_in("1.2.3.4/32".parse().unwrap()),
            Ipv4Addr::new(1, 2, 3, 4)
        );
        assert_eq!(
            random_v6_in("2606::1/128".parse().unwrap()),
            "2606::1".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[tokio::test]
    #[ignore = "needs network"]
    async fn fetches_the_published_ranges() {
        let cloudflare_ranges = cloudflare_ranges(&[IPS_V4, IPS_V6]);
        let mut fetched = Vec::new();
        for (url, _) in &cloudflare_ranges.feeds {
            fetched.push(cloudflare_ranges.fetch(url).await.unwrap());
        }

        cloudflare_ranges.publish(&mut [None, None], fetched.into_iter().map(Ok).collect());

        assert!(cloudflare_ranges.contains(addr("104.16.0.1")));
        assert!(cloudflare_ranges.contains(addr("2606:4700::1")));
    }
}
