//! Merged blocklist feeds of IP addresses known to be blocked.

mod error;
mod metrics;
mod parse;

use std::collections::HashSet;
use std::net::IpAddr;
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
/// every answer passes through.
#[derive(Debug)]
pub(crate) struct Blocklist {
    feeds: Vec<(Url, UrlLabel)>,
    refresh: Duration,
    http_client: http::Client,
    blocked: ArcSwap<HashSet<IpAddr>>,
}

impl Blocklist {
    pub(crate) fn new(settings: Settings, http_client: http::Client) -> Self {
        metrics::describe();
        metrics::entries(0);
        Self {
            feeds: metrics::labelled_urls(settings.feeds),
            refresh: settings.refresh,
            http_client,
            blocked: ArcSwap::from_pointee(HashSet::new()),
        }
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "read once `pool` is built"))]
    pub(crate) fn contains(&self, addr: IpAddr) -> bool {
        self.blocked.load().contains(&addr)
    }

    /// Fetches every feed immediately, then again every `refresh`. Never returns;
    /// dropping it at any `.await` leaves the last published blocklist intact.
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
/// `info`, unlike `upstream`'s spans: refreshes are rare enough to trace by default.
fn refresh_span() -> Span {
    info_span!("refresh", feed = %metrics::FEED, sampling.priority = 1)
}

#[cfg(test)]
mod tests {
    use metrics_util::CompositeKey;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::*;

    const ANY: &str = "https://hayahora.futbol/estado/blocked-any.txt";
    const DIGI: &str = "https://hayahora.futbol/estado/blocked-digi.txt";

    fn addr(addr: &str) -> IpAddr {
        addr.parse().unwrap()
    }

    fn addrs(addrs: &[&str]) -> HashSet<IpAddr> {
        addrs.iter().map(|text| addr(text)).collect()
    }

    fn blocklist(urls: &[&str]) -> Blocklist {
        let settings = Settings {
            feeds: urls.iter().map(|url| url.parse().unwrap()).collect(),
            refresh: Duration::from_secs(60),
        };
        Blocklist::new(settings, http::Client::new().unwrap())
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "a fetch result, like `fetch_failure`'s, so a test's list reads alike"
    )]
    fn body(text: &str) -> Result<String> {
        Ok(text.to_owned())
    }

    fn fetch_failure(url: &str) -> Result<String> {
        Err(BlocklistError::NoValidAddresses {
            url: url.parse().unwrap(),
        })
    }

    /// Publishes into a recorder of its own, whose snapshot it returns. Taken
    /// once, because taking a snapshot resets every value it reads.
    fn publish_recorded(
        blocklist: &Blocklist,
        last_good: &mut [Option<HashSet<IpAddr>>],
        fetched: Vec<Result<String>>,
    ) -> Vec<(CompositeKey, DebugValue)> {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        ::metrics::with_local_recorder(&recorder, || {
            blocklist.publish(last_good, fetched);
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
        let blocklist = blocklist(&[ANY]);

        assert!(!blocklist.contains(addr("188.114.96.5")));
    }

    #[test]
    fn contains_addresses_of_both_families() {
        let blocklist = blocklist(&[ANY]);

        blocklist.publish(&mut [None], vec![body("188.114.96.5\n2606:4700::1\n")]);

        assert!(blocklist.contains(addr("188.114.96.5")));
        assert!(blocklist.contains(addr("2606:4700::1")));
        assert!(!blocklist.contains(addr("188.114.96.6")));
        assert!(!blocklist.contains(addr("2606:4700::2")));
    }

    /// The feed is empty whenever no block is active, which lifts the last one.
    #[test]
    fn an_empty_body_unblocks_everything() {
        let blocklist = blocklist(&[ANY]);
        let mut last_good = vec![None];
        blocklist.publish(&mut last_good, vec![body("188.114.96.5")]);

        blocklist.publish(&mut last_good, vec![body("")]);

        assert!(!blocklist.contains(addr("188.114.96.5")));
    }

    #[test]
    fn a_body_of_only_invalid_lines_keeps_the_last_good_addresses() {
        let blocklist = blocklist(&[ANY]);
        let mut last_good = vec![None];
        blocklist.publish(&mut last_good, vec![body("188.114.96.5")]);

        blocklist.publish(&mut last_good, vec![body("<html>\n</html>")]);

        assert!(blocklist.contains(addr("188.114.96.5")));
    }

    #[test]
    fn a_body_of_only_invalid_lines_is_rejected_by_its_url() {
        let url: Url = ANY.parse().unwrap();

        let err = blocked_from(&url, &UrlLabel::from(ANY), "<html>\n</html>").unwrap_err();

        assert!(matches!(err, BlocklistError::NoValidAddresses { url: failed } if failed == url));
    }

    #[test]
    fn invalid_lines_are_skipped_and_the_rest_kept() {
        let blocklist = blocklist(&[ANY]);

        blocklist.publish(&mut [None], vec![body("188.114.96.5\n104.16.0.0/13")]);

        assert!(blocklist.contains(addr("188.114.96.5")));
    }

    #[test]
    fn a_failed_feed_keeps_its_last_good_addresses_while_others_update() {
        let blocklist = blocklist(&[ANY, DIGI]);
        let mut last_good = vec![None, None];
        blocklist.publish(
            &mut last_good,
            vec![body("188.114.96.5"), body("188.114.97.5")],
        );

        blocklist.publish(
            &mut last_good,
            vec![body("104.16.93.114"), fetch_failure(DIGI)],
        );

        assert!(!blocklist.contains(addr("188.114.96.5")));
        assert!(blocklist.contains(addr("104.16.93.114")));
        assert!(blocklist.contains(addr("188.114.97.5")));
    }

    #[test]
    fn records_each_good_fetch_and_the_distinct_merged_count() {
        let blocklist = blocklist(&[ANY, DIGI]);
        let mut last_good = vec![None, Some(addrs(&["188.114.96.5", "188.114.97.5"]))];

        let recorded = publish_recorded(
            &blocklist,
            &mut last_good,
            vec![body("188.114.96.5\n104.16.93.114"), fetch_failure(DIGI)],
        );

        let feed = ("feed", "blocklist");
        let last_success = |url| {
            gauge(
                &recorded,
                "regate53_feed_last_success_timestamp_seconds",
                &[feed, ("url", url)],
            )
        };
        assert!(last_success(ANY).is_some_and(|timestamp| timestamp > 0.0));
        assert_eq!(last_success(DIGI), None);
        assert_eq!(
            gauge(&recorded, "regate53_feed_entries", &[feed]),
            Some(3.0)
        );
    }

    #[test]
    fn records_the_invalid_lines_of_each_fetched_body() {
        let blocklist = blocklist(&[ANY, DIGI]);

        let recorded = publish_recorded(
            &blocklist,
            &mut [None, None],
            vec![
                body("188.114.96.5\n104.16.0.0/13\n# comment"),
                body("<html>"),
            ],
        );

        let invalid_lines = |url| {
            gauge(
                &recorded,
                "regate53_feed_invalid_lines",
                &[("feed", "blocklist"), ("url", url)],
            )
        };
        assert_eq!(invalid_lines(ANY), Some(2.0));
        assert_eq!(invalid_lines(DIGI), Some(1.0));
    }

    /// A fixed feed must clear its count, not keep the last broken one.
    #[test]
    fn records_no_invalid_lines_for_a_clean_body() {
        let blocklist = blocklist(&[ANY]);

        let recorded = publish_recorded(&blocklist, &mut [None], vec![body("188.114.96.5")]);

        assert_eq!(
            gauge(
                &recorded,
                "regate53_feed_invalid_lines",
                &[("feed", "blocklist"), ("url", ANY)],
            ),
            Some(0.0)
        );
    }

    /// Only checks that the published feed parses: it lists nothing while no
    /// block is active.
    #[tokio::test]
    #[ignore = "needs network"]
    async fn fetches_the_published_blocklist() {
        let blocklist = blocklist(&[ANY]);
        let (url, url_label) = &blocklist.feeds[0];

        let body = blocklist.fetch(url).await.unwrap();

        blocked_from(url, url_label, &body).unwrap();
    }
}
