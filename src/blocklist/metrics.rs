use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use metrics::{SharedString, Unit, describe_gauge, gauge};

use crate::http::Url;

const FEED_LAST_SUCCESS_TIMESTAMP: &str = "regate53_feed_last_success_timestamp_seconds";
const FEED_ENTRIES: &str = "regate53_feed_entries";
const FEED_INVALID_LINES: &str = "regate53_feed_invalid_lines";

/// Shared by the metric label and the refresh span, so both spell it the same.
pub(super) const FEED: &str = "blocklist";

/// The `url` label of one configured feed.
pub(super) type UrlLabel = Arc<str>;

/// The shared feed metrics are described in the same words as `cloudflare`
/// describes them, since the exporter keeps one description per name.
pub(super) fn describe() {
    describe_gauge!(
        FEED_LAST_SUCCESS_TIMESTAMP,
        Unit::Seconds,
        "Unix time of each feed URL's last good fetch."
    );
    describe_gauge!(
        FEED_ENTRIES,
        Unit::Count,
        "Entries in each feed's current snapshot."
    );
    describe_gauge!(
        FEED_INVALID_LINES,
        Unit::Count,
        "Lines skipped as invalid in each feed URL's last fetched body."
    );
}

/// Labelled once, since every refresh would otherwise format the same URLs
/// again.
pub(super) fn labelled_urls(urls: Vec<Url>) -> Vec<(Url, UrlLabel)> {
    urls.into_iter()
        .map(|url| {
            let url_label = UrlLabel::from(url.to_string());
            (url, url_label)
        })
        .collect()
}

pub(super) fn fetched(url_label: &UrlLabel) {
    // A clock before 1970 is broken beyond what a gauge can report.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    gauge!(
        FEED_LAST_SUCCESS_TIMESTAMP,
        "feed" => FEED,
        "url" => SharedString::from(Arc::clone(url_label)),
    )
    .set(now.as_secs_f64());
}

#[expect(
    clippy::cast_precision_loss,
    reason = "exact up to 2^53 lines, far past any feed"
)]
pub(super) fn invalid_lines(url_label: &UrlLabel, line_count: usize) {
    gauge!(
        FEED_INVALID_LINES,
        "feed" => FEED,
        "url" => SharedString::from(Arc::clone(url_label)),
    )
    .set(line_count as f64);
}

#[expect(
    clippy::cast_precision_loss,
    reason = "exact up to 2^53 entries, far past any feed"
)]
pub(super) fn entries(addr_count: usize) {
    gauge!(FEED_ENTRIES, "feed" => FEED).set(addr_count as f64);
}
