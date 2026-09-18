//! Merged blocklist feeds of IP addresses known to be blocked.

use std::time::Duration;

use crate::http::Url;

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "read once `blocklist` is built")
)]
pub(crate) struct Settings {
    /// Feeds listing blocked IPs, one per line. Never empty, all HTTPS.
    pub(crate) feeds: Vec<Url>,
    /// How often to fetch the feeds again. Never zero.
    pub(crate) refresh: Duration,
}
