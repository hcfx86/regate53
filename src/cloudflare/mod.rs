//! Cloudflare's published IP ranges: membership checks and address sampling.

use std::time::Duration;

use crate::http::Url;

/// Cloudflare range feed settings.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "read by the range loader, which isn't built yet")
)]
pub(crate) struct Settings {
    /// Feeds listing Cloudflare's ranges, one CIDR per line. Never empty,
    /// all HTTPS.
    pub(crate) ranges: Vec<Url>,
    /// How often to fetch the feeds again. Never zero.
    pub(crate) refresh: Duration,
}
