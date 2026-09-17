//! Pool of Cloudflare edge IPs verified to be unblocked and reachable.

use std::num::NonZeroUsize;
use std::time::Duration;

/// Edge pool settings.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "read by the edge pool, which isn't built yet")
)]
pub(crate) struct Settings {
    /// How many working edge IPs to keep.
    pub(crate) size: NonZeroUsize,
    /// How often to re-probe the pool and refill it. Never zero.
    pub(crate) refresh: Duration,
    /// Cloudflare-hosted name used as TLS SNI when probing. Never empty.
    pub(crate) probe_host: String,
    /// How long a single probe may take. Never zero.
    pub(crate) probe_timeout: Duration,
}
