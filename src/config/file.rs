//! The config file as written, before validation.
//!
//! Serde catches syntax, unknown or missing keys and unparseable values;
//! everything else is left to `validate`.

use std::net::SocketAddr;
use std::time::Duration;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfigFile {
    pub(super) server: ServerSection,
    pub(super) upstream: UpstreamSection,
    pub(super) cloudflare: CloudflareSection,
    pub(super) blocklist: BlocklistSection,
    pub(super) pool: PoolSection,
    pub(super) resolver: ResolverSection,
    pub(super) metrics: MetricsSection,
    pub(super) opentelemetry: Option<OpenTelemetrySection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ServerSection {
    pub(super) listen: Vec<SocketAddr>,
    #[serde(with = "humantime_serde")]
    pub(super) tcp_idle_timeout: Duration,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpstreamSection {
    pub(super) servers: Vec<SocketAddr>,
    #[serde(with = "humantime_serde")]
    pub(super) timeout: Duration,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CloudflareSection {
    pub(super) ranges: Vec<String>,
    #[serde(with = "humantime_serde")]
    pub(super) refresh: Duration,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BlocklistSection {
    pub(super) feeds: Vec<String>,
    #[serde(with = "humantime_serde")]
    pub(super) refresh: Duration,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PoolSection {
    pub(super) size: usize,
    #[serde(with = "humantime_serde")]
    pub(super) refresh: Duration,
    pub(super) probe_hosts: Vec<String>,
    #[serde(with = "humantime_serde")]
    pub(super) probe_timeout: Duration,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResolverSection {
    #[serde(with = "humantime_serde")]
    pub(super) rewritten_ttl: Duration,
    pub(super) warm_set_size: usize,
}

/// Builds `metrics_endpoint`'s settings: a crate module named `metrics`
/// would clash with the `metrics` crate, so only the section keeps the
/// operator's name.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MetricsSection {
    pub(super) listen: SocketAddr,
}

/// Builds `telemetry`'s settings. The only optional section: omitting it
/// disables trace export.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OpenTelemetrySection {
    pub(super) endpoint: String,
    pub(super) sample_ratio: f64,
    /// The only optional key, since it only adds detail: off unless set.
    #[serde(default)]
    pub(super) dependency_events: bool,
}
