//! The config file as written, before validation.
//!
//! Serde catches syntax, unknown or missing keys and unparseable values;
//! everything else is left to `validate`.

use std::net::SocketAddr;
use std::path::PathBuf;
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
    #[serde(default)]
    pub(super) cache: CacheSection,
    pub(super) metrics: MetricsSection,
    pub(super) ratelimit: Option<RateLimitSection>,
    pub(super) opentelemetry: Option<OpenTelemetrySection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ServerSection {
    pub(super) listen: Vec<SocketAddr>,
    #[serde(with = "humantime_serde")]
    pub(super) tcp_idle_timeout: Duration,
    /// Optional: the default suits any network, so there is nothing an
    /// operator must decide.
    #[serde(default = "default_udp_payload_max")]
    pub(super) udp_payload_max: u16,
    /// Required exactly when `dot` or `doh` is present, which `validate`
    /// checks.
    pub(super) tls: Option<TlsSection>,
    /// Optional: omitting it disables `DoT`.
    pub(super) dot: Option<DotSection>,
    /// Optional: omitting it disables `DoH`.
    pub(super) doh: Option<DohSection>,
}

/// The ceiling a UDP reply's advertised size is lowered to unless an
/// operator says otherwise: DNS Flag Day 2020's size, large enough for
/// nearly every answer and small enough to bound a spoofed query's gain.
fn default_udp_payload_max() -> u16 {
    1232
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TlsSection {
    pub(super) certificate: PathBuf,
    pub(super) private_key: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DotSection {
    pub(super) listen: Vec<SocketAddr>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DohSection {
    pub(super) listen: Vec<SocketAddr>,
    pub(super) path: String,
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResolverSection {
    #[serde(with = "humantime_serde")]
    pub(super) rewritten_ttl: Duration,
    pub(super) warm_set_size: usize,
}

/// Optional, section and key alike: the size is a memory bound that suits
/// any home network, so there is nothing an operator must decide.
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct CacheSection {
    pub(super) size: usize,
}

impl Default for CacheSection {
    fn default() -> Self {
        Self { size: 10_000 }
    }
}

/// Builds `metrics_endpoint`'s settings: a crate module named `metrics`
/// would clash with the `metrics` crate, so only the section keeps the
/// operator's name.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MetricsSection {
    pub(super) listen: SocketAddr,
}

/// Optional: omitting it serves every client whatever it asks for.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RateLimitSection {
    pub(super) responses_per_second: u32,
    pub(super) negative_responses_per_second: u32,
    #[serde(with = "humantime_serde")]
    pub(super) window: Duration,
    pub(super) slip: u32,
}

/// Builds `telemetry`'s settings. Optional: omitting it disables trace
/// export.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OpenTelemetrySection {
    pub(super) endpoint: String,
    pub(super) sample_ratio: f64,
    /// The only optional key, since it only adds detail: off unless set.
    #[serde(default)]
    pub(super) dependency_events: bool,
}
