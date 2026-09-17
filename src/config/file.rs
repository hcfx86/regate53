//! Serde schema of the config file, mirroring its layout.
//!
//! Only syntax and types are checked here: malformed TOML, unknown or missing
//! keys, and values that don't parse as their type (socket addresses,
//! durations, integers). Everything else is checked in `validate`.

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
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ServerSection {
    pub(super) listen: Vec<SocketAddr>,
    #[serde(with = "humantime_serde")]
    pub(super) shutdown_grace: Duration,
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
    pub(super) probe_host: String,
    #[serde(with = "humantime_serde")]
    pub(super) probe_timeout: Duration,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResolverSection {
    #[serde(with = "humantime_serde")]
    pub(super) poisoned_ttl: Duration,
    pub(super) warm_set_size: usize,
}
