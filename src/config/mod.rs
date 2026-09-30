//! Config file loading: TOML into validated per-module `Settings`.

mod error;
mod file;
mod validate;

use std::fs;
use std::path::Path;
use std::str::FromStr;

use tracing::debug;

use crate::{
    blocklist, cache, cloudflare, metrics_endpoint, pool, ratelimit, resolver, server, telemetry,
    upstream,
};

pub use error::ConfigError;
use error::ErrorKind;
pub(crate) use error::Result;

/// Regate53's configuration, validated when built with [`Config::load`] or
/// [`str::parse`].
#[derive(Debug)]
pub struct Config {
    server: server::Settings,
    upstream: upstream::Settings,
    cloudflare: cloudflare::Settings,
    blocklist: blocklist::Settings,
    pool: pool::Settings,
    resolver: resolver::Settings,
    cache: cache::Settings,
    metrics_endpoint: metrics_endpoint::Settings,
    ratelimit: Option<ratelimit::Settings>,
    telemetry: Option<telemetry::Settings>,
}

impl Config {
    /// Reads and validates the TOML config file at `path`.
    ///
    /// # Errors
    ///
    /// Fails if the file can't be read, isn't valid TOML matching the config
    /// schema, or holds a value that fails validation.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        debug!(path = %path.display(), "reading config file");
        let toml_text = fs::read_to_string(path).map_err(|source| ErrorKind::Read {
            path: path.to_owned(),
            source,
        })?;
        toml_text.parse().map_err(|ConfigError(source)| {
            ErrorKind::File {
                path: path.to_owned(),
                source: Box::new(source),
            }
            .into()
        })
    }

    pub(crate) fn server(&self) -> &server::Settings {
        &self.server
    }

    pub(crate) fn upstream(&self) -> &upstream::Settings {
        &self.upstream
    }

    pub(crate) fn cloudflare(&self) -> &cloudflare::Settings {
        &self.cloudflare
    }

    pub(crate) fn blocklist(&self) -> &blocklist::Settings {
        &self.blocklist
    }

    pub(crate) fn pool(&self) -> &pool::Settings {
        &self.pool
    }

    pub(crate) fn resolver(&self) -> &resolver::Settings {
        &self.resolver
    }

    pub(crate) fn cache(&self) -> &cache::Settings {
        &self.cache
    }

    pub(crate) fn metrics_endpoint(&self) -> &metrics_endpoint::Settings {
        &self.metrics_endpoint
    }

    pub(crate) fn ratelimit(&self) -> Option<&ratelimit::Settings> {
        self.ratelimit.as_ref()
    }

    pub(crate) fn telemetry(&self) -> Option<&telemetry::Settings> {
        self.telemetry.as_ref()
    }
}

impl FromStr for Config {
    type Err = ConfigError;

    /// As [`Config::load`], for a config already in memory.
    fn from_str(toml_text: &str) -> Result<Self> {
        let file = toml::from_str(toml_text).map_err(|source| ErrorKind::Parse { source })?;
        validate::validate(file)
    }
}

#[cfg(test)]
mod tests;
