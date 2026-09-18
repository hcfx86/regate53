//! Config file loading: TOML into validated per-module `Settings`.

mod error;
mod file;
mod validate;

use std::fs;
use std::path::Path;
use std::str::FromStr;

use tracing::debug;

use crate::{blocklist, cloudflare, pool, resolver, server, upstream};

pub use error::ConfigError;
use error::ErrorKind;
pub(crate) use error::Result;

/// Validated Regate53 configuration.
///
/// Built with [`Config::load`] or [`str::parse`]. Once built, every setting
/// is known to be valid.
#[derive(Debug, Clone)]
pub struct Config {
    server: server::Settings,
    upstream: upstream::Settings,
    #[cfg_attr(not(test), expect(dead_code, reason = "read once its module is built"))]
    cloudflare: cloudflare::Settings,
    #[cfg_attr(not(test), expect(dead_code, reason = "read once its module is built"))]
    blocklist: blocklist::Settings,
    #[cfg_attr(not(test), expect(dead_code, reason = "read once its module is built"))]
    pool: pool::Settings,
    resolver: resolver::Settings,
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
        let text = fs::read_to_string(path).map_err(|source| ErrorKind::Read {
            path: path.to_owned(),
            source,
        })?;
        text.parse().map_err(|ConfigError(source)| {
            ErrorKind::File {
                path: path.to_owned(),
                source: Box::new(source),
            }
            .into()
        })
    }
}

impl Config {
    pub(crate) fn server(&self) -> &server::Settings {
        &self.server
    }

    pub(crate) fn upstream(&self) -> &upstream::Settings {
        &self.upstream
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "read once its module is built"))]
    pub(crate) fn cloudflare(&self) -> &cloudflare::Settings {
        &self.cloudflare
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "read once its module is built"))]
    pub(crate) fn blocklist(&self) -> &blocklist::Settings {
        &self.blocklist
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "read once its module is built"))]
    pub(crate) fn pool(&self) -> &pool::Settings {
        &self.pool
    }

    pub(crate) fn resolver(&self) -> &resolver::Settings {
        &self.resolver
    }
}

impl FromStr for Config {
    type Err = ConfigError;

    /// Parses and validates a TOML config.
    fn from_str(toml: &str) -> Result<Self> {
        let file = toml::from_str(toml).map_err(|source| ErrorKind::Parse { source })?;
        validate::validate(file)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::time::Duration;

    use super::*;

    /// The example config shipped with the project. Only required to
    /// parse, since it is meant to be edited.
    const EXAMPLE: &str = include_str!("../../regate53.example.toml");

    /// A complete config the tests own, so that editing the example cannot
    /// break the tests that assert on exact values.
    pub(super) const FIXTURE: &str = r#"
[server]
listen = ["0.0.0.0:53", "[::]:53"]
shutdown_grace = "5s"

[upstream]
servers = ["8.8.8.8:53", "1.1.1.1:53"]
timeout = "2s"

[cloudflare]
ranges = ["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"]
refresh = "24h"

[blocklist]
feeds = ["https://hayahora.futbol/estado/blocked-any.txt"]
refresh = "3m"

[pool]
size = 8
refresh = "5m"
probe_host = "cloudflare.com"
probe_timeout = "3s"

[resolver]
poisoned_ttl = "60s"
warm_set_size = 512
"#;

    /// Returns `toml` with `from` replaced by `to`, which must occur exactly
    /// once.
    pub(super) fn edited(toml: &str, from: &str, to: &str) -> String {
        assert_eq!(toml.matches(from).count(), 1, "`{from}` must occur once");
        toml.replace(from, to)
    }

    fn parse_error(toml: &str) -> String {
        match toml.parse::<Config>() {
            Err(ConfigError(ErrorKind::Parse { source })) => source.to_string(),
            other => panic!("expected a parse error, got {other:?}"),
        }
    }

    #[test]
    fn example_config_is_valid() {
        let config: Config = EXAMPLE.parse().unwrap();

        assert!(!config.server().listen.is_empty());
        assert!(!config.upstream().servers.is_empty());
    }

    #[test]
    fn parses_every_setting() {
        let config: Config = FIXTURE.parse().unwrap();

        assert_eq!(
            config.server(),
            &server::Settings {
                listen: vec!["0.0.0.0:53".parse().unwrap(), "[::]:53".parse().unwrap()],
                shutdown_grace: Duration::from_secs(5),
            }
        );
        assert_eq!(
            config.upstream(),
            &upstream::Settings {
                servers: vec!["8.8.8.8:53".parse().unwrap(), "1.1.1.1:53".parse().unwrap()],
                timeout: Duration::from_secs(2),
            }
        );
        assert_eq!(
            config.cloudflare(),
            &cloudflare::Settings {
                ranges: vec![
                    "https://www.cloudflare.com/ips-v4".parse().unwrap(),
                    "https://www.cloudflare.com/ips-v6".parse().unwrap(),
                ],
                refresh: Duration::from_hours(24),
            }
        );
        assert_eq!(
            config.blocklist(),
            &blocklist::Settings {
                feeds: vec![
                    "https://hayahora.futbol/estado/blocked-any.txt"
                        .parse()
                        .unwrap()
                ],
                refresh: Duration::from_mins(3),
            }
        );
        assert_eq!(
            config.pool(),
            &pool::Settings {
                size: NonZeroUsize::new(8).unwrap(),
                refresh: Duration::from_mins(5),
                probe_host: "cloudflare.com".to_owned(),
                probe_timeout: Duration::from_secs(3),
            }
        );
        assert_eq!(
            config.resolver(),
            &resolver::Settings {
                poisoned_ttl: Duration::from_secs(60),
                warm_set_size: NonZeroUsize::new(512).unwrap(),
            }
        );
    }

    #[test]
    fn rejects_unknown_key() {
        let toml = edited(FIXTURE, "size = 8", "size = 8\nsise = 8");
        assert!(parse_error(&toml).contains("unknown field `sise`"));
    }

    #[test]
    fn rejects_missing_key() {
        let toml = edited(FIXTURE, "timeout = \"2s\"\n", "");
        assert!(parse_error(&toml).contains("missing field `timeout`"));
    }

    #[test]
    fn rejects_misspelled_section() {
        let toml = edited(FIXTURE, "[resolver]", "[resolverr]");
        assert!(parse_error(&toml).contains("resolverr"));
    }

    #[test]
    fn rejects_unparseable_socket_address() {
        let toml = edited(FIXTURE, "\"8.8.8.8:53\"", "\"8.8.8.8\"");
        parse_error(&toml);
    }

    #[test]
    fn rejects_unparseable_duration() {
        let toml = edited(FIXTURE, "refresh = \"3m\"", "refresh = \"3 fortnights\"");
        parse_error(&toml);
    }

    #[test]
    fn load_reports_path_of_invalid_file() {
        let path =
            std::env::temp_dir().join(format!("regate53-config-{}.toml", std::process::id()));
        fs::write(&path, edited(FIXTURE, "size = 8", "size = 0")).unwrap();

        let err = Config::load(&path).unwrap_err();
        fs::remove_file(&path).unwrap();

        match err.0 {
            ErrorKind::File {
                path: err_path,
                source,
            } => {
                assert_eq!(err_path, path);
                assert!(matches!(*source, ErrorKind::Invalid { .. }));
            }
            other => panic!("expected an invalid file, got {other:?}"),
        }
    }

    #[test]
    fn load_reports_unreadable_file() {
        let path = Path::new("/nonexistent/regate53.toml");
        let err = Config::load(path).unwrap_err();
        assert!(matches!(err.0, ErrorKind::Read { path: ref p, .. } if p == path));
    }
}
