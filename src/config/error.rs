use std::path::PathBuf;

use thiserror::Error;

use crate::http::HttpError;

/// Error loading or validating the config.
///
/// Opaque, so that no internal or third-party type becomes public API.
#[derive(Debug, Error)]
#[error(transparent)]
pub struct ConfigError(#[from] pub(super) ErrorKind);

#[derive(Debug, Error)]
pub(super) enum ErrorKind {
    #[error("failed to read config file `{}`", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid config file `{}`", path.display())]
    File {
        path: PathBuf,
        #[source]
        source: Box<ErrorKind>,
    },

    #[error("failed to parse config")]
    Parse {
        #[source]
        source: toml::de::Error,
    },

    #[error("invalid value for `{field}`: {reason}")]
    Invalid { field: String, reason: &'static str },

    /// An optional section that another section present requires.
    #[error("missing section `{section}`: {reason}")]
    Missing {
        section: &'static str,
        reason: &'static str,
    },

    /// A URL or host name `http` couldn't parse. Boxed because `HttpError`
    /// is large.
    #[error("invalid value for `{field}`")]
    Unparseable {
        field: String,
        #[source]
        source: Box<HttpError>,
    },
}

pub(crate) type Result<T> = std::result::Result<T, ConfigError>;
