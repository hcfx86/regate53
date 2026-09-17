use std::path::PathBuf;

use thiserror::Error;

use crate::http::HttpError;

/// Error loading or validating the config.
///
/// Its message and `source()` chain describe what went wrong. Its variants
/// are private so that no internal or third-party types become public API.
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

    #[error("invalid value for `{field}`")]
    InvalidUrl {
        field: String,
        #[source]
        source: HttpError,
    },
}

pub(crate) type Result<T> = std::result::Result<T, ConfigError>;
