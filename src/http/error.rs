use thiserror::Error;

use super::Url;

#[derive(Debug, Error)]
pub(crate) enum HttpError {
    #[error("invalid URL `{url}`")]
    InvalidUrl {
        url: String,
        // reqwest doesn't re-export the parse error's type.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// TLS couldn't be set up, such as with no CA certificates on the system.
    #[error("failed to build the HTTP client")]
    Build {
        #[source]
        source: reqwest::Error,
    },

    #[error("failed to fetch `{url}`")]
    Fetch {
        url: Url,
        #[source]
        source: reqwest::Error,
    },

    #[error("`{url}` answered with status {status}")]
    Status { url: Url, status: u16 },
}

pub(crate) type Result<T> = std::result::Result<T, HttpError>;
