use std::net::SocketAddr;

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

    /// Anything but a bare DNS name, such as an IP address, or a name with a
    /// port or path. No source when the name parses as some other host.
    #[error("invalid host name `{host}`")]
    InvalidHost {
        host: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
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

    #[error("`{url}` sent a body over {limit} bytes")]
    TooLarge { url: Url, limit: usize },

    /// reqwest's message names the probed host's URL.
    #[error("failed to probe `{addr}`")]
    Probe {
        addr: SocketAddr,
        #[source]
        source: reqwest::Error,
    },

    /// The address is reachable but restricted: it serves other zones, not
    /// this one.
    #[error("`{addr}` answered `{host}` with Cloudflare error 1034")]
    EdgeRestricted { addr: SocketAddr, host: String },
}

pub(crate) type Result<T> = std::result::Result<T, HttpError>;
