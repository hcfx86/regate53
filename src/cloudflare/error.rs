use thiserror::Error;

use crate::http::{HttpError, Url};

#[derive(Debug, Error)]
pub(crate) enum CloudflareError {
    #[error("failed to fetch Cloudflare's ranges")]
    Fetch {
        #[source]
        source: HttpError,
    },

    #[error("invalid range on line {line} of `{url}`")]
    Parse {
        url: Url,
        line: usize,
        #[source]
        source: ipnet::AddrParseError,
    },

    /// Treated as a failure so that a truncated or wrong body never empties
    /// the ranges.
    #[error("`{url}` listed no ranges")]
    Empty { url: Url },
}

pub(crate) type Result<T> = std::result::Result<T, CloudflareError>;
