use thiserror::Error;

use crate::http::{HttpError, Url};

#[derive(Debug, Error)]
pub(crate) enum BlocklistError {
    #[error("failed to fetch the blocklist")]
    Fetch {
        #[source]
        source: HttpError,
    },

    /// Treated as a failure so that a body that isn't the list, such as an
    /// error page, never empties the blocklist. An empty body isn't this: it
    /// lists nothing blocked.
    #[error("`{url}` listed no valid addresses, only invalid lines")]
    NoValidAddresses { url: Url },
}

pub(crate) type Result<T> = std::result::Result<T, BlocklistError>;
