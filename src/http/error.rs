use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum HttpError {
    #[error("invalid URL `{url}`")]
    InvalidUrl {
        url: String,
        // reqwest doesn't re-export the parse error's type.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

pub(crate) type Result<T> = std::result::Result<T, HttpError>;
