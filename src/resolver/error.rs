use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum ResolverError {
    #[error("failed to forward query")]
    Forward {
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

pub(crate) type Result<T> = std::result::Result<T, ResolverError>;
