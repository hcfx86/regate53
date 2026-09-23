use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum ResolverError {
    #[error("failed to forward query")]
    Forward {
        // Whichever `Forward::Error` is in use.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// No source: the query this one joined reported its own cause where it
    /// failed, and that error isn't shareable.
    #[error("the query already forwarding this question failed")]
    SharedForward,
}

pub(crate) type Result<T> = std::result::Result<T, ResolverError>;
