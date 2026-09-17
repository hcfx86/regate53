use std::error::Error as StdError;
use std::fmt;

use thiserror::Error;
use tokio::task::JoinError;

/// Error returned by [`run`](crate::run).
///
/// Its message and `source()` chain describe what went wrong. Its variants
/// are private so that no internal or third-party types become public API.
#[derive(Debug, Error)]
#[error(transparent)]
pub struct Error(#[from] pub(crate) ErrorKind);

#[derive(Debug, Error)]
pub(crate) enum ErrorKind {
    #[error(transparent)]
    Server(#[from] crate::server::ServerError),

    #[error("task `{task}` exited while the server was running")]
    TaskExited { task: &'static str },

    #[error("task `{task}` panicked")]
    TaskPanicked {
        task: &'static str,
        #[source]
        source: JoinError,
    },
}

/// Formats an error followed by each error in its `source()` chain,
/// separated by `: `.
///
/// This is the only way errors are formatted for logs, since error messages
/// never repeat their cause.
#[derive(Debug, Clone, Copy)]
pub struct ErrorChain<'a>(pub &'a dyn StdError);

impl fmt::Display for ErrorChain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let mut source = self.0.source();
        while let Some(err) = source {
            write!(f, ": {err}")?;
            source = err.source();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Error)]
    #[error("outer")]
    struct Outer(#[source] Middle);

    #[derive(Debug, Error)]
    #[error("middle")]
    struct Middle(#[source] Inner);

    #[derive(Debug, Error)]
    #[error("inner")]
    struct Inner;

    #[test]
    fn formats_error_without_source() {
        assert_eq!(ErrorChain(&Inner).to_string(), "inner");
    }

    #[test]
    fn formats_every_source_in_order() {
        let err = Outer(Middle(Inner));
        assert_eq!(ErrorChain(&err).to_string(), "outer: middle: inner");
    }
}
