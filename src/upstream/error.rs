use std::net::SocketAddr;

use hickory_net::NetError;
use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum UpstreamError {
    /// TCP only; UDP has no connect step.
    #[error("failed to connect to upstream `{server}`")]
    Connect {
        server: SocketAddr,
        #[source]
        source: NetError,
    },

    #[error("failed to query upstream `{server}`")]
    Query {
        server: SocketAddr,
        #[source]
        source: NetError,
    },

    /// Covers both a timeout and an unanswered exchange, which hickory
    /// reports the same way.
    #[error("upstream `{server}` did not answer")]
    NoResponse { server: SocketAddr },

    /// The individual failures were logged as they happened.
    #[error("no upstream answered (tried {})", listed(.servers))]
    AllFailed { servers: Vec<SocketAddr> },
}

fn listed(servers: &[SocketAddr]) -> String {
    servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) type Result<T> = std::result::Result<T, UpstreamError>;
