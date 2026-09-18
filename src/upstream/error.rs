use std::net::SocketAddr;

use hickory_net::NetError;
use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum UpstreamError {
    /// The TCP connection could not be opened. UDP has no connect step, so
    /// this is never returned for a UDP query.
    #[error("failed to connect to upstream `{server}`")]
    Connect {
        server: SocketAddr,
        #[source]
        source: NetError,
    },

    /// The exchange failed: it timed out, the connection broke mid-query, or
    /// the answer would not parse.
    #[error("failed to query upstream `{server}`")]
    Query {
        server: SocketAddr,
        #[source]
        source: NetError,
    },

    /// Nothing came back: the query timed out, or the exchange ended
    /// without answering. hickory reports both as a response stream that
    /// finishes empty, so they cannot be told apart here.
    #[error("upstream `{server}` did not answer")]
    NoResponse { server: SocketAddr },

    /// Every configured resolver failed. The individual failures are logged
    /// as they happen, since one dead resolver is not a failed query.
    #[error("no upstream answered (tried {})", listed(.servers))]
    AllFailed { servers: Vec<SocketAddr> },
}

/// Formats server addresses for an error message.
fn listed(servers: &[SocketAddr]) -> String {
    servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) type Result<T> = std::result::Result<T, UpstreamError>;
