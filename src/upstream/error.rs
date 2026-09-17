use std::net::SocketAddr;

use hickory_net::NetError;
use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum UpstreamError {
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

    #[error("upstream `{server}` closed the exchange without answering")]
    NoResponse { server: SocketAddr },

    #[error("all {servers} upstream server(s) failed")]
    AllFailed { servers: usize },
}

pub(crate) type Result<T> = std::result::Result<T, UpstreamError>;
