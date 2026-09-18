use std::net::SocketAddr;

use hickory_net::NetError;
use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum ServerError {
    #[error("failed to bind UDP socket `{addr}`")]
    BindUdp {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to bind TCP listener `{addr}`")]
    BindTcp {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    /// hickory only ends a listener early with an error, but its API allows
    /// `Ok`, so the cause is optional. Boxed because `NetError` is large.
    #[error("{transport} listener `{addr}` stopped unexpectedly")]
    Stopped {
        transport: &'static str,
        addr: SocketAddr,
        #[source]
        source: Option<Box<NetError>>,
    },

    #[error("{transport} listener `{addr}` failed while stopping")]
    Shutdown {
        transport: &'static str,
        addr: SocketAddr,
        #[source]
        source: Box<NetError>,
    },
}

pub(crate) type Result<T> = std::result::Result<T, ServerError>;
