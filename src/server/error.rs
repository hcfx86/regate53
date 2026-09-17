use std::net::SocketAddr;

use hickory_server::net::NetError;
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

    #[error("a listener failed")]
    Listener {
        #[source]
        source: NetError,
    },
}

pub(crate) type Result<T> = std::result::Result<T, ServerError>;
