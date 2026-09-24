use std::net::SocketAddr;
use std::path::PathBuf;

use hickory_net::NetError;
use rustls::pki_types::pem;
use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum ServerError {
    #[error("failed to bind UDP socket `{addr}`")]
    BindUdp {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    /// Plain TCP, `DoT` and `DoH` all listen on TCP, told apart by `transport`.
    #[error("failed to bind {transport} listener `{addr}`")]
    BindTcp {
        transport: &'static str,
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to read TLS certificate `{}`", path.display())]
    ReadCertificate {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to read TLS private key `{}`", path.display())]
    ReadPrivateKey {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid TLS certificate `{}`", path.display())]
    ParseCertificate {
        path: PathBuf,
        #[source]
        source: pem::Error,
    },

    #[error("no certificate in `{}`", path.display())]
    NoCertificate { path: PathBuf },

    #[error("invalid TLS private key `{}`", path.display())]
    ParsePrivateKey {
        path: PathBuf,
        #[source]
        source: pem::Error,
    },

    /// Also a key type the TLS provider can't sign with.
    #[error(
        "TLS certificate `{}` can't be used with private key `{}`",
        certificate.display(),
        private_key.display()
    )]
    UnusableKey {
        certificate: PathBuf,
        private_key: PathBuf,
        #[source]
        source: rustls::Error,
    },

    /// hickory builds the TLS configuration as a listener starts, so this
    /// comes from serving rather than binding.
    #[error("failed to start {transport} listener `{addr}`")]
    Start {
        transport: &'static str,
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
