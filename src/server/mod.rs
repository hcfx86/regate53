//! DNS listeners that answer queries through the resolver: over UDP and TCP,
//! and optionally over `DoT` and `DoH`.

mod error;
mod handler;
mod metrics;
mod tls;

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hickory_server::server::{
    H2, Server as HickoryServer, Tcp, Tls, Udp, default_tls_server_config,
};
use rustls::server::ResolvesServerCert;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::ratelimit::RateLimiter;
use crate::resolver::{Forward, Resolver};
pub(crate) use error::{Result, ServerError};
use handler::Handler;
pub(crate) use tls::CertificateReloader;

/// How much of an inbound UDP query is read, which RFC 6891 §6.2.5
/// recommends sizing at 4096. hickory sizes its UDP receive buffer from the
/// server's `max_payload_size`, so that must be at least this.
/// `server.udp_payload_max` bounds replies and is no limit on what a client
/// may ask: a query padded for privacy (RFC 8467) outgrows it while still
/// deserving an answer.
const UDP_RECEIVE_BUFFER: u16 = 4_096;

/// The kernel caps this at `net.core.somaxconn`, so the system's limit
/// applies and operators tune it with `sysctl`.
const TCP_BACKLOG: i32 = i32::MAX;

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// Addresses to listen on, over both UDP and TCP. Never empty.
    pub(crate) listen: Vec<SocketAddr>,
    /// How long a TCP, `DoT` or `DoH` connection may sit idle before it is
    /// closed, so clients can't exhaust the server by holding connections
    /// open. It also bounds a TLS handshake and reading a `DoH` request. Never
    /// zero.
    pub(crate) tcp_idle_timeout: Duration,
    /// Ceiling on the EDNS payload size a UDP reply may advertise, which
    /// bounds how large an answer a spoofed query can aim at someone else.
    /// At least 512, the size RFC 6891 §6.2.3 treats as the floor.
    pub(crate) udp_payload_max: u16,
    /// `None` when neither `DoT` nor `DoH` is enabled.
    pub(crate) encrypted: Option<EncryptedSettings>,
}

/// `DoT` and `DoH`, which present one certificate. At least one of `dot` and
/// `doh` is `Some`.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct EncryptedSettings {
    pub(crate) tls: TlsSettings,
    pub(crate) dot: Option<DotSettings>,
    pub(crate) doh: Option<DohSettings>,
}

/// PEM files, read at startup and whenever they change.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct TlsSettings {
    /// The certificate chain, leaf first.
    pub(crate) certificate: PathBuf,
    pub(crate) private_key: PathBuf,
}

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct DotSettings {
    /// Never empty.
    pub(crate) listen: Vec<SocketAddr>,
}

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct DohSettings {
    /// Never empty.
    pub(crate) listen: Vec<SocketAddr>,
    /// The URL path queries are posted to; starts with `/` and holds no query
    /// or fragment, since hickory compares it with the request's path alone.
    pub(crate) path: String,
}

/// Every bound listener, and the reloader of the certificate the `DoT` and `DoH`
/// ones present, which `app` runs beside them.
pub(crate) struct BoundListeners<F> {
    pub(crate) listeners: Vec<Listener<F>>,
    /// `None` when neither `DoT` nor `DoH` is enabled.
    pub(crate) certificate_reloader: Option<CertificateReloader>,
}

/// Binds a UDP socket and a TCP listener for every configured address, then
/// a listener for every `DoT` and `DoH` address, in that order.
///
/// Every listener shares `rate_limiter`, so one budget per client covers the
/// server rather than one per socket. `None` serves every client whatever it
/// asks for.
///
/// Binding up front makes an address in use a startup failure rather than a
/// task dying later, and loading the certificate here does the same for a
/// bad one.
///
/// # Errors
///
/// Fails if any address cannot be bound, or if the certificate can't be
/// loaded.
pub(crate) fn bind<F: Forward>(
    settings: Settings,
    resolver: Arc<Resolver<F>>,
    rate_limiter: Option<RateLimiter>,
) -> Result<BoundListeners<F>> {
    let handler = Handler::new(
        resolver,
        settings.udp_payload_max,
        rate_limiter.map(Arc::new),
    );
    let idle_timeout = settings.tcp_idle_timeout;
    let mut listeners = Vec::with_capacity(settings.listen.len() * 2);

    for addr in settings.listen {
        let udp_socket = bind_udp(addr).map_err(|source| ServerError::BindUdp { addr, source })?;
        let tcp_listener = bind_tcp(addr).map_err(|source| ServerError::BindTcp {
            transport: TCP,
            addr,
            source,
        })?;
        info!(%addr, "listening on UDP and TCP");

        listeners.push(Listener {
            addr,
            socket: BoundSocket::Udp(udp_socket),
            handler: handler.clone(),
        });
        listeners.push(Listener {
            addr,
            socket: BoundSocket::Tcp {
                listener: tcp_listener,
                idle_timeout,
            },
            handler: handler.clone(),
        });
    }

    let Some(encrypted) = settings.encrypted else {
        return Ok(BoundListeners {
            listeners,
            certificate_reloader: None,
        });
    };
    let certificate_reloader = CertificateReloader::load(encrypted.tls)?;

    if let Some(dot) = encrypted.dot {
        for addr in dot.listen {
            let listener = bind_tcp(addr).map_err(|source| ServerError::BindTcp {
                transport: DOT,
                addr,
                source,
            })?;
            info!(%addr, "listening on DoT");

            listeners.push(Listener {
                addr,
                socket: BoundSocket::Dot {
                    listener,
                    idle_timeout,
                    certificate_resolver: certificate_reloader.resolver(),
                },
                handler: handler.clone(),
            });
        }
    }

    if let Some(doh) = encrypted.doh {
        for addr in doh.listen {
            let listener = bind_tcp(addr).map_err(|source| ServerError::BindTcp {
                transport: DOH,
                addr,
                source,
            })?;
            info!(%addr, path = %doh.path, "listening on DoH");

            listeners.push(Listener {
                addr,
                socket: BoundSocket::Doh {
                    listener,
                    idle_timeout,
                    certificate_resolver: certificate_reloader.resolver(),
                    path: doh.path.clone(),
                },
                handler: handler.clone(),
            });
        }
    }

    Ok(BoundListeners {
        listeners,
        certificate_reloader: Some(certificate_reloader),
    })
}

const UDP: &str = "UDP";
const TCP: &str = "TCP";
const DOT: &str = "DoT";
const DOH: &str = "DoH";

/// One bound socket, served by a hickory server of its own: hickory's
/// `block_until_done` waits for every socket it serves, so one stopping
/// among several would go unnoticed.
pub(crate) struct Listener<F> {
    addr: SocketAddr,
    socket: BoundSocket,
    handler: Handler<F>,
}

enum BoundSocket {
    Udp(UdpSocket),
    Tcp {
        listener: TcpListener,
        idle_timeout: Duration,
    },
    Dot {
        listener: TcpListener,
        idle_timeout: Duration,
        certificate_resolver: Arc<dyn ResolvesServerCert>,
    },
    Doh {
        listener: TcpListener,
        idle_timeout: Duration,
        certificate_resolver: Arc<dyn ResolvesServerCert>,
        path: String,
    },
}

impl<F> Listener<F> {
    /// For supervision and logs, such as `UDP listener 0.0.0.0:53`.
    pub(crate) fn name(&self) -> String {
        format!("{} listener {}", self.transport(), self.addr)
    }

    fn transport(&self) -> &'static str {
        match self.socket {
            BoundSocket::Udp(_) => UDP,
            BoundSocket::Tcp { .. } => TCP,
            BoundSocket::Dot { .. } => DOT,
            BoundSocket::Doh { .. } => DOH,
        }
    }
}

impl<F: Forward> Listener<F> {
    /// Serves queries until `shutdown` is cancelled.
    ///
    /// Stopping aborts in-flight queries instead of draining them: hickory
    /// doesn't drain, and DNS clients retry.
    ///
    /// # Errors
    ///
    /// Fails if the listener stops before `shutdown`, leaving its address
    /// unserved.
    pub(crate) async fn serve(self, shutdown: CancellationToken) -> Result<()> {
        let transport = self.transport();
        let addr = self.addr;

        let mut hickory_server = HickoryServer::builder(self.handler)
            .max_payload_size(UDP_RECEIVE_BUFFER)
            .build();
        match self.socket {
            BoundSocket::Udp(socket) => {
                hickory_server.register(Udp::new(socket));
            }
            BoundSocket::Tcp {
                listener,
                idle_timeout,
            } => {
                hickory_server.register(Tcp::new(listener).stream_timeout(Some(idle_timeout)));
            }
            // `tcp_idle_timeout` bounds every phase hickory times separately:
            // the handshake, each wait for the next query and reading one.
            BoundSocket::Dot {
                listener,
                idle_timeout,
                certificate_resolver,
            } => {
                let tls_config =
                    default_tls_server_config(b"dot", certificate_resolver).map_err(|source| {
                        ServerError::Start {
                            transport,
                            addr,
                            source,
                        }
                    })?;
                hickory_server.register(
                    Tls::new(listener, Arc::new(tls_config))
                        .handshake_timeout(Some(idle_timeout))
                        .stream_timeout(Some(idle_timeout)),
                );
            }
            // No host name: the certificate already names the server, and
            // checking it again would refuse clients that reach it by address.
            BoundSocket::Doh {
                listener,
                idle_timeout,
                certificate_resolver,
                path,
            } => {
                let tls_config =
                    default_tls_server_config(b"h2", certificate_resolver).map_err(|source| {
                        ServerError::Start {
                            transport,
                            addr,
                            source,
                        }
                    })?;
                hickory_server.register(
                    H2::new(listener, Arc::new(tls_config))
                        .handshake_timeout(Some(idle_timeout))
                        .idle_timeout(Some(idle_timeout))
                        .request_timeout(Some(idle_timeout))
                        .response_timeout(Some(idle_timeout))
                        .query_path(path),
                );
            }
        }

        // Only reported, not acted on: `block_until_done` borrows the server
        // for the whole select, and stopping it needs that borrow released.
        let early_stop = tokio::select! {
            () = shutdown.cancelled() => None,
            result = hickory_server.block_until_done() => Some(result),
        };

        match early_stop {
            None => hickory_server
                .shutdown_gracefully()
                .await
                .map_err(|source| ServerError::Shutdown {
                    transport,
                    addr,
                    source: Box::new(source),
                }),
            Some(result) => Err(ServerError::Stopped {
                transport,
                addr,
                source: result.err().map(Box::new),
            }),
        }
    }
}

fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let socket = new_socket(addr, Type::DGRAM, Protocol::UDP)?;
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

fn bind_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = new_socket(addr, Type::STREAM, Protocol::TCP)?;
    // Lets the service restart while old connections linger in TIME_WAIT.
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(TCP_BACKLOG)?;
    TcpListener::from_std(socket.into())
}

fn new_socket(addr: SocketAddr, socket_type: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), socket_type, Some(protocol))?;
    if addr.is_ipv6() {
        // Otherwise `[::]` also claims IPv4 on Linux, and `0.0.0.0` can't bind.
        socket.set_only_v6(true)?;
    }
    // tokio requires a non-blocking socket.
    socket.set_nonblocking(true)?;
    Ok(socket)
}

#[cfg(test)]
mod tests;
