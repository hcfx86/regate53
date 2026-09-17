//! DNS listener that answers UDP and TCP queries through the resolver.

mod error;
mod handler;

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use hickory_server::Server as HickoryServer;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::resolver::{Forward, Resolver};
pub(crate) use error::{Result, ServerError};
use handler::Handler;

/// How long a TCP connection may stay idle before it is closed. Guards
/// against connections held open to exhaust the server.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

/// How many responses may be queued per TCP connection.
const TCP_RESPONSE_QUEUE: usize = 32;

/// How many pending TCP connections the kernel may hold.
const TCP_BACKLOG: i32 = 1024;

/// Listener settings.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// Addresses to listen on, over both UDP and TCP. Never empty.
    pub(crate) listen: Vec<SocketAddr>,
    /// How long in-flight queries may take to finish on shutdown. Never zero.
    pub(crate) shutdown_grace: Duration,
}

/// Sockets bound and ready to serve queries.
///
/// Binding happens in [`Server::bind`] so that an address already in use is
/// a startup failure, not a task that dies once the server is running.
#[derive(Debug)]
pub(crate) struct Server<F> {
    handler: Handler<F>,
    sockets: Vec<UdpSocket>,
    listeners: Vec<TcpListener>,
    shutdown_grace: Duration,
}

impl<F: Forward + Unpin> Server<F> {
    /// Binds a UDP socket and a TCP listener for every configured address.
    ///
    /// Binding does not block, so this is not async.
    ///
    /// # Errors
    ///
    /// Fails if any address cannot be bound.
    pub(crate) fn bind(settings: Settings, resolver: Resolver<F>) -> Result<Self> {
        let Settings {
            listen,
            shutdown_grace,
        } = settings;
        let mut sockets = Vec::with_capacity(listen.len());
        let mut listeners = Vec::with_capacity(listen.len());

        for addr in listen {
            sockets.push(bind_udp(addr).map_err(|source| ServerError::BindUdp { addr, source })?);
            listeners.push(bind_tcp(addr).map_err(|source| ServerError::BindTcp { addr, source })?);
            info!(%addr, "listening on UDP and TCP");
        }

        Ok(Self {
            handler: Handler::new(resolver),
            sockets,
            listeners,
            shutdown_grace,
        })
    }

    /// Serves queries until `shutdown` is cancelled, then drains in-flight
    /// queries for up to the configured grace period.
    ///
    /// # Errors
    ///
    /// Fails if a listener failed while serving.
    pub(crate) async fn serve(self, shutdown: CancellationToken) -> Result<()> {
        let mut server = HickoryServer::new(self.handler);
        for socket in self.sockets {
            server.register_socket(socket);
        }
        for listener in self.listeners {
            server.register_listener(listener, TCP_IDLE_TIMEOUT, TCP_RESPONSE_QUEUE);
        }

        shutdown.cancelled().await;
        debug!("draining in-flight queries");

        match timeout(self.shutdown_grace, server.shutdown_gracefully()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(source)) => Err(ServerError::Listener { source }),
            Err(_) => {
                warn!(
                    grace = ?self.shutdown_grace,
                    "in-flight queries did not finish within the shutdown grace period"
                );
                Ok(())
            }
        }
    }
}

/// Binds a UDP socket for DNS.
fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let socket = new_socket(addr, Type::DGRAM, Protocol::UDP)?;
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

/// Binds a TCP listener for DNS.
fn bind_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = new_socket(addr, Type::STREAM, Protocol::TCP)?;
    // Lets the service restart while old connections linger in TIME_WAIT.
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(TCP_BACKLOG)?;
    TcpListener::from_std(socket.into())
}

/// Creates a socket for `addr`, restricting IPv6 sockets to IPv6.
///
/// Without `IPV6_V6ONLY`, a wildcard IPv6 socket also accepts IPv4 on Linux,
/// so listening on both `0.0.0.0:53` and `[::]:53` — as the example config
/// does — would fail with "address already in use" on the second bind.
fn new_socket(addr: SocketAddr, socket_type: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), socket_type, Some(protocol))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    // tokio requires a non-blocking socket.
    socket.set_nonblocking(true)?;
    Ok(socket)
}
