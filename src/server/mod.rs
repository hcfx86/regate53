//! DNS listeners that answer UDP and TCP queries through the resolver.

mod error;
mod handler;
mod metrics;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_server::Server as HickoryServer;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::resolver::{Forward, Resolver};
pub(crate) use error::{Result, ServerError};
use handler::Handler;

/// The value hickory's own tests use; nothing here has called for more.
const TCP_RESPONSE_QUEUE: usize = 32;

/// The kernel caps this at `net.core.somaxconn`, so the system's limit
/// applies and operators tune it with `sysctl`.
const TCP_BACKLOG: i32 = i32::MAX;

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// Addresses to listen on, over both UDP and TCP. Never empty.
    pub(crate) listen: Vec<SocketAddr>,
    /// How long a TCP connection may sit idle before it is closed, so clients
    /// can't exhaust the server by holding connections open. Never zero.
    pub(crate) tcp_idle_timeout: Duration,
}

/// Binds a UDP socket and a TCP listener for every configured address.
///
/// Binding up front makes an address in use a startup failure rather than a
/// task dying later.
///
/// # Errors
///
/// Fails if any address cannot be bound.
pub(crate) fn bind<F: Forward>(
    settings: Settings,
    resolver: Arc<Resolver<F>>,
) -> Result<Vec<Listener<F>>> {
    let handler = Handler::new(resolver);
    let mut listeners = Vec::with_capacity(settings.listen.len() * 2);

    for addr in settings.listen {
        let udp_socket = bind_udp(addr).map_err(|source| ServerError::BindUdp { addr, source })?;
        let tcp_listener =
            bind_tcp(addr).map_err(|source| ServerError::BindTcp { addr, source })?;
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
                idle_timeout: settings.tcp_idle_timeout,
            },
            handler: handler.clone(),
        });
    }
    Ok(listeners)
}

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
}

impl<F> Listener<F> {
    /// For supervision and logs, such as `UDP listener 0.0.0.0:53`.
    pub(crate) fn name(&self) -> String {
        format!("{} listener {}", self.transport(), self.addr)
    }

    fn transport(&self) -> &'static str {
        match self.socket {
            BoundSocket::Udp(_) => "UDP",
            BoundSocket::Tcp { .. } => "TCP",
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

        let mut hickory_server = HickoryServer::new(self.handler);
        match self.socket {
            BoundSocket::Udp(socket) => hickory_server.register_socket(socket),
            BoundSocket::Tcp {
                listener,
                idle_timeout,
            } => hickory_server.register_listener(listener, idle_timeout, TCP_RESPONSE_QUEUE),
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
mod tests {
    use std::convert::Infallible;
    use std::future::{Future, ready};
    use std::net::{
        IpAddr, Ipv4Addr, Ipv6Addr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket,
    };
    use std::num::NonZeroUsize;

    use hickory_proto::op::Message;

    use super::*;
    use crate::cache;
    use crate::policy::{AddressSet, Policy, Replacements};
    use crate::resolver::{self, Transport};

    struct Echo;

    impl Forward for Echo {
        type Error = Infallible;

        fn forward(
            &self,
            query: &Message,
            _transport: Transport,
        ) -> impl Future<Output = std::result::Result<Message, Self::Error>> + Send {
            ready(Ok(query.clone()))
        }
    }

    /// Lists no address and replaces none, so every answer passes through.
    #[derive(Debug)]
    struct Nothing;

    impl AddressSet for Nothing {
        fn contains(&self, _addr: IpAddr) -> bool {
            false
        }
    }

    impl Replacements for Nothing {
        fn pick_v4(&self, _count: usize) -> Vec<Ipv4Addr> {
            Vec::new()
        }

        fn pick_v6(&self, _count: usize) -> Vec<Ipv6Addr> {
            Vec::new()
        }
    }

    fn resolver() -> Arc<Resolver<Echo>> {
        let settings = resolver::Settings {
            rewritten_ttl: Duration::from_secs(60),
            warm_set_size: NonZeroUsize::new(512).unwrap(),
        };
        let policy = Policy::new(Box::new(Nothing), Box::new(Nothing), Box::new(Nothing));
        let cache_settings = cache::Settings {
            size: NonZeroUsize::new(100).unwrap(),
        };
        Arc::new(Resolver::new(settings, &cache_settings, Echo, policy))
    }

    fn settings(addr: SocketAddr) -> Settings {
        Settings {
            listen: vec![addr],
            tcp_idle_timeout: Duration::from_secs(5),
        }
    }

    #[tokio::test]
    async fn a_udp_address_in_use_fails_to_bind() {
        let taken = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap();

        let Err(err) = bind(settings(addr), resolver()) else {
            panic!("binding a taken UDP address should fail");
        };
        assert!(matches!(err, ServerError::BindUdp { addr: failed, .. } if failed == addr));
    }

    #[tokio::test]
    async fn a_tcp_address_in_use_fails_to_bind() {
        // Only TCP is taken, so this checks the TCP bind is reached and fails.
        let taken = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap();

        let Err(err) = bind(settings(addr), resolver()) else {
            panic!("binding a taken TCP address should fail");
        };
        assert!(matches!(err, ServerError::BindTcp { addr: failed, .. } if failed == addr));
    }
}
