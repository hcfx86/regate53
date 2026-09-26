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

use hickory_server::Server as HickoryServer;
use rustls::server::ResolvesServerCert;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::resolver::{Forward, Resolver};
pub(crate) use error::{Result, ServerError};
use handler::Handler;
pub(crate) use tls::CertificateReloader;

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
    /// How long a TCP, `DoT` or `DoH` connection may sit idle before it is
    /// closed, so clients can't exhaust the server by holding connections
    /// open. It also bounds a TLS handshake and reading a `DoH` request. Never
    /// zero.
    pub(crate) tcp_idle_timeout: Duration,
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
) -> Result<BoundListeners<F>> {
    let handler = Handler::new(resolver);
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

        let mut hickory_server = HickoryServer::new(self.handler);
        let registered = match self.socket {
            BoundSocket::Udp(socket) => {
                hickory_server.register_socket(socket);
                Ok(())
            }
            BoundSocket::Tcp {
                listener,
                idle_timeout,
            } => {
                hickory_server.register_listener(listener, idle_timeout, TCP_RESPONSE_QUEUE);
                Ok(())
            }
            BoundSocket::Dot {
                listener,
                idle_timeout,
                certificate_resolver,
            } => hickory_server.register_tls_listener(listener, idle_timeout, certificate_resolver),
            // No host name: the certificate already names the server, and
            // checking it again would refuse clients that reach it by address.
            BoundSocket::Doh {
                listener,
                idle_timeout,
                certificate_resolver,
                path,
            } => hickory_server.register_https_listener(
                listener,
                idle_timeout,
                certificate_resolver,
                None,
                path,
            ),
        };
        registered.map_err(|source| ServerError::Start {
            transport,
            addr,
            source,
        })?;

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

        fn observe_v6(&self, _addr: Ipv6Addr) {}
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
            encrypted: None,
        }
    }

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures")).join(name)
    }

    /// `DoT` on `dot_addr` beside plain DNS on a free port.
    fn dot_settings(dot_addr: SocketAddr) -> Settings {
        Settings {
            encrypted: Some(EncryptedSettings {
                tls: TlsSettings {
                    certificate: fixture("localhost-a.crt"),
                    private_key: fixture("localhost-a.key"),
                },
                dot: Some(DotSettings {
                    listen: vec![dot_addr],
                }),
                doh: None,
            }),
            ..settings("127.0.0.1:0".parse().unwrap())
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
        assert!(matches!(
            err,
            ServerError::BindTcp { transport: TCP, addr: failed, .. } if failed == addr
        ));
    }

    #[tokio::test]
    async fn a_dot_address_in_use_fails_to_bind() {
        let taken = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap();

        let Err(err) = bind(dot_settings(addr), resolver()) else {
            panic!("binding a taken DoT address should fail");
        };
        assert!(matches!(
            err,
            ServerError::BindTcp { transport: DOT, addr: failed, .. } if failed == addr
        ));
    }

    #[tokio::test]
    async fn a_bad_certificate_fails_to_bind() {
        let mut settings = dot_settings("127.0.0.1:0".parse().unwrap());
        if let Some(encrypted) = settings.encrypted.as_mut() {
            encrypted.tls.private_key = fixture("localhost-b.key");
        }

        let Err(err) = bind(settings, resolver()) else {
            panic!("a key that isn't the certificate's should fail");
        };
        assert!(matches!(err, ServerError::UnusableKey { .. }));
    }

    #[tokio::test]
    async fn encrypted_listeners_share_one_certificate_reloader() {
        let mut settings = dot_settings("127.0.0.1:0".parse().unwrap());
        if let Some(encrypted) = settings.encrypted.as_mut() {
            encrypted.doh = Some(DohSettings {
                listen: vec!["127.0.0.1:0".parse().unwrap()],
                path: "/dns-query".to_owned(),
            });
        }

        let bound_listeners = bind(settings, resolver()).unwrap();

        let transports: Vec<&str> = bound_listeners
            .listeners
            .iter()
            .map(Listener::transport)
            .collect();
        assert_eq!(transports, [UDP, TCP, DOT, DOH]);
        assert!(bound_listeners.certificate_reloader.is_some());
    }

    #[tokio::test]
    async fn plain_dns_alone_loads_no_certificate() {
        let bound_listeners = bind(settings("127.0.0.1:0".parse().unwrap()), resolver()).unwrap();

        assert!(bound_listeners.certificate_reloader.is_none());
    }
}
