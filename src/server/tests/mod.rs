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
        udp_payload_max: 1232,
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

    let Err(err) = bind(settings(addr), resolver(), None) else {
        panic!("binding a taken UDP address should fail");
    };
    assert!(matches!(err, ServerError::BindUdp { addr: failed, .. } if failed == addr));
}

#[tokio::test]
async fn a_tcp_address_in_use_fails_to_bind() {
    // Only TCP is taken, so this checks the TCP bind is reached and fails.
    let taken = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();

    let Err(err) = bind(settings(addr), resolver(), None) else {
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

    let Err(err) = bind(dot_settings(addr), resolver(), None) else {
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

    let Err(err) = bind(settings, resolver(), None) else {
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

    let bound_listeners = bind(settings, resolver(), None).unwrap();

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
    let bound_listeners = bind(settings("127.0.0.1:0".parse().unwrap()), resolver(), None).unwrap();

    assert!(bound_listeners.certificate_reloader.is_none());
}
