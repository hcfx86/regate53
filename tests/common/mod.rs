//! The harness the end-to-end tests run against: forwarders started through
//! the public API, stub upstreams, clients for each protocol, and metric
//! scraping. Kept beside the tests rather than in them so the test file holds
//! cases alone.
//!
//! Only reachable from a test binary, so what the tests use is `pub(crate)`
//! and the rest stays private.

use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use hickory_net::h2::HttpsClientStream;
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::tls::default_provider;
use hickory_net::xfer::DnsRequestSender;
use hickory_net::{DnsRequest, DnsRequestOptions};
use hickory_proto::op::{Edns, Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use regate53::Config;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;

/// Answered with more records than fit in a 512-byte UDP message.
pub(crate) const LARGE: &str = "large.example.";
pub(crate) const SMALL: &str = "example.com.";

/// Refused at once, so that no test reaches the network unless it replaces
/// this.
pub(crate) const OFFLINE_RANGES: &str = "https://127.0.0.1:1/ips-v4";
const OFFLINE_FEEDS: &str = "https://127.0.0.1:1/blocked-any.txt";

/// Below Linux's ephemeral range (32768–60999 by default), where outgoing
/// connections take their local ports, so none can take one between its
/// check and `run` binding it.
const TEST_PORTS: Range<u32> = 20_000..32_768;

/// Starts at an offset of this process's own, so two test runs at once walk
/// different ports.
static NEXT_PORT: LazyLock<AtomicU32> =
    LazyLock::new(|| AtomicU32::new(std::process::id().wrapping_mul(256)));

/// Free on both UDP and TCP, since a port is used for a DNS socket pair or a
/// metrics listener, and never handed out twice in a run: binding port 0
/// did both, handing tests a port another test's metrics, `DoT` or `DoH`
/// listener held on TCP alone. Another process could still bind it before
/// `run` does, but the alternative is test-only API on `run`.
pub(crate) fn free_port() -> u16 {
    let port_count = TEST_PORTS.end - TEST_PORTS.start;
    loop {
        let offset = NEXT_PORT.fetch_add(1, Ordering::Relaxed) % port_count;
        let port = u16::try_from(TEST_PORTS.start + offset).unwrap();
        if StdUdpSocket::bind(("127.0.0.1", port)).is_ok()
            && StdTcpListener::bind(("127.0.0.1", port)).is_ok()
        {
            return port;
        }
    }
}

pub(crate) fn local(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// `listen` and `servers` are TOML arrays.
pub(crate) fn config_toml(
    listen: &str,
    servers: &str,
    upstream_timeout: &str,
    metrics_addr: SocketAddr,
) -> String {
    format!(
        r#"
        [server]
        listen = {listen}
        tcp_idle_timeout = "5s"

        [upstream]
        servers = {servers}
        timeout = "{upstream_timeout}"

        [cloudflare]
        ranges = ["{OFFLINE_RANGES}"]
        refresh = "24h"

        [blocklist]
        feeds = ["{OFFLINE_FEEDS}"]
        refresh = "3m"

        [pool]
        size = 8
        refresh = "5m"
        probe_hosts = ["cloudflare.com"]
        probe_timeout = "3s"

        [resolver]
        rewritten_ttl = "60s"
        warm_set_size = 512

        [cache]
        size = 10000

        [metrics]
        listen = "{metrics_addr}"
        "#
    )
}

/// As a TOML array of local addresses.
pub(crate) fn servers(ports: &[u16]) -> String {
    let addrs: Vec<String> = ports
        .iter()
        .map(|port| format!(r#""{}""#, local(*port)))
        .collect();
    format!("[{}]", addrs.join(", "))
}

pub(crate) struct RunningForwarder {
    pub(crate) dns_addr: SocketAddr,
    pub(crate) metrics_addr: SocketAddr,
    shutdown_tx: oneshot::Sender<()>,
    run_task: JoinHandle<()>,
}

impl RunningForwarder {
    pub(crate) async fn stop(self) {
        self.shutdown_tx.send(()).unwrap();
        timeout(Duration::from_secs(5), self.run_task)
            .await
            .expect("run did not return after shutdown")
            .unwrap();
    }
}

/// A forwarder listening on a free local port.
pub(crate) async fn start(servers: &str, upstream_timeout: &str) -> RunningForwarder {
    let dns_addr = local(free_port());
    let metrics_addr = local(free_port());
    let config_text = config_toml(
        &format!(r#"["{dns_addr}"]"#),
        servers,
        upstream_timeout,
        metrics_addr,
    );
    start_with(&config_text, dns_addr, metrics_addr).await
}

/// A forwarder limiting every client to one reply a second of each kind, so
/// `window` is also its burst.
pub(crate) async fn start_rate_limited(
    servers: &str,
    upstream_timeout: &str,
    window: &str,
) -> RunningForwarder {
    let dns_addr = local(free_port());
    let metrics_addr = local(free_port());
    let config_text = format!(
        "{}\n{}",
        config_toml(
            &format!(r#"["{dns_addr}"]"#),
            servers,
            upstream_timeout,
            metrics_addr,
        ),
        format_args!(
            "[ratelimit]
            responses_per_second = 1
            negative_responses_per_second = 1
            window = \"{window}\"
            "
        ),
    );
    start_with(&config_text, dns_addr, metrics_addr).await
}

/// A forwarder whose UDP replies are capped at `udp_payload_max` bytes.
pub(crate) async fn start_with_udp_payload_max(
    servers: &str,
    udp_payload_max: u16,
) -> RunningForwarder {
    let dns_addr = local(free_port());
    let metrics_addr = local(free_port());
    let config_text = edited(
        &config_toml(&format!(r#"["{dns_addr}"]"#), servers, "2s", metrics_addr),
        "tcp_idle_timeout = \"5s\"",
        &format!("tcp_idle_timeout = \"5s\"\n        udp_payload_max = {udp_payload_max}"),
    );
    start_with(&config_text, dns_addr, metrics_addr).await
}

/// Returns once `ready_addr` accepts TCP connections. The metrics address is
/// bound first, then the DNS addresses in the order listed, UDP before TCP,
/// then any `DoT` and `DoH` addresses, so `ready_addr` must be the last of those.
pub(crate) async fn start_with(
    config_text: &str,
    ready_addr: SocketAddr,
    metrics_addr: SocketAddr,
) -> RunningForwarder {
    let config: Config = config_text.parse().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let run_task = tokio::spawn(async move {
        regate53::run(config, async {
            shutdown_rx.await.ok();
        })
        .await
        .unwrap();
    });

    for _ in 0..50 {
        if TcpStream::connect(ready_addr).await.is_ok() {
            return RunningForwarder {
                dns_addr: ready_addr,
                metrics_addr,
                shutdown_tx,
                run_task,
            };
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("server did not start listening on {ready_addr}");
}

pub(crate) fn query(id: u16, name: &str) -> Message {
    let mut message = Message::query();
    message.metadata.id = id;
    message.metadata.recursion_desired = true;
    message
        .queries
        .push(Query::new(Name::from_ascii(name).unwrap(), RecordType::A));
    message
}

/// A query for `name` advertising `max_payload` as what the client can
/// reassemble.
pub(crate) fn query_advertising(id: u16, name: &str, max_payload: u16) -> Message {
    let mut message = query(id, name);
    let mut edns = Edns::new();
    edns.set_max_payload(max_payload);
    message.set_edns(edns);
    message
}

/// A query for [`SMALL`] carrying `cookie` as its COOKIE option.
pub(crate) fn cookie_query(id: u16, cookie: &[u8]) -> Message {
    let mut message = query(id, SMALL);
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut().insert(EdnsOption::Unknown(
        u16::from(EdnsCode::Cookie),
        cookie.to_vec(),
    ));
    message.set_edns(edns);
    message
}

/// The COOKIE option a reply carries, if it carries one.
pub(crate) fn cookie_of(reply: &Message) -> Option<Vec<u8>> {
    match reply.edns.as_ref()?.option(EdnsCode::Cookie)? {
        EdnsOption::Unknown(_, cookie) => Some(cookie.clone()),
        _ => None,
    }
}

/// An empty answer to `request`, as a recursive resolver replies.
fn answer_to(request: &Message) -> Message {
    let mut response = request.clone();
    response.metadata.message_type = MessageType::Response;
    response.metadata.recursion_available = true;
    response
}

/// One A record, or many for [`LARGE`].
pub(crate) fn stub_answer(request: &Message) -> Message {
    let mut response = answer_to(request);

    let name = response.queries[0].name.clone();
    let record_count = if name == Name::from_ascii(LARGE).unwrap() {
        40
    } else {
        1
    };
    for index in 0..record_count {
        let answer_addr = Ipv4Addr::new(192, 0, 2, u8::try_from(index).unwrap() + 1);
        response.answers.push(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A(answer_addr)),
        ));
    }
    response
}

/// One A record inside Cloudflare's published ranges.
pub(crate) fn cloudflare_answer(request: &Message) -> Message {
    let mut response = answer_to(request);
    response.answers.push(Record::from_rdata(
        response.queries[0].name.clone(),
        60,
        RData::A(A(Ipv4Addr::new(104, 16, 0, 1))),
    ));
    response
}

pub(crate) fn spawn_stub_upstream(port: u16) -> JoinHandle<()> {
    spawn_upstream(port, stub_answer)
}

/// Answers SERVFAIL to everything.
pub(crate) fn spawn_failing_upstream(port: u16) -> JoinHandle<()> {
    spawn_upstream(port, |request| {
        let mut response = answer_to(request);
        response.metadata.response_code = ResponseCode::ServFail;
        response
    })
}

pub(crate) fn spawn_upstream(port: u16, build_response: fn(&Message) -> Message) -> JoinHandle<()> {
    spawn_upstream_after(port, Duration::ZERO, build_response)
}

/// Serves `build_response` over both UDP and TCP on `port`, waiting `delay`
/// before each answer.
pub(crate) fn spawn_upstream_after(
    port: u16,
    delay: Duration,
    build_response: fn(&Message) -> Message,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let udp_socket = UdpSocket::bind(local(port)).await.unwrap();
        let tcp_listener = TcpListener::bind(local(port)).await.unwrap();
        let mut buf = vec![0_u8; 4096];

        loop {
            tokio::select! {
                received = udp_socket.recv_from(&mut buf) => {
                    let (len, from) = received.unwrap();
                    let response = build_response(&Message::from_vec(&buf[..len]).unwrap());
                    sleep(delay).await;
                    udp_socket.send_to(&response.to_vec().unwrap(), from).await.unwrap();
                }
                accepted = tcp_listener.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    tokio::spawn(async move {
                        while let Some(request) = read_tcp_message(&mut stream).await {
                            let response = build_response(&request);
                            sleep(delay).await;
                            write_tcp_message(&mut stream, &response).await;
                        }
                    });
                }
            }
        }
    })
}

/// `None` once the peer is done. `DoT` frames messages as TCP does, so this
/// reads either.
async fn read_tcp_message(stream: &mut (impl AsyncRead + Unpin)) -> Option<Message> {
    let mut len = [0_u8; 2];
    stream.read_exact(&mut len).await.ok()?;
    let mut buf = vec![0_u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut buf).await.ok()?;
    Some(Message::from_vec(&buf).unwrap())
}

async fn write_tcp_message(stream: &mut (impl AsyncWrite + Unpin), message: &Message) {
    let bytes = message.to_vec().unwrap();
    let len = u16::try_from(bytes.len()).unwrap();
    stream.write_all(&len.to_be_bytes()).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
    // A TLS stream may hold the record back until flushed.
    stream.flush().await.unwrap();
}

/// Panics if no reply comes within `wait`.
pub(crate) async fn ask_udp(server: SocketAddr, request: &Message, wait: Duration) -> Message {
    ask_udp_within(server, request, wait)
        .await
        .unwrap_or_else(|| panic!("no reply from {server} within {wait:?}"))
}

/// The reply to `request`, or `None` if none arrived within `wait`, for the
/// cases where being sent nothing is the behaviour under test.
pub(crate) async fn ask_udp_within(
    server: SocketAddr,
    request: &Message,
    wait: Duration,
) -> Option<Message> {
    let reply = ask_udp_bytes(server, request, wait).await?;
    Some(Message::from_vec(&reply).unwrap())
}

/// The reply to `request` as it arrived, for the cases where its length on
/// the wire is what matters.
pub(crate) async fn ask_udp_bytes(
    server: SocketAddr,
    request: &Message,
    wait: Duration,
) -> Option<Vec<u8>> {
    // The client socket has to be of the same family as the server address.
    let client_addr = if server.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let client_socket = UdpSocket::bind(client_addr).await.unwrap();
    client_socket
        .send_to(&request.to_vec().unwrap(), server)
        .await
        .unwrap();

    let mut reply = vec![0_u8; 4096];
    let len = timeout(wait, client_socket.recv(&mut reply))
        .await
        .ok()?
        .unwrap();
    reply.truncate(len);
    Some(reply)
}

/// The head and body of a plain HTTP/1.1 GET.
pub(crate) async fn http_get(addr: SocketAddr, path: &str) -> (String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();

    let mut raw_response = String::new();
    stream.read_to_string(&mut raw_response).await.unwrap();
    let (head, body) = raw_response.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

pub(crate) async fn scrape(forwarder: &RunningForwarder) -> String {
    http_get(forwarder.metrics_addr, "/metrics").await.1
}

/// Replies are recorded just after they're sent, so a scrape can race them.
/// The wait is generous because it costs nothing once the series appears.
pub(crate) async fn scrape_until(
    forwarder: &RunningForwarder,
    is_ready: impl Fn(&str) -> bool,
) -> String {
    scrape_within(forwarder, Duration::from_secs(3), is_ready).await
}

pub(crate) async fn scrape_within(
    forwarder: &RunningForwarder,
    wait: Duration,
    is_ready: impl Fn(&str) -> bool,
) -> String {
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        let scraped = scrape(forwarder).await;
        if is_ready(&scraped) {
            return scraped;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("the expected metrics never appeared");
}

/// `from` must occur exactly once, so an edit that stops matching fails here
/// rather than silently leaving the config as it was.
pub(crate) fn edited(toml_text: &str, from: &str, to: &str) -> String {
    assert_eq!(
        toml_text.matches(from).count(),
        1,
        "`{from}` must occur once"
    );
    toml_text.replace(from, to)
}

/// A forwarder whose Cloudflare ranges come from `ranges`, a TOML array.
pub(crate) async fn start_with_ranges(ranges: &str) -> RunningForwarder {
    start_edited(&format!(r#"["{OFFLINE_RANGES}"]"#), ranges).await
}

/// A forwarder whose blocklist comes from `feeds`, a TOML array.
pub(crate) async fn start_with_feeds(feeds: &str) -> RunningForwarder {
    start_edited(&format!(r#"["{OFFLINE_FEEDS}"]"#), feeds).await
}

/// A forwarder whose default config has `from` replaced with `to`.
async fn start_edited(from: &str, to: &str) -> RunningForwarder {
    let dns_addr = local(free_port());
    let metrics_addr = local(free_port());
    let config_text = edited(
        &config_toml(
            &format!(r#"["{dns_addr}"]"#),
            &servers(&[free_port()]),
            "2s",
            metrics_addr,
        ),
        from,
        to,
    );
    start_with(&config_text, dns_addr, metrics_addr).await
}

/// The value of the `name` series carrying all of `labels`, if scraped; a
/// series without labels matches only an empty `labels`.
pub(crate) fn sample(scraped: &str, name: &str, labels: &[(&str, &str)]) -> Option<f64> {
    scraped.lines().find_map(|line| {
        let (series, value) = line.rsplit_once(' ')?;
        let series_labels = match series.strip_prefix(name)? {
            "" => "",
            labelled => labelled.strip_prefix('{')?.strip_suffix('}')?,
        };
        let has_all = labels.iter().all(|(key, expected)| {
            series_labels
                .split(',')
                .any(|pair| pair == format!(r#"{key}="{expected}""#))
        });
        if has_all { value.parse().ok() } else { None }
    })
}

pub(crate) async fn ask_tcp(server: SocketAddr, request: &Message) -> Message {
    let mut stream = TcpStream::connect(server).await.unwrap();
    write_tcp_message(&mut stream, request).await;
    read_tcp_message(&mut stream).await.unwrap()
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures")).join(name)
}

/// A client that trusts the certificate the encrypted listeners present.
fn trusting_localhost_a() -> Arc<ClientConfig> {
    let mut root_store = RootCertStore::empty();
    root_store
        .add(CertificateDer::from_pem_file(fixture("localhost-a.crt")).unwrap())
        .unwrap();
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    )
}

pub(crate) async fn ask_dot(server: SocketAddr, request: &Message) -> Message {
    let tcp_stream = TcpStream::connect(server).await.unwrap();
    let mut tls_stream = TlsConnector::from(trusting_localhost_a())
        .connect(ServerName::try_from("localhost").unwrap(), tcp_stream)
        .await
        .unwrap();
    write_tcp_message(&mut tls_stream, request).await;
    read_tcp_message(&mut tls_stream).await.unwrap()
}

pub(crate) async fn ask_doh(server: SocketAddr, request: &Message) -> Message {
    let https_stream =
        HttpsClientStream::builder(trusting_localhost_a(), TokioRuntimeProvider::new())
            .build(server, Arc::from("localhost"), Arc::from(DOH_PATH))
            .await
            .unwrap();
    let dns_request = DnsRequest::new(request.clone(), DnsRequestOptions::default());
    https_stream
        .send(dns_request)
        .next()
        .await
        .unwrap()
        .unwrap()
        .into_message()
}

const DOH_PATH: &str = "/dns-query";

/// A forwarder serving plain DNS, `DoT` and `DoH`, each on a free port, with
/// `localhost-a` as its certificate.
pub(crate) struct EncryptedForwarder {
    pub(crate) forwarder: RunningForwarder,
    pub(crate) tls_addr: SocketAddr,
    pub(crate) https_addr: SocketAddr,
}

pub(crate) fn encrypted_config_toml(
    dns_addr: SocketAddr,
    tls_addr: SocketAddr,
    https_addr: SocketAddr,
    private_key: &str,
    servers: &str,
    metrics_addr: SocketAddr,
) -> String {
    let certificate = fixture("localhost-a.crt");
    let private_key = fixture(private_key);
    edited(
        &config_toml(&format!(r#"["{dns_addr}"]"#), servers, "2s", metrics_addr),
        "tcp_idle_timeout = \"5s\"\n",
        &format!(
            r#"tcp_idle_timeout = "5s"

        [server.tls]
        certificate = "{}"
        private_key = "{}"

        [server.dot]
        listen = ["{tls_addr}"]

        [server.doh]
        listen = ["{https_addr}"]
        path = "{DOH_PATH}"
"#,
            certificate.display(),
            private_key.display(),
        ),
    )
}

pub(crate) async fn start_encrypted(servers: &str) -> EncryptedForwarder {
    let dns_addr = local(free_port());
    let tls_addr = local(free_port());
    let https_addr = local(free_port());
    let metrics_addr = local(free_port());
    let config_text = encrypted_config_toml(
        dns_addr,
        tls_addr,
        https_addr,
        "localhost-a.key",
        servers,
        metrics_addr,
    );
    EncryptedForwarder {
        // DoH is bound last.
        forwarder: start_with(&config_text, https_addr, metrics_addr).await,
        tls_addr,
        https_addr,
    }
}
