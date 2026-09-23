//! End-to-end tests through the public API only: a `Config` from TOML, and
//! `run` with a shutdown future the test controls.

// `clippy.toml`'s test allowances don't reach integration tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{
    Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket,
};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use regate53::Config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

/// Answered with more records than fit in a 512-byte UDP message.
const LARGE: &str = "large.example.";
const SMALL: &str = "example.com.";

/// Refused at once, so that no test reaches the network unless it replaces
/// this.
const OFFLINE_RANGES: &str = "https://127.0.0.1:1/ips-v4";
const OFFLINE_FEEDS: &str = "https://127.0.0.1:1/blocked-any.txt";

/// Free on both UDP and TCP, since a port is used for a DNS socket pair or a
/// metrics listener. Racy in principle, but the alternative is test-only API
/// on `run`.
fn free_port() -> u16 {
    let udp_socket = StdUdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let port = udp_socket.local_addr().unwrap().port();
    StdTcpListener::bind(("127.0.0.1", port)).expect("the UDP port is taken on TCP");
    port
}

fn local(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// `listen` and `servers` are TOML arrays.
fn config_toml(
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
fn servers(ports: &[u16]) -> String {
    let addrs: Vec<String> = ports
        .iter()
        .map(|port| format!(r#""{}""#, local(*port)))
        .collect();
    format!("[{}]", addrs.join(", "))
}

struct RunningForwarder {
    dns_addr: SocketAddr,
    metrics_addr: SocketAddr,
    shutdown_tx: oneshot::Sender<()>,
    run_task: JoinHandle<()>,
}

impl RunningForwarder {
    async fn stop(self) {
        self.shutdown_tx.send(()).unwrap();
        timeout(Duration::from_secs(5), self.run_task)
            .await
            .expect("run did not return after shutdown")
            .unwrap();
    }
}

/// A forwarder listening on a free local port.
async fn start(servers: &str, upstream_timeout: &str) -> RunningForwarder {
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

/// Returns once `ready_addr` accepts TCP connections. The metrics address is
/// bound first, then the DNS addresses in the order listed, UDP before TCP,
/// so `ready_addr` must be the last DNS address listed.
async fn start_with(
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

fn query(id: u16, name: &str) -> Message {
    let mut message = Message::query();
    message.metadata.id = id;
    message.metadata.recursion_desired = true;
    message
        .queries
        .push(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    message
}

/// An empty answer to `request`, as a recursive resolver replies.
fn answer_to(request: &Message) -> Message {
    let mut response = request.clone();
    response.metadata.message_type = MessageType::Response;
    response.metadata.recursion_available = true;
    response
}

/// One A record, or many for [`LARGE`].
fn stub_answer(request: &Message) -> Message {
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
fn cloudflare_answer(request: &Message) -> Message {
    let mut response = answer_to(request);
    response.answers.push(Record::from_rdata(
        response.queries[0].name.clone(),
        60,
        RData::A(A(Ipv4Addr::new(104, 16, 0, 1))),
    ));
    response
}

fn spawn_stub_upstream(port: u16) -> JoinHandle<()> {
    spawn_upstream(port, stub_answer)
}

/// Answers SERVFAIL to everything.
fn spawn_failing_upstream(port: u16) -> JoinHandle<()> {
    spawn_upstream(port, |request| {
        let mut response = answer_to(request);
        response.metadata.response_code = ResponseCode::ServFail;
        response
    })
}

fn spawn_upstream(port: u16, build_response: fn(&Message) -> Message) -> JoinHandle<()> {
    spawn_upstream_after(port, Duration::ZERO, build_response)
}

/// Serves `build_response` over both UDP and TCP on `port`, waiting `delay`
/// before each answer.
fn spawn_upstream_after(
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

/// `None` once the peer is done.
async fn read_tcp_message(stream: &mut TcpStream) -> Option<Message> {
    let mut len = [0_u8; 2];
    stream.read_exact(&mut len).await.ok()?;
    let mut buf = vec![0_u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut buf).await.ok()?;
    Some(Message::from_vec(&buf).unwrap())
}

async fn write_tcp_message(stream: &mut TcpStream, message: &Message) {
    let bytes = message.to_vec().unwrap();
    let len = u16::try_from(bytes.len()).unwrap();
    stream.write_all(&len.to_be_bytes()).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
}

/// Panics if no reply comes within `wait`.
async fn ask_udp(server: SocketAddr, request: &Message, wait: Duration) -> Message {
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

    let mut buf = vec![0_u8; 4096];
    let len = timeout(wait, client_socket.recv(&mut buf))
        .await
        .unwrap_or_else(|_| panic!("no reply from {server} within {wait:?}"))
        .unwrap();
    Message::from_vec(&buf[..len]).unwrap()
}

/// The head and body of a plain HTTP/1.1 GET.
async fn http_get(addr: SocketAddr, path: &str) -> (String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();

    let mut raw_response = String::new();
    stream.read_to_string(&mut raw_response).await.unwrap();
    let (head, body) = raw_response.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

async fn scrape(forwarder: &RunningForwarder) -> String {
    http_get(forwarder.metrics_addr, "/metrics").await.1
}

/// Replies are recorded just after they're sent, so a scrape can race them.
/// The wait is generous because it costs nothing once the series appears.
async fn scrape_until(forwarder: &RunningForwarder, is_ready: impl Fn(&str) -> bool) -> String {
    scrape_within(forwarder, Duration::from_secs(3), is_ready).await
}

async fn scrape_within(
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
fn edited(toml_text: &str, from: &str, to: &str) -> String {
    assert_eq!(
        toml_text.matches(from).count(),
        1,
        "`{from}` must occur once"
    );
    toml_text.replace(from, to)
}

/// A forwarder whose Cloudflare ranges come from `ranges`, a TOML array.
async fn start_with_ranges(ranges: &str) -> RunningForwarder {
    start_edited(&format!(r#"["{OFFLINE_RANGES}"]"#), ranges).await
}

/// A forwarder whose blocklist comes from `feeds`, a TOML array.
async fn start_with_feeds(feeds: &str) -> RunningForwarder {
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

/// The value of the `name` series carrying all of `labels`, if scraped.
fn sample(scraped: &str, name: &str, labels: &[(&str, &str)]) -> Option<f64> {
    scraped.lines().find_map(|line| {
        let (series, value) = line.rsplit_once(' ')?;
        let series_labels = series
            .strip_prefix(name)?
            .strip_prefix('{')?
            .strip_suffix('}')?;
        let has_all = labels.iter().all(|(key, expected)| {
            series_labels
                .split(',')
                .any(|pair| pair == format!(r#"{key}="{expected}""#))
        });
        if has_all { value.parse().ok() } else { None }
    })
}

async fn ask_tcp(server: SocketAddr, request: &Message) -> Message {
    let mut stream = TcpStream::connect(server).await.unwrap();
    write_tcp_message(&mut stream, request).await;
    read_tcp_message(&mut stream).await.unwrap()
}

#[tokio::test]
async fn forwards_queries_and_shuts_down_cleanly() {
    let upstream_port = free_port();
    let stub_upstream = spawn_stub_upstream(upstream_port);
    let forwarder = start(&servers(&[upstream_port]), "2s").await;

    let request = query(0x4242, SMALL);
    let reply = ask_udp(forwarder.dns_addr, &request, Duration::from_secs(1)).await;

    assert_eq!(reply.metadata.id, 0x4242);
    assert_eq!(reply.queries, request.queries);
    assert_eq!(reply.metadata.message_type, MessageType::Response);
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert!(reply.metadata.recursion_available);
    assert_eq!(reply.answers.len(), 1);

    // All 40 records arriving proves TCP was used end to end.
    let request = query(0x4243, LARGE);
    let reply = ask_tcp(forwarder.dns_addr, &request).await;

    assert_eq!(reply.metadata.id, 0x4243);
    assert_eq!(reply.answers.len(), 40);
    assert!(!reply.metadata.truncation);

    forwarder.stop().await;
    stub_upstream.abort();
}

#[tokio::test]
async fn answers_servfail_when_no_upstream_responds() {
    // Nothing listens on the upstream port; the short timeout keeps this fast.
    let forwarder = start(&servers(&[free_port()]), "300ms").await;

    let reply = ask_udp(forwarder.dns_addr, &query(1, SMALL), Duration::from_secs(2)).await;

    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    // Even a failed reply reports that this server recurses.
    assert!(reply.metadata.recursion_available);
    assert_eq!(reply.metadata.id, 1);

    forwarder.stop().await;
}

/// On Linux, `[::]` also claims IPv4 unless `IPV6_V6ONLY` is set, which
/// would stop `0.0.0.0` binding alongside it.
#[tokio::test]
async fn listens_on_both_wildcard_addresses() {
    let upstream_port = free_port();
    let stub_upstream = spawn_stub_upstream(upstream_port);
    let port = free_port();
    let ipv6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let metrics_addr = local(free_port());
    let config_text = config_toml(
        &format!(r#"["0.0.0.0:{port}", "[::]:{port}"]"#),
        &servers(&[upstream_port]),
        "2s",
        metrics_addr,
    );
    let forwarder = start_with(&config_text, ipv6, metrics_addr).await;

    for server in [local(port), ipv6] {
        let reply = ask_udp(server, &query(0x5151, SMALL), Duration::from_secs(1)).await;
        assert_eq!(reply.answers.len(), 1, "no answer over {server}");
    }

    forwarder.stop().await;
    stub_upstream.abort();
}

#[tokio::test]
async fn tries_the_next_server_when_one_reports_servfail() {
    let failing_port = free_port();
    let answering_port = free_port();
    let failing_upstream = spawn_failing_upstream(failing_port);
    let answering_upstream = spawn_stub_upstream(answering_port);
    let forwarder = start(&servers(&[failing_port, answering_port]), "2s").await;

    let reply = ask_udp(
        forwarder.dns_addr,
        &query(0x6161, SMALL),
        Duration::from_secs(1),
    )
    .await;

    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(reply.answers.len(), 1);

    forwarder.stop().await;
    failing_upstream.abort();
    answering_upstream.abort();
}

#[tokio::test]
async fn passes_a_failure_through_when_every_server_reports_one() {
    let first_port = free_port();
    let second_port = free_port();
    let failing_upstream = spawn_failing_upstream(first_port);
    let second_failing_upstream = spawn_failing_upstream(second_port);
    let forwarder = start(&servers(&[first_port, second_port]), "2s").await;

    let request = query(0x6262, SMALL);
    let reply = ask_udp(forwarder.dns_addr, &request, Duration::from_secs(1)).await;

    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(reply.metadata.id, 0x6262);
    assert_eq!(reply.queries, request.queries);

    forwarder.stop().await;
    failing_upstream.abort();
    second_failing_upstream.abort();
}

/// The timeout bounds each attempt, so two dead servers cost two timeouts.
#[tokio::test]
async fn tries_every_server_within_the_latency_budget() {
    const TIMEOUT: Duration = Duration::from_millis(200);

    // Nothing is listening on either upstream port.
    let forwarder = start(&servers(&[free_port(), free_port()]), "200ms").await;

    let started = Instant::now();
    let reply = ask_udp(forwarder.dns_addr, &query(2, SMALL), Duration::from_secs(3)).await;
    let elapsed = started.elapsed();

    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert!(
        elapsed >= 2 * TIMEOUT,
        "both servers should have been tried, each costing its own timeout, took {elapsed:?}"
    );
    // Generous, but it fails if the timeouts ever stop bounding the attempts.
    assert!(
        elapsed < 10 * TIMEOUT,
        "two attempts should not take {elapsed:?}"
    );

    forwarder.stop().await;
}

/// hickory aborts in-flight queries instead of draining them, so shutdown
/// is prompt.
#[tokio::test]
async fn shutdown_does_not_wait_for_in_flight_queries() {
    // Nothing answers upstream, so the query stays in flight for the full 5s.
    let forwarder = start(&servers(&[free_port()]), "5s").await;

    let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client_socket
        .send_to(&query(1, SMALL).to_vec().unwrap(), forwarder.dns_addr)
        .await
        .unwrap();
    sleep(Duration::from_millis(100)).await;

    let started = Instant::now();
    forwarder.stop().await;
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(1),
        "shutdown waited {elapsed:?} for an in-flight query"
    );
}

/// Proves `server.tcp_idle_timeout` reaches hickory: the 5s used elsewhere
/// would outlast this test's 2s wait.
#[tokio::test]
async fn closes_idle_tcp_connections() {
    const IDLE_TIMEOUT: Duration = Duration::from_millis(200);

    let dns_addr = local(free_port());
    let metrics_addr = local(free_port());
    let config_text = edited(
        &config_toml(
            &format!(r#"["{dns_addr}"]"#),
            &servers(&[free_port()]),
            "2s",
            metrics_addr,
        ),
        r#"tcp_idle_timeout = "5s""#,
        r#"tcp_idle_timeout = "200ms""#,
    );
    let forwarder = start_with(&config_text, dns_addr, metrics_addr).await;

    let mut idle_connection = TcpStream::connect(dns_addr).await.unwrap();
    let started = Instant::now();
    let mut buf = [0_u8; 1];
    let read = timeout(Duration::from_secs(2), idle_connection.read(&mut buf))
        .await
        .expect("the idle connection was not closed");

    assert_eq!(
        read.unwrap(),
        0,
        "expected the server to close the connection"
    );
    assert!(
        started.elapsed() >= IDLE_TIMEOUT * 3 / 4,
        "closed after {:?}, before the idle timeout",
        started.elapsed()
    );

    forwarder.stop().await;
}

/// hickory's series showing up proves both record into the one recorder,
/// which needs matching `metrics` major versions.
#[tokio::test]
async fn serves_metrics_and_health_checks() {
    let upstream_port = free_port();
    let stub_upstream = spawn_stub_upstream(upstream_port);
    let forwarder = start(&servers(&[upstream_port]), "2s").await;
    ask_udp(forwarder.dns_addr, &query(1, SMALL), Duration::from_secs(1)).await;

    let (head, body) = http_get(forwarder.metrics_addr, "/metrics").await;

    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        head.to_lowercase()
            .contains("content-type: text/plain; version=0.0.4"),
        "{head}"
    );
    assert!(body.contains("regate53_build_info{version="), "{body}");
    assert!(body.contains("hickory_response_codes_total"), "{body}");

    let (head, body) = http_get(forwarder.metrics_addr, "/healthz").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, "ok\n");

    let (head, _) = http_get(forwarder.metrics_addr, "/").await;
    assert!(head.starts_with("HTTP/1.1 404"), "{head}");

    forwarder.stop().await;
    stub_upstream.abort();
}

/// One query walks every outcome: a dead resolver, one answering SERVFAIL,
/// then one that answers.
#[tokio::test]
async fn records_every_upstream_attempt_by_outcome() {
    let dead = free_port();
    let failing_port = free_port();
    let answering_port = free_port();
    let failing_upstream = spawn_failing_upstream(failing_port);
    let answering_upstream = spawn_stub_upstream(answering_port);
    let forwarder = start(&servers(&[dead, failing_port, answering_port]), "300ms").await;

    ask_udp(forwarder.dns_addr, &query(1, SMALL), Duration::from_secs(2)).await;
    let scraped = scrape(&forwarder).await;

    for (port, outcome) in [
        (dead, "timeout"),
        (failing_port, "failure_code"),
        (answering_port, "answered"),
    ] {
        let server = local(port).to_string();
        let labels = [
            ("server", server.as_str()),
            ("transport", "udp"),
            ("outcome", outcome),
        ];
        assert_eq!(
            sample(&scraped, "regate53_upstream_requests_total", &labels),
            Some(1.0),
            "{outcome}"
        );
        assert_eq!(
            sample(
                &scraped,
                "regate53_upstream_duration_seconds_count",
                &labels[..2]
            ),
            Some(1.0),
            "{outcome}"
        );
    }

    forwarder.stop().await;
    failing_upstream.abort();
    answering_upstream.abort();
}

/// These series carry no per-test label and every test adds to them, so
/// only their presence is checked.
#[tokio::test]
async fn records_replies_and_exhausted_upstreams() {
    let expected: [(&str, &[(&str, &str)]); 3] = [
        (
            "regate53_responses_total",
            &[
                ("transport", "udp"),
                ("rcode", "servfail"),
                ("outcome", "sent"),
            ],
        ),
        (
            "regate53_query_duration_seconds_count",
            &[("transport", "udp")],
        ),
        ("regate53_upstream_exhausted_total", &[("transport", "udp")]),
    ];
    // Nothing listens upstream, so the reply is SERVFAIL.
    let forwarder = start(&servers(&[free_port()]), "300ms").await;

    ask_udp(forwarder.dns_addr, &query(1, SMALL), Duration::from_secs(2)).await;
    let scraped = scrape_until(&forwarder, |scraped| {
        expected
            .iter()
            .all(|(name, labels)| sample(scraped, name, labels).is_some())
    })
    .await;

    for (name, labels) in expected {
        assert!(sample(&scraped, name, labels).is_some(), "{name}");
    }

    forwarder.stop().await;
}

/// The refresh runs from startup. The fetch is refused, so it proves the
/// wiring without reaching the network.
#[tokio::test]
async fn fetches_cloudflare_ranges_on_startup() {
    let ranges_url = format!("https://{}/ips-v4", local(free_port()));
    let forwarder = start_with_ranges(&format!(r#"["{ranges_url}"]"#)).await;

    let scraped = scrape_until(&forwarder, |scraped| {
        let labels = [("url", ranges_url.as_str()), ("outcome", "error")];
        sample(scraped, "regate53_http_fetches_total", &labels).is_some()
    })
    .await;

    // Every forwarder in this process records it, so only presence counts.
    let feed = [("feed", "cloudflare")];
    assert!(sample(&scraped, "regate53_feed_entries", &feed).is_some());

    forwarder.stop().await;
}

/// The refresh runs from startup. The fetch is refused, so it proves the
/// wiring without reaching the network.
#[tokio::test]
async fn fetches_the_blocklist_on_startup() {
    let feed_url = format!("https://{}/blocked-any.txt", local(free_port()));
    let forwarder = start_with_feeds(&format!(r#"["{feed_url}"]"#)).await;

    let scraped = scrape_until(&forwarder, |scraped| {
        let labels = [("url", feed_url.as_str()), ("outcome", "error")];
        sample(scraped, "regate53_http_fetches_total", &labels).is_some()
    })
    .await;

    // Every forwarder in this process records it, so only presence counts.
    let feed = [("feed", "blocklist")];
    assert!(sample(&scraped, "regate53_feed_entries", &feed).is_some());

    forwarder.stop().await;
}

/// The pool's rounds run from startup: every round records its evictions,
/// zero included. Its ranges never arrive, so it stays empty and probes
/// nothing.
#[tokio::test]
async fn maintains_the_edge_pool_on_startup() {
    let forwarder = start(&servers(&[free_port()]), "2s").await;

    // Every forwarder in this process records these, so only presence counts.
    let scraped = scrape_until(&forwarder, |scraped| {
        ["ipv4", "ipv6"].iter().all(|family| {
            ["blocked", "unreachable", "restricted"]
                .iter()
                .all(|cause| {
                    let labels = [("family", *family), ("cause", *cause)];
                    sample(scraped, "regate53_pool_evictions_total", &labels).is_some()
                })
        })
    })
    .await;

    for family in ["ipv4", "ipv6"] {
        let labels = [("family", family)];
        assert!(
            sample(&scraped, "regate53_pool_addresses", &labels).is_some(),
            "{family}"
        );
    }

    forwarder.stop().await;
}

/// The upstream's port is this test's own label, so its single attempt
/// shows the repeat never left the forwarder.
#[tokio::test]
async fn answers_a_repeated_question_from_the_cache() {
    let upstream_port = free_port();
    let stub_upstream = spawn_stub_upstream(upstream_port);
    let forwarder = start(&servers(&[upstream_port]), "2s").await;

    let first = ask_udp(forwarder.dns_addr, &query(1, SMALL), Duration::from_secs(1)).await;
    let repeat = ask_udp(forwarder.dns_addr, &query(2, SMALL), Duration::from_secs(1)).await;

    assert_eq!(repeat.metadata.id, 2);
    assert_eq!(repeat.answers, first.answers);
    let scraped = scrape(&forwarder).await;
    let server = local(upstream_port).to_string();
    let labels = [
        ("server", server.as_str()),
        ("transport", "udp"),
        ("outcome", "answered"),
    ];
    assert_eq!(
        sample(&scraped, "regate53_upstream_requests_total", &labels),
        Some(1.0)
    );
    // Every forwarder in this process records it, so only presence counts.
    let hit = [("result", "hit")];
    assert!(sample(&scraped, "regate53_cache_requests_total", &hit).is_some());

    forwarder.stop().await;
    stub_upstream.abort();
}

/// The upstream holds its answer long enough for the second query to arrive
/// while the first is still in flight, so it waits for that answer rather
/// than asking again. A cache hit would leave the same one attempt, so the
/// waiting query's own count is what tells them apart.
#[tokio::test]
async fn queries_asking_at_once_share_one_upstream_exchange() {
    let upstream_port = free_port();
    let slow_upstream =
        spawn_upstream_after(upstream_port, Duration::from_millis(500), stub_answer);
    let forwarder = start(&servers(&[upstream_port]), "2s").await;

    let (asked_first, asked_second) = (query(1, SMALL), query(2, SMALL));
    let (first, second) = tokio::join!(
        ask_udp(forwarder.dns_addr, &asked_first, Duration::from_secs(3)),
        ask_udp(forwarder.dns_addr, &asked_second, Duration::from_secs(3)),
    );

    assert_eq!(second.answers, first.answers);
    assert_eq!(second.metadata.id, 2);
    let scraped = scrape(&forwarder).await;
    let server = local(upstream_port).to_string();
    let labels = [
        ("server", server.as_str()),
        ("transport", "udp"),
        ("outcome", "answered"),
    ];
    assert_eq!(
        sample(&scraped, "regate53_upstream_requests_total", &labels),
        Some(1.0)
    );
    // No other test coalesces, so this is the only forwarder recording it.
    let shared = [("outcome", "shared")];
    assert_eq!(
        sample(&scraped, "regate53_coalesced_queries_total", &shared),
        Some(1.0)
    );

    forwarder.stop().await;
    slow_upstream.abort();
}

/// Cloudflare's ranges never arrive offline, so the answer is no one's and
/// passes through.
#[tokio::test]
async fn decides_on_answers_holding_addresses() {
    let upstream_port = free_port();
    let stub_upstream = spawn_stub_upstream(upstream_port);
    let forwarder = start(&servers(&[upstream_port]), "2s").await;

    let request = query(1, SMALL);
    let reply = ask_udp(forwarder.dns_addr, &request, Duration::from_secs(1)).await;
    assert_eq!(reply.answers, stub_answer(&request).answers);

    // Every forwarder in this process records it, so only presence counts.
    let labels = [("verdict", "non_cloudflare")];
    scrape_until(&forwarder, |scraped| {
        sample(scraped, "regate53_verdicts_total", &labels).is_some()
    })
    .await;

    forwarder.stop().await;
    stub_upstream.abort();
}

/// The feed lists nothing while no block is active, so only its last
/// success is checked, not its entries.
#[tokio::test]
#[ignore = "needs network"]
async fn fetches_the_published_blocklist() {
    let feed_url = "https://hayahora.futbol/estado/blocked-any.txt";
    let forwarder = start_with_feeds(&format!(r#"["{feed_url}"]"#)).await;

    let labels = [("feed", "blocklist"), ("url", feed_url)];
    let last_success = |scraped: &str| {
        sample(
            scraped,
            "regate53_feed_last_success_timestamp_seconds",
            &labels,
        )
    };
    let scraped = scrape_within(&forwarder, Duration::from_secs(30), |scraped| {
        last_success(scraped).is_some()
    })
    .await;

    assert!(last_success(&scraped).unwrap() > 0.0);

    forwarder.stop().await;
}

#[tokio::test]
#[ignore = "needs network"]
async fn fetches_the_published_cloudflare_ranges() {
    let ranges_urls = [
        "https://www.cloudflare.com/ips-v4",
        "https://www.cloudflare.com/ips-v6",
    ];
    let forwarder =
        start_with_ranges(&format!(r#"["{}", "{}"]"#, ranges_urls[0], ranges_urls[1])).await;

    let last_success = |scraped: &str, url: &str| {
        let labels = [("feed", "cloudflare"), ("url", url)];
        sample(
            scraped,
            "regate53_feed_last_success_timestamp_seconds",
            &labels,
        )
    };
    let scraped = scrape_within(&forwarder, Duration::from_secs(30), |scraped| {
        ranges_urls
            .iter()
            .all(|url| last_success(scraped, url).is_some())
    })
    .await;

    for url in ranges_urls {
        assert!(last_success(&scraped, url).unwrap() > 0.0, "{url}");
    }

    forwarder.stop().await;
}

/// A forwarder with Cloudflare's real IPv4 ranges and an offline blocklist,
/// returning once the ranges have arrived, so an answer inside them is
/// Cloudflare's and unblocked.
async fn start_with_real_ranges(upstream_port: u16) -> RunningForwarder {
    let ranges_url = "https://www.cloudflare.com/ips-v4";
    let dns_addr = local(free_port());
    let metrics_addr = local(free_port());
    let config_text = edited(
        &config_toml(
            &format!(r#"["{dns_addr}"]"#),
            &servers(&[upstream_port]),
            "2s",
            metrics_addr,
        ),
        &format!(r#"["{OFFLINE_RANGES}"]"#),
        &format!(r#"["{ranges_url}"]"#),
    );
    let forwarder = start_with(&config_text, dns_addr, metrics_addr).await;
    let labels = [("feed", "cloudflare"), ("url", ranges_url)];
    scrape_within(&forwarder, Duration::from_secs(30), |scraped| {
        sample(
            scraped,
            "regate53_feed_last_success_timestamp_seconds",
            &labels,
        )
        .is_some()
    })
    .await;
    forwarder
}

/// A Cloudflare answer this short-lived is due at once, so the loop's next
/// tick, within 5s, refreshes it: a second attempt against the test's own
/// upstream, which no client asked for. Its TTL outlasts a tick with room
/// to spare, since the pool's client builds can hold up this test's
/// single-threaded runtime.
#[tokio::test]
#[ignore = "needs network"]
async fn keeps_a_short_lived_cloudflare_answer_warm() {
    let upstream_port = free_port();
    let cloudflare_upstream = spawn_upstream(upstream_port, |request| {
        let mut response = cloudflare_answer(request);
        response.answers[0].ttl = 8;
        response
    });
    let forwarder = start_with_real_ranges(upstream_port).await;

    ask_udp(forwarder.dns_addr, &query(1, SMALL), Duration::from_secs(1)).await;

    let server = local(upstream_port).to_string();
    let labels = [
        ("server", server.as_str()),
        ("transport", "udp"),
        ("outcome", "answered"),
    ];
    let scraped = scrape_within(&forwarder, Duration::from_secs(8), |scraped| {
        sample(scraped, "regate53_upstream_requests_total", &labels) == Some(2.0)
    })
    .await;
    // Every forwarder in this process records it, so only presence counts.
    let ok = [("outcome", "ok")];
    assert!(sample(&scraped, "regate53_warm_refreshes_total", &ok).is_some());

    forwarder.stop().await;
    cloudflare_upstream.abort();
}

/// Real ranges and an offline blocklist, so an answer inside the ranges is
/// Cloudflare's, unblocked, and passes through.
#[tokio::test]
#[ignore = "needs network"]
async fn passes_an_unblocked_cloudflare_answer_through() {
    let upstream_port = free_port();
    let cloudflare_upstream = spawn_upstream(upstream_port, cloudflare_answer);
    let forwarder = start_with_real_ranges(upstream_port).await;

    let request = query(1, SMALL);
    let reply = ask_udp(forwarder.dns_addr, &request, Duration::from_secs(1)).await;
    assert_eq!(reply.answers, cloudflare_answer(&request).answers);

    // Only a forwarder with real ranges records it.
    scrape_until(&forwarder, |scraped| {
        sample(scraped, "regate53_verdicts_total", &[("verdict", "clean")]).is_some()
    })
    .await;

    forwarder.stop().await;
    cloudflare_upstream.abort();
}
