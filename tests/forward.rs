//! End-to-end tests through the public API only: a `Config` from TOML, and
//! `run` with a shutdown future the test controls.

// `clippy.toml`'s test allowances don't reach integration tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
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

/// Racy in principle, but the alternative is test-only API on `run`.
fn free_port() -> u16 {
    let socket = StdUdpSocket::bind(("127.0.0.1", 0)).unwrap();
    socket.local_addr().unwrap().port()
}

fn local(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// `listen` and `servers` are TOML arrays.
fn config_toml(listen: &str, servers: &str, upstream_timeout: &str) -> String {
    format!(
        r#"
        [server]
        listen = {listen}
        tcp_idle_timeout = "5s"

        [upstream]
        servers = {servers}
        timeout = "{upstream_timeout}"

        [cloudflare]
        ranges = ["https://www.cloudflare.com/ips-v4"]
        refresh = "24h"

        [blocklist]
        feeds = ["https://hayahora.futbol/estado/blocked-any.txt"]
        refresh = "3m"

        [pool]
        size = 8
        refresh = "5m"
        probe_host = "cloudflare.com"
        probe_timeout = "3s"

        [resolver]
        rewritten_ttl = "60s"
        warm_set_size = 512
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

struct Running {
    addr: SocketAddr,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Running {
    async fn stop(self) {
        self.shutdown.send(()).unwrap();
        timeout(Duration::from_secs(5), self.task)
            .await
            .expect("run did not return after shutdown")
            .unwrap();
    }
}

/// A forwarder listening on a free local port.
async fn start(servers: &str, upstream_timeout: &str) -> Running {
    let addr = local(free_port());
    let config = config_toml(&format!(r#"["{addr}"]"#), servers, upstream_timeout);
    start_with(&config, addr).await
}

/// Returns once `ready` accepts TCP connections. Addresses are bound in the
/// order listed, UDP before TCP, so `ready` must be the last one listed.
async fn start_with(config: &str, ready: SocketAddr) -> Running {
    let config: Config = config.parse().unwrap();
    let (shutdown, rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        regate53::run(config, async {
            rx.await.ok();
        })
        .await
        .unwrap();
    });

    for _ in 0..50 {
        if TcpStream::connect(ready).await.is_ok() {
            return Running {
                addr: ready,
                shutdown,
                task,
            };
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("server did not start listening on {ready}");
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

/// One A record, or many for [`LARGE`].
fn stub_answer(request: &Message) -> Message {
    let mut response = request.clone();
    response.metadata.message_type = MessageType::Response;
    response.metadata.recursion_available = true;

    let name = response.queries[0].name.clone();
    let records = if name == Name::from_ascii(LARGE).unwrap() {
        40
    } else {
        1
    };
    for index in 0..records {
        let addr = Ipv4Addr::new(192, 0, 2, u8::try_from(index).unwrap() + 1);
        response
            .answers
            .push(Record::from_rdata(name.clone(), 60, RData::A(A(addr))));
    }
    response
}

fn spawn_stub_upstream(port: u16) -> JoinHandle<()> {
    spawn_upstream(port, stub_answer)
}

/// Answers SERVFAIL to everything.
fn spawn_failing_upstream(port: u16) -> JoinHandle<()> {
    spawn_upstream(port, |request| {
        let mut response = request.clone();
        response.metadata.message_type = MessageType::Response;
        response.metadata.response_code = ResponseCode::ServFail;
        response
    })
}

/// Serves `answer` over both UDP and TCP on `port`.
fn spawn_upstream(port: u16, answer: fn(&Message) -> Message) -> JoinHandle<()> {
    tokio::spawn(async move {
        let socket = UdpSocket::bind(local(port)).await.unwrap();
        let listener = TcpListener::bind(local(port)).await.unwrap();
        let mut buf = vec![0_u8; 4096];

        loop {
            tokio::select! {
                received = socket.recv_from(&mut buf) => {
                    let (len, from) = received.unwrap();
                    let response = answer(&Message::from_vec(&buf[..len]).unwrap());
                    socket.send_to(&response.to_vec().unwrap(), from).await.unwrap();
                }
                accepted = listener.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    tokio::spawn(async move {
                        while let Some(request) = read_tcp_message(&mut stream).await {
                            let response = answer(&request);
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
    let client = if server.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let socket = UdpSocket::bind(client).await.unwrap();
    socket
        .send_to(&request.to_vec().unwrap(), server)
        .await
        .unwrap();

    let mut buf = vec![0_u8; 4096];
    let len = timeout(wait, socket.recv(&mut buf))
        .await
        .unwrap_or_else(|_| panic!("no reply from {server} within {wait:?}"))
        .unwrap();
    Message::from_vec(&buf[..len]).unwrap()
}

async fn ask_tcp(server: SocketAddr, request: &Message) -> Message {
    let mut stream = TcpStream::connect(server).await.unwrap();
    write_tcp_message(&mut stream, request).await;
    read_tcp_message(&mut stream).await.unwrap()
}

#[tokio::test]
async fn forwards_queries_and_shuts_down_cleanly() {
    let upstream = free_port();
    let stub = spawn_stub_upstream(upstream);
    let running = start(&servers(&[upstream]), "2s").await;

    let request = query(0x4242, SMALL);
    let reply = ask_udp(running.addr, &request, Duration::from_secs(1)).await;

    assert_eq!(reply.metadata.id, 0x4242);
    assert_eq!(reply.queries, request.queries);
    assert_eq!(reply.metadata.message_type, MessageType::Response);
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert!(reply.metadata.recursion_available);
    assert_eq!(reply.answers.len(), 1);

    // All 40 records arriving proves TCP was used end to end.
    let request = query(0x4243, LARGE);
    let reply = ask_tcp(running.addr, &request).await;

    assert_eq!(reply.metadata.id, 0x4243);
    assert_eq!(reply.answers.len(), 40);
    assert!(!reply.metadata.truncation);

    running.stop().await;
    stub.abort();
}

#[tokio::test]
async fn answers_servfail_when_no_upstream_responds() {
    // Nothing listens on the upstream port; the short timeout keeps this fast.
    let running = start(&servers(&[free_port()]), "300ms").await;

    let reply = ask_udp(running.addr, &query(1, SMALL), Duration::from_secs(2)).await;

    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    // Even a failed reply reports that this server recurses.
    assert!(reply.metadata.recursion_available);
    assert_eq!(reply.metadata.id, 1);

    running.stop().await;
}

/// On Linux, `[::]` also claims IPv4 unless `IPV6_V6ONLY` is set, which
/// would stop `0.0.0.0` binding alongside it.
#[tokio::test]
async fn listens_on_both_wildcard_addresses() {
    let upstream = free_port();
    let stub = spawn_stub_upstream(upstream);
    let port = free_port();
    let ipv6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let config = config_toml(
        &format!(r#"["0.0.0.0:{port}", "[::]:{port}"]"#),
        &servers(&[upstream]),
        "2s",
    );
    let running = start_with(&config, ipv6).await;

    for server in [local(port), ipv6] {
        let reply = ask_udp(server, &query(0x5151, SMALL), Duration::from_secs(1)).await;
        assert_eq!(reply.answers.len(), 1, "no answer over {server}");
    }

    running.stop().await;
    stub.abort();
}

#[tokio::test]
async fn tries_the_next_server_when_one_reports_servfail() {
    let failing_port = free_port();
    let answering_port = free_port();
    let failing = spawn_failing_upstream(failing_port);
    let answering = spawn_stub_upstream(answering_port);
    let running = start(&servers(&[failing_port, answering_port]), "2s").await;

    let reply = ask_udp(running.addr, &query(0x6161, SMALL), Duration::from_secs(1)).await;

    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(reply.answers.len(), 1);

    running.stop().await;
    failing.abort();
    answering.abort();
}

#[tokio::test]
async fn passes_a_failure_through_when_every_server_reports_one() {
    let first = free_port();
    let second = free_port();
    let failing = spawn_failing_upstream(first);
    let also_failing = spawn_failing_upstream(second);
    let running = start(&servers(&[first, second]), "2s").await;

    let request = query(0x6262, SMALL);
    let reply = ask_udp(running.addr, &request, Duration::from_secs(1)).await;

    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(reply.metadata.id, 0x6262);
    assert_eq!(reply.queries, request.queries);

    running.stop().await;
    failing.abort();
    also_failing.abort();
}

/// The timeout bounds each attempt, so two dead servers cost two timeouts.
/// See "Upstream timeouts and the latency budget" in DESIGN.md.
#[tokio::test]
async fn tries_every_server_within_the_latency_budget() {
    const TIMEOUT: Duration = Duration::from_millis(200);

    // Nothing is listening on either upstream port.
    let running = start(&servers(&[free_port(), free_port()]), "200ms").await;

    let started = Instant::now();
    let reply = ask_udp(running.addr, &query(2, SMALL), Duration::from_secs(3)).await;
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

    running.stop().await;
}

/// hickory aborts in-flight queries instead of draining them, so shutdown
/// is prompt. See "Task lifecycle and shutdown" in DESIGN.md.
#[tokio::test]
async fn shutdown_does_not_wait_for_in_flight_queries() {
    // Nothing answers upstream, so the query stays in flight for the full 5s.
    let running = start(&servers(&[free_port()]), "5s").await;

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(&query(1, SMALL).to_vec().unwrap(), running.addr)
        .await
        .unwrap();
    sleep(Duration::from_millis(100)).await;

    let started = Instant::now();
    running.stop().await;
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

    let addr = local(free_port());
    let config = config_toml(&format!(r#"["{addr}"]"#), &servers(&[free_port()]), "2s").replace(
        r#"tcp_idle_timeout = "5s""#,
        r#"tcp_idle_timeout = "200ms""#,
    );
    let running = start_with(&config, addr).await;

    let mut idle = TcpStream::connect(addr).await.unwrap();
    let started = Instant::now();
    let mut buf = [0_u8; 1];
    let read = timeout(Duration::from_secs(2), idle.read(&mut buf))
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

    running.stop().await;
}
