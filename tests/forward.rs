//! End-to-end: the forwarder answers queries over UDP and TCP by passing
//! them to an upstream resolver, and shuts down when asked.
//!
//! Everything here goes through the public API: a `Config` built from TOML
//! and `run` with a shutdown future the test controls.

// `clippy.toml`'s `allow-unwrap-in-tests` and `allow-expect-in-tests` only
// cover `#[cfg(test)]` code, not integration tests, where a failed unwrap is
// just a failed test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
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

/// The name the stub upstream answers with many records, to make an answer
/// too large for a 512-byte UDP message.
const LARGE: &str = "large.example.";
const SMALL: &str = "example.com.";

/// A port nothing is listening on, taken by binding and releasing it.
///
/// Racy in principle, but the window is a few microseconds and the
/// alternative is test-only API on `run`.
fn free_port() -> u16 {
    let socket = StdUdpSocket::bind(("127.0.0.1", 0)).unwrap();
    socket.local_addr().unwrap().port()
}

/// `listen` is the TOML array for `server.listen`, so tests can bind
/// whichever addresses they need.
fn config(listen: &str, servers: &str, upstream_timeout: &str) -> Config {
    format!(
        r#"
        [server]
        listen = {listen}
        shutdown_grace = "2s"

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
        poisoned_ttl = "60s"
        warm_set_size = 512
        "#
    )
    .parse()
    .unwrap()
}

/// The TOML array for `upstream.servers`, from a list of local ports.
fn servers(ports: &[u16]) -> String {
    let addrs: Vec<String> = ports
        .iter()
        .map(|port| format!(r#""127.0.0.1:{port}""#))
        .collect();
    format!("[{}]", addrs.join(", "))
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

/// The answer the stub upstream gives: one A record, or many for [`LARGE`].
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

/// A stub upstream resolver on `port` that answers queries.
fn spawn_stub_upstream(port: u16) -> JoinHandle<()> {
    spawn_upstream(port, stub_answer)
}

/// A stub upstream resolver on `port` that reports SERVFAIL for everything,
/// as a resolver with a broken view of the world does.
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
        let socket = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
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

/// Reads one length-prefixed DNS message, or `None` once the peer is done.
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

/// Sends `request` over UDP and returns the reply, or `None` if none came
/// within `wait`.
async fn ask_udp(server: SocketAddr, request: &Message, wait: Duration) -> Option<Message> {
    // The client socket has to be of the same family as the server address.
    let local = if server.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let socket = UdpSocket::bind(local).await.unwrap();
    socket
        .send_to(&request.to_vec().unwrap(), server)
        .await
        .unwrap();

    let mut buf = vec![0_u8; 4096];
    let len = timeout(wait, socket.recv(&mut buf)).await.ok()?.unwrap();
    Some(Message::from_vec(&buf[..len]).unwrap())
}

/// Sends `request` over UDP until an answer arrives, which covers the
/// server not having finished binding yet.
async fn ask_udp_retrying(server: SocketAddr, request: &Message, wait: Duration) -> Message {
    for _ in 0..20 {
        if let Some(reply) = ask_udp(server, request, wait).await {
            return reply;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("server did not answer on {server}");
}

async fn ask_tcp(server: SocketAddr, request: &Message) -> Message {
    let mut stream = TcpStream::connect(server).await.unwrap();
    write_tcp_message(&mut stream, request).await;
    read_tcp_message(&mut stream).await.unwrap()
}

/// Runs the forwarder, returning a shutdown trigger and its join handle.
fn spawn_server(
    listen: &str,
    servers: &str,
    upstream_timeout: &str,
) -> (oneshot::Sender<()>, JoinHandle<()>) {
    let (tx, rx) = oneshot::channel();
    let config = config(listen, servers, upstream_timeout);
    let server = tokio::spawn(async move {
        regate53::run(config, async {
            rx.await.ok();
        })
        .await
        .unwrap();
    });
    (tx, server)
}

/// Stops the server and waits for `run` to return.
async fn stop(shutdown: oneshot::Sender<()>, server: JoinHandle<()>) {
    shutdown.send(()).unwrap();
    timeout(Duration::from_secs(5), server)
        .await
        .expect("run did not return after shutdown")
        .unwrap();
}

#[tokio::test]
async fn forwards_queries_and_shuts_down_cleanly() {
    let upstream_port = free_port();
    let stub = spawn_stub_upstream(upstream_port);
    let port = free_port();
    let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (shutdown, server) = spawn_server(
        &format!(r#"["127.0.0.1:{port}"]"#),
        &servers(&[upstream_port]),
        "2s",
    );

    let request = query(0x4242, SMALL);
    let reply = ask_udp_retrying(server_addr, &request, Duration::from_millis(500)).await;

    assert_eq!(reply.metadata.id, 0x4242);
    assert_eq!(reply.queries, request.queries);
    assert_eq!(reply.metadata.message_type, MessageType::Response);
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert!(reply.metadata.recursion_available);
    assert_eq!(reply.answers.len(), 1);

    // `LARGE` does not fit in a 512-byte UDP message, so all 40 records
    // arriving proves TCP was used end to end.
    let request = query(0x4243, LARGE);
    let reply = ask_tcp(server_addr, &request).await;

    assert_eq!(reply.metadata.id, 0x4243);
    assert_eq!(reply.answers.len(), 40);
    assert!(!reply.metadata.truncation);

    stop(shutdown, server).await;
    stub.abort();
}

#[tokio::test]
async fn answers_servfail_when_no_upstream_responds() {
    // Nothing is listening on the upstream port. The short upstream timeout
    // keeps the test quick whether the failure is immediate or a timeout.
    let port = free_port();
    let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (shutdown, server) = spawn_server(
        &format!(r#"["127.0.0.1:{port}"]"#),
        &servers(&[free_port()]),
        "300ms",
    );

    let reply = ask_udp_retrying(server_addr, &query(1, SMALL), Duration::from_secs(2)).await;
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    // Even a failed reply reports that this server recurses.
    assert!(reply.metadata.recursion_available);
    assert_eq!(reply.metadata.id, 1);

    stop(shutdown, server).await;
}

/// Both wildcard addresses must bind: on Linux an IPv6 wildcard socket also
/// accepts IPv4 unless `IPV6_V6ONLY` is set, which made the second bind fail
/// with "address already in use".
#[tokio::test]
async fn listens_on_both_wildcard_addresses() {
    let upstream_port = free_port();
    let stub = spawn_stub_upstream(upstream_port);
    let port = free_port();
    let (shutdown, server) = spawn_server(
        &format!(r#"["0.0.0.0:{port}", "[::]:{port}"]"#),
        &servers(&[upstream_port]),
        "2s",
    );

    for host in ["127.0.0.1", "[::1]"] {
        let server_addr: SocketAddr = format!("{host}:{port}").parse().unwrap();
        let request = query(0x5151, SMALL);
        let reply = ask_udp_retrying(server_addr, &request, Duration::from_millis(500)).await;
        assert_eq!(reply.answers.len(), 1, "no answer over {host}");
    }

    stop(shutdown, server).await;
    stub.abort();
}

/// SERVFAIL and REFUSED describe the resolver, not the name, so the next
/// server has to be tried.
#[tokio::test]
async fn tries_the_next_server_when_one_reports_servfail() {
    let failing_port = free_port();
    let answering_port = free_port();
    let failing = spawn_failing_upstream(failing_port);
    let answering = spawn_stub_upstream(answering_port);

    let port = free_port();
    let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (shutdown, server) = spawn_server(
        &format!(r#"["127.0.0.1:{port}"]"#),
        &servers(&[failing_port, answering_port]),
        "2s",
    );

    let reply = ask_udp_retrying(server_addr, &query(0x6161, SMALL), Duration::from_secs(1)).await;

    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(reply.answers.len(), 1);

    stop(shutdown, server).await;
    failing.abort();
    answering.abort();
}

/// With every server reporting a failure, the client gets that answer rather
/// than one invented here.
#[tokio::test]
async fn passes_a_failure_through_when_every_server_reports_one() {
    let first = free_port();
    let second = free_port();
    let failing = spawn_failing_upstream(first);
    let also_failing = spawn_failing_upstream(second);

    let port = free_port();
    let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (shutdown, server) = spawn_server(
        &format!(r#"["127.0.0.1:{port}"]"#),
        &servers(&[first, second]),
        "2s",
    );

    let request = query(0x6262, SMALL);
    let reply = ask_udp_retrying(server_addr, &request, Duration::from_secs(1)).await;

    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(reply.metadata.id, 0x6262);
    assert_eq!(reply.queries, request.queries);

    stop(shutdown, server).await;
    failing.abort();
    also_failing.abort();
}

/// `upstream.timeout` bounds each attempt, and attempts are sequential, so
/// a client waits up to `timeout * servers`. This pins that budget: both
/// servers are dead, so each one costs its full timeout before the next is
/// tried. See "Upstream timeouts and the latency budget" in DESIGN.md.
#[tokio::test]
async fn tries_every_server_within_the_latency_budget() {
    const TIMEOUT: Duration = Duration::from_millis(200);

    // Nothing is listening on either upstream port.
    let port = free_port();
    let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (shutdown, server) = spawn_server(
        &format!(r#"["127.0.0.1:{port}"]"#),
        &servers(&[free_port(), free_port()]),
        "200ms",
    );

    // Warm up, so the measurement below excludes the server's startup.
    let reply = ask_udp_retrying(server_addr, &query(1, SMALL), Duration::from_secs(3)).await;
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);

    let started = Instant::now();
    let reply = ask_udp(server_addr, &query(2, SMALL), Duration::from_secs(3))
        .await
        .expect("no reply within 3s");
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

    stop(shutdown, server).await;
}
