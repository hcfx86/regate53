//! End-to-end tests through the public API only: a `Config` from TOML, and
//! `run` with a shutdown future the test controls. The forwarders, stub
//! upstreams and clients they use are in `common`.

// `clippy.toml`'s test allowances don't reach integration tests. Applies to
// `common` too, which is only ever compiled into a test binary.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::{Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::RecordType;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use regate53::Config;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

use common::*;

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

/// All 40 records arriving over each proves the query was forwarded over TCP,
/// since the stub's UDP answer outgrows a 512-byte message.
#[tokio::test]
async fn answers_over_dot_and_doh() {
    let upstream_port = free_port();
    let stub_upstream = spawn_stub_upstream(upstream_port);
    let encrypted_forwarder = start_encrypted(&servers(&[upstream_port])).await;

    let request = query(0x4244, LARGE);
    // hickory's DoH client sends ID 0, as RFC 8484 §4.1 asks, so HTTP caches match.
    let replies = [
        (
            ask_dot(encrypted_forwarder.tls_addr, &request).await,
            0x4244,
        ),
        (ask_doh(encrypted_forwarder.https_addr, &request).await, 0),
    ];

    for (reply, sent_id) in replies {
        assert_eq!(reply.metadata.id, sent_id);
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(reply.answers.len(), 40);
        assert!(!reply.metadata.truncation);
    }

    encrypted_forwarder.forwarder.stop().await;
    stub_upstream.abort();
}

/// hickory's `DoH` client asks by GET unless the query outgrows the URI length
/// it allows, as the padded one does, and then POSTs it.
#[tokio::test]
async fn answers_doh_by_get_and_post() {
    let upstream_port = free_port();
    let stub_upstream = spawn_stub_upstream(upstream_port);
    let encrypted_forwarder = start_encrypted(&servers(&[upstream_port])).await;

    let by_get = query(1, SMALL);
    let mut by_post = query(2, SMALL);
    let mut padding = Edns::new();
    padding.options_mut().insert(EdnsOption::Unknown(
        u16::from(EdnsCode::Padding),
        vec![0; 3000],
    ));
    by_post.set_edns(padding);

    for request in [by_get, by_post] {
        let reply = ask_doh(encrypted_forwarder.https_addr, &request).await;

        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(reply.answers.len(), 1);
    }

    encrypted_forwarder.forwarder.stop().await;
    stub_upstream.abort();
}

#[tokio::test]
async fn records_replies_over_dot_and_doh() {
    let upstream_port = free_port();
    let stub_upstream = spawn_stub_upstream(upstream_port);
    let encrypted_forwarder = start_encrypted(&servers(&[upstream_port])).await;

    ask_dot(encrypted_forwarder.tls_addr, &query(1, SMALL)).await;
    ask_doh(encrypted_forwarder.https_addr, &query(2, SMALL)).await;
    let expected: [(&str, &[(&str, &str)]); 3] = [
        (
            "regate53_responses_total",
            &[("transport", "tls"), ("outcome", "sent")],
        ),
        (
            "regate53_responses_total",
            &[("transport", "https"), ("outcome", "sent")],
        ),
        ("regate53_tls_certificate_loaded_timestamp_seconds", &[]),
    ];
    let scraped = scrape_until(&encrypted_forwarder.forwarder, |scraped| {
        expected
            .iter()
            .all(|(name, labels)| sample(scraped, name, labels).is_some())
    })
    .await;

    for (name, labels) in expected {
        assert!(
            sample(&scraped, name, labels).is_some(),
            "{name} {labels:?}"
        );
    }

    encrypted_forwarder.forwarder.stop().await;
    stub_upstream.abort();
}

#[tokio::test]
async fn a_key_that_isnt_the_certificates_fails_startup() {
    let config_text = encrypted_config_toml(
        local(free_port()),
        local(free_port()),
        local(free_port()),
        "localhost-b.key",
        &servers(&[free_port()]),
        local(free_port()),
    );
    let config: Config = config_text.parse().unwrap();

    let run_result = timeout(
        Duration::from_secs(5),
        regate53::run(config, std::future::pending()),
    )
    .await
    .expect("run should fail at startup");

    assert!(run_result.is_err());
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

/// A budget of 3 replies, spent on a burst, after which UDP clients are sent
/// nothing while TCP still answers: the transports that proved their address
/// are never limited.
#[tokio::test]
async fn withholds_udp_replies_over_the_rate_limit() {
    let upstream_port = free_port();
    spawn_stub_upstream(upstream_port);
    let forwarder = start_rate_limited(&servers(&[upstream_port]), "2s", "3s", 0).await;

    let mut answered = 0;
    let mut withheld = 0;
    for id in 1..=8 {
        let reply = ask_udp_within(
            forwarder.dns_addr,
            &query(id, SMALL),
            Duration::from_millis(100),
        )
        .await;
        match reply {
            Some(reply) => {
                assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
                answered += 1;
            }
            None => withheld += 1,
        }
    }
    assert!(answered >= 3, "answered {answered} of 8");
    assert!(withheld >= 3, "withheld {withheld} of 8");

    // The same client over TCP, with its UDP budget spent.
    let over_tcp = ask_tcp(forwarder.dns_addr, &query(9, SMALL)).await;
    assert_eq!(over_tcp.metadata.response_code, ResponseCode::NoError);

    // Floors, not totals: the recorder is process-wide and these tests run
    // at once, so another test's drops land in the same series. What this one
    // guarantees is the three it withheld above.
    let scraped = scrape(&forwarder).await;
    let dropped = sample(
        &scraped,
        "regate53_rate_limited_total",
        &[("action", "dropped"), ("budget", "responses")],
    );
    assert!(dropped.is_some_and(|dropped| dropped >= 3.0), "{dropped:?}");
    let as_responses = sample(
        &scraped,
        "regate53_responses_total",
        &[
            ("transport", "udp"),
            ("rcode", "noerror"),
            ("outcome", "dropped"),
        ],
    );
    assert!(
        as_responses.is_some_and(|dropped| dropped >= 3.0),
        "{as_responses:?}"
    );

    forwarder.stop().await;
}

/// A reply this server writes itself reaches a spoofed source like any other,
/// so SERVFAIL is charged too — to the negative budget, since it names
/// nothing.
#[tokio::test]
async fn withholds_error_replies_over_the_rate_limit() {
    // Nothing listening upstream, so every query ends in SERVFAIL.
    let forwarder = start_rate_limited(&servers(&[free_port()]), "50ms", "1s", 0).await;

    let mut codes = Vec::new();
    let mut withheld = 0;
    for id in 1..=5 {
        let reply = ask_udp_within(
            forwarder.dns_addr,
            &query(id, SMALL),
            Duration::from_millis(150),
        )
        .await;
        match reply {
            Some(reply) => codes.push(reply.metadata.response_code),
            None => withheld += 1,
        }
    }
    assert!(
        codes.iter().all(|code| *code == ResponseCode::ServFail),
        "{codes:?}"
    );
    assert!(withheld >= 3, "withheld {withheld} of 5");

    let scraped = scrape(&forwarder).await;
    let dropped = sample(
        &scraped,
        "regate53_rate_limited_total",
        &[("action", "dropped"), ("budget", "negative")],
    );
    assert!(dropped.is_some_and(|dropped| dropped >= 3.0), "{dropped:?}");

    forwarder.stop().await;
}

/// A client that returns the server cookie it was given has proved its
/// address, so its budget never runs out — the point of RFC 7873 here.
#[tokio::test]
async fn a_cookie_from_the_client_lifts_the_rate_limit() {
    let upstream_port = free_port();
    spawn_stub_upstream(upstream_port);
    let forwarder = start_rate_limited(&servers(&[upstream_port]), "2s", "1s", 0).await;
    let wait = Duration::from_millis(200);

    // A client cookie alone earns the server cookie, but no exemption yet.
    let learned = ask_udp(forwarder.dns_addr, &cookie_query(1, &[7; 8]), wait).await;
    let server_cookie = cookie_of(&learned).expect("a cookie client is answered with one");
    assert_eq!(server_cookie.len(), 24);
    assert_eq!(&server_cookie[..8], &[7; 8]);

    // Returning it, the same client stays served past its budget.
    for id in 2..=6 {
        let reply = ask_udp_within(forwarder.dns_addr, &cookie_query(id, &server_cookie), wait)
            .await
            .unwrap_or_else(|| panic!("query {id} should be served on a verified cookie"));

        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(!reply.metadata.truncation);
    }

    // The recorder is process-wide, so only labels this is the sole writer
    // of can be asserted by value; that the five queries above were served
    // at all is what proves the exemption.
    let scraped = scrape(&forwarder).await;
    for (result, count) in [("verified", 5.0), ("client_only", 1.0)] {
        assert_eq!(
            sample(
                &scraped,
                "regate53_client_cookies_total",
                &[("result", result)]
            ),
            Some(count),
            "{result}"
        );
    }

    forwarder.stop().await;
}

/// RFC 7873 §5.2.2: valid COOKIE lengths are 8 and 16 to 40.
#[tokio::test]
async fn a_cookie_of_an_invalid_length_is_a_formerr() {
    let upstream_port = free_port();
    spawn_stub_upstream(upstream_port);
    let forwarder = start(&servers(&[upstream_port]), "2s").await;

    for length in [1_usize, 7, 9, 15, 41] {
        let request = cookie_query(1, &vec![0_u8; length]);

        let reply = ask_udp(forwarder.dns_addr, &request, Duration::from_secs(2)).await;

        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::FormErr,
            "{length} bytes"
        );
    }

    forwarder.stop().await;
}

/// Over the limit with `slip` set, a share of replies goes out empty with TC
/// so a real client behind the same prefix retries over TCP.
#[tokio::test]
async fn truncates_a_share_of_the_replies_it_withholds() {
    let upstream_port = free_port();
    spawn_stub_upstream(upstream_port);
    let forwarder = start_rate_limited(&servers(&[upstream_port]), "2s", "1s", 1).await;

    // A burst of 1, so with `slip = 1` every reply after it is truncated.
    let mut truncated = None;
    for id in 1..=3 {
        let reply = ask_udp_within(
            forwarder.dns_addr,
            &query(id, SMALL),
            Duration::from_millis(100),
        )
        .await;
        if let Some(reply) = reply.filter(|reply| reply.metadata.truncation) {
            truncated = Some(reply);
        }
    }

    let truncated = truncated.expect("a reply over the limit should be truncated");
    assert!(truncated.answers.is_empty());
    assert!(truncated.metadata.recursion_available);

    // The retry it asks for answers in full.
    let over_tcp = ask_tcp(forwarder.dns_addr, &query(9, SMALL)).await;
    assert_eq!(over_tcp.answers.len(), 1);

    forwarder.stop().await;
}

/// Both are answered with no upstream listening at all, so neither was
/// forwarded, and the replies come back off the wire, so hickory encodes a
/// synthesized HINFO and a `NotImp` the same as any other reply.
#[tokio::test]
async fn answers_any_and_unserved_opcodes_without_forwarding() {
    let forwarder = start(&servers(&[free_port()]), "300ms").await;
    let wait = Duration::from_secs(2);

    let mut any = query(1, SMALL);
    any.queries[0].set_query_type(RecordType::ANY);
    let any_reply = ask_udp(forwarder.dns_addr, &any, wait).await;

    assert_eq!(any_reply.metadata.response_code, ResponseCode::NoError);
    let [record] = any_reply.answers.as_slice() else {
        panic!("expected one answer, got {:?}", any_reply.answers);
    };
    assert_eq!(record.record_type(), RecordType::HINFO);
    assert_eq!(record.ttl, 3600);

    let mut update = query(2, SMALL);
    update.metadata.op_code = OpCode::Update;
    let update_reply = ask_udp(forwarder.dns_addr, &update, wait).await;

    assert_eq!(update_reply.metadata.response_code, ResponseCode::NotImp);
    assert_eq!(update_reply.metadata.op_code, OpCode::Update);

    let scraped = scrape(&forwarder).await;
    for reason in ["any_query", "unsupported_opcode"] {
        assert_eq!(
            sample(
                &scraped,
                "regate53_synthesized_replies_total",
                &[("reason", reason)]
            ),
            Some(1.0),
            "{reason}"
        );
    }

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
    assert!(body.is_empty(), "{body}");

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
    let dns_addr = local(free_port());
    // The recorder is shared by every forwarder in the process, so only a URL
    // of this forwarder's own shows that its ranges, not another's, arrived.
    let ranges_url = format!(
        "https://www.cloudflare.com/ips-v4?forwarder={}",
        dns_addr.port()
    );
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
    let labels = [("feed", "cloudflare"), ("url", ranges_url.as_str())];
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
/// upstream, which no client asked for. Its TTL outlasts a tick, and a
/// second worker keeps the loop on time while each of the pool's probe
/// clients blocks its thread loading the system's root certificates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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
