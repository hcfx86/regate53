use std::net::TcpListener;

use metrics_util::debugging::{DebugValue, DebuggingRecorder};

use super::*;

#[test]
fn parses_absolute_url() {
    let url: Url = "https://www.cloudflare.com/ips-v4".parse().unwrap();
    assert!(url.is_https());
    assert_eq!(url.to_string(), "https://www.cloudflare.com/ips-v4");
}

#[test]
fn detects_non_https_scheme() {
    let url: Url = "http://www.cloudflare.com/ips-v4".parse().unwrap();
    assert!(!url.is_https());
}

#[test]
fn accepts_http_or_https() {
    let http: Url = "http://collector.local:4318/v1/traces".parse().unwrap();
    let https: Url = "https://collector.local:4318/v1/traces".parse().unwrap();
    assert!(http.is_http_or_https());
    assert!(https.is_http_or_https());
}

#[test]
fn rejects_other_schemes() {
    let url: Url = "ftp://collector.local/v1/traces".parse().unwrap();
    assert!(!url.is_http_or_https());
}

#[tokio::test]
async fn refuses_plain_http() {
    let url: Url = "http://127.0.0.1:1/".parse().unwrap();

    let err = Client::new().unwrap().fetch_text(&url).await.unwrap_err();

    // A builder error: refused before any connection was attempted.
    assert!(
        matches!(err, HttpError::Fetch { url: ref failed, ref source } if *failed == url && source.is_builder())
    );
}

#[tokio::test]
async fn a_failed_fetch_names_its_url_once() {
    let url: Url = "http://127.0.0.1:1/".parse().unwrap();

    let err = Client::new().unwrap().fetch_text(&url).await.unwrap_err();

    let chain = ErrorChain(&err).to_string();
    assert_eq!(chain.matches("127.0.0.1:1").count(), 1, "{chain}");
}

const SHORT_RETRY_DELAYS: [Duration; 3] = [Duration::from_millis(10); 3];

/// `url` fetched once with `SHORT_RETRY_DELAYS`, and the attempts and
/// retries it counted.
fn fetch_counted(url: &Url) -> (Result<String>, u64, u64) {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let fetch_result = ::metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let client = Client::new()
                .unwrap()
                .with_retry_delays(&SHORT_RETRY_DELAYS);
            client.fetch_text(url).await
        })
    });

    // One snapshot, since taking one resets every value it reads.
    let snapshot = snapshotter.snapshot().into_vec();
    let counted = |name: &str| {
        snapshot
            .iter()
            .filter(|(key, ..)| key.key().name() == name)
            .map(|(.., value)| match value {
                DebugValue::Counter(count) => *count,
                _ => panic!("{name} isn't a counter"),
            })
            .sum()
    };
    let attempts = counted("regate53_http_fetches_total");
    let retries = counted("regate53_http_fetch_retries_total");
    (fetch_result, attempts, retries)
}

#[test]
fn a_refused_connection_is_retried_then_returned() {
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let url: Url = format!("https://{addr}/").parse().unwrap();

    let (fetch_result, attempts, retries) = fetch_counted(&url);

    let err = fetch_result.unwrap_err();
    assert!(
        matches!(err, HttpError::Fetch { ref source, .. } if source.is_connect()),
        "{err:?}"
    );
    assert_eq!((attempts, retries), (4, 3));
}

#[test]
fn a_refused_url_is_tried_once() {
    let url: Url = "http://127.0.0.1:1/".parse().unwrap();

    let (fetch_result, attempts, retries) = fetch_counted(&url);

    assert!(fetch_result.is_err());
    assert_eq!((attempts, retries), (1, 0));
}

#[test]
fn only_server_errors_are_transient_statuses() {
    let url: Url = "https://example.com/".parse().unwrap();
    let transient = |status| {
        is_transient(&HttpError::Status {
            url: url.clone(),
            status,
        })
    };

    for status in [500, 502, 503, 504, 599] {
        assert!(transient(status), "{status}");
    }
    for status in [400, 403, 404, 429, 499] {
        assert!(!transient(status), "{status}");
    }
}

#[test]
fn an_oversized_body_is_not_transient() {
    let url: Url = "https://example.com/".parse().unwrap();

    assert!(!is_transient(&HttpError::TooLarge { url, limit: 16 }));
}

#[test]
fn rejects_relative_url() {
    let err = "/ips-v4".parse::<Url>().unwrap_err();
    assert!(matches!(err, HttpError::InvalidUrl { ref url, .. } if url == "/ips-v4"));
}

#[test]
fn a_probe_host_is_a_lowercased_dns_name() {
    let probe_host: ProbeHost = "Cloudflare.COM".parse().unwrap();
    assert_eq!(probe_host.to_string(), "cloudflare.com");
}

/// Each would otherwise fail every probe with an error that looks
/// nothing like a config typo.
#[test]
fn a_probe_host_is_nothing_but_a_name() {
    for host in [
        "cloudflare.com/cdn",
        "cloudflare.com:443",
        "cloudflare.com?q",
        "user@cloudflare.com",
        "104.16.0.1",
        "[2606:4700::1]",
        "cloud flare.com",
        "",
    ] {
        let err = host.parse::<ProbeHost>().unwrap_err();
        assert!(
            matches!(err, HttpError::InvalidHost { host: ref rejected, .. } if rejected == host),
            "{host}"
        );
    }
}

const SHORT_TIMEOUT: Duration = Duration::from_millis(200);

fn probe_host() -> ProbeHost {
    "cloudflare.com".parse().unwrap()
}

/// Restricted zones, found restricted at `RESTRICTED_EDGE`; the config
/// example's probe hosts.
const RESTRICTED_HOSTS: [&str; 2] = ["hono.dev", "esm.sh"];

/// A Cloudflare nameserver address: it serves `cloudflare.com` but not
/// `RESTRICTED_HOSTS`.
const RESTRICTED_EDGE: &str = "173.245.58.73:443";

#[test]
fn error_1034_is_a_403_with_its_body() {
    for body in [&b"error code: 1034"[..], b"error code: 1034\n"] {
        assert!(is_edge_restricted(StatusCode::FORBIDDEN, body));
    }
}

/// Bot protection answers 403 too, and must not empty the pool.
#[test]
fn other_answers_are_not_error_1034() {
    for (status, body) in [
        (StatusCode::FORBIDDEN, &b"error code: 1020"[..]),
        (StatusCode::FORBIDDEN, b"<!DOCTYPE html>"),
        (StatusCode::FORBIDDEN, b""),
        (StatusCode::OK, b"error code: 1034"),
        (StatusCode::OK, b""),
    ] {
        assert!(!is_edge_restricted(status, body), "{status} {body:?}");
    }
}

#[tokio::test]
async fn a_refused_probe_names_its_address() {
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();

    let err = probe_tls(&[probe_host()], addr, SHORT_TIMEOUT)
        .await
        .unwrap_err();

    assert!(
        matches!(err, HttpError::Probe { addr: probed, ref source } if probed == addr && source.is_connect())
    );
}

/// The listener accepts connections but never answers the TLS handshake,
/// so a timeout also shows the probe went to its port rather than 443.
#[tokio::test]
async fn a_silent_address_times_out() {
    let silent_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = silent_listener.local_addr().unwrap();

    let err = probe_tls(&[probe_host()], addr, SHORT_TIMEOUT)
        .await
        .unwrap_err();

    assert!(matches!(err, HttpError::Probe { ref source, .. } if source.is_timeout()));
}

/// The kernel completes each connection into the backlog whether or not
/// it is accepted, so the backlog counts the hosts that were asked.
#[tokio::test]
async fn a_failed_host_stops_the_probe() {
    let silent_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = silent_listener.local_addr().unwrap();
    let hosts = RESTRICTED_HOSTS.map(|host| host.parse().unwrap());

    probe_tls(&hosts, addr, SHORT_TIMEOUT).await.unwrap_err();

    silent_listener.set_nonblocking(true).unwrap();
    let connections = std::iter::from_fn(|| silent_listener.accept().ok()).count();
    assert_eq!(connections, 1);
}

#[tokio::test]
#[ignore = "needs network"]
async fn probes_a_cloudflare_edge() {
    let addr = tokio::net::lookup_host("cloudflare.com:443")
        .await
        .unwrap()
        .find(SocketAddr::is_ipv4)
        .unwrap();

    probe_tls(&[probe_host()], addr, Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs network"]
async fn the_restricted_hosts_pass_at_their_own_address() {
    for host in RESTRICTED_HOSTS {
        let addr = tokio::net::lookup_host((host, 443))
            .await
            .unwrap()
            .find(SocketAddr::is_ipv4)
            .unwrap();

        let probed = probe_tls(&[host.parse().unwrap()], addr, Duration::from_secs(5)).await;

        assert!(probed.is_ok(), "{host}: {probed:?}");
    }
}

/// Fails once a host is no longer restricted there, which makes it
/// useless as a probe host.
#[tokio::test]
#[ignore = "needs network"]
async fn the_restricted_hosts_are_restricted_at_a_nameserver_address() {
    let addr: SocketAddr = RESTRICTED_EDGE.parse().unwrap();
    for host in RESTRICTED_HOSTS {
        let err = probe_tls(&[host.parse().unwrap()], addr, Duration::from_secs(5))
            .await
            .unwrap_err();

        assert!(
            matches!(err, HttpError::EdgeRestricted { addr: probed, host: ref restricted } if probed == addr && restricted == host),
            "{host}: {err:?}"
        );
    }
}

/// `cloudflare.com` passes there, so the restriction shows that the
/// probe asked the host after it.
#[tokio::test]
#[ignore = "needs network"]
async fn every_host_must_pass() {
    let addr: SocketAddr = RESTRICTED_EDGE.parse().unwrap();
    let hosts = [probe_host(), RESTRICTED_HOSTS[0].parse().unwrap()];

    let err = probe_tls(&hosts, addr, Duration::from_secs(5))
        .await
        .unwrap_err();

    assert!(
        matches!(err, HttpError::EdgeRestricted { ref host, .. } if *host == hosts[1].to_string()),
        "{err:?}"
    );
}

/// Cloudflare's IPv4 list is about 230 bytes, and sent with a
/// `content-length` the cap doesn't rely on.
#[tokio::test]
#[ignore = "needs network"]
async fn a_body_over_the_limit_is_rejected() {
    let url: Url = "https://www.cloudflare.com/ips-v4".parse().unwrap();

    let capped = Client::with_limits(FETCH_TIMEOUT, 16).unwrap();
    let err = capped.fetch_text(&url).await.unwrap_err();
    assert!(
        matches!(err, HttpError::TooLarge { limit: 16, .. }),
        "{err:?}"
    );

    let roomy = Client::with_limits(FETCH_TIMEOUT, 1024).unwrap();
    let body = roomy.fetch_text(&url).await.unwrap();
    assert!(body.contains("104.16.0.0/13"), "{body}");

    let exact = Client::with_limits(FETCH_TIMEOUT, body.len()).unwrap();
    assert_eq!(exact.fetch_text(&url).await.unwrap(), body);
}
