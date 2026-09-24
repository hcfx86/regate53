//! The HTTP client every feed is fetched with, the TLS probe edge addresses
//! are checked with, and the URL and host types config holds.

mod error;
mod metrics;

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::{Duration, Instant};

use reqwest::{StatusCode, redirect};
use tokio::time;
use tracing::{Instrument, debug, debug_span, info_span, warn};

pub(crate) use error::{HttpError, Result};

use crate::error::ErrorChain;

/// Cloudflare answers some default User-Agents with 403 when serving its
/// ranges.
const USER_AGENT: &str = concat!("regate53/", env!("GIT_VERSION"));

/// reqwest has none, and a server that stops responding would otherwise
/// stall the caller's refresh loop for good.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Far above any feed (the blocklist's whole history is some 4k addresses,
/// under 100 KB), and low enough that a third party's file can't fill
/// memory.
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// The waits before each retry of a transient failure. A failed fetch
/// otherwise waits a whole refresh, a day for Cloudflare's ranges, and one
/// dropped handshake at startup would leave them empty that long.
const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
];

/// HTTPS only: a redirect to plain HTTP fails. Clones share one connection
/// pool.
#[derive(Debug, Clone)]
pub(crate) struct Client {
    connection_pool: reqwest::Client,
    body_limit: usize,
    retry_delays: &'static [Duration],
}

impl Client {
    /// # Errors
    ///
    /// Fails if TLS can't be set up, such as when the system has no CA
    /// certificates.
    pub(crate) fn new() -> Result<Self> {
        Self::with_limits(FETCH_TIMEOUT, MAX_BODY_BYTES)
    }

    fn with_limits(timeout: Duration, body_limit: usize) -> Result<Self> {
        metrics::describe();
        let connection_pool = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(timeout)
            .https_only(true)
            .build()
            .map_err(|source| HttpError::Build { source })?;
        Ok(Self {
            connection_pool,
            body_limit,
            retry_delays: &RETRY_DELAYS,
        })
    }

    #[cfg(test)]
    fn with_retry_delays(self, retry_delays: &'static [Duration]) -> Self {
        Self {
            retry_delays,
            ..self
        }
    }

    /// The body of `url` as UTF-8, with invalid bytes replaced rather than
    /// rejected. A transient failure is retried 3 times, 2s, 4s and 8s
    /// apart.
    ///
    /// # Errors
    ///
    /// Fails with the last attempt's error if the request fails or times
    /// out, the status isn't a success, or the body is larger than 1 MiB.
    pub(crate) async fn fetch_text(&self, url: &Url) -> Result<String> {
        self.fetch_retrying(url)
            .instrument(info_span!("fetch_url", %url))
            .await
    }

    async fn fetch_retrying(&self, url: &Url) -> Result<String> {
        let attempts = self.retry_delays.len() + 1;
        for (attempt, &retry_delay) in (1_usize..).zip(self.retry_delays) {
            match self.fetch_attempt(url, attempt, attempts).await {
                Err(err) if is_transient(&err) => {
                    metrics::retry(url);
                    time::sleep(retry_delay).await;
                }
                fetch_result => return fetch_result,
            }
        }
        self.fetch_attempt(url, attempts, attempts).await
    }

    /// A span per attempt, so a trace marks only the attempts that failed,
    /// whatever the ones after them did.
    async fn fetch_attempt(&self, url: &Url, attempt: usize, of: usize) -> Result<String> {
        self.fetch_recorded(url)
            .instrument(info_span!("attempt_fetch", attempt, of))
            .await
    }

    async fn fetch_recorded(&self, url: &Url) -> Result<String> {
        // The URL and attempt are already on the enclosing spans.
        debug!("fetching");
        let started = Instant::now();
        let fetch_result = self.fetch(url).await;
        let elapsed = started.elapsed();
        metrics::fetch(url, &fetch_result, elapsed);

        match fetch_result {
            Ok(body) => {
                debug!(bytes = body.len(), ?elapsed, "fetched");
                Ok(body)
            }
            Err(err) => {
                warn!(?elapsed, error = %ErrorChain(&err), "fetch attempt failed");
                Err(err)
            }
        }
    }

    async fn fetch(&self, url: &Url) -> Result<String> {
        // reqwest's message repeats the URL, which ours already names.
        let fetch_error = |source: reqwest::Error| HttpError::Fetch {
            url: url.clone(),
            source: source.without_url(),
        };
        let mut response = self
            .connection_pool
            .get(url.0.clone())
            .send()
            .await
            .map_err(fetch_error)?;

        let status = response.status();
        if !status.is_success() {
            return Err(HttpError::Status {
                url: url.clone(),
                status: status.as_u16(),
            });
        }
        // Streamed rather than trusting `content-length`, so a body stops at
        // most one chunk past the limit whatever the server claims.
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(fetch_error)? {
            body.extend_from_slice(&chunk);
            if body.len() > self.body_limit {
                return Err(HttpError::TooLarge {
                    url: url.clone(),
                    limit: self.body_limit,
                });
            }
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    }
}

/// Whether sending the same request again may succeed: the connection
/// failed, timed out or dropped mid-body, or the server erred. A refused
/// URL or redirect, a 4xx (429 included, since seconds apart won't lift a
/// rate limit) or an oversized body would fail the same way again.
fn is_transient(err: &HttpError) -> bool {
    match err {
        HttpError::Fetch { source, .. } => source.is_request() || source.is_body(),
        HttpError::Status { status, .. } => (500..600).contains(status),
        _ => false,
    }
}

/// The start of Cloudflare's "Edge IP Restricted" body: the edge address
/// refuses to serve the requested zone, though it serves others.
const EDGE_RESTRICTED_BODY: &[u8] = b"error code: 1034";

/// Enough of a 403's body to hold `EDGE_RESTRICTED_BODY`, without
/// downloading a whole error page.
const RESTRICTED_BODY_PREFIX_LIMIT: usize = 64;

/// Whether `addr` serves every one of `hosts`: an HTTPS request for each,
/// sent to `addr` whatever it resolves to, gets a response other than
/// Cloudflare's error 1034. Any other status counts, since a response proves
/// the address is reachable and routes by SNI. An empty `hosts` passes.
///
/// Hosts are asked in order and stop at the first failure, so an unreachable
/// address costs one `timeout` rather than one per host. Each call builds its
/// own client, since reqwest pins a name to an address client-wide and a
/// shared one would reuse its connection to the last address.
///
/// # Errors
///
/// Fails if TLS can't be set up, if a host gets no response within
/// `timeout`, or with `EdgeRestricted` if a host gets error 1034.
pub(crate) async fn probe_tls(
    hosts: &[ProbeHost],
    addr: SocketAddr,
    timeout: Duration,
) -> Result<()> {
    probe(hosts, addr, timeout)
        .instrument(debug_span!("probe_edge_address", %addr))
        .await
}

async fn probe(hosts: &[ProbeHost], addr: SocketAddr, timeout: Duration) -> Result<()> {
    let probe_client = hosts
        .iter()
        .fold(reqwest::Client::builder(), |builder, host| {
            builder.resolve(&host.name, addr)
        })
        .user_agent(USER_AGENT)
        .timeout(timeout)
        .https_only(true)
        // The system would resolve the redirect's host, leaving `addr`.
        .redirect(redirect::Policy::none())
        // A proxy would answer in the edge's place.
        .no_proxy()
        .build()
        .map_err(|source| HttpError::Build { source })?;
    for host in hosts {
        probe_host(&probe_client, host, addr).await?;
    }
    Ok(())
}

async fn probe_host(
    probe_client: &reqwest::Client,
    host: &ProbeHost,
    addr: SocketAddr,
) -> Result<()> {
    let probe_error = |source| HttpError::Probe { addr, source };
    let mut response = probe_client
        .get(host.url.clone())
        .send()
        .await
        .map_err(probe_error)?;
    let status = response.status();
    debug!(%host, status = status.as_u16(), "probed");
    // Only a 403 can be error 1034, and other bodies are pages nothing reads.
    if status != StatusCode::FORBIDDEN {
        return Ok(());
    }
    let body_prefix = body_prefix(&mut response, RESTRICTED_BODY_PREFIX_LIMIT)
        .await
        .map_err(probe_error)?;
    if is_edge_restricted(status, &body_prefix) {
        return Err(HttpError::EdgeRestricted {
            addr,
            host: host.to_string(),
        });
    }
    Ok(())
}

/// Up to `limit` bytes from the start of `response`'s body; fewer only if
/// the body is shorter.
async fn body_prefix(response: &mut reqwest::Response, limit: usize) -> reqwest::Result<Vec<u8>> {
    let mut prefix = Vec::with_capacity(limit);
    while prefix.len() < limit {
        let Some(chunk) = response.chunk().await? else {
            break;
        };
        prefix.extend_from_slice(&chunk);
    }
    prefix.truncate(limit);
    Ok(prefix)
}

fn is_edge_restricted(status: StatusCode, body_prefix: &[u8]) -> bool {
    status == StatusCode::FORBIDDEN && body_prefix.starts_with(EDGE_RESTRICTED_BODY)
}

/// An absolute URL, wrapping reqwest's so that reqwest stays inside this
/// module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Url(reqwest::Url);

impl Url {
    pub(crate) fn is_https(&self) -> bool {
        self.0.scheme() == "https"
    }

    pub(crate) fn is_http_or_https(&self) -> bool {
        matches!(self.0.scheme(), "http" | "https")
    }
}

impl FromStr for Url {
    type Err = HttpError;

    fn from_str(url: &str) -> Result<Self> {
        reqwest::Url::parse(url)
            .map(Self)
            .map_err(|source| HttpError::InvalidUrl {
                url: url.to_owned(),
                source: Box::new(source),
            })
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A DNS name to probe edge addresses for, sent as their TLS SNI. Never an
/// IP address, and lowercase.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct ProbeHost {
    name: String,
    url: reqwest::Url,
}

impl FromStr for ProbeHost {
    type Err = HttpError;

    fn from_str(host: &str) -> Result<Self> {
        let invalid = |source| HttpError::InvalidHost {
            host: host.to_owned(),
            source,
        };
        let url = reqwest::Url::parse(&format!("https://{host}/"))
            .map_err(|source| invalid(Some(Box::new(source))))?;
        // Anything around the name, such as a port or path, parses into
        // other parts of the URL and leaves the domain shorter.
        match url.domain() {
            Some(domain) if domain.eq_ignore_ascii_case(host) => Ok(Self {
                name: domain.to_owned(),
                url,
            }),
            _ => Err(invalid(None)),
        }
    }
}

impl fmt::Display for ProbeHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.name.fmt(f)
    }
}

#[cfg(test)]
mod tests {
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
}
