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

/// The whole rule for error 1034, status included, though the one caller has
/// already read the status to decide whether the body is worth fetching: a
/// body alone doesn't say it, since a 200 may carry the same text.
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
mod tests;
