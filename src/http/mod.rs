//! The HTTP client every feed is fetched with, the TLS probe edge addresses
//! are checked with, and the URL and host types config holds.

mod error;
mod metrics;

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::{Duration, Instant};

use reqwest::redirect;
use tracing::{Instrument, debug, debug_span, info_span};

pub(crate) use error::{HttpError, Result};

/// Cloudflare answers some default User-Agents with 403 when serving its
/// ranges.
const USER_AGENT: &str = concat!("regate53/", env!("GIT_VERSION"));

/// reqwest has none, and a server that stops responding would otherwise
/// stall the caller's refresh loop for good.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// HTTPS only: a redirect to plain HTTP fails. Clones share one connection
/// pool.
#[derive(Debug, Clone)]
pub(crate) struct Client {
    reqwest_client: reqwest::Client,
}

impl Client {
    /// # Errors
    ///
    /// Fails if TLS can't be set up, such as when the system has no CA
    /// certificates.
    pub(crate) fn new() -> Result<Self> {
        Self::with_timeout(FETCH_TIMEOUT)
    }

    fn with_timeout(timeout: Duration) -> Result<Self> {
        metrics::describe();
        let reqwest_client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(timeout)
            .https_only(true)
            .build()
            .map_err(|source| HttpError::Build { source })?;
        Ok(Self { reqwest_client })
    }

    /// The body of `url` as UTF-8, with invalid bytes replaced rather than
    /// rejected.
    ///
    /// # Errors
    ///
    /// Fails if the request fails or times out, or the status isn't a
    /// success.
    pub(crate) async fn fetch_text(&self, url: &Url) -> Result<String> {
        self.fetch_recorded(url)
            .instrument(info_span!("fetch_url", %url))
            .await
    }

    async fn fetch_recorded(&self, url: &Url) -> Result<String> {
        // The URL is already on the fetch span.
        debug!("fetching");
        let started = Instant::now();
        let fetch_result = self.fetch(url).await;
        let elapsed = started.elapsed();
        metrics::fetch(url, &fetch_result, elapsed);

        let body = fetch_result?;
        debug!(bytes = body.len(), ?elapsed, "fetched");
        Ok(body)
    }

    async fn fetch(&self, url: &Url) -> Result<String> {
        // reqwest's message repeats the URL, which ours already names.
        let fetch_error = |source: reqwest::Error| HttpError::Fetch {
            url: url.clone(),
            source: source.without_url(),
        };
        let response = self
            .reqwest_client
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
        response.text().await.map_err(fetch_error)
    }
}

/// Whether an HTTPS request for `host`, sent to `addr` whatever `host`
/// resolves to, gets a response. Any status counts: a response proves the
/// address is reachable and routes by SNI.
///
/// Builds a client per call, since reqwest pins a name to an address only
/// client-wide, and a shared one would reuse its connections to the last
/// address. Each build reloads the system CA certificates, about 2.5ms.
///
/// # Errors
///
/// Fails if TLS can't be set up, or no response arrives within `timeout`.
pub(crate) async fn probe_tls(host: &ProbeHost, addr: SocketAddr, timeout: Duration) -> Result<()> {
    probe(host, addr, timeout)
        .instrument(debug_span!("probe_edge_address", %addr))
        .await
}

async fn probe(host: &ProbeHost, addr: SocketAddr, timeout: Duration) -> Result<()> {
    let probe_client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(timeout)
        .https_only(true)
        // The system would resolve the redirect's host, leaving `addr`.
        .redirect(redirect::Policy::none())
        // A proxy would answer in the edge's place.
        .no_proxy()
        .resolve(&host.name, addr)
        .build()
        .map_err(|source| HttpError::Build { source })?;
    let response = probe_client
        .head(host.url.clone())
        .send()
        .await
        .map_err(|source| HttpError::Probe { addr, source })?;
    debug!(status = response.status().as_u16(), "probed");
    Ok(())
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

    use super::*;
    use crate::error::ErrorChain;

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

    #[tokio::test]
    async fn a_refused_probe_names_its_address() {
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();

        let err = probe_tls(&probe_host(), addr, SHORT_TIMEOUT)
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

        let err = probe_tls(&probe_host(), addr, SHORT_TIMEOUT)
            .await
            .unwrap_err();

        assert!(matches!(err, HttpError::Probe { ref source, .. } if source.is_timeout()));
    }

    #[tokio::test]
    #[ignore = "needs network"]
    async fn probes_a_cloudflare_edge() {
        let addr = tokio::net::lookup_host("cloudflare.com:443")
            .await
            .unwrap()
            .find(SocketAddr::is_ipv4)
            .unwrap();

        probe_tls(&probe_host(), addr, Duration::from_secs(5))
            .await
            .unwrap();
    }
}
