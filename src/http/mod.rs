//! Shared HTTP client, URL type and TLS reachability probe.

mod error;

use std::fmt;
use std::str::FromStr;

pub(crate) use error::{HttpError, Result};

/// An absolute URL.
///
/// Wraps the HTTP library's URL type so that it never appears outside this
/// module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Url(reqwest::Url);

impl Url {
    /// Returns whether the URL uses the `https` scheme.
    pub(crate) fn is_https(&self) -> bool {
        self.0.scheme() == "https"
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

#[cfg(test)]
mod tests {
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
    fn rejects_relative_url() {
        let err = "/ips-v4".parse::<Url>().unwrap_err();
        assert!(matches!(err, HttpError::InvalidUrl { ref url, .. } if url == "/ips-v4"));
    }
}
