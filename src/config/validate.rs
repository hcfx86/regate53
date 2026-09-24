//! Turns the parsed config file into each module's `Settings`, rejecting
//! values their types can't rule out.

use std::num::NonZeroUsize;
use std::time::Duration;

use tracing::trace;

use super::Config;
use super::error::{ConfigError, ErrorKind, Result};
use super::file::{
    BlocklistSection, CacheSection, CloudflareSection, ConfigFile, DohSection, DotSection,
    MetricsSection, OpenTelemetrySection, PoolSection, ResolverSection, ServerSection, TlsSection,
    UpstreamSection,
};
use crate::http::{ProbeHost, Url};
use crate::{
    blocklist, cache, cloudflare, metrics_endpoint, pool, resolver, server, telemetry, upstream,
};

pub(super) fn validate(config_file: ConfigFile) -> Result<Config> {
    trace!("validating config");
    Ok(Config {
        server: server_settings(config_file.server)?,
        upstream: upstream_settings(config_file.upstream)?,
        cloudflare: cloudflare_settings(config_file.cloudflare)?,
        blocklist: blocklist_settings(config_file.blocklist)?,
        pool: pool_settings(config_file.pool)?,
        resolver: resolver_settings(config_file.resolver)?,
        cache: cache_settings(config_file.cache)?,
        metrics_endpoint: metrics_endpoint_settings(config_file.metrics),
        telemetry: telemetry_settings(config_file.opentelemetry)?,
    })
}

fn server_settings(section: ServerSection) -> Result<server::Settings> {
    Ok(server::Settings {
        listen: non_empty("server.listen", section.listen)?,
        // Zero would close every connection before its first query arrives.
        tcp_idle_timeout: non_zero_duration("server.tcp_idle_timeout", section.tcp_idle_timeout)?,
        encrypted: encrypted_settings(section.tls, section.dot, section.doh)?,
    })
}

/// `[server.tls]` alone is rejected rather than ignored, since a certificate
/// nothing presents is a sign `[server.dot]` or `[server.doh]` went missing.
fn encrypted_settings(
    tls: Option<TlsSection>,
    dot: Option<DotSection>,
    doh: Option<DohSection>,
) -> Result<Option<server::EncryptedSettings>> {
    let dot = dot.map(dot_settings).transpose()?;
    let doh = doh.map(doh_settings).transpose()?;

    match (tls, dot.is_some() || doh.is_some()) {
        (None, false) => Ok(None),
        (Some(_), false) => Err(invalid(
            "server.tls",
            "unused without `server.dot` or `server.doh`",
        )),
        (None, true) => Err(ErrorKind::Missing {
            section: "server.tls",
            reason: "required by `server.dot` and `server.doh`",
        }
        .into()),
        (Some(tls), true) => Ok(Some(server::EncryptedSettings {
            tls: server::TlsSettings {
                certificate: tls.certificate,
                private_key: tls.private_key,
            },
            dot,
            doh,
        })),
    }
}

fn dot_settings(section: DotSection) -> Result<server::DotSettings> {
    Ok(server::DotSettings {
        listen: non_empty("server.dot.listen", section.listen)?,
    })
}

fn doh_settings(section: DohSection) -> Result<server::DohSettings> {
    Ok(server::DohSettings {
        listen: non_empty("server.doh.listen", section.listen)?,
        path: doh_path("server.doh.path", section.path)?,
    })
}

/// hickory compares the request's path alone, so a query or fragment here
/// would match nothing.
fn doh_path(field: &str, path: String) -> Result<String> {
    if !path.starts_with('/') || path.contains(['?', '#']) {
        return Err(invalid(
            field,
            "must be a path starting with `/`, without a query or fragment",
        ));
    }
    Ok(path)
}

fn upstream_settings(section: UpstreamSection) -> Result<upstream::Settings> {
    Ok(upstream::Settings {
        servers: non_empty("upstream.servers", section.servers)?,
        timeout: non_zero_duration("upstream.timeout", section.timeout)?,
    })
}

fn cloudflare_settings(section: CloudflareSection) -> Result<cloudflare::Settings> {
    Ok(cloudflare::Settings {
        ranges: https_urls("cloudflare.ranges", section.ranges)?,
        refresh: non_zero_duration("cloudflare.refresh", section.refresh)?,
    })
}

fn blocklist_settings(section: BlocklistSection) -> Result<blocklist::Settings> {
    Ok(blocklist::Settings {
        feeds: https_urls("blocklist.feeds", section.feeds)?,
        refresh: non_zero_duration("blocklist.refresh", section.refresh)?,
    })
}

fn pool_settings(section: PoolSection) -> Result<pool::Settings> {
    Ok(pool::Settings {
        size: non_zero_usize("pool.size", section.size)?,
        refresh: non_zero_duration("pool.refresh", section.refresh)?,
        probe_hosts: probe_hosts("pool.probe_hosts", section.probe_hosts)?,
        probe_timeout: non_zero_duration("pool.probe_timeout", section.probe_timeout)?,
    })
}

fn resolver_settings(section: ResolverSection) -> Result<resolver::Settings> {
    // DNS TTLs are whole seconds, so anything shorter would round down to 0.
    if section.rewritten_ttl < Duration::from_secs(1) {
        return Err(invalid("resolver.rewritten_ttl", "must be at least 1s"));
    }
    Ok(resolver::Settings {
        rewritten_ttl: section.rewritten_ttl,
        warm_set_size: non_zero_usize("resolver.warm_set_size", section.warm_set_size)?,
    })
}

fn cache_settings(section: CacheSection) -> Result<cache::Settings> {
    Ok(cache::Settings {
        size: non_zero_usize("cache.size", section.size)?,
    })
}

/// Serde has already parsed the one address; nothing is left to check.
fn metrics_endpoint_settings(section: MetricsSection) -> metrics_endpoint::Settings {
    metrics_endpoint::Settings {
        listen: section.listen,
    }
}

fn telemetry_settings(
    section: Option<OpenTelemetrySection>,
) -> Result<Option<telemetry::Settings>> {
    section
        .map(|section| {
            Ok(telemetry::Settings {
                endpoint: http_or_https_url("opentelemetry.endpoint", &section.endpoint)?,
                sample_ratio: sample_ratio("opentelemetry.sample_ratio", section.sample_ratio)?,
                dependency_events: section.dependency_events,
            })
        })
        .transpose()
}

fn non_empty<T>(field: &str, values: Vec<T>) -> Result<Vec<T>> {
    if values.is_empty() {
        return Err(invalid(field, "must not be empty"));
    }
    Ok(values)
}

fn probe_hosts(field: &str, values: Vec<String>) -> Result<Vec<ProbeHost>> {
    non_empty(field, values)?
        .iter()
        .enumerate()
        .map(|(index, value)| probe_host(&format!("{field}[{index}]"), value))
        .collect()
}

/// Trimmed first, since padding is a typo rather than a bad name.
fn probe_host(field: &str, value: &str) -> Result<ProbeHost> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(invalid(field, "must not be empty"));
    }
    trimmed.parse().map_err(|source| {
        ErrorKind::Unparseable {
            field: field.to_owned(),
            source: Box::new(source),
        }
        .into()
    })
}

fn non_zero_duration(field: &str, duration: Duration) -> Result<Duration> {
    if duration.is_zero() {
        return Err(invalid(field, "must not be zero"));
    }
    Ok(duration)
}

fn non_zero_usize(field: &str, value: usize) -> Result<NonZeroUsize> {
    NonZeroUsize::new(value).ok_or_else(|| invalid(field, "must be greater than 0"))
}

fn https_urls(field: &str, urls: Vec<String>) -> Result<Vec<Url>> {
    non_empty(field, urls)?
        .iter()
        .enumerate()
        .map(|(index, raw_url)| {
            let field = format!("{field}[{index}]");
            let url: Url = raw_url.parse().map_err(|source| ErrorKind::Unparseable {
                field: field.clone(),
                source: Box::new(source),
            })?;
            if !url.is_https() {
                return Err(ErrorKind::Invalid {
                    field,
                    reason: "must be an https URL",
                }
                .into());
            }
            Ok(url)
        })
        .collect()
}

fn http_or_https_url(field: &str, raw_url: &str) -> Result<Url> {
    let url: Url = raw_url.parse().map_err(|source| ErrorKind::Unparseable {
        field: field.to_owned(),
        source: Box::new(source),
    })?;
    if !url.is_http_or_https() {
        return Err(invalid(field, "must be an http or https URL"));
    }
    Ok(url)
}

fn sample_ratio(field: &str, value: f64) -> Result<f64> {
    if value > 0.0 && value <= 1.0 {
        Ok(value)
    } else {
        Err(invalid(field, "must be greater than 0 and at most 1"))
    }
}

fn invalid(field: &str, reason: &'static str) -> ConfigError {
    ErrorKind::Invalid {
        field: field.to_owned(),
        reason,
    }
    .into()
}

#[cfg(test)]
mod tests {
    use crate::config::error::ErrorKind;
    use crate::config::tests::{
        DOH_SECTION, DOT_SECTION, FIXTURE, TLS_SECTION, edited, fixture_with_server_sections,
    };
    use crate::config::{Config, ConfigError};

    fn rejection(toml_text: &str) -> (String, &'static str) {
        match toml_text.parse::<Config>() {
            Err(ConfigError(ErrorKind::Invalid { field, reason })) => (field, reason),
            other => panic!("expected an invalid value, got {other:?}"),
        }
    }

    #[test]
    fn rejects_empty_lists() {
        for (from, to, field) in [
            (
                r#"listen = ["0.0.0.0:53", "[::]:53"]"#,
                "listen = []",
                "server.listen",
            ),
            (
                r#"servers = ["8.8.8.8:53", "1.1.1.1:53"]"#,
                "servers = []",
                "upstream.servers",
            ),
            (
                r#"ranges = ["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"]"#,
                "ranges = []",
                "cloudflare.ranges",
            ),
            (
                r#"feeds = ["https://hayahora.futbol/estado/blocked-any.txt"]"#,
                "feeds = []",
                "blocklist.feeds",
            ),
            (
                r#"probe_hosts = ["hono.dev", "esm.sh"]"#,
                "probe_hosts = []",
                "pool.probe_hosts",
            ),
        ] {
            assert_eq!(
                rejection(&edited(FIXTURE, from, to)),
                (field.to_owned(), "must not be empty")
            );
        }
    }

    #[test]
    fn rejects_zero_durations() {
        for (from, to, field) in [
            (
                r#"tcp_idle_timeout = "5s""#,
                r#"tcp_idle_timeout = "0s""#,
                "server.tcp_idle_timeout",
            ),
            (r#"timeout = "2s""#, r#"timeout = "0s""#, "upstream.timeout"),
            (
                r#"refresh = "24h""#,
                r#"refresh = "0s""#,
                "cloudflare.refresh",
            ),
            (
                r#"refresh = "3m""#,
                r#"refresh = "0s""#,
                "blocklist.refresh",
            ),
            (r#"refresh = "5m""#, r#"refresh = "0s""#, "pool.refresh"),
            (
                r#"probe_timeout = "3s""#,
                r#"probe_timeout = "0s""#,
                "pool.probe_timeout",
            ),
        ] {
            assert_eq!(
                rejection(&edited(FIXTURE, from, to)),
                (field.to_owned(), "must not be zero")
            );
        }
    }

    #[test]
    fn rejects_zero_sizes() {
        for (from, to, field) in [
            ("size = 8", "size = 0", "pool.size"),
            ("size = 10000", "size = 0", "cache.size"),
            (
                "warm_set_size = 512",
                "warm_set_size = 0",
                "resolver.warm_set_size",
            ),
        ] {
            assert_eq!(
                rejection(&edited(FIXTURE, from, to)),
                (field.to_owned(), "must be greater than 0")
            );
        }
    }

    /// Padding would otherwise reach `pool` and fail every TLS probe with an
    /// error that looks nothing like a config typo.
    #[test]
    fn trims_probe_hosts() {
        let toml_text = edited(
            FIXTURE,
            r#"probe_hosts = ["hono.dev", "esm.sh"]"#,
            r#"probe_hosts = ["hono.dev", "  esm.sh  "]"#,
        );

        let config: Config = toml_text.parse().unwrap();

        let probe_hosts: Vec<String> = config
            .pool()
            .probe_hosts
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(probe_hosts, ["hono.dev", "esm.sh"]);
    }

    #[test]
    fn rejects_probe_host_that_isnt_a_bare_name_by_index() {
        let toml_text = edited(
            FIXTURE,
            r#"probe_hosts = ["hono.dev", "esm.sh"]"#,
            r#"probe_hosts = ["hono.dev", "esm.sh:443"]"#,
        );
        match toml_text.parse::<Config>() {
            Err(ConfigError(ErrorKind::Unparseable { field, .. })) => {
                assert_eq!(field, "pool.probe_hosts[1]");
            }
            other => panic!("expected an invalid host name, got {other:?}"),
        }
    }

    #[test]
    fn rejects_blank_probe_host_by_index() {
        let toml_text = edited(
            FIXTURE,
            r#"probe_hosts = ["hono.dev", "esm.sh"]"#,
            r#"probe_hosts = ["hono.dev", " "]"#,
        );
        assert_eq!(
            rejection(&toml_text),
            ("pool.probe_hosts[1]".to_owned(), "must not be empty")
        );
    }

    #[test]
    fn rejects_sub_second_rewritten_ttl() {
        let toml_text = edited(
            FIXTURE,
            r#"rewritten_ttl = "60s""#,
            r#"rewritten_ttl = "500ms""#,
        );
        assert_eq!(
            rejection(&toml_text),
            ("resolver.rewritten_ttl".to_owned(), "must be at least 1s")
        );
    }

    #[test]
    fn rejects_non_https_url_by_index() {
        let toml_text = edited(
            FIXTURE,
            "https://www.cloudflare.com/ips-v6",
            "http://www.cloudflare.com/ips-v6",
        );
        assert_eq!(
            rejection(&toml_text),
            ("cloudflare.ranges[1]".to_owned(), "must be an https URL")
        );
    }

    #[test]
    fn rejects_tls_without_dot_or_doh() {
        let toml_text = fixture_with_server_sections(TLS_SECTION);
        assert_eq!(
            rejection(&toml_text),
            (
                "server.tls".to_owned(),
                "unused without `server.dot` or `server.doh`"
            )
        );
    }

    #[test]
    fn rejects_dot_or_doh_without_tls() {
        for server_sections in [DOT_SECTION, DOH_SECTION] {
            match fixture_with_server_sections(server_sections).parse::<Config>() {
                Err(ConfigError(ErrorKind::Missing { section, .. })) => {
                    assert_eq!(section, "server.tls");
                }
                other => panic!("expected a missing section, got {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_empty_encrypted_listen_lists() {
        for (section, from, field) in [
            (
                DOT_SECTION,
                r#"listen = ["0.0.0.0:853", "[::]:853"]"#,
                "server.dot.listen",
            ),
            (
                DOH_SECTION,
                r#"listen = ["0.0.0.0:443"]"#,
                "server.doh.listen",
            ),
        ] {
            let toml_text = fixture_with_server_sections(&format!(
                "{TLS_SECTION}{}",
                edited(section, from, "listen = []")
            ));
            assert_eq!(
                rejection(&toml_text),
                (field.to_owned(), "must not be empty")
            );
        }
    }

    #[test]
    fn rejects_doh_paths_hickory_would_never_match() {
        for path in ["dns-query", "", "/dns-query?dns=x", "/dns-query#x"] {
            let doh_section = edited(
                DOH_SECTION,
                r#"path = "/dns-query""#,
                &format!(r#"path = "{path}""#),
            );
            let toml_text = fixture_with_server_sections(&format!("{TLS_SECTION}{doh_section}"));
            assert_eq!(
                rejection(&toml_text),
                (
                    "server.doh.path".to_owned(),
                    "must be a path starting with `/`, without a query or fragment"
                ),
                "{path}"
            );
        }
    }

    /// `[opentelemetry]` isn't in `FIXTURE`, since it's optional; inject it
    /// first.
    fn fixture_with_opentelemetry(opentelemetry_block: &str) -> String {
        edited(
            FIXTURE,
            "[metrics]",
            &format!("{opentelemetry_block}\n\n[metrics]"),
        )
    }

    #[test]
    fn rejects_unsupported_opentelemetry_scheme() {
        let toml_text = fixture_with_opentelemetry(
            "[opentelemetry]\nendpoint = \"ftp://collector.local/v1/traces\"\nsample_ratio = 1.0",
        );
        assert_eq!(
            rejection(&toml_text),
            (
                "opentelemetry.endpoint".to_owned(),
                "must be an http or https URL"
            )
        );
    }

    #[test]
    fn rejects_out_of_range_sample_ratio() {
        for sample_ratio in ["0.0", "1.5", "-0.1"] {
            let toml_text = fixture_with_opentelemetry(&format!(
                "[opentelemetry]\nendpoint = \"http://collector.local:4318/v1/traces\"\nsample_ratio = {sample_ratio}"
            ));
            assert_eq!(
                rejection(&toml_text),
                (
                    "opentelemetry.sample_ratio".to_owned(),
                    "must be greater than 0 and at most 1"
                )
            );
        }
    }

    #[test]
    fn rejects_unparseable_url() {
        let toml_text = edited(
            FIXTURE,
            "https://hayahora.futbol/estado/blocked-any.txt",
            "not a url",
        );
        match toml_text.parse::<Config>() {
            Err(ConfigError(ErrorKind::Unparseable { field, .. })) => {
                assert_eq!(field, "blocklist.feeds[0]");
            }
            other => panic!("expected an invalid URL, got {other:?}"),
        }
    }
}
