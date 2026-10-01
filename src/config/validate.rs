//! Turns the parsed config file into each module's `Settings`, rejecting
//! values their types can't rule out.

use std::num::{NonZeroU32, NonZeroUsize};
use std::time::Duration;

use tracing::trace;

use super::Config;
use super::error::{ConfigError, ErrorKind, Result};
use super::file::{
    BlocklistSection, CacheSection, CloudflareSection, ConfigFile, DohSection, DotSection,
    MetricsSection, OpenTelemetrySection, PoolSection, RateLimitSection, ResolverSection,
    ServerSection, TlsSection, UpstreamSection,
};
use crate::http::{ProbeHost, Url};
use crate::{
    blocklist, cache, cloudflare, metrics_endpoint, pool, ratelimit, resolver, server, telemetry,
    upstream,
};

pub(super) fn validate(config_file: ConfigFile) -> Result<Config> {
    trace!("validating config");
    Ok(Config {
        server: server_settings(config_file.server)?,
        upstream: upstream_settings(config_file.upstream)?,
        cloudflare: cloudflare_settings(config_file.cloudflare)?,
        blocklist: blocklist_settings(config_file.blocklist)?,
        pool: pool_settings(config_file.pool)?,
        resolver: resolver_settings(&config_file.resolver)?,
        cache: cache_settings(&config_file.cache)?,
        metrics_endpoint: metrics_endpoint_settings(&config_file.metrics),
        ratelimit: ratelimit_settings(config_file.ratelimit)?,
        telemetry: telemetry_settings(config_file.opentelemetry)?,
    })
}

fn server_settings(section: ServerSection) -> Result<server::Settings> {
    Ok(server::Settings {
        listen: non_empty("server.listen", section.listen)?,
        // Zero would close every connection before its first query arrives.
        tcp_idle_timeout: non_zero_duration("server.tcp_idle_timeout", section.tcp_idle_timeout)?,
        udp_payload_max: udp_payload_max("server.udp_payload_max", section.udp_payload_max)?,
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

/// RFC 6891 §6.2.3 treats anything under 512 as 512, and hickory raises it
/// on the way out, so a smaller ceiling would not be the one served.
fn udp_payload_max(field: &str, value: u16) -> Result<u16> {
    if value < 512 {
        return Err(invalid(field, "must be at least 512"));
    }
    Ok(value)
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

fn resolver_settings(section: &ResolverSection) -> Result<resolver::Settings> {
    // DNS TTLs are whole seconds, so anything shorter would round down to 0.
    if section.rewritten_ttl < Duration::from_secs(1) {
        return Err(invalid("resolver.rewritten_ttl", "must be at least 1s"));
    }
    Ok(resolver::Settings {
        rewritten_ttl: section.rewritten_ttl,
        warm_set_size: non_zero_usize("resolver.warm_set_size", section.warm_set_size)?,
    })
}

fn cache_settings(section: &CacheSection) -> Result<cache::Settings> {
    Ok(cache::Settings {
        size: non_zero_usize("cache.size", section.size)?,
    })
}

/// Serde has already parsed the one address; nothing is left to check.
fn metrics_endpoint_settings(section: &MetricsSection) -> metrics_endpoint::Settings {
    metrics_endpoint::Settings {
        listen: section.listen,
    }
}

fn ratelimit_settings(section: Option<RateLimitSection>) -> Result<Option<ratelimit::Settings>> {
    section
        .map(|section| {
            // Zero would leave no budget to spend at all.
            let window = non_zero_duration("ratelimit.window", section.window)?;
            Ok(ratelimit::Settings {
                responses_per_second: budget_rate(
                    "ratelimit.responses_per_second",
                    section.responses_per_second,
                    window,
                )?,
                negative_responses_per_second: budget_rate(
                    "ratelimit.negative_responses_per_second",
                    section.negative_responses_per_second,
                    window,
                )?,
                window,
                slip: section.slip,
            })
        })
        .transpose()
}

/// A budget holds `value × window` replies, so under one reply it would
/// refuse every one, the first a client ever asks for included.
fn budget_rate(field: &str, value: u32, window: Duration) -> Result<NonZeroU32> {
    let per_second = non_zero_u32(field, value)?;
    if f64::from(per_second.get()) * window.as_secs_f64() < 1.0 {
        return Err(invalid(
            field,
            "must allow at least one reply in `ratelimit.window`",
        ));
    }
    Ok(per_second)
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

fn non_zero_u32(field: &str, value: u32) -> Result<NonZeroU32> {
    NonZeroU32::new(value).ok_or_else(|| invalid(field, "must be greater than 0"))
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
#[path = "tests/validate.rs"]
mod tests;
