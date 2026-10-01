use std::num::NonZeroU32;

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

/// Anything lower is served as 512 anyway, so a ceiling under it would not
/// be the one in force.
#[test]
fn rejects_a_udp_payload_max_below_the_edns_floor() {
    for value in ["0", "511"] {
        assert_eq!(
            rejection(&edited(
                FIXTURE,
                "udp_payload_max = 1400",
                &format!("udp_payload_max = {value}")
            )),
            ("server.udp_payload_max".to_owned(), "must be at least 512")
        );
    }
}

#[test]
fn accepts_the_edns_floor_as_a_udp_payload_max() {
    let config: Config = edited(FIXTURE, "udp_payload_max = 1400", "udp_payload_max = 512")
        .parse()
        .unwrap();

    assert_eq!(config.server().udp_payload_max, 512);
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

/// The whole section, so a bad value inside it is reported rather than
/// quietly leaving the limit off.
const RATELIMIT_SECTION: &str = "[ratelimit]\nresponses_per_second = 20\nnegative_responses_per_second = 5\nwindow = \"15s\"\nslip = 2\n\n[metrics]";

fn fixture_with_ratelimit(from: &str, to: &str) -> String {
    let with_section = edited(FIXTURE, "[metrics]", RATELIMIT_SECTION);
    edited(&with_section, from, to)
}

#[test]
fn rejects_rates_of_zero() {
    for (from, to, field) in [
        (
            "responses_per_second = 20",
            "responses_per_second = 0",
            "ratelimit.responses_per_second",
        ),
        (
            "negative_responses_per_second = 5",
            "negative_responses_per_second = 0",
            "ratelimit.negative_responses_per_second",
        ),
    ] {
        assert_eq!(
            rejection(&fixture_with_ratelimit(from, to)),
            (field.to_owned(), "must be greater than 0")
        );
    }
}

#[test]
fn rejects_a_zero_ratelimit_window() {
    assert_eq!(
        rejection(&fixture_with_ratelimit(
            r#"window = "15s""#,
            r#"window = "0s""#
        )),
        ("ratelimit.window".to_owned(), "must not be zero")
    );
}

/// A budget holding under one reply refuses every one, a client's first
/// included, so the window is checked against both rates rather than only
/// against zero.
#[test]
fn rejects_a_budget_holding_less_than_one_reply() {
    for (window, field) in [
        ("10ms", "ratelimit.responses_per_second"),
        ("100ms", "ratelimit.negative_responses_per_second"),
    ] {
        assert_eq!(
            rejection(&fixture_with_ratelimit(
                r#"window = "15s""#,
                &format!(r#"window = "{window}""#)
            )),
            (
                field.to_owned(),
                "must allow at least one reply in `ratelimit.window`"
            ),
            "{window}"
        );
    }
}

/// The boundary is one whole reply, which a burst of exactly one is.
#[test]
fn accepts_a_budget_holding_exactly_one_reply() {
    let toml_text = edited(
        &fixture_with_ratelimit(
            "negative_responses_per_second = 5",
            "negative_responses_per_second = 1",
        ),
        r#"window = "15s""#,
        r#"window = "1s""#,
    );

    let config: Config = toml_text.parse().unwrap();

    assert_eq!(
        config
            .ratelimit()
            .map(|settings| settings.negative_responses_per_second),
        NonZeroU32::new(1)
    );
}

/// 0 is the setting that drops every reply over the limit rather than
/// letting a share through truncated.
#[test]
fn accepts_a_slip_of_zero() {
    let config: Config = fixture_with_ratelimit("slip = 2", "slip = 0")
        .parse()
        .unwrap();

    assert_eq!(config.ratelimit().map(|settings| settings.slip), Some(0));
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
