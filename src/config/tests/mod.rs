use std::num::{NonZeroU32, NonZeroUsize};
use std::time::Duration;

use super::*;

/// Only required to parse, since it is meant to be edited.
const EXAMPLE: &str = include_str!("../../../regate53.example.toml");

/// Owned by the tests, so editing the example can't break exact-value
/// assertions.
pub(super) const FIXTURE: &str = r#"
[server]
listen = ["0.0.0.0:53", "[::]:53"]
tcp_idle_timeout = "5s"
udp_payload_max = 1400

[upstream]
servers = ["8.8.8.8:53", "1.1.1.1:53"]
timeout = "2s"

[cloudflare]
ranges = ["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"]
refresh = "24h"

[blocklist]
feeds = ["https://hayahora.futbol/estado/blocked-any.txt"]
refresh = "3m"

[pool]
size = 8
refresh = "5m"
probe_hosts = ["hono.dev", "esm.sh"]
probe_timeout = "3s"

[resolver]
rewritten_ttl = "60s"
warm_set_size = 512

[cache]
size = 10000

[metrics]
listen = "127.0.0.1:30154"
"#;

/// `from` must occur exactly once, so a stale edit fails instead of
/// silently changing nothing.
pub(super) fn edited(toml_text: &str, from: &str, to: &str) -> String {
    assert_eq!(
        toml_text.matches(from).count(),
        1,
        "`{from}` must occur once"
    );
    toml_text.replace(from, to)
}

fn parse_error(toml_text: &str) -> String {
    match toml_text.parse::<Config>() {
        Err(ConfigError(ErrorKind::Parse { source })) => source.to_string(),
        other => panic!("expected a parse error, got {other:?}"),
    }
}

#[test]
fn example_config_is_valid() {
    let config: Config = EXAMPLE.parse().unwrap();

    assert!(!config.server().listen.is_empty());
    assert!(!config.upstream().servers.is_empty());
}

#[test]
fn parses_every_setting() {
    let config: Config = FIXTURE.parse().unwrap();

    assert_eq!(
        config.server(),
        &server::Settings {
            listen: vec!["0.0.0.0:53".parse().unwrap(), "[::]:53".parse().unwrap()],
            tcp_idle_timeout: Duration::from_secs(5),
            udp_payload_max: 1400,
            encrypted: None,
        }
    );
    assert_eq!(
        config.upstream(),
        &upstream::Settings {
            servers: vec!["8.8.8.8:53".parse().unwrap(), "1.1.1.1:53".parse().unwrap()],
            timeout: Duration::from_secs(2),
        }
    );
    assert_eq!(
        config.cloudflare(),
        &cloudflare::Settings {
            ranges: vec![
                "https://www.cloudflare.com/ips-v4".parse().unwrap(),
                "https://www.cloudflare.com/ips-v6".parse().unwrap(),
            ],
            refresh: Duration::from_hours(24),
        }
    );
    assert_eq!(
        config.blocklist(),
        &blocklist::Settings {
            feeds: vec![
                "https://hayahora.futbol/estado/blocked-any.txt"
                    .parse()
                    .unwrap()
            ],
            refresh: Duration::from_mins(3),
        }
    );
    assert_eq!(
        config.pool(),
        &pool::Settings {
            size: NonZeroUsize::new(8).unwrap(),
            refresh: Duration::from_mins(5),
            probe_hosts: vec!["hono.dev".parse().unwrap(), "esm.sh".parse().unwrap()],
            probe_timeout: Duration::from_secs(3),
        }
    );
    assert_eq!(
        config.resolver(),
        &resolver::Settings {
            rewritten_ttl: Duration::from_secs(60),
            warm_set_size: NonZeroUsize::new(512).unwrap(),
        }
    );
    assert_eq!(
        config.cache(),
        &cache::Settings {
            size: NonZeroUsize::new(10000).unwrap(),
        }
    );
    assert_eq!(
        config.metrics_endpoint(),
        &metrics_endpoint::Settings {
            listen: "127.0.0.1:30154".parse().unwrap(),
        }
    );
    assert_eq!(config.telemetry(), None);
}

/// The encrypted sections, placed after every `[server]` key, since TOML
/// ends a table's keys at the next header.
pub(super) fn fixture_with_server_sections(server_sections: &str) -> String {
    edited(
        FIXTURE,
        "[upstream]",
        &format!("{server_sections}\n[upstream]"),
    )
}

pub(super) const TLS_SECTION: &str = r#"
[server.tls]
certificate = "/var/lib/acme/dns.example.com/fullchain.pem"
private_key = "/var/lib/acme/dns.example.com/key.pem"
"#;

pub(super) const DOT_SECTION: &str = r#"
[server.dot]
listen = ["0.0.0.0:853", "[::]:853"]
"#;

pub(super) const DOH_SECTION: &str = r#"
[server.doh]
listen = ["0.0.0.0:443"]
path = "/dns-query"
"#;

#[test]
fn parses_optional_dot_and_doh_sections() {
    let toml_text =
        fixture_with_server_sections(&format!("{TLS_SECTION}{DOT_SECTION}{DOH_SECTION}"));

    let config: Config = toml_text.parse().unwrap();

    assert_eq!(
        config.server().encrypted,
        Some(server::EncryptedSettings {
            tls: server::TlsSettings {
                certificate: "/var/lib/acme/dns.example.com/fullchain.pem".into(),
                private_key: "/var/lib/acme/dns.example.com/key.pem".into(),
            },
            dot: Some(server::DotSettings {
                listen: vec!["0.0.0.0:853".parse().unwrap(), "[::]:853".parse().unwrap()],
            }),
            doh: Some(server::DohSettings {
                listen: vec!["0.0.0.0:443".parse().unwrap()],
                path: "/dns-query".to_owned(),
            }),
        })
    );
}

#[test]
fn dot_and_doh_are_enabled_independently() {
    for (server_section, expect_dot, expect_doh) in
        [(DOT_SECTION, true, false), (DOH_SECTION, false, true)]
    {
        let config: Config =
            fixture_with_server_sections(&format!("{TLS_SECTION}{server_section}"))
                .parse()
                .unwrap();

        let encrypted = config.server().encrypted.as_ref().unwrap();
        assert_eq!(encrypted.dot.is_some(), expect_dot);
        assert_eq!(encrypted.doh.is_some(), expect_doh);
    }
}

#[test]
fn defaults_cache_size() {
    for (from, to) in [("[cache]\nsize = 10000\n", ""), ("size = 10000", "")] {
        let config: Config = edited(FIXTURE, from, to).parse().unwrap();

        assert_eq!(
            config.cache(),
            &cache::Settings {
                size: NonZeroUsize::new(10_000).unwrap(),
            }
        );
    }
}

#[test]
fn defaults_udp_payload_max() {
    let config: Config = edited(FIXTURE, "udp_payload_max = 1400\n", "")
        .parse()
        .unwrap();

    assert_eq!(config.server().udp_payload_max, 1232);
}

#[test]
fn parses_optional_ratelimit_section() {
    let toml_text = edited(
        FIXTURE,
        "[metrics]",
        "[ratelimit]\nresponses_per_second = 20\nnegative_responses_per_second = 5\nwindow = \"15s\"\nslip = 2\n\n[metrics]",
    );

    let config: Config = toml_text.parse().unwrap();

    assert_eq!(
        config.ratelimit(),
        Some(&ratelimit::Settings {
            responses_per_second: NonZeroU32::new(20).unwrap(),
            negative_responses_per_second: NonZeroU32::new(5).unwrap(),
            window: Duration::from_secs(15),
            slip: 2,
        })
    );
}

/// Omitting it serves every client whatever it asks for.
#[test]
fn ratelimit_is_off_when_the_section_is_absent() {
    let config: Config = FIXTURE.parse().unwrap();

    assert_eq!(config.ratelimit(), None);
}

#[test]
fn parses_optional_opentelemetry_section() {
    let toml_text = edited(
        FIXTURE,
        "[metrics]",
        "[opentelemetry]\nendpoint = \"http://collector.local:4318/v1/traces\"\nsample_ratio = 0.1\n\n[metrics]",
    );

    let config: Config = toml_text.parse().unwrap();

    assert_eq!(
        config.telemetry(),
        Some(&telemetry::Settings {
            endpoint: "http://collector.local:4318/v1/traces".parse().unwrap(),
            sample_ratio: 0.1,
            dependency_events: false,
        })
    );
}

#[test]
fn parses_opentelemetry_dependency_events() {
    let toml_text = edited(
        FIXTURE,
        "[metrics]",
        "[opentelemetry]\nendpoint = \"http://collector.local:4318/v1/traces\"\nsample_ratio = 0.1\ndependency_events = true\n\n[metrics]",
    );

    let config: Config = toml_text.parse().unwrap();

    assert!(config.telemetry().unwrap().dependency_events);
}

#[test]
fn rejects_unknown_key() {
    let toml_text = edited(FIXTURE, "size = 8", "size = 8\nsise = 8");
    assert!(parse_error(&toml_text).contains("unknown field `sise`"));
}

#[test]
fn rejects_missing_key() {
    let toml_text = edited(FIXTURE, "timeout = \"2s\"\n", "");
    assert!(parse_error(&toml_text).contains("missing field `timeout`"));
}

#[test]
fn rejects_misspelled_section() {
    let toml_text = edited(FIXTURE, "[resolver]", "[resolverr]");
    assert!(parse_error(&toml_text).contains("resolverr"));
}

#[test]
fn rejects_unparseable_socket_address() {
    let toml_text = edited(FIXTURE, "\"8.8.8.8:53\"", "\"8.8.8.8\"");
    parse_error(&toml_text);
}

#[test]
fn rejects_unparseable_duration() {
    let toml_text = edited(FIXTURE, "refresh = \"3m\"", "refresh = \"3 fortnights\"");
    parse_error(&toml_text);
}

#[test]
fn load_reports_path_of_invalid_file() {
    let path = std::env::temp_dir().join(format!("regate53-config-{}.toml", std::process::id()));
    fs::write(&path, edited(FIXTURE, "size = 8", "size = 0")).unwrap();

    let err = Config::load(&path).unwrap_err();
    fs::remove_file(&path).unwrap();

    match err.0 {
        ErrorKind::File {
            path: err_path,
            source,
        } => {
            assert_eq!(err_path, path);
            assert!(matches!(*source, ErrorKind::Invalid { .. }));
        }
        other => panic!("expected an invalid file, got {other:?}"),
    }
}

#[test]
fn load_reports_unreadable_file() {
    let path = Path::new("/nonexistent/regate53.toml");
    let err = Config::load(path).unwrap_err();
    assert!(matches!(err.0, ErrorKind::Read { path: ref p, .. } if p == path));
}
