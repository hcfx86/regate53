use super::*;

/// Owned by this test, not `config`'s: only `[opentelemetry]` varies.
const FIXTURE: &str = r#"
[server]
listen = ["0.0.0.0:0"]
tcp_idle_timeout = "5s"

[upstream]
servers = ["8.8.8.8:53"]
timeout = "2s"

[cloudflare]
ranges = ["https://www.cloudflare.com/ips-v4"]
refresh = "24h"

[blocklist]
feeds = ["https://hayahora.futbol/estado/blocked-any.txt"]
refresh = "3m"

[pool]
size = 8
refresh = "5m"
probe_hosts = ["cloudflare.com"]
probe_timeout = "3s"

[resolver]
rewritten_ttl = "60s"
warm_set_size = 512

[cache]
size = 10000

[metrics]
listen = "127.0.0.1:0"
"#;

#[test]
fn install_tracing_is_a_no_op_without_opentelemetry_section() {
    let config: Config = FIXTURE.parse().unwrap();
    assert!(install_tracing(&config).unwrap().is_none());
}

#[test]
fn install_tracing_hands_back_a_handle_when_configured() {
    let toml_text = format!(
        "{FIXTURE}\n[opentelemetry]\nendpoint = \"http://127.0.0.1:4318/v1/traces\"\nsample_ratio = 1.0\n"
    );
    let config: Config = toml_text.parse().unwrap();

    let trace_export = install_tracing(&config).unwrap();

    trace_export
        .expect("configuring `[opentelemetry]` installs trace export")
        .shutdown();
}
