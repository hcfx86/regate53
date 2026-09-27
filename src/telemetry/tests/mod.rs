use super::*;

#[test]
fn is_a_no_op_when_unconfigured() {
    assert!(install(None).unwrap().is_none());
}

#[test]
fn installs_a_flushable_export_when_configured() {
    let settings = Settings {
        endpoint: "http://127.0.0.1:4318/v1/traces".parse().unwrap(),
        sample_ratio: 1.0,
        dependency_events: true,
    };

    let trace_export = install(Some(settings))
        .unwrap()
        .expect("configuring `[opentelemetry]` installs trace export");

    assert!(trace_export.exports_dependency_events());
    // Also stops the batch processor's thread rather than leaving it
    // exporting for the rest of the test run.
    trace_export.shutdown();
}
