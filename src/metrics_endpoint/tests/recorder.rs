use metrics::histogram;

use super::*;

#[test]
fn reports_the_running_version() {
    let rendered = handle().unwrap().render();
    let expected = format!(
        r#"regate53_build_info{{version="{}"}} 1"#,
        env!("GIT_VERSION")
    );

    assert!(rendered.contains(&expected), "missing in:\n{rendered}");
}

#[test]
fn seconds_metrics_are_histograms() {
    let recorder_handle = handle().unwrap();
    histogram!("regate53_metrics_endpoint_test_seconds").record(0.012);

    let rendered = recorder_handle.render();

    assert!(
        rendered.contains(r#"regate53_metrics_endpoint_test_seconds_bucket{le="0.025"} 1"#),
        "not a histogram:\n{rendered}"
    );
}
