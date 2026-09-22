use std::sync::{Arc, OnceLock};

use metrics::{describe_gauge, gauge};
use metrics_exporter_prometheus::{BuildError, Matcher, PrometheusBuilder, PrometheusHandle};

use super::error::{MetricsEndpointError, Result};

const BUILD_INFO: &str = "regate53_build_info";

/// From a single cache hit up to the TCP worst case and a slow feed fetch.
const SECONDS_BUCKETS: &[f64] = &[
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// The process's single recorder. The `metrics` facade takes one global
/// recorder, while `run` may be called many times in one process, as the
/// integration tests do.
pub(super) fn handle() -> Result<PrometheusHandle> {
    static RECORDER: OnceLock<std::result::Result<PrometheusHandle, Arc<BuildError>>> =
        OnceLock::new();

    RECORDER
        .get_or_init(|| install().map_err(Arc::new))
        .clone()
        .map_err(|source| MetricsEndpointError::Recorder { source })
}

fn install() -> std::result::Result<PrometheusHandle, BuildError> {
    // Without buckets the exporter renders summaries, which can't be
    // aggregated across instances.
    let recorder_handle = PrometheusBuilder::new()
        .set_buckets_for_metric(Matcher::Suffix("_seconds".to_owned()), SECONDS_BUCKETS)?
        .install_recorder()?;

    describe_gauge!(BUILD_INFO, "Always 1; `version` is the running version.");
    gauge!(BUILD_INFO, "version" => env!("GIT_VERSION")).set(1.0);
    Ok(recorder_handle)
}

#[cfg(test)]
mod tests {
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
}
