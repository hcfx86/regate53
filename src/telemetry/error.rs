use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum TelemetryError {
    #[error("failed to build the OTLP span exporter")]
    Build {
        #[source]
        source: opentelemetry_otlp::ExporterBuildError,
    },
}

pub(crate) type Result<T> = std::result::Result<T, TelemetryError>;
