//! Exports traces to an OpenTelemetry collector over OTLP/HTTP.

mod error;
mod sampler;

use opentelemetry::global;
use opentelemetry_otlp::{Protocol, SpanExporter, WithExportConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing::warn;

use crate::error::ErrorChain;
use crate::http::Url;
pub(crate) use error::{Result, TelemetryError};

/// Without this, the SDK's default resource detector reports
/// `unknown_service:regate53` as `service.name`.
const SERVICE_NAME: &str = "regate53";

/// Optional: without an `[opentelemetry]` section, tracing stays local to
/// stderr.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq))]
pub(crate) struct Settings {
    /// The collector's OTLP/HTTP traces endpoint. HTTP or HTTPS: a
    /// collector is typically a private destination, unlike the public
    /// feeds that require HTTPS.
    pub(crate) endpoint: Url,
    /// Fraction of queries traced, in `(0, 1]`.
    pub(crate) sample_ratio: f64,
    /// Whether traces also carry dependencies' `debug` events, such as
    /// reqwest's connection steps, under the span that caused them.
    pub(crate) dependency_events: bool,
}

/// Keeps the installed tracer provider reachable so its last spans can be
/// flushed. The global registry stores the provider in a `static` that is
/// never dropped, so nothing else can ever shut the batch processor down.
#[derive(Debug)]
pub struct TraceExport {
    tracer_provider: SdkTracerProvider,
    dependency_events: bool,
}

impl TraceExport {
    /// Whether the subscriber should hand dependencies' `debug` events to
    /// the exporter as well as ours. `Config` isn't readable outside the
    /// crate, so the handle carries it to `main`.
    #[must_use]
    pub fn exports_dependency_events(&self) -> bool {
        self.dependency_events
    }

    /// Exports whatever the batch processor still holds. It exports on a
    /// timer, so without this the last seconds before a shutdown — the ones
    /// worth having — die with the process.
    ///
    /// A failure costs only those spans, so it is logged, not returned.
    pub fn shutdown(self) {
        if let Err(err) = self.tracer_provider.shutdown() {
            warn!(error = %ErrorChain(&err), "failed to flush traces");
        }
    }
}

/// Installs the global `OTel` tracer provider, returning the handle that
/// flushes it on shutdown, or `None` if `settings` is `None`, which leaves
/// the default no-op provider in place.
///
/// Call once, from `main`, before `logging::init` builds the subscriber
/// that reads back the tracer this installs: `tracing_opentelemetry`
/// snapshots its tracer at construction, so installing the provider later
/// would have no effect on the spans that subscriber emits.
///
/// Logs nothing, since no subscriber exists yet; `main` reports the outcome
/// once logging is live.
///
/// # Errors
///
/// Fails if the OTLP exporter's HTTP client can't be built, such as when
/// the system has no CA certificates. Never fails because the collector is
/// unreachable: the exporter connects lazily, per export batch.
pub(crate) fn install(settings: Option<Settings>) -> Result<Option<TraceExport>> {
    let Some(Settings {
        endpoint,
        sample_ratio,
        dependency_events,
    }) = settings
    else {
        return Ok(None);
    };

    let exporter = SpanExporter::builder()
        .with_http()
        .with_endpoint(endpoint.to_string())
        .with_protocol(Protocol::HttpBinary)
        .build()
        .map_err(|source| TelemetryError::Build { source })?;

    let resource = Resource::builder().with_service_name(SERVICE_NAME).build();
    let tracer_provider = SdkTracerProvider::builder()
        .with_resource(resource)
        .with_sampler(sampler::prioritized(sample_ratio))
        .with_batch_exporter(exporter)
        .build();

    global::set_tracer_provider(tracer_provider.clone());
    Ok(Some(TraceExport {
        tracer_provider,
        dependency_events,
    }))
}

#[cfg(test)]
mod tests {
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
}
