use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::trace::{InMemorySpanExporter, Sampler, SdkTracerProvider, SpanData};

use super::*;

#[test]
fn dependencies_are_capped_at_warn_only_under_info() {
    assert_eq!(LogLevel::Info.for_dependencies(), Level::WARN);
    assert_eq!(LogLevel::Debug.for_dependencies(), Level::DEBUG);
    assert_eq!(LogLevel::Trace.for_dependencies(), Level::TRACE);
    assert_eq!(LogLevel::Error.for_dependencies(), Level::ERROR);
}

#[test]
fn traces_keep_debug_spans_that_the_log_filters_out() {
    let log_filter = log_filter(LogLevel::Warn);
    let trace_filter = trace_filter(false);

    assert!(!log_filter.would_enable("regate53::upstream", &Level::DEBUG));
    assert!(trace_filter.would_enable("regate53::upstream", &Level::DEBUG));
    assert!(!trace_filter.would_enable("regate53::upstream", &Level::TRACE));
}

#[test]
fn traces_take_only_warnings_from_dependencies_by_default() {
    let trace_filter = trace_filter(false);

    assert!(trace_filter.would_enable("hickory_net", &Level::WARN));
    assert!(!trace_filter.would_enable("hickory_net", &Level::INFO));
}

#[test]
fn traces_take_dependency_debug_events_when_asked() {
    let trace_filter = trace_filter(true);

    assert!(trace_filter.would_enable("hickory_net", &Level::DEBUG));
    assert!(!trace_filter.would_enable("hickory_net", &Level::TRACE));
}

/// Log lines written to memory, as the subscriber writes them to stderr.
#[derive(Clone, Default)]
struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

impl io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What `emit` logged and exported under `init`'s layers, with `sampler`
/// deciding the traces and `ansi` standing for a terminal.
fn capture(sampler: Sampler, ansi: bool, emit: impl FnOnce()) -> (String, Vec<SpanData>) {
    let exporter = InMemorySpanExporter::default();
    let tracer_provider = SdkTracerProvider::builder()
        .with_sampler(sampler)
        .with_simple_exporter(exporter.clone())
        .build();
    let log = LogBuffer::default();
    let subscriber_dispatch = SubscriberDispatch::default();
    let log_writer = log.clone();
    let dispatch = Dispatch::new(
        tracing_subscriber::registry()
            .with(
                fmt::layer()
                    .event_format(WithTraceId {
                        inner: fmt::format(),
                        subscriber_dispatch: subscriber_dispatch.clone(),
                    })
                    .with_writer(move || log_writer.clone())
                    .with_ansi(ansi),
            )
            .with(tracing_opentelemetry::layer().with_tracer(tracer_provider.tracer("test")))
            .with(FailureStatusLayer {
                subscriber_dispatch: subscriber_dispatch.clone(),
            }),
    );
    subscriber_dispatch.fill(&dispatch);

    tracing::dispatcher::with_default(&dispatch, emit);

    let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (log, exporter.get_finished_spans().unwrap())
}

fn exported<'spans>(spans: &'spans [SpanData], name: &str) -> &'spans SpanData {
    spans.iter().find(|span| span.name == name).unwrap()
}

#[test]
fn a_warning_marks_only_its_own_span_failed() {
    let (_, spans) = capture(Sampler::AlwaysOn, false, || {
        tracing::info_span!("round").in_scope(|| {
            tracing::info!("round started");
            tracing::info_span!("attempt").in_scope(|| tracing::warn!("attempt failed"));
        });
    });

    assert_eq!(
        exported(&spans, "attempt").status,
        Status::error("attempt failed")
    );
    assert_eq!(exported(&spans, "round").status, Status::Unset);
}

#[test]
fn an_error_marks_its_span_failed() {
    let (_, spans) = capture(Sampler::AlwaysOn, false, || {
        tracing::info_span!("round").in_scope(|| tracing::error!("round failed"));
    });

    assert_eq!(
        exported(&spans, "round").status,
        Status::error("round failed")
    );
}

#[test]
fn a_line_in_a_sampled_trace_names_it() {
    let (log, spans) = capture(Sampler::AlwaysOn, false, || {
        tracing::info_span!("round").in_scope(|| tracing::info!("round started"));
    });

    let trace_id = exported(&spans, "round").span_context.trace_id();
    assert!(
        log.ends_with(&format!("round started trace_id={trace_id}\n")),
        "{log}"
    );
    assert_eq!(log.lines().count(), 1, "{log}");
}

#[test]
fn a_line_in_an_unsampled_trace_names_none() {
    let (log, _) = capture(Sampler::AlwaysOff, false, || {
        tracing::info_span!("round").in_scope(|| tracing::info!("round started"));
    });

    assert!(log.ends_with("round started\n"), "{log}");
}

#[test]
fn a_line_outside_any_span_names_none() {
    let (log, _) = capture(Sampler::AlwaysOn, false, || tracing::info!("started"));

    assert!(log.ends_with("started\n"), "{log}");
}

#[test]
fn a_terminal_line_names_no_trace() {
    let (log, _) = capture(Sampler::AlwaysOn, true, || {
        tracing::info_span!("round").in_scope(|| tracing::info!("round started"));
    });

    assert!(!log.contains("trace_id="), "{log}");
}
