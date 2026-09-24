//! The binary's subscriber: log events go to stderr, filtered by level and
//! target, and spans to the trace exporter under a filter of their own. With
//! trace export on, a `warn` or `error` marks its span failed, and a log line
//! inside a sampled trace names the trace.

use std::fmt::Write as _;
use std::io::{self, IsTerminal};
use std::sync::{Arc, OnceLock};

use clap::ValueEnum;
use opentelemetry::global;
use opentelemetry::trace::{Status, TraceContextExt, TraceId};
use regate53::TraceExport;
use tracing::dispatcher::WeakDispatch;
use tracing::field::{Field, Visit};
use tracing::span::Id;
use tracing::{Dispatch, Event, Level, Subscriber};
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
use tracing_subscriber::fmt::{self, FmtContext};
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::prelude::*;
use tracing_subscriber::registry::LookupSpan;

/// Our own target; everything else is a dependency.
const CRATE_TARGET: &str = "regate53";

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    /// Dependencies stay quiet at `info`, where hickory logs every query.
    fn for_dependencies(self) -> Level {
        match self {
            Self::Info => Level::WARN,
            level => level.into(),
        }
    }
}

impl From<LogLevel> for Level {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Trace => Self::TRACE,
            LogLevel::Debug => Self::DEBUG,
            LogLevel::Info => Self::INFO,
            LogLevel::Warn => Self::WARN,
            LogLevel::Error => Self::ERROR,
        }
    }
}

/// Installs the global subscriber. ANSI colors only reach a terminal, so
/// journald gets no escape codes.
///
/// The `OTel` bridge is added only with a `trace_export`, since it builds
/// every span's attributes whether or not a real tracer is behind it, which
/// would cost each query for nothing. It reads back the tracer
/// `install_tracing` installed before this ran.
pub(crate) fn init(level: LogLevel, trace_export: Option<&TraceExport>) {
    let subscriber_dispatch = SubscriberDispatch::default();
    let otel_layer = trace_export.map(|trace_export| {
        tracing_opentelemetry::layer()
            .with_tracer(global::tracer(CRATE_TARGET))
            .with_filter(trace_filter(trace_export.exports_dependency_events()))
    });
    let failure_status_layer = trace_export.map(|_| FailureStatusLayer {
        subscriber_dispatch: subscriber_dispatch.clone(),
    });
    let dispatch = Dispatch::new(
        tracing_subscriber::registry()
            .with(
                fmt::layer()
                    .event_format(WithTraceId {
                        inner: fmt::format(),
                        subscriber_dispatch: subscriber_dispatch.clone(),
                    })
                    .with_writer(io::stderr)
                    .with_ansi(io::stderr().is_terminal())
                    .with_filter(log_filter(level)),
            )
            .with(otel_layer)
            .with(failure_status_layer),
    );
    subscriber_dispatch.fill(&dispatch);
    dispatch.init();
}

/// The installed subscriber, for reading span contexts from inside its own
/// callbacks, where `tracing`'s default dispatcher reads as none. Filled
/// once the subscriber is built; weak, since the subscriber holds it.
#[derive(Debug, Clone, Default)]
struct SubscriberDispatch(Arc<OnceLock<WeakDispatch>>);

impl SubscriberDispatch {
    fn fill(&self, dispatch: &Dispatch) {
        // Filled once, before the subscriber sees any event.
        let _ = self.0.set(dispatch.downgrade());
    }

    /// `None` without trace export, and outside the `OTel` layer's spans.
    fn otel_context(&self, span_id: &Id) -> Option<opentelemetry::Context> {
        let dispatch = self.0.get()?.upgrade()?;
        tracing_opentelemetry::get_otel_context(span_id, &dispatch)
    }
}

/// Marks a span `status=error` when a `warn` or `error` fires inside it, with
/// the event's message as the description: `warn` is a failure handled
/// where it happens, so the span it lands in is the one that failed. Only
/// the innermost span, as OpenTelemetry expects; a trace search for
/// `status=error` still finds the trace.
#[derive(Debug)]
struct FailureStatusLayer {
    subscriber_dispatch: SubscriberDispatch,
}

impl<S> Layer<S> for FailureStatusLayer
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
{
    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        // Less severe levels compare greater.
        if *event.metadata().level() > Level::WARN {
            return;
        }
        let Some(span) = ctx.event_span(event) else {
            return;
        };
        let Some(otel_context) = self.subscriber_dispatch.otel_context(&span.id()) else {
            return;
        };
        let mut message = MessageText::default();
        event.record(&mut message);
        otel_context.span().set_status(Status::error(message.0));
    }
}

#[derive(Debug, Default)]
struct MessageText(String);

impl Visit for MessageText {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        }
    }
}

/// Appends ` trace_id=<32 hex digits>` to a line logged inside a sampled
/// trace, which Grafana turns into a link from Loki to Tempo. An unsampled
/// trace's ID would link to nothing. Not on a terminal: the line is built
/// in a buffer first, and `tracing-subscriber` gives a buffer no colours.
#[derive(Debug)]
struct WithTraceId<F> {
    inner: F,
    subscriber_dispatch: SubscriberDispatch,
}

impl<F> WithTraceId<F> {
    fn sampled_trace_id<S, N>(&self, ctx: &FmtContext<'_, S, N>) -> Option<TraceId>
    where
        S: Subscriber + for<'lookup> LookupSpan<'lookup>,
        N: for<'writer> FormatFields<'writer> + 'static,
    {
        // Any span of the trace names it, so the log filter's choice is fine.
        let span = ctx.parent_span()?;
        let otel_context = self.subscriber_dispatch.otel_context(&span.id())?;
        let otel_span = otel_context.span();
        let span_context = otel_span.span_context();
        span_context.is_sampled().then(|| span_context.trace_id())
    }
}

impl<S, N, F> FormatEvent<S, N> for WithTraceId<F>
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
    N: for<'writer> FormatFields<'writer> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> std::fmt::Result {
        let trace_id = if writer.has_ansi_escapes() {
            None
        } else {
            self.sampled_trace_id(ctx)
        };
        let Some(trace_id) = trace_id else {
            return self.inner.format_event(ctx, writer, event);
        };
        let mut line = String::new();
        self.inner
            .format_event(ctx, Writer::new(&mut line), event)?;
        let line = line.strip_suffix('\n').unwrap_or(&line);
        writeln!(writer, "{line} trace_id={trace_id}")
    }
}

/// What reaches stderr: `level` for our targets and, under `info`, `warn`
/// for dependencies.
fn log_filter(level: LogLevel) -> Targets {
    Targets::new()
        .with_default(level.for_dependencies())
        .with_target(CRATE_TARGET, Level::from(level))
}

/// What reaches the trace exporter, whatever `-l` is: every span of ours,
/// all of which are `debug` or above, so a trace always holds the whole
/// tree. Dependencies open no spans, so they only add events to ours: their
/// warnings, or with `dependency_events` their `debug` detail too.
fn trace_filter(dependency_events: bool) -> Targets {
    let dependency_level = if dependency_events {
        Level::DEBUG
    } else {
        Level::WARN
    };
    Targets::new()
        .with_default(dependency_level)
        .with_target(CRATE_TARGET, Level::DEBUG)
}

#[cfg(test)]
mod tests {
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
}
