//! The binary's subscriber: log events go to stderr, filtered by level and
//! target, and spans to the trace exporter under a filter of their own.

use std::io::{self, IsTerminal};

use clap::ValueEnum;
use opentelemetry::global;
use regate53::TraceExport;
use tracing::Level;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt;
use tracing_subscriber::prelude::*;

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
    let otel_layer = trace_export.map(|trace_export| {
        tracing_opentelemetry::layer()
            .with_tracer(global::tracer(CRATE_TARGET))
            .with_filter(trace_filter(trace_export.exports_dependency_events()))
    });
    tracing_subscriber::registry()
        .with(
            fmt::layer()
                .with_writer(io::stderr)
                .with_ansi(io::stderr().is_terminal())
                .with_filter(log_filter(level)),
        )
        .with(otel_layer)
        .init();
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
}
