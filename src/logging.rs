//! The binary's log output: every event goes to stderr, filtered by level
//! and target.

use std::io::{self, IsTerminal};

use clap::ValueEnum;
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
pub(crate) fn init(level: LogLevel) {
    let target_filter = Targets::new()
        .with_default(level.for_dependencies())
        .with_target(CRATE_TARGET, Level::from(level));
    tracing_subscriber::registry()
        .with(
            fmt::layer()
                .with_writer(io::stderr)
                .with_ansi(io::stderr().is_terminal()),
        )
        .with(target_filter)
        .init();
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
}
