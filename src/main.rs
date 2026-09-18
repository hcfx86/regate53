use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use regate53::{Config, ErrorChain};
use tokio::signal::unix::{SignalKind, signal};
use tracing::{Level, error, info};

/// The version reported by `git describe`, embedded by `build.rs`.
const VERSION: &str = env!("GIT_VERSION");

/// DNS forwarder that swaps blocked Cloudflare edge IPs for working ones.
#[derive(Debug, Parser)]
#[command(version = VERSION)]
struct Cli {
    /// Path to the TOML config file
    #[arg(short, long, value_name = "PATH")]
    config: PathBuf,

    /// Lowest level of log events to print
    #[arg(short, long, value_enum, default_value_t = LogLevel::Info)]
    log_level: LogLevel,
}

/// The `--log-level` values, mapping to [`Level`].
#[derive(Debug, Clone, Copy, ValueEnum)]
enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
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

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_max_level(Level::from(cli.log_level))
        .with_writer(io::stderr)
        .with_ansi(io::stderr().is_terminal())
        .init();

    info!(version = %VERSION, "starting regate53");

    let config = match Config::load(&cli.config) {
        Ok(config) => config,
        Err(err) => {
            error!(error = %ErrorChain(&err), "failed to load config");
            return ExitCode::FAILURE;
        }
    };
    info!(path = %cli.config.display(), "loaded config");

    if let Err(err) = regate53::run(config, shutdown()).await {
        error!(error = %ErrorChain(&err), "failed while serving");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

/// Resolves on SIGINT or SIGTERM, whichever arrives first.
async fn shutdown() {
    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(terminate) => terminate,
        Err(err) => {
            // Without SIGTERM the service manager cannot stop us cleanly, so
            // this is worth reporting even though SIGINT still works.
            error!(error = %ErrorChain(&err), "failed to listen for SIGTERM");
            return;
        }
    };

    tokio::select! {
        result = tokio::signal::ctrl_c() => match result {
            Ok(()) => info!(signal = %"SIGINT", "received shutdown signal"),
            Err(err) => error!(error = %ErrorChain(&err), "failed to listen for SIGINT"),
        },
        _ = terminate.recv() => info!(signal = %"SIGTERM", "received shutdown signal"),
    }
}
