mod logging;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use regate53::{Config, ErrorChain};
use tokio::signal::unix::{SignalKind, signal};
use tracing::{error, info};

use crate::logging::LogLevel;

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

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    logging::init(cli.log_level);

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

    info!("stopped");
    ExitCode::SUCCESS
}

/// Resolves on SIGINT or SIGTERM, whichever arrives first.
async fn shutdown() {
    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(sigterm) => sigterm,
        Err(err) => {
            // SIGINT still works, but the service manager can't stop us cleanly.
            error!(error = %ErrorChain(&err), "failed to listen for SIGTERM");
            return;
        }
    };

    tokio::select! {
        result = tokio::signal::ctrl_c() => match result {
            Ok(()) => info!(signal = %"SIGINT", "received shutdown signal"),
            Err(err) => error!(error = %ErrorChain(&err), "failed to listen for SIGINT"),
        },
        _ = sigterm.recv() => info!(signal = %"SIGTERM", "received shutdown signal"),
    }
}
