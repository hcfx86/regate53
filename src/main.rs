mod logging;

use std::future::Future;
use std::io;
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

    /// Validate the config file and exit instead of serving
    #[arg(long)]
    check_config: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    // Both run before logging: the subscriber snapshots the tracer installed
    // here, and neither failure could be logged before it exists.
    let config = match Config::load(&cli.config) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("failed to load config: {}", ErrorChain(&err));
            return ExitCode::FAILURE;
        }
    };
    // Before anything else starts, so a check reads the file and nothing more.
    if cli.check_config {
        println!("config file `{}` is valid", cli.config.display());
        return ExitCode::SUCCESS;
    }
    let trace_export = match regate53::install_tracing(&config) {
        Ok(trace_export) => trace_export,
        Err(err) => {
            eprintln!("failed to install trace export: {}", ErrorChain(&err));
            return ExitCode::FAILURE;
        }
    };

    logging::init(cli.log_level, trace_export.as_ref());

    info!(version = %VERSION, "starting regate53");
    info!(path = %cli.config.display(), "loaded config");
    if trace_export.is_some() {
        info!("exporting traces");
    }

    let exit_code = serve(config).await;

    // After every exit path, so a failure's own spans are exported too.
    if let Some(trace_export) = trace_export {
        trace_export.shutdown();
    }
    exit_code
}

/// Serves until a shutdown signal arrives, reporting any failure as the exit
/// code.
async fn serve(config: Config) -> ExitCode {
    // Registered before serving, so a handler that won't install fails
    // startup instead of reading as a shutdown that was never asked for.
    let shutdown_signal = match shutdown_signals() {
        Ok(shutdown_signal) => shutdown_signal,
        Err(err) => {
            error!(error = %ErrorChain(&err), "failed to listen for shutdown signals");
            return ExitCode::FAILURE;
        }
    };

    let shutdown = async move {
        let signal = shutdown_signal.await;
        info!(%signal, "received shutdown signal");
    };
    if let Err(err) = regate53::run(config, shutdown).await {
        error!(error = %ErrorChain(&err), "failed while serving");
        return ExitCode::FAILURE;
    }

    info!("stopped");
    ExitCode::SUCCESS
}

/// A future resolving with the name of the first of SIGINT and SIGTERM to
/// arrive.
///
/// # Errors
///
/// Fails if either handler can't be registered, which would otherwise leave
/// the process with no way for its service manager to stop it.
fn shutdown_signals() -> io::Result<impl Future<Output = &'static str>> {
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    Ok(async move {
        tokio::select! {
            _ = sigint.recv() => "SIGINT",
            _ = sigterm.recv() => "SIGTERM",
        }
    })
}
