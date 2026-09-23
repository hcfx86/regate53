//! DNS forwarder that swaps blocked Cloudflare edge IPs for working ones.

mod app;
mod blocklist;
mod cache;
mod cloudflare;
mod config;
mod error;
mod http;
mod metrics_endpoint;
mod policy;
mod pool;
mod resolver;
mod server;
mod telemetry;
mod upstream;

pub use app::{install_tracing, run};
pub use config::{Config, ConfigError};
pub use error::{Error, ErrorChain};
pub use telemetry::TraceExport;
