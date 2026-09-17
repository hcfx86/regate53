//! DNS forwarder that swaps blocked Cloudflare edge IPs for working ones.

mod app;
mod blocklist;
mod cloudflare;
mod config;
mod error;
mod http;
mod pool;
mod resolver;
mod server;
mod upstream;

pub use app::run;
pub use config::{Config, ConfigError};
pub use error::{Error, ErrorChain};
