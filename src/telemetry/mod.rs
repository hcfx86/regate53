//! The process's metrics recorder, and the `/metrics` endpoint serving it to
//! Prometheus.

mod error;
mod recorder;
mod scrape;

use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::time::Duration;

use metrics_exporter_prometheus::PrometheusHandle;
use tokio::net::TcpListener;
use tokio::time::interval;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::error::ErrorChain;
pub(crate) use error::{Result, TelemetryError};

/// The interval the exporter's own listener uses.
const UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// Where `/metrics` is served.
    pub(crate) listen: SocketAddr,
}

/// A bound `/metrics` listener.
#[derive(Debug)]
pub(crate) struct Endpoint {
    addr: SocketAddr,
    scrape_listener: TcpListener,
    recorder_handle: PrometheusHandle,
}

impl Endpoint {
    /// Installs the process's recorder if this is the first endpoint, and
    /// binds `settings.listen` up front so a port in use fails startup.
    ///
    /// # Errors
    ///
    /// Fails if the recorder can't be installed or the address can't be bound.
    pub(crate) fn bind(settings: Settings) -> Result<Self> {
        let Settings { listen: addr } = settings;
        let recorder_handle = recorder::handle()?;
        let scrape_listener =
            bind_tcp(addr).map_err(|source| TelemetryError::Bind { addr, source })?;
        info!(%addr, "serving metrics");

        Ok(Self {
            addr,
            scrape_listener,
            recorder_handle,
        })
    }

    /// For supervision and logs, such as `metrics listener 127.0.0.1:30154`.
    pub(crate) fn name(&self) -> String {
        format!("metrics listener {}", self.addr)
    }

    /// Serves scrapes until `shutdown` is cancelled.
    pub(crate) async fn serve(self, shutdown: CancellationToken) {
        tokio::select! {
            () = shutdown.cancelled() => {}
            () = run_upkeep(&self.recorder_handle) => {}
            () = serve_scrapes(&self.scrape_listener, &self.recorder_handle) => {}
        }
    }
}

/// The recorder needs this periodically to keep histograms current and
/// bounded.
async fn run_upkeep(recorder_handle: &PrometheusHandle) {
    let mut upkeep_ticks = interval(UPKEEP_INTERVAL);
    loop {
        upkeep_ticks.tick().await;
        recorder_handle.run_upkeep();
    }
}

/// One scrape at a time: they're rare and quick, and each connection closes
/// after its response.
async fn serve_scrapes(scrape_listener: &TcpListener, recorder_handle: &PrometheusHandle) {
    loop {
        match scrape_listener.accept().await {
            Ok((stream, client)) => scrape::serve(stream, client, recorder_handle).await,
            Err(err) => warn!(error = %ErrorChain(&err), "failed to accept metrics connection"),
        }
    }
}

fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let listener = StdTcpListener::bind(addr)?;
    // tokio requires a non-blocking socket.
    listener.set_nonblocking(true)?;
    TcpListener::from_std(listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_address_in_use_fails_to_bind() {
        let taken = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap();

        let Err(err) = Endpoint::bind(Settings { listen: addr }) else {
            panic!("binding a taken address should fail");
        };
        assert!(matches!(err, TelemetryError::Bind { addr: failed, .. } if failed == addr));
    }
}
