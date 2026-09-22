//! Wiring, trait adapters, task supervision and shutdown.

mod adapters;
mod tasks;

use std::future::Future;

use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::config::Config;
use crate::error::{Error, ErrorKind};
use crate::resolver::Resolver;
use crate::server;
use crate::telemetry::Endpoint;
use crate::upstream::Upstream;
use tasks::Tasks;

/// Serves DNS until `shutdown` resolves, then stops.
///
/// # Errors
///
/// Fails if the metrics recorder can't be installed, if a DNS or metrics
/// listener can't be bound, or if a task exits or panics while the server
/// is meant to be running.
pub async fn run(config: Config, shutdown: impl Future<Output = ()>) -> Result<(), Error> {
    // First, so the recorder is installed before any module records.
    let metrics_endpoint = Endpoint::bind(*config.telemetry()).map_err(ErrorKind::Telemetry)?;
    let upstream = Upstream::new(config.upstream().clone());
    let resolver = Resolver::new(config.resolver().clone(), upstream);
    let listeners = server::bind(config.server().clone(), resolver).map_err(ErrorKind::Server)?;

    let cancel_token = CancellationToken::new();
    let mut tasks = Tasks::new();
    tasks.spawn(metrics_endpoint.name(), {
        let cancel_token = cancel_token.clone();
        async move {
            metrics_endpoint
                .serve(cancel_token)
                .await
                .map_err(|source| ErrorKind::Telemetry(source).into())
        }
    });
    for listener in listeners {
        let cancel_token = cancel_token.clone();
        tasks.spawn(listener.name(), async move {
            listener
                .serve(cancel_token)
                .await
                .map_err(|source| ErrorKind::Server(source).into())
        });
    }

    let serve_result = tokio::select! {
        () = shutdown => {
            info!("shutting down");
            Ok(())
        }
        err = tasks.wait_for_exit() => Err(err),
    };

    // Unconditional: a task that died must not leave the others serving.
    cancel_token.cancel();
    let drain_result = tasks.drain().await;

    serve_result.and(drain_result)
}
