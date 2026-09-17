//! Wiring, trait adapters, task supervision and shutdown.

mod adapters;
mod tasks;

use std::future::Future;

use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::config::Config;
use crate::error::{Error, ErrorKind};
use crate::resolver::Resolver;
use crate::server::Server;
use crate::upstream::Upstream;
use tasks::Tasks;

/// Serves DNS until `shutdown` resolves, then stops.
///
/// # Errors
///
/// Fails if a listener cannot be bound, or if a task exits or panics while
/// the server is meant to be running.
pub async fn run(config: Config, shutdown: impl Future<Output = ()>) -> Result<(), Error> {
    let upstream = Upstream::new(config.upstream().clone());
    let resolver = Resolver::new(config.resolver().clone(), upstream);
    let server = Server::bind(config.server().clone(), resolver).map_err(ErrorKind::Server)?;

    let cancel = CancellationToken::new();
    let mut tasks = Tasks::new();
    tasks.spawn("server", {
        let cancel = cancel.clone();
        async move {
            server
                .serve(cancel)
                .await
                .map_err(|source| ErrorKind::Server(source).into())
        }
    });

    let outcome = tokio::select! {
        () = shutdown => {
            info!("shutting down");
            Ok(())
        }
        err = tasks.wait_for_exit() => Err(err),
    };

    // Either way every task is told to stop, then given the chance to finish.
    cancel.cancel();
    let drained = tasks.drain().await;

    outcome.and(drained)
}
