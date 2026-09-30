//! Wiring, trait adapters, task supervision and shutdown.

mod adapters;
mod tasks;

use std::future::Future;
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::blocklist::Blocklist;
use crate::cloudflare::CloudflareRanges;
use crate::config::Config;
use crate::error::{Error, ErrorKind};
use crate::http;
use crate::metrics_endpoint::Endpoint;
use crate::policy::Policy;
use crate::pool::EdgePool;
use crate::ratelimit::RateLimiter;
use crate::resolver::Resolver;
use crate::server::{self, BoundListeners};
use crate::telemetry::{self, TraceExport};
use crate::upstream::Upstream;
use tasks::Tasks;

/// Installs `OTel` trace export from `config`'s `[opentelemetry]` section,
/// returning the handle to flush it with, or `None` if the section was
/// omitted. `Config`'s per-module settings aren't visible outside the crate,
/// so this is also how `main` learns whether trace export is on.
///
/// Call once, from `main`, **before** `logging::init`, and shut the handle
/// down once serving ends, or the last spans never leave the process.
///
/// # Errors
///
/// Fails if the OTLP exporter's HTTP client can't be built, such as when
/// the system has no CA certificates. Never fails because the collector is
/// unreachable.
pub fn install_tracing(config: &Config) -> Result<Option<TraceExport>, Error> {
    telemetry::install(config.telemetry().cloned())
        .map_err(|source| ErrorKind::Telemetry(source).into())
}

/// Serves DNS until `shutdown` resolves, then stops.
///
/// # Errors
///
/// Fails if the metrics recorder can't be installed, if the HTTP client for
/// feeds can't be built, if a DNS or metrics listener can't be bound, or if
/// a task exits or panics while the server is meant to be running.
pub async fn run(config: Config, shutdown: impl Future<Output = ()>) -> Result<(), Error> {
    // First, so the recorder is installed before any module records.
    let metrics_endpoint =
        Endpoint::bind(*config.metrics_endpoint()).map_err(ErrorKind::MetricsEndpoint)?;
    let http_client = http::Client::new().map_err(ErrorKind::Http)?;
    let cloudflare_ranges = CloudflareRanges::new(config.cloudflare().clone(), http_client.clone());
    let blocklist = Blocklist::new(config.blocklist().clone(), http_client);
    let edge_pool = EdgePool::new(
        config.pool().clone(),
        cloudflare_ranges.clone(),
        blocklist.clone(),
    );
    let policy = Policy::new(
        Box::new(cloudflare_ranges.clone()),
        Box::new(blocklist.clone()),
        Box::new(edge_pool.clone()),
    );
    let upstream = Upstream::new(config.upstream().clone());
    let resolver = Arc::new(Resolver::new(
        config.resolver().clone(),
        config.cache(),
        upstream,
        policy,
    ));
    let rate_limiter = config.ratelimit().cloned().map(RateLimiter::new);
    let bound_listeners =
        server::bind(config.server().clone(), Arc::clone(&resolver), rate_limiter)
            .map_err(ErrorKind::Server)?;

    let cancel_token = CancellationToken::new();
    let mut tasks = Tasks::new();
    tasks.spawn(metrics_endpoint.name(), {
        let cancel_token = cancel_token.clone();
        async move {
            metrics_endpoint
                .serve(cancel_token)
                .await
                .map_err(|source| ErrorKind::MetricsEndpoint(source).into())
        }
    });
    tasks.spawn("cloudflare refresh".to_owned(), {
        let cancel_token = cancel_token.clone();
        async move {
            cancel_token
                .run_until_cancelled(cloudflare_ranges.refresh_loop())
                .await;
            Ok(())
        }
    });
    tasks.spawn("blocklist refresh".to_owned(), {
        let cancel_token = cancel_token.clone();
        async move {
            cancel_token
                .run_until_cancelled(blocklist.refresh_loop())
                .await;
            Ok(())
        }
    });
    tasks.spawn("pool maintenance".to_owned(), {
        let cancel_token = cancel_token.clone();
        async move {
            cancel_token
                .run_until_cancelled(edge_pool.maintain_loop())
                .await;
            Ok(())
        }
    });
    tasks.spawn("resolver warm".to_owned(), {
        let cancel_token = cancel_token.clone();
        async move {
            cancel_token.run_until_cancelled(resolver.warm_loop()).await;
            Ok(())
        }
    });
    spawn_serving(&mut tasks, bound_listeners, &cancel_token);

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

/// Every listener, and the reload of the certificate `DoT` and `DoH` present.
fn spawn_serving(
    tasks: &mut Tasks,
    bound_listeners: BoundListeners<Upstream>,
    cancel_token: &CancellationToken,
) {
    if let Some(certificate_reloader) = bound_listeners.certificate_reloader {
        tasks.spawn("TLS certificate reload".to_owned(), {
            let cancel_token = cancel_token.clone();
            async move {
                cancel_token
                    .run_until_cancelled(certificate_reloader.reload_loop())
                    .await;
                Ok(())
            }
        });
    }
    for listener in bound_listeners.listeners {
        let cancel_token = cancel_token.clone();
        tasks.spawn(listener.name(), async move {
            listener
                .serve(cancel_token)
                .await
                .map_err(|source| ErrorKind::Server(source).into())
        });
    }
}

#[cfg(test)]
mod tests;
