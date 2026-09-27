use std::convert::Infallible;
use std::future::ready;
use std::net::SocketAddr;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use metrics_exporter_prometheus::PrometheusHandle;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::debug;

use crate::error::ErrorChain;

/// Drops a client that connects and then says nothing.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Bounds the write too, which hyper doesn't, so a client that stops reading
/// can't hold the one scrape slot past Prometheus's default 10s timeout.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

/// Prometheus's text exposition format.
const TEXT_FORMAT: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Answers the one request on `stream`, then closes it.
pub(super) async fn serve(
    stream: TcpStream,
    client: SocketAddr,
    recorder_handle: &PrometheusHandle,
) {
    let service = service_fn(move |request| {
        let response = respond(&request, recorder_handle);
        debug!(
            %client,
            method = %request.method(),
            path = %request.uri().path(),
            status = response.status().as_u16(),
            "served metrics endpoint request"
        );
        ready(Ok::<_, Infallible>(response))
    });
    let connection = http1::Builder::new()
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .serve_connection(TokioIo::new(stream), service);

    match timeout(CONNECTION_TIMEOUT, connection).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => debug!(%client, error = %ErrorChain(&err), "metrics connection failed"),
        Err(_) => debug!(%client, "metrics connection timed out"),
    }
}

fn respond<B>(request: &Request<B>, recorder_handle: &PrometheusHandle) -> Response<Full<Bytes>> {
    match (request.method(), request.uri().path()) {
        (&Method::GET, "/metrics") => metrics_response(recorder_handle.render()),
        // Liveness only: Regate53 forwards correctly whatever its feeds and
        // pool hold, so failing on them would get a working resolver restarted.
        (&Method::GET, "/healthz") => Response::new(Full::default()),
        _ => {
            let mut response = Response::new(Full::default());
            *response.status_mut() = StatusCode::NOT_FOUND;
            response
        }
    }
}

fn metrics_response(rendered: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(rendered)));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(TEXT_FORMAT));
    response
}

#[cfg(test)]
#[path = "tests/scrape.rs"]
mod tests;
