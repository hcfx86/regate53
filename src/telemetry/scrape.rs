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
use tracing::debug;

use crate::error::ErrorChain;

/// Scrapes are served one at a time, so a stalled client has to be dropped
/// well within Prometheus's default 10s scrape timeout.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(2);

const TEXT_FORMAT: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Answers the one request on `stream`, then closes it.
pub(super) async fn serve(
    stream: TcpStream,
    client: SocketAddr,
    recorder_handle: &PrometheusHandle,
) {
    let service = service_fn(|request| {
        let response = respond(&request, recorder_handle);
        debug!(
            %client,
            method = %request.method(),
            path = %request.uri().path(),
            status = response.status().as_u16(),
            "served metrics request"
        );
        ready(Ok::<_, Infallible>(response))
    });
    let connection_result = http1::Builder::new()
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .serve_connection(TokioIo::new(stream), service)
        .await;
    if let Err(err) = connection_result {
        debug!(error = %ErrorChain(&err), "metrics connection failed");
    }
}

fn respond<B>(request: &Request<B>, recorder_handle: &PrometheusHandle) -> Response<Full<Bytes>> {
    if request.method() != Method::GET || request.uri().path() != "/metrics" {
        let mut response = Response::new(Full::default());
        *response.status_mut() = StatusCode::NOT_FOUND;
        return response;
    }

    let mut response = Response::new(Full::new(Bytes::from(recorder_handle.render())));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(TEXT_FORMAT));
    response
}

#[cfg(test)]
mod tests {
    use super::super::recorder;
    use super::*;

    fn request(method: Method, path: &str) -> Request<()> {
        Request::builder()
            .method(method)
            .uri(path)
            .body(())
            .unwrap()
    }

    #[test]
    fn serves_metrics_in_the_text_format() {
        let response = respond(
            &request(Method::GET, "/metrics"),
            &recorder::handle().unwrap(),
        );

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], TEXT_FORMAT);
    }

    #[test]
    fn anything_else_is_not_found() {
        for (method, path) in [(Method::POST, "/metrics"), (Method::GET, "/")] {
            let response = respond(&request(method, path), &recorder::handle().unwrap());
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }
}
