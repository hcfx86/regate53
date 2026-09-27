use std::net::TcpListener;

use super::super::{Client, MAX_BODY_BYTES};
use super::*;

const SHORT_TIMEOUT: Duration = Duration::from_millis(200);

async fn fetch_with_short_timeout(url: &str) -> Result<String> {
    let client = Client::with_limits(SHORT_TIMEOUT, MAX_BODY_BYTES).unwrap();
    client.fetch(&url.parse().unwrap()).await
}

#[test]
fn a_fetched_body_is_ok() {
    assert_eq!(outcome(&Ok(String::new())), "ok");
}

#[test]
fn a_body_over_the_limit_is_its_own_outcome() {
    let url: Url = "https://example.com/".parse().unwrap();

    let fetch_result = Err(HttpError::TooLarge { url, limit: 16 });

    assert_eq!(outcome(&fetch_result), "too_large");
}

#[test]
fn a_bad_status_is_its_own_outcome() {
    let url: Url = "https://example.com/".parse().unwrap();

    let fetch_result = Err(HttpError::Status { url, status: 404 });

    assert_eq!(outcome(&fetch_result), "status");
}

/// The listener accepts connections but never answers the TLS handshake.
#[tokio::test]
async fn a_silent_server_times_out() {
    let silent_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = silent_listener.local_addr().unwrap();

    let fetch_result = fetch_with_short_timeout(&format!("https://{addr}/")).await;

    assert_eq!(outcome(&fetch_result), "timeout");
}

#[tokio::test]
async fn a_refused_connection_is_an_error() {
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();

    let fetch_result = fetch_with_short_timeout(&format!("https://{addr}/")).await;

    assert_eq!(outcome(&fetch_result), "error");
}
