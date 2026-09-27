use super::super::recorder;
use http_body_util::BodyExt;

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

#[tokio::test]
async fn answers_a_health_check_while_serving() {
    let response = respond(
        &request(Method::GET, "/healthz"),
        &recorder::handle().unwrap(),
    );

    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get(CONTENT_TYPE).is_none());
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(body.is_empty(), "{body:?}");
}

#[test]
fn anything_else_is_not_found() {
    for (method, path) in [
        (Method::POST, "/metrics"),
        (Method::POST, "/healthz"),
        (Method::GET, "/"),
    ] {
        let response = respond(&request(method, path), &recorder::handle().unwrap());
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
}
