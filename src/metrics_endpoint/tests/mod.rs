use super::*;

#[tokio::test]
async fn an_address_in_use_fails_to_bind() {
    let taken = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();

    let Err(err) = Endpoint::bind(Settings { listen: addr }) else {
        panic!("binding a taken address should fail");
    };
    assert!(matches!(err, MetricsEndpointError::Bind { addr: failed, .. } if failed == addr));
}
