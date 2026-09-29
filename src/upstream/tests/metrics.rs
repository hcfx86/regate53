use hickory_proto::op::{OpCode, ResponseCode};

use super::*;

const SERVER: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 53);

fn answer(code: ResponseCode) -> Message {
    let mut message = Message::response(0, OpCode::Query);
    message.metadata.response_code = code;
    message
}

#[test]
fn answers_are_answered_unless_they_report_a_failure() {
    assert_eq!(outcome(&Ok(answer(ResponseCode::NoError))), "answered");
    assert_eq!(outcome(&Ok(answer(ResponseCode::NXDomain))), "answered");
    assert_eq!(outcome(&Ok(answer(ResponseCode::ServFail))), "failure_code");
    assert_eq!(outcome(&Ok(answer(ResponseCode::Refused))), "failure_code");
}

#[test]
fn timeouts_are_recognized_on_every_transport() {
    for err in [
        UpstreamError::NoResponse { server: SERVER },
        UpstreamError::Connect {
            server: SERVER,
            source: NetError::Timeout,
        },
        UpstreamError::Query {
            server: SERVER,
            source: NetError::Timeout,
        },
    ] {
        assert_eq!(outcome(&Err(err)), "timeout");
    }
}

#[test]
fn other_failures_are_errors() {
    let err = UpstreamError::Query {
        server: SERVER,
        source: NetError::Message("connection reset".into()),
    };
    assert_eq!(outcome(&Err(err)), "error");
}
