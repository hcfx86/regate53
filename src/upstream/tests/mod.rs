use hickory_proto::op::OpCode;

use super::*;

fn response(code: ResponseCode) -> Message {
    let mut message = Message::response(0, OpCode::Query);
    message.metadata.response_code = code;
    message
}

#[test]
fn resolver_failures_move_on_to_the_next_server() {
    assert!(reports_failure(&response(ResponseCode::ServFail)));
    assert!(reports_failure(&response(ResponseCode::Refused)));
}

#[test]
fn answers_about_the_name_are_returned_as_they_come() {
    for code in [
        ResponseCode::NoError,
        ResponseCode::NXDomain,
        ResponseCode::NotImp,
        ResponseCode::FormErr,
    ] {
        assert!(!reports_failure(&response(code)), "{code} should be kept");
    }
}
