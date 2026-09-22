use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_net::NetError;
use hickory_proto::op::Message;
use metrics::{SharedString, Unit, counter, describe_counter, describe_histogram, histogram};

use super::{Result, Transport, UpstreamError, reports_failure};

const UPSTREAM_REQUESTS: &str = "regate53_upstream_requests_total";
const UPSTREAM_DURATION: &str = "regate53_upstream_duration_seconds";
const UPSTREAM_EXHAUSTED: &str = "regate53_upstream_exhausted_total";

/// The `server` label of one configured resolver.
pub(super) type ServerLabel = Arc<str>;

pub(super) fn describe() {
    describe_counter!(
        UPSTREAM_REQUESTS,
        Unit::Count,
        "Attempts against each upstream resolver, by outcome."
    );
    describe_histogram!(
        UPSTREAM_DURATION,
        Unit::Seconds,
        "Time each attempt took, timeouts included."
    );
    describe_counter!(
        UPSTREAM_EXHAUSTED,
        Unit::Count,
        "Queries no upstream resolver answered usefully."
    );
}

/// Labelled once, since every attempt on the query path would otherwise
/// format the same fixed set of addresses again.
pub(super) fn labelled_servers(servers: Vec<SocketAddr>) -> Vec<(SocketAddr, ServerLabel)> {
    servers
        .into_iter()
        .map(|server| (server, ServerLabel::from(server.to_string())))
        .collect()
}

pub(super) fn attempt(
    server_label: &ServerLabel,
    transport: Transport,
    attempt_result: &Result<Message>,
    elapsed: Duration,
) {
    let transport = transport.as_str();
    counter!(
        UPSTREAM_REQUESTS,
        "server" => shared(server_label),
        "transport" => transport,
        "outcome" => outcome(attempt_result),
    )
    .increment(1);
    histogram!(UPSTREAM_DURATION, "server" => shared(server_label), "transport" => transport)
        .record(elapsed);
}

pub(super) fn exhausted(transport: Transport) {
    counter!(UPSTREAM_EXHAUSTED, "transport" => transport.as_str()).increment(1);
}

/// Shares the one allocation with the recorder rather than copying it.
fn shared(server_label: &ServerLabel) -> SharedString {
    SharedString::from(Arc::clone(server_label))
}

fn outcome(attempt_result: &Result<Message>) -> &'static str {
    match attempt_result {
        Ok(response) if reports_failure(response) => "failure_code",
        Ok(_) => "answered",
        Err(err) if is_timeout(err) => "timeout",
        Err(_) => "error",
    }
}

/// UDP reports a timeout as an empty response stream; hickory maps TCP
/// connect and exchange timeouts to `NetError::Timeout`.
fn is_timeout(err: &UpstreamError) -> bool {
    match err {
        UpstreamError::NoResponse { .. } => true,
        UpstreamError::Connect { source, .. } | UpstreamError::Query { source, .. } => {
            matches!(source, NetError::Timeout)
        }
        UpstreamError::AllFailed { .. } => false,
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::{OpCode, ResponseCode};

    use super::*;

    const SERVER: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 53);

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
            source: NetError::Message("connection reset"),
        };
        assert_eq!(outcome(&Err(err)), "error");
    }
}
