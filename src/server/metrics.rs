use std::time::Duration;

use hickory_net::xfer::Protocol;
use hickory_proto::op::ResponseCode;
use metrics::{Unit, counter, describe_counter, describe_histogram, histogram};

use super::handler::Delivery;

const RESPONSES: &str = "regate53_responses_total";
const QUERY_DURATION: &str = "regate53_query_duration_seconds";

pub(super) fn describe() {
    describe_counter!(
        RESPONSES,
        Unit::Count,
        "Replies built, by transport, response code and whether they were sent."
    );
    describe_histogram!(
        QUERY_DURATION,
        Unit::Seconds,
        "Time from a query being handled to its reply being sent."
    );
}

pub(super) fn reply(protocol: Protocol, code: ResponseCode, delivery: Delivery, elapsed: Duration) {
    let transport = transport_label(protocol);
    counter!(
        RESPONSES,
        "transport" => transport,
        "rcode" => rcode_label(code),
        "outcome" => delivery_label(delivery),
    )
    .increment(1);
    histogram!(QUERY_DURATION, "transport" => transport).record(elapsed);
}

fn delivery_label(delivery: Delivery) -> &'static str {
    match delivery {
        Delivery::Sent => "sent",
        Delivery::Unsent => "unsent",
    }
}

fn transport_label(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Udp => "udp",
        Protocol::Tcp => "tcp",
        _ => "other",
    }
}

/// Unknown codes carry a raw `u16`, so they and the rare ones are grouped to
/// keep the label bounded.
fn rcode_label(code: ResponseCode) -> &'static str {
    match code {
        ResponseCode::NoError => "noerror",
        ResponseCode::FormErr => "formerr",
        ResponseCode::ServFail => "servfail",
        ResponseCode::NXDomain => "nxdomain",
        ResponseCode::NotImp => "notimp",
        ResponseCode::Refused => "refused",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_response_codes_are_grouped() {
        assert_eq!(rcode_label(ResponseCode::Unknown(4000)), "other");
        assert_eq!(rcode_label(ResponseCode::NXDomain), "nxdomain");
    }
}
