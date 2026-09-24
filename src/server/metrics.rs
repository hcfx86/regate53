use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_net::xfer::Protocol;
use hickory_proto::op::ResponseCode;
use metrics::{
    Unit, counter, describe_counter, describe_gauge, describe_histogram, gauge, histogram,
};

use super::handler::Delivery;

const RESPONSES: &str = "regate53_responses_total";
const QUERY_DURATION: &str = "regate53_query_duration_seconds";
const TLS_CERTIFICATE_RELOADS: &str = "regate53_tls_certificate_reloads_total";
const TLS_CERTIFICATE_LOADED_TIMESTAMP: &str = "regate53_tls_certificate_loaded_timestamp_seconds";

/// How a reload of the TLS certificate ended.
#[derive(Debug, Clone, Copy)]
pub(super) enum ReloadOutcome {
    Ok,
    Error,
}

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
    describe_counter!(
        TLS_CERTIFICATE_RELOADS,
        Unit::Count,
        "Reloads of the TLS certificate after its files changed or couldn't be read, by outcome."
    );
    describe_gauge!(
        TLS_CERTIFICATE_LOADED_TIMESTAMP,
        Unit::Seconds,
        "Unix time the TLS certificate in use was loaded."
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

pub(super) fn certificate_reload(outcome: ReloadOutcome) {
    let outcome = match outcome {
        ReloadOutcome::Ok => "ok",
        ReloadOutcome::Error => "error",
    };
    counter!(TLS_CERTIFICATE_RELOADS, "outcome" => outcome).increment(1);
}

pub(super) fn certificate_loaded() {
    // A clock before 1970 is broken beyond what a gauge can report.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    gauge!(TLS_CERTIFICATE_LOADED_TIMESTAMP).set(now.as_secs_f64());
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
        Protocol::Tls => "tls",
        Protocol::Https => "https",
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

    #[test]
    fn encrypted_transports_are_labelled_by_protocol() {
        assert_eq!(transport_label(Protocol::Tls), "tls");
        assert_eq!(transport_label(Protocol::Https), "https");
    }
}
