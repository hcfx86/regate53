use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::time::Duration;

use hickory_proto::op::Query;
use hickory_proto::rr::{Name, RecordType};
use metrics_util::debugging::{DebugValue, DebuggingRecorder};

use super::*;

const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353);

/// Well above every size these tests assert, so only the cases about it see
/// the ceiling.
const UNCAPPED: u16 = u16::MAX;

#[test]
fn stream_transports_forward_over_tcp() {
    for (protocol, expected) in [
        (Protocol::Udp, Transport::Udp),
        (Protocol::Tcp, Transport::Tcp),
        (Protocol::Tls, Transport::Tcp),
        (Protocol::Https, Transport::Tcp),
    ] {
        let request = request_over(protocol, None);

        assert_eq!(transport(&request), Some(expected), "{protocol}");
    }
}

/// Round-tripped through the wire, so the OPT record is parsed the way a
/// real query's is.
fn request_over(protocol: Protocol, max_payload: Option<u16>) -> Request {
    let mut query = Message::query();
    query.queries.push(Query::new(
        Name::from_ascii("example.com.").unwrap(),
        RecordType::A,
    ));
    if let Some(max_payload) = max_payload {
        query.set_edns(edns(max_payload));
    }
    Request::from_bytes(query.to_vec().unwrap(), CLIENT, protocol).unwrap()
}

fn request_advertising(max_payload: Option<u16>) -> Request {
    request_over(Protocol::Udp, max_payload)
}

fn answer_advertising(max_payload: u16) -> Message {
    let mut answer = Message::query();
    answer.set_edns(edns(max_payload));
    answer
}

fn edns(max_payload: u16) -> Edns {
    let mut edns = Edns::new();
    edns.set_max_payload(max_payload);
    edns
}

#[test]
fn a_client_that_sent_no_opt_record_gets_none_back() {
    assert!(
        reply_edns(
            &request_advertising(None),
            &answer_advertising(4096),
            UNCAPPED
        )
        .is_none()
    );
}

#[test]
fn an_upstream_may_not_raise_the_size_the_client_asked_for() {
    let reply_edns = reply_edns(
        &request_advertising(Some(1232)),
        &answer_advertising(4096),
        UNCAPPED,
    );

    assert_eq!(reply_edns.map(|edns| edns.max_payload()), Some(1232));
}

#[test]
fn a_smaller_upstream_size_is_kept() {
    let reply_edns = reply_edns(
        &request_advertising(Some(4096)),
        &answer_advertising(1232),
        UNCAPPED,
    );

    assert_eq!(reply_edns.map(|edns| edns.max_payload()), Some(1232));
}

#[test]
fn an_upstream_without_an_opt_record_yields_none() {
    let reply_edns = reply_edns(
        &request_advertising(Some(1232)),
        &Message::query(),
        UNCAPPED,
    );

    assert!(reply_edns.is_none());
}

#[test]
fn a_udp_reply_is_capped_at_the_configured_ceiling() {
    let reply_edns = reply_edns(
        &request_advertising(Some(4096)),
        &answer_advertising(4096),
        1232,
    );

    assert_eq!(reply_edns.map(|edns| edns.max_payload()), Some(1232));
}

/// A reply over TCP, `DoT` or `DoH` is never sized from the OPT record, and
/// none of them can be spoofed.
#[test]
fn only_udp_replies_are_capped() {
    for protocol in [Protocol::Tcp, Protocol::Tls, Protocol::Https] {
        let reply_edns = reply_edns(
            &request_over(protocol, Some(4096)),
            &answer_advertising(4096),
            1232,
        );

        assert_eq!(
            reply_edns.map(|edns| edns.max_payload()),
            Some(4096),
            "{protocol}"
        );
    }
}

/// 1 reply a second with a 1-second window, so the first is sent and the
/// next is over the budget.
fn one_reply_limiter() -> RateLimiter {
    RateLimiter::new(crate::ratelimit::Settings {
        responses_per_second: NonZeroU32::new(1).unwrap(),
        negative_responses_per_second: NonZeroU32::new(1).unwrap(),
        window: Duration::from_secs(1),
        slip: 0,
    })
}

/// A spoofed source can only be aimed at over UDP, and it is the only
/// transport whose replies cost the victim anything.
#[tokio::test(start_paused = true)]
async fn only_udp_replies_are_rate_limited() {
    for protocol in [Protocol::Tcp, Protocol::Tls, Protocol::Https] {
        let rate_limiter = one_reply_limiter();
        let request = request_over(protocol, None);

        for _ in 0..4 {
            let decision = admit(
                Some(&rate_limiter),
                &request,
                ClientCookie::Absent,
                ResponseCode::NoError,
                1,
            );

            assert_eq!(decision, Decision::Send, "{protocol}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_udp_client_over_its_budget_is_refused() {
    let rate_limiter = one_reply_limiter();
    let request = request_advertising(None);

    let first = admit(
        Some(&rate_limiter),
        &request,
        ClientCookie::Absent,
        ResponseCode::NoError,
        1,
    );
    let second = admit(
        Some(&rate_limiter),
        &request,
        ClientCookie::Absent,
        ResponseCode::NoError,
        1,
    );

    assert_eq!(first, Decision::Send);
    assert_eq!(second, Decision::Drop);
}

/// The point of cookies: a client that proved its address can't be aiming
/// replies at anyone else, so its budget never runs out.
#[tokio::test(start_paused = true)]
async fn a_client_that_proved_its_address_is_never_limited() {
    let rate_limiter = one_reply_limiter();
    let request = request_advertising(None);
    let verified = ClientCookie::Verified([0; 8]);

    for _ in 0..4 {
        let decision = admit(
            Some(&rate_limiter),
            &request,
            verified,
            ResponseCode::NoError,
            1,
        );

        assert_eq!(decision, Decision::Send);
    }
}

/// A cookie that proves nothing leaves the budget in force, so an attacker
/// can't buy an exemption by sending any old cookie.
#[tokio::test(start_paused = true)]
async fn an_unproven_cookie_earns_no_exemption() {
    for client_cookie in [
        ClientCookie::ClientOnly([0; 8]),
        ClientCookie::Unrecognised([0; 8]),
    ] {
        let rate_limiter = one_reply_limiter();
        let request = request_advertising(None);

        let first = admit(
            Some(&rate_limiter),
            &request,
            client_cookie,
            ResponseCode::NoError,
            1,
        );
        let second = admit(
            Some(&rate_limiter),
            &request,
            client_cookie,
            ResponseCode::NoError,
            1,
        );

        assert_eq!(first, Decision::Send, "{client_cookie:?}");
        assert_eq!(second, Decision::Drop, "{client_cookie:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_unconfigured_limit_serves_every_reply() {
    let request = request_advertising(None);

    for _ in 0..4 {
        assert_eq!(
            admit(
                None,
                &request,
                ClientCookie::Absent,
                ResponseCode::NoError,
                1
            ),
            Decision::Send
        );
    }
}

/// A NOERROR holding no record is "no data", which RFC 2308 §2.2 counts as
/// negative and which is as cheap to draw in bulk as NXDOMAIN.
#[test]
fn an_answer_with_no_records_is_charged_as_negative() {
    assert!(matches!(
        reply_kind(ResponseCode::NoError, 0),
        ReplyKind::Negative
    ));
    assert!(matches!(
        reply_kind(ResponseCode::NoError, 1),
        ReplyKind::Answer
    ));
    for code in [
        ResponseCode::NXDomain,
        ResponseCode::ServFail,
        ResponseCode::Refused,
    ] {
        assert!(
            matches!(reply_kind(code, 1), ReplyKind::Negative),
            "{code:?}"
        );
    }
}

/// Sizes one reply into a recorder of its own and counts what it recorded.
fn capped_count(request: &Request, resolved_message: &Message, udp_payload_max: u16) -> u64 {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    ::metrics::with_local_recorder(&recorder, || {
        let _reply_edns = reply_edns(request, resolved_message, udp_payload_max);
    });
    snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .find_map(|(key, _, _, value)| match value {
            DebugValue::Counter(count)
                if key.key().name() == "regate53_udp_payload_capped_total" =>
            {
                Some(count)
            }
            _ => None,
        })
        .unwrap_or_default()
}

#[test]
fn a_capped_udp_reply_is_counted() {
    let count = capped_count(
        &request_advertising(Some(4096)),
        &answer_advertising(4096),
        1232,
    );

    assert_eq!(count, 1);
}

#[test]
fn a_reply_the_ceiling_does_not_lower_is_not_counted() {
    let count = capped_count(
        &request_advertising(Some(512)),
        &answer_advertising(4096),
        4096,
    );

    assert_eq!(count, 0);
}

#[test]
fn the_ceiling_never_raises_a_smaller_agreed_size() {
    let reply_edns = reply_edns(
        &request_advertising(Some(512)),
        &answer_advertising(4096),
        4096,
    );

    assert_eq!(reply_edns.map(|edns| edns.max_payload()), Some(512));
}
