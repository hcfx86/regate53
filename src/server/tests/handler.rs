use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use hickory_proto::op::Query;
use hickory_proto::rr::{Name, RecordType};

use super::*;

const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353);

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
    assert!(reply_edns(&request_advertising(None), &answer_advertising(4096)).is_none());
}

#[test]
fn an_upstream_may_not_raise_the_size_the_client_asked_for() {
    let reply_edns = reply_edns(&request_advertising(Some(1232)), &answer_advertising(4096));

    assert_eq!(reply_edns.map(|edns| edns.max_payload()), Some(1232));
}

#[test]
fn a_smaller_upstream_size_is_kept() {
    let reply_edns = reply_edns(&request_advertising(Some(4096)), &answer_advertising(1232));

    assert_eq!(reply_edns.map(|edns| edns.max_payload()), Some(1232));
}

#[test]
fn an_upstream_without_an_opt_record_yields_none() {
    let reply_edns = reply_edns(&request_advertising(Some(1232)), &Message::query());

    assert!(reply_edns.is_none());
}
