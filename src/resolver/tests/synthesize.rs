use hickory_proto::op::{MessageType, Query};
use hickory_proto::rr::{DNSClass, Name};
use metrics_util::debugging::{DebugValue, DebuggingRecorder};

use super::*;

const NAME: &str = "example.com.";
const ID: u16 = 0x1234;

fn name(qname: &str) -> Name {
    Name::from_ascii(qname).unwrap()
}

fn query_of(query_type: RecordType) -> Message {
    let mut query = Message::query();
    query.metadata.id = ID;
    query.metadata.recursion_desired = true;
    query.queries.push(Query::new(name(NAME), query_type));
    query
}

fn any_query() -> Message {
    query_of(RecordType::ANY)
}

/// The one HINFO record of a minimal `ANY` reply.
fn hinfo_of(reply: &Message) -> (&Record, &HINFO) {
    let [record] = reply.answers.as_slice() else {
        panic!("expected one answer, got {:?}", reply.answers);
    };
    match &record.data {
        RData::HINFO(hinfo) => (record, hinfo),
        other => panic!("expected HINFO, got {other:?}"),
    }
}

#[test]
fn a_question_this_server_resolves_is_left_alone() {
    for query_type in [
        RecordType::A,
        RecordType::AAAA,
        RecordType::MX,
        RecordType::TXT,
        RecordType::HINFO,
    ] {
        assert!(
            reply(&query_of(query_type)).is_none(),
            "{query_type} should be resolved"
        );
    }
}

#[test]
fn an_operation_this_server_does_not_perform_gets_notimp() {
    for opcode in [OpCode::Update, OpCode::Notify, OpCode::Status] {
        let mut request = query_of(RecordType::A);
        request.metadata.op_code = opcode;

        let reply = reply(&request).expect("an unsupported opcode is answered here");

        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::NotImp,
            "{opcode}"
        );
        // Echoed, so the client can tell which operation was refused.
        assert_eq!(reply.metadata.op_code, opcode);
        assert!(reply.answers.is_empty(), "{opcode}");
        assert_eq!(reply.metadata.message_type, MessageType::Response);
        assert_eq!(reply.metadata.id, ID);
        assert!(reply.metadata.recursion_available);
    }
}

#[test]
fn any_is_answered_with_a_minimal_hinfo() {
    let reply = reply(&any_query()).expect("any is answered here");

    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(reply.metadata.op_code, OpCode::Query);
    assert_eq!(reply.metadata.message_type, MessageType::Response);
    let (record, hinfo) = hinfo_of(&reply);
    assert_eq!(hinfo.cpu.as_ref(), b"RFC8482".as_slice());
    assert!(hinfo.os.is_empty());
    assert_eq!(record.name, name(NAME));
    assert_eq!(record.ttl, 3600);
}

/// A client looks for the answer under the name it asked about.
#[test]
fn a_minimal_any_reply_answers_under_the_question_name() {
    let mut request = any_query();
    request.queries = vec![Query::new(name("other.example."), RecordType::ANY)];

    let reply = reply(&request).expect("any is answered here");

    assert_eq!(hinfo_of(&reply).0.name, name("other.example."));
}

#[test]
fn a_minimal_any_reply_keeps_the_question_class() {
    for query_class in [DNSClass::IN, DNSClass::CH, DNSClass::HS] {
        let mut request = any_query();
        request.queries[0].set_query_class(query_class);

        let reply = reply(&request).expect("any is answered here");

        assert_eq!(hinfo_of(&reply).0.dns_class, query_class);
    }
}

#[test]
fn an_edns_client_gets_our_own_opt_record_back() {
    for dnssec_ok in [true, false] {
        let mut request = any_query();
        let mut edns = Edns::new();
        edns.set_max_payload(4096).set_dnssec_ok(dnssec_ok);
        request.set_edns(edns);

        let reply = reply(&request).expect("any is answered here");

        let reply_edns = reply.edns.expect("an EDNS client gets an OPT record");
        // Ours, not the client's 4096: this answer is not an upstream's.
        assert_eq!(reply_edns.max_payload(), UNFRAGMENTED_PAYLOAD);
        assert_eq!(reply_edns.flags().dnssec_ok, dnssec_ok);
    }
}

#[test]
fn a_client_that_sent_no_opt_record_gets_none_back() {
    assert!(
        reply(&any_query())
            .expect("any is answered here")
            .edns
            .is_none()
    );
}

/// Writes one reply into a recorder of its own and reads back what it
/// counted under `reason`.
fn synthesized_count(query: &Message, reason: &str) -> u64 {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    ::metrics::with_local_recorder(&recorder, || {
        let _reply = reply(query);
    });
    snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .find_map(|(key, _, _, value)| {
            let key = key.key();
            let has_reason = key
                .labels()
                .any(|label| label.key() == "reason" && label.value() == reason);
            match value {
                DebugValue::Counter(count)
                    if key.name() == "regate53_synthesized_replies_total" && has_reason =>
                {
                    Some(count)
                }
                _ => None,
            }
        })
        .unwrap_or_default()
}

#[test]
fn each_reply_written_here_is_counted_by_reason() {
    let mut update = query_of(RecordType::A);
    update.metadata.op_code = OpCode::Update;

    assert_eq!(synthesized_count(&update, "unsupported_opcode"), 1);
    assert_eq!(synthesized_count(&update, "any_query"), 0);
    assert_eq!(synthesized_count(&any_query(), "any_query"), 1);
    assert_eq!(synthesized_count(&any_query(), "unsupported_opcode"), 0);
}

#[test]
fn a_resolved_question_is_counted_as_neither() {
    let resolved = query_of(RecordType::A);

    assert_eq!(synthesized_count(&resolved, "unsupported_opcode"), 0);
    assert_eq!(synthesized_count(&resolved, "any_query"), 0);
}
