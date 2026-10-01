//! The replies this server writes itself instead of forwarding: the
//! operations it doesn't implement, and `ANY`, whose large answers are what
//! reflection attacks are built from.

use hickory_proto::op::{Edns, Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::HINFO;
use hickory_proto::rr::{RData, Record, RecordType};
use tracing::trace;

use super::cached::UNFRAGMENTED_PAYLOAD;
use super::{match_to_request, metrics};

/// Names a minimal `ANY` answer for what it is, as RFC 8482 §4.2 asks.
const MINIMAL_ANY_CPU: &str = "RFC8482";

/// Long enough that a client asking `ANY` doesn't ask again at once, which
/// RFC 8482 §4.2 leaves to the operator.
const MINIMAL_ANY_TTL: u32 = 3600;

/// Why a reply was written here rather than fetched.
#[derive(Debug, Clone, Copy)]
pub(super) enum Synthesized {
    UnsupportedOpcode,
    AnyQuery,
}

/// The reply to answer `query` with directly, or `None` for a query to
/// resolve as usual.
///
/// Both answers are the same over every transport: neither operation is one
/// this server performs, whoever asks and however they reach it.
pub(super) fn reply(query: &Message) -> Option<Message> {
    if query.metadata.op_code != OpCode::Query {
        // hickory's listeners answer an unknown opcode themselves, so the
        // ones arriving here are the known operations we don't implement.
        trace!(opcode = %query.metadata.op_code, "answered an unsupported opcode");
        metrics::synthesized(Synthesized::UnsupportedOpcode);
        return Some(answer(query, ResponseCode::NotImp, None));
    }

    let [question] = query.queries.as_slice() else {
        return None;
    };
    if question.query_type != RecordType::ANY {
        return None;
    }
    let mut hinfo = Record::from_rdata(
        question.name.clone(),
        MINIMAL_ANY_TTL,
        RData::HINFO(HINFO::new(MINIMAL_ANY_CPU.to_owned(), String::new())),
    );
    hinfo.dns_class = question.query_class;

    trace!("answered any minimally");
    metrics::synthesized(Synthesized::AnyQuery);
    Some(answer(query, ResponseCode::NoError, Some(hinfo)))
}

/// A reply to `query` carrying `code` and `record`, matched to its request
/// like a forwarded one.
fn answer(query: &Message, code: ResponseCode, record: Option<Record>) -> Message {
    let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
    reply.metadata.response_code = code;
    reply.answers.extend(record);
    // This answer is ours, so the OPT record advertises what we can send
    // rather than anything an upstream said; `server` caps it per transport.
    if let Some(query_edns) = query.edns.as_ref() {
        let mut reply_edns = Edns::new();
        reply_edns
            .set_max_payload(UNFRAGMENTED_PAYLOAD)
            .set_dnssec_ok(query_edns.flags().dnssec_ok);
        reply.edns = Some(reply_edns);
    }
    match_to_request(&mut reply, query);
    if reply.metadata.op_code != OpCode::Query {
        // An UPDATE carries Z bits where a query has RD and RA, and RFC 2136
        // §2.1 requires them zero; no other operation here reads them either.
        reply.metadata.recursion_desired = false;
        reply.metadata.recursion_available = false;
    }
    reply
}

#[cfg(test)]
#[path = "tests/synthesize.rs"]
mod tests;
