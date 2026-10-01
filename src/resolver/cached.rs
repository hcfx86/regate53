//! What the resolver caches: the key a query's reply is stored under, how
//! long a reply may be kept, and replaying it to a later request.

use std::time::Duration;

use hickory_proto::op::{Edns, Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, LowerName, Name, RData, Record, RecordType};

use super::whole_seconds;

/// What a reply this server writes itself advertises it can send, unrelated
/// to `server.udp_payload_max`: DNS Flag Day 2020's size, which fits the
/// common Ethernet MTU without fragmenting.
pub(super) const UNFRAGMENTED_PAYLOAD: u16 = 1232;

/// Queries share a reply only when they ask the same question, case aside,
/// with the same interest in DNSSEC records and the same demand for
/// validation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct CacheKey {
    name: LowerName,
    query_type: RecordType,
    query_class: DNSClass,
    dnssec_ok: bool,
    /// A CD=1 client asks the upstream to skip validation, so the answer it
    /// may get must not reach one that asked for it.
    checking_disabled: bool,
}

impl CacheKey {
    /// `None` for anything but a QUERY asking exactly one question: a
    /// second question would go unrecorded here, and another opcode's first
    /// section is not one — an UPDATE's zone would key its reply as an SOA.
    pub(super) fn of(query: &Message) -> Option<Self> {
        if query.metadata.op_code != OpCode::Query {
            return None;
        }
        let [question] = query.queries.as_slice() else {
            return None;
        };
        Some(Self {
            name: LowerName::new(&question.name),
            query_type: question.query_type,
            query_class: question.query_class,
            dnssec_ok: query
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            checking_disabled: query.metadata.checking_disabled,
        })
    }

    /// A query asking this key's question, as no client did: recursive,
    /// carrying the key's CD bit and, through EDNS, its DO bit and a
    /// payload size that avoids IP fragmentation, so the reply suits any
    /// client that shares the key.
    pub(super) fn query(&self) -> Message {
        let mut question = Query::new(Name::from(self.name.clone()), self.query_type);
        question.set_query_class(self.query_class);
        let mut edns = Edns::new();
        edns.set_max_payload(UNFRAGMENTED_PAYLOAD)
            .set_dnssec_ok(self.dnssec_ok);
        let mut query = Message::query();
        query.metadata.recursion_desired = true;
        query.metadata.checking_disabled = self.checking_disabled;
        query.queries.push(question);
        query.edns = Some(edns);
        query
    }

    pub(super) fn name(&self) -> &LowerName {
        &self.name
    }

    pub(super) fn query_type(&self) -> RecordType {
        self.query_type
    }
}

/// A reply as stored, with the TTL it was stored for, so a hit can tell how
/// long it has been kept.
#[derive(Debug, Clone)]
pub(super) struct CachedReply {
    reply: Message,
    ttl: Duration,
    /// Whether the policy found every address Cloudflare's, which is what
    /// the warm loop keeps fresh.
    cloudflare: bool,
}

impl CachedReply {
    pub(super) fn new(reply: Message, ttl: Duration, cloudflare: bool) -> Self {
        Self {
            reply,
            ttl,
            cloudflare,
        }
    }

    pub(super) fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Only Cloudflare answers are refreshed, so the policy can decide them
    /// again; any other answer expires on its TTL, as DNS caching has it.
    pub(super) fn is_cloudflare(&self) -> bool {
        self.cloudflare
    }

    /// The stored reply with every record's TTL lowered by the whole seconds
    /// it has been kept, given the `remaining` part of its TTL. Still
    /// shaped for the request that stored it.
    pub(super) fn replay(self, remaining: Duration) -> Message {
        let kept = whole_seconds(self.ttl.saturating_sub(remaining));
        let mut reply = self.reply;
        for record in records_mut(&mut reply) {
            record.ttl = record.ttl.saturating_sub(kept);
        }
        reply
    }
}

/// How long `reply` may be cached, or `None` if it mustn't be: a failure
/// such as SERVFAIL describes the moment rather than the name, a truncated
/// reply would be replayed over TCP too, and a negative answer without an
/// SOA carries no TTL of its own (RFC 2308 §5).
///
/// That is the lowest TTL of any record and of any authority SOA's MINIMUM,
/// which therefore caps a positive answer as well as the negative ones the
/// field bounds in DNS. A `stripped` answer is negative without an SOA by
/// construction, and is kept for at most `rewritten_ttl` instead.
pub(super) fn cache_ttl(
    reply: &Message,
    stripped: bool,
    rewritten_ttl: Duration,
) -> Option<Duration> {
    if reply.metadata.truncation {
        return None;
    }
    let negative = match reply.metadata.response_code {
        ResponseCode::NoError => !answers_the_question(reply),
        ResponseCode::NXDomain => true,
        _ => return None,
    };
    let lowest_soa_minimum = reply
        .authorities
        .iter()
        .filter_map(|record| match &record.data {
            RData::SOA(soa) => Some(soa.minimum),
            _ => None,
        })
        .min();
    let lowest_ttl = records(reply)
        .map(|record| record.ttl)
        .chain(lowest_soa_minimum)
        .min()
        .map(|seconds| Duration::from_secs(u64::from(seconds)));
    let ttl = if stripped {
        Some(lowest_ttl.map_or(rewritten_ttl, |ttl| ttl.min(rewritten_ttl)))
    } else if negative && lowest_soa_minimum.is_none() {
        None
    } else {
        lowest_ttl
    };
    ttl.filter(|ttl| !ttl.is_zero())
}

/// Whether `reply`'s answer section holds a record of the type its question
/// asked for. A NOERROR answer without one carries no data, an answer of
/// CNAMEs alone included (RFC 2308 §2.2), so it lives for the negative
/// lifetime rather than for its records' own TTLs. A question type no record
/// can carry, such as `ANY`, therefore keeps nothing without an SOA.
fn answers_the_question(reply: &Message) -> bool {
    reply.queries.first().is_some_and(|question| {
        reply
            .answers
            .iter()
            .any(|record| record.record_type() == question.query_type)
    })
}

fn records(reply: &Message) -> impl Iterator<Item = &Record> {
    reply
        .answers
        .iter()
        .chain(&reply.authorities)
        .chain(&reply.additionals)
}

fn records_mut(reply: &mut Message) -> impl Iterator<Item = &mut Record> {
    reply
        .answers
        .iter_mut()
        .chain(&mut reply.authorities)
        .chain(&mut reply.additionals)
}

#[cfg(test)]
#[path = "tests/cached.rs"]
mod tests;
