//! Applies the policy's verdict to a reply's answer section.

use std::net::IpAddr;
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, OPT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tracing::trace;

use super::whole_seconds;
use crate::policy::Verdict;

/// The addresses answering `reply`'s A or AAAA question, or `None` when
/// there is nothing to decide: an error, another question type, or an
/// answer with no records of the question's type, such as a bare CNAME.
pub(super) fn answer_addresses(reply: &Message) -> Option<Vec<IpAddr>> {
    if reply.metadata.response_code != ResponseCode::NoError {
        return None;
    }
    let address_type = address_type(reply)?;
    let addresses: Vec<IpAddr> = reply
        .answers
        .iter()
        .filter(|record| record.record_type() == address_type)
        .filter_map(|record| record.data.ip_addr())
        .collect();
    (!addresses.is_empty()).then_some(addresses)
}

/// Replaces the answer's addresses with `verdict`'s, or with none for a
/// strip, capping their TTL at `rewritten_ttl`. Verdicts that pass the
/// answer through leave `reply` untouched.
pub(super) fn apply(reply: &mut Message, verdict: Verdict, rewritten_ttl: Duration) {
    let replacements = match verdict {
        Verdict::Rewrite(addresses) => addresses,
        // A strip is a rewrite with nothing to put back.
        Verdict::Strip => Vec::new(),
        Verdict::NonCloudflare | Verdict::Mixed | Verdict::Clean | Verdict::EmptyPool => return,
    };
    // Re-derived rather than passed in, so it can never disagree with `reply`.
    let Some(address_type) = address_type(reply) else {
        return;
    };
    debug_assert!(
        replacements.iter().all(|&addr| matches!(
            (address_type, addr),
            (RecordType::A, IpAddr::V4(_)) | (RecordType::AAAA, IpAddr::V6(_))
        )),
        "the policy decides on one family's addresses and replaces them in kind"
    );
    let is_address = |record: &Record| record.record_type() == address_type;
    let mut address_owners: Vec<Name> = Vec::new();
    let mut ttl = whole_seconds(rewritten_ttl);
    for record in reply.answers.iter().filter(|record| is_address(record)) {
        address_owners.push(record.name.clone());
        ttl = ttl.min(record.ttl);
    }
    // A verdict always comes from `answer_addresses`, which found records of
    // this type, so this guards only a verdict built by hand against another
    // reply.
    if address_owners.is_empty() {
        return;
    }
    let Some(owner) = chain_end(reply) else {
        return;
    };

    // hickory is built without DNSSEC support, so an RRSIG's covered type is
    // opaque; the owner name is enough, since only the address RRset lives there.
    let signs_addresses = |record: &Record| {
        record.record_type() == RecordType::RRSIG && address_owners.contains(&record.name)
    };
    reply
        .answers
        .retain(|record| !is_address(record) && !signs_addresses(record));
    // The upstream's options, such as extended errors, describe its answer.
    if let Some(edns) = reply.edns.as_mut() {
        *edns.options_mut() = OPT::default();
    }
    reply.metadata.authentic_data = false;

    if replacements.is_empty() {
        trace!("stripped answer");
    } else {
        trace!(addresses = replacements.len(), "rewrote answer");
    }
    reply.answers.extend(
        replacements
            .into_iter()
            .map(|addr| Record::from_rdata(owner.clone(), ttl, address_rdata(addr))),
    );
}

/// The name a client ends up looking the answer under: the question's,
/// followed through the CNAMEs in `reply`'s answer section. Bounded by that
/// section's length, so a chain pointing back on itself still ends.
fn chain_end(reply: &Message) -> Option<Name> {
    let mut owner = reply.queries.first()?.name().clone();
    for _ in 0..reply.answers.len() {
        let target = reply.answers.iter().find_map(|record| match &record.data {
            RData::CNAME(target) if record.name == owner => Some(target.0.clone()),
            _ => None,
        });
        match target {
            Some(target) => owner = target,
            None => break,
        }
    }
    Some(owner)
}

/// The question's type, if it is one whose answers are rewritten.
fn address_type(reply: &Message) -> Option<RecordType> {
    let query_type = reply.queries.first()?.query_type();
    matches!(query_type, RecordType::A | RecordType::AAAA).then_some(query_type)
}

fn address_rdata(addr: IpAddr) -> RData {
    match addr {
        IpAddr::V4(addr) => RData::A(A(addr)),
        IpAddr::V6(addr) => RData::AAAA(AAAA(addr)),
    }
}

#[cfg(test)]
#[path = "tests/rewrite.rs"]
mod tests;
