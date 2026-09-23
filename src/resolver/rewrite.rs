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
    let is_address = |record: &Record| record.record_type() == address_type;
    let mut address_owners: Vec<Name> = Vec::new();
    let mut ttl = whole_seconds(rewritten_ttl);
    for record in reply.answers.iter().filter(|record| is_address(record)) {
        address_owners.push(record.name.clone());
        ttl = ttl.min(record.ttl);
    }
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
mod tests {
    use hickory_proto::op::{Edns, MessageType, Query};
    use hickory_proto::rr::rdata::opt::EdnsOption;
    use hickory_proto::rr::rdata::{CNAME, NS, NULL};

    use super::*;

    const ALIAS: &str = "www.example.com.";
    const TARGET: &str = "www.example.com.cdn.cloudflare.net.";
    const REWRITTEN_TTL: Duration = Duration::from_secs(60);

    fn name(name: &str) -> Name {
        Name::from_ascii(name).unwrap()
    }

    fn a(owner: &str, ttl: u32, addr: &str) -> Record {
        Record::from_rdata(name(owner), ttl, RData::A(A(addr.parse().unwrap())))
    }

    fn aaaa(owner: &str, ttl: u32, addr: &str) -> Record {
        Record::from_rdata(name(owner), ttl, RData::AAAA(AAAA(addr.parse().unwrap())))
    }

    fn cname() -> Record {
        Record::from_rdata(name(ALIAS), 300, RData::CNAME(CNAME(name(TARGET))))
    }

    /// As hickory decodes one without DNSSEC support: opaque.
    fn rrsig(owner: &str) -> Record {
        let rdata = RData::Unknown {
            code: RecordType::RRSIG,
            rdata: NULL::with(vec![0, 1, 13, 3]),
        };
        Record::from_rdata(name(owner), 300, rdata)
    }

    fn reply(query_type: RecordType, answers: Vec<Record>) -> Message {
        let mut reply = Message::query();
        reply.metadata.message_type = MessageType::Response;
        reply.queries.push(Query::query(name(ALIAS), query_type));
        reply.answers = answers;
        reply
    }

    /// Checked on their own, since hickory's record equality ignores TTLs.
    fn ttls(records: &[Record]) -> Vec<u32> {
        records.iter().map(|record| record.ttl).collect()
    }

    fn ips(addrs: &[&str]) -> Vec<IpAddr> {
        addrs.iter().map(|addr| addr.parse().unwrap()).collect()
    }

    fn rewrite(addrs: &[&str]) -> Verdict {
        Verdict::Rewrite(ips(addrs))
    }

    #[test]
    fn the_addresses_to_decide_are_those_of_the_question_type() {
        let reply = reply(
            RecordType::A,
            vec![
                cname(),
                a(TARGET, 300, "104.16.0.1"),
                a(TARGET, 300, "104.16.0.2"),
            ],
        );

        assert_eq!(
            answer_addresses(&reply),
            Some(ips(&["104.16.0.1", "104.16.0.2"]))
        );
    }

    #[test]
    fn nothing_to_decide_without_addresses_answering_the_question() {
        let mut nxdomain = reply(RecordType::A, vec![a(TARGET, 300, "104.16.0.1")]);
        nxdomain.metadata.response_code = ResponseCode::NXDomain;
        let mx_question = reply(RecordType::MX, vec![a(TARGET, 300, "104.16.0.1")]);
        let bare_cname = reply(RecordType::A, vec![cname()]);
        let other_family = reply(RecordType::AAAA, vec![a(TARGET, 300, "104.16.0.1")]);

        for reply in [nxdomain, mx_question, bare_cname, other_family] {
            assert_eq!(answer_addresses(&reply), None);
        }
    }

    #[test]
    fn a_rewrite_replaces_the_addresses_behind_the_cname() {
        let mut reply = reply(
            RecordType::A,
            vec![
                cname(),
                a(TARGET, 300, "104.16.0.1"),
                a(TARGET, 300, "104.16.0.2"),
            ],
        );
        reply.authorities.push(Record::from_rdata(
            name("example.com."),
            300,
            RData::NS(NS(name("ns.example.com."))),
        ));
        reply
            .additionals
            .push(a("ns.example.com.", 300, "192.0.2.53"));
        let upstream_reply = reply.clone();

        apply(
            &mut reply,
            rewrite(&["104.17.0.1", "104.17.0.2"]),
            REWRITTEN_TTL,
        );

        assert_eq!(
            reply.answers,
            [
                cname(),
                a(TARGET, 60, "104.17.0.1"),
                a(TARGET, 60, "104.17.0.2")
            ]
        );
        assert_eq!(ttls(&reply.answers), [300, 60, 60]);
        assert_eq!(reply.authorities, upstream_reply.authorities);
        assert_eq!(reply.additionals, upstream_reply.additionals);
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    }

    /// An upstream that also answered under the alias must not send the
    /// replacement there: a client follows the CNAME and looks past it.
    #[test]
    fn a_rewrite_answers_at_the_end_of_the_chain() {
        let mut reply = reply(
            RecordType::A,
            vec![
                a(ALIAS, 300, "104.16.0.1"),
                cname(),
                a(TARGET, 300, "104.16.0.2"),
            ],
        );

        apply(&mut reply, rewrite(&["104.17.0.1"]), REWRITTEN_TTL);

        assert_eq!(reply.answers, [cname(), a(TARGET, 60, "104.17.0.1")]);
    }

    #[test]
    fn a_rewrite_keeps_the_lowest_upstream_ttl_under_the_cap() {
        let mut reply = reply(
            RecordType::A,
            vec![a(ALIAS, 30, "104.16.0.1"), a(ALIAS, 20, "104.16.0.2")],
        );

        apply(&mut reply, rewrite(&["104.17.0.1"]), REWRITTEN_TTL);

        assert_eq!(reply.answers, [a(ALIAS, 20, "104.17.0.1")]);
        assert_eq!(ttls(&reply.answers), [20]);
    }

    #[test]
    fn a_rewrite_drops_only_the_signatures_of_the_addresses() {
        let mut reply = reply(
            RecordType::A,
            vec![
                cname(),
                rrsig(ALIAS),
                a(TARGET, 300, "104.16.0.2"),
                rrsig(TARGET),
            ],
        );

        apply(&mut reply, rewrite(&["104.17.0.1"]), REWRITTEN_TTL);

        assert_eq!(
            reply.answers,
            [cname(), rrsig(ALIAS), a(TARGET, 60, "104.17.0.1")]
        );
    }

    #[test]
    fn a_rewrite_clears_authentic_data_and_edns_options() {
        let mut reply = reply(RecordType::A, vec![a(ALIAS, 300, "104.16.0.2")]);
        reply.metadata.authentic_data = true;
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns.set_dnssec_ok(true);
        // An extended DNS error, code 15 ("Blocked").
        edns.options_mut()
            .insert(EdnsOption::Unknown(15, vec![0, 15]));
        reply.edns = Some(edns);

        apply(&mut reply, rewrite(&["104.17.0.1"]), REWRITTEN_TTL);

        assert!(!reply.metadata.authentic_data);
        let edns = reply.edns.unwrap();
        assert!(edns.options().as_ref().is_empty());
        assert_eq!(edns.max_payload(), 1232);
        assert!(edns.flags().dnssec_ok);
    }

    #[test]
    fn a_strip_leaves_the_cname_and_answers_nodata() {
        let mut reply = reply(
            RecordType::AAAA,
            vec![cname(), aaaa(TARGET, 300, "2606:4700::2"), rrsig(TARGET)],
        );
        reply.metadata.authentic_data = true;

        apply(&mut reply, Verdict::Strip, REWRITTEN_TTL);

        assert_eq!(reply.answers, [cname()]);
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(!reply.metadata.authentic_data);
    }

    #[test]
    fn passing_verdicts_leave_the_reply_untouched() {
        let mut upstream_reply = reply(
            RecordType::A,
            vec![cname(), rrsig(TARGET), a(TARGET, 300, "104.16.0.2")],
        );
        upstream_reply.metadata.authentic_data = true;
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(15, vec![0, 15]));
        upstream_reply.edns = Some(edns);

        for verdict in [
            Verdict::NonCloudflare,
            Verdict::Mixed,
            Verdict::Clean,
            Verdict::EmptyPool,
        ] {
            let mut reply = upstream_reply.clone();
            apply(&mut reply, verdict, REWRITTEN_TTL);
            assert_eq!(reply, upstream_reply);
        }
    }
}
