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
    cname_to(ALIAS, TARGET)
}

fn cname_to(owner: &str, target: &str) -> Record {
    Record::from_rdata(name(owner), 300, RData::CNAME(CNAME(name(target))))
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

/// A broken upstream can answer with a chain that points back on itself.
/// Following it is bounded by the answer section, so the rewrite ends on a
/// name in the cycle instead of spinning.
#[test]
fn a_rewrite_ends_on_a_chain_that_loops() {
    let mut reply = reply(
        RecordType::A,
        vec![
            cname_to(ALIAS, TARGET),
            cname_to(TARGET, ALIAS),
            a(TARGET, 300, "104.16.0.1"),
        ],
    );

    apply(&mut reply, rewrite(&["104.17.0.1"]), REWRITTEN_TTL);

    assert_eq!(
        reply.answers,
        [
            cname_to(ALIAS, TARGET),
            cname_to(TARGET, ALIAS),
            a(TARGET, 60, "104.17.0.1"),
        ]
    );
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
