use hickory_proto::rr::rdata::{A, CNAME, NS, SOA};

use super::*;

const REWRITTEN_TTL: Duration = Duration::from_secs(60);

fn name(name: &str) -> Name {
    Name::from_ascii(name).unwrap()
}

fn query(qname: &str, query_type: RecordType) -> Message {
    let mut query = Message::query();
    query.queries.push(Query::query(name(qname), query_type));
    query
}

fn a(ttl: u32) -> Record {
    Record::from_rdata(name("example.com."), ttl, RData::A(A::new(192, 0, 2, 1)))
}

fn cname(ttl: u32) -> Record {
    let target = CNAME(name("example.com.cdn.cloudflare.net."));
    Record::from_rdata(name("example.com."), ttl, RData::CNAME(target))
}

fn ns(ttl: u32) -> Record {
    Record::from_rdata(
        name("example.com."),
        ttl,
        RData::NS(NS(name("ns.example.com."))),
    )
}

fn soa(ttl: u32, minimum: u32) -> Record {
    let soa = SOA::new(
        name("ns.example.com."),
        name("admin.example.com."),
        1,
        3600,
        600,
        86400,
        minimum,
    );
    Record::from_rdata(name("example.com."), ttl, RData::SOA(soa))
}

fn reply(response_code: ResponseCode, answers: Vec<Record>, authorities: Vec<Record>) -> Message {
    let mut reply = query("example.com.", RecordType::A);
    reply.metadata.response_code = response_code;
    reply.answers = answers;
    reply.authorities = authorities;
    reply
}

fn with_edns_without_dnssec_ok() -> Message {
    let mut query = query("example.com.", RecordType::A);
    query.edns = Some(Edns::new());
    query
}

fn ttl_of(reply: &Message) -> Option<u64> {
    cache_ttl(reply, false, REWRITTEN_TTL).map(|ttl| ttl.as_secs())
}

#[test]
fn keys_ignore_case_only() {
    let key = |query: &Message| CacheKey::of(query).unwrap();
    let with_dnssec_ok = |mut query: Message| {
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        query.edns = Some(edns);
        query
    };
    let mut chaos = query("example.com.", RecordType::A);
    chaos.queries[0].set_query_class(DNSClass::CH);

    let base = key(&query("example.com.", RecordType::A));

    assert_eq!(key(&query("ExAmple.COM.", RecordType::A)), base);
    assert_ne!(key(&query("example.org.", RecordType::A)), base);
    assert_ne!(key(&query("example.com.", RecordType::AAAA)), base);
    assert_ne!(key(&chaos), base);
    assert_ne!(
        key(&with_dnssec_ok(query("example.com.", RecordType::A))),
        base
    );
    assert_eq!(key(&with_edns_without_dnssec_ok()), base);
}

/// An unvalidated answer must not reach a client that asked for
/// validation, so the two never share an entry.
#[test]
fn a_checking_disabled_query_keys_apart() {
    let mut checking_disabled = query("example.com.", RecordType::A);
    checking_disabled.metadata.checking_disabled = true;

    assert_ne!(
        CacheKey::of(&checking_disabled),
        CacheKey::of(&query("example.com.", RecordType::A))
    );
}

/// The key names one question of a QUERY, so nothing else can have one.
#[test]
fn only_a_query_asking_one_question_is_keyed() {
    let mut two_questions = query("example.com.", RecordType::A);
    two_questions
        .queries
        .push(Query::query(name("example.org."), RecordType::A));
    let mut update = query("example.com.", RecordType::SOA);
    update.metadata.op_code = OpCode::Update;

    assert_eq!(CacheKey::of(&Message::query()), None);
    assert_eq!(CacheKey::of(&two_questions), None);
    assert_eq!(CacheKey::of(&update), None);
}

#[test]
fn a_replay_counts_every_record_down() {
    let mut stored = reply(
        ResponseCode::NoError,
        vec![cname(300), a(60)],
        vec![ns(3600)],
    );
    stored.additionals.push(a(120));
    let cached_reply = CachedReply::new(stored, Duration::from_secs(60), true);

    let replayed = cached_reply.replay(Duration::from_millis(39_500));

    let ttls = |records: &[Record]| records.iter().map(|record| record.ttl).collect::<Vec<_>>();
    assert_eq!(ttls(&replayed.answers), [280, 40]);
    assert_eq!(ttls(&replayed.authorities), [3580]);
    assert_eq!(ttls(&replayed.additionals), [100]);
}

#[test]
fn an_answer_is_kept_for_its_lowest_ttl() {
    let mut positive = reply(
        ResponseCode::NoError,
        vec![cname(300), a(60)],
        vec![ns(3600)],
    );
    assert_eq!(ttl_of(&positive), Some(60));

    positive.additionals.push(a(30));
    assert_eq!(ttl_of(&positive), Some(30));
}

#[test]
fn a_negative_answer_is_kept_for_its_soa() {
    let nxdomain = |authority| reply(ResponseCode::NXDomain, Vec::new(), vec![authority]);

    assert_eq!(ttl_of(&nxdomain(soa(3600, 300))), Some(300));
    assert_eq!(ttl_of(&nxdomain(soa(100, 300))), Some(100));
    let nodata = reply(ResponseCode::NoError, Vec::new(), vec![soa(3600, 300)]);
    assert_eq!(ttl_of(&nodata), Some(300));
}

#[test]
fn a_negative_answer_without_an_soa_isnt_kept() {
    assert_eq!(
        ttl_of(&reply(ResponseCode::NXDomain, Vec::new(), Vec::new())),
        None
    );
    assert_eq!(
        ttl_of(&reply(ResponseCode::NoError, Vec::new(), vec![ns(3600)])),
        None
    );
}

/// RFC 2308 §2.2: an answer of CNAMEs alone holds no data, so the SOA
/// bounds it and the CNAME's own long TTL doesn't.
#[test]
fn an_answer_of_cnames_alone_is_negative() {
    let no_soa = reply(ResponseCode::NoError, vec![cname(86400)], Vec::new());
    assert_eq!(ttl_of(&no_soa), None);

    let with_soa = reply(
        ResponseCode::NoError,
        vec![cname(86400)],
        vec![soa(3600, 300)],
    );
    assert_eq!(ttl_of(&with_soa), Some(300));
}

/// The CNAME is what was asked for here, so the answer holds data.
#[test]
fn a_cname_answering_a_cname_question_is_positive() {
    let mut asked_for_the_cname = reply(ResponseCode::NoError, vec![cname(300)], Vec::new());
    asked_for_the_cname.queries[0].set_query_type(RecordType::CNAME);

    assert_eq!(ttl_of(&asked_for_the_cname), Some(300));
}

#[test]
fn failures_truncation_and_zero_ttls_arent_kept() {
    for response_code in [
        ResponseCode::ServFail,
        ResponseCode::Refused,
        ResponseCode::FormErr,
    ] {
        assert_eq!(ttl_of(&reply(response_code, vec![a(60)], Vec::new())), None);
    }
    let mut truncated = reply(ResponseCode::NoError, vec![a(60)], Vec::new());
    truncated.metadata.truncation = true;
    assert_eq!(ttl_of(&truncated), None);
    assert_eq!(
        ttl_of(&reply(ResponseCode::NoError, vec![a(0)], Vec::new())),
        None
    );
}

#[test]
fn a_stripped_answer_is_kept_for_at_most_the_rewritten_ttl() {
    let stripped_ttl = |answers| {
        cache_ttl(
            &reply(ResponseCode::NoError, answers, Vec::new()),
            true,
            REWRITTEN_TTL,
        )
        .map(|ttl| ttl.as_secs())
    };

    assert_eq!(stripped_ttl(Vec::new()), Some(60));
    assert_eq!(stripped_ttl(vec![cname(300)]), Some(60));
    assert_eq!(stripped_ttl(vec![cname(30)]), Some(30));
}

#[test]
fn a_key_asks_its_own_question_again() {
    let mut original = query("ExAmple.com.", RecordType::AAAA);
    original.queries[0].set_query_class(DNSClass::CH);
    original.metadata.checking_disabled = true;
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    original.edns = Some(edns);
    let cache_key = CacheKey::of(&original).unwrap();

    let asked = cache_key.query();

    assert_eq!(CacheKey::of(&asked), Some(cache_key));
    assert!(asked.metadata.recursion_desired);
    assert!(asked.metadata.checking_disabled);
    assert_eq!(asked.edns.unwrap().max_payload(), UNFRAGMENTED_PAYLOAD);
}
