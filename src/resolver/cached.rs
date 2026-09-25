//! What the resolver caches: the key a query's reply is stored under, how
//! long a reply may be kept, and replaying it to a later request.

use std::time::Duration;

use hickory_proto::op::{Edns, Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, LowerName, Name, RData, Record, RecordType};

use super::whole_seconds;

/// The EDNS payload size DNS Flag Day 2020 settled on, which fits the
/// common Ethernet MTU without fragmenting.
const UNFRAGMENTED_PAYLOAD: u16 = 1232;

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
            name: LowerName::new(question.name()),
            query_type: question.query_type(),
            query_class: question.query_class(),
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
        let mut question = Query::query(Name::from(self.name.clone()), self.query_type);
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
    let soa_minimums: Vec<u32> = reply
        .authorities
        .iter()
        .filter_map(|record| match &record.data {
            RData::SOA(soa) => Some(soa.minimum),
            _ => None,
        })
        .collect();
    let lowest_ttl = records(reply)
        .map(|record| record.ttl)
        .chain(soa_minimums.iter().copied())
        .min()
        .map(|seconds| Duration::from_secs(u64::from(seconds)));
    let ttl = if stripped {
        Some(lowest_ttl.map_or(rewritten_ttl, |ttl| ttl.min(rewritten_ttl)))
    } else if negative && soa_minimums.is_empty() {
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
            .any(|record| record.record_type() == question.query_type())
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
mod tests {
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

    fn reply(
        response_code: ResponseCode,
        answers: Vec<Record>,
        authorities: Vec<Record>,
    ) -> Message {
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
}
