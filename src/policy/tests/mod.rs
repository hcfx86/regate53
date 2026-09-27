use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use metrics_util::debugging::{DebugValue, DebuggingRecorder};

use super::*;

#[derive(Debug)]
struct Listed(HashSet<IpAddr>);

impl AddressSet for Listed {
    fn contains(&self, addr: IpAddr) -> bool {
        self.0.contains(&addr)
    }
}

/// Hands out its members in order, without rotating, and keeps what it
/// is shown where a test can read it.
#[derive(Debug)]
struct Pool {
    v4: Vec<Ipv4Addr>,
    v6: Vec<Ipv6Addr>,
    observed_v6: Arc<Mutex<Vec<Ipv6Addr>>>,
}

impl Replacements for Pool {
    fn pick_v4(&self, count: usize) -> Vec<Ipv4Addr> {
        self.v4.iter().copied().take(count).collect()
    }

    fn pick_v6(&self, count: usize) -> Vec<Ipv6Addr> {
        self.v6.iter().copied().take(count).collect()
    }

    fn observe_v6(&self, addr: Ipv6Addr) {
        self.observed_v6.lock().unwrap().push(addr);
    }
}

fn ips(addrs: &[&str]) -> Vec<IpAddr> {
    addrs.iter().map(|addr| addr.parse().unwrap()).collect()
}

fn listed(addrs: &[&str]) -> Listed {
    Listed(ips(addrs).into_iter().collect())
}

fn pool(v4: &[&str], v6: &[&str]) -> Pool {
    Pool {
        v4: v4.iter().map(|addr| addr.parse().unwrap()).collect(),
        v6: v6.iter().map(|addr| addr.parse().unwrap()).collect(),
        observed_v6: Arc::default(),
    }
}

const CLOUDFLARE: [&str; 4] = ["104.16.0.1", "104.16.0.2", "2606:4700::1", "2606:4700::2"];
const BLOCKED: [&str; 2] = ["104.16.0.2", "2606:4700::2"];
const POOL_V4: [&str; 3] = ["104.17.0.1", "104.17.0.2", "104.17.0.3"];
const POOL_V6: [&str; 3] = ["2606:4700:1::1", "2606:4700:1::2", "2606:4700:1::3"];

fn policy_with(edge_pool: Pool) -> Policy {
    Policy::new(
        Box::new(listed(&CLOUDFLARE)),
        Box::new(listed(&BLOCKED)),
        Box::new(edge_pool),
    )
}

fn policy() -> Policy {
    policy_with(pool(&POOL_V4, &POOL_V6))
}

#[test]
fn addresses_outside_cloudflare_pass_through() {
    assert_eq!(
        policy().decide(&ips(&["192.0.2.1", "192.0.2.2"])),
        Verdict::NonCloudflare
    );
}

#[test]
fn no_addresses_are_not_cloudflare() {
    assert_eq!(policy().decide(&[]), Verdict::NonCloudflare);
}

/// Mixed wins over blocked: the Cloudflare address here is blocked.
#[test]
fn mixed_answers_pass_through() {
    assert_eq!(
        policy().decide(&ips(&["104.16.0.2", "192.0.2.1"])),
        Verdict::Mixed
    );
}

#[test]
fn unblocked_cloudflare_answers_pass_through() {
    assert_eq!(policy().decide(&ips(&["104.16.0.1"])), Verdict::Clean);
}

#[test]
fn one_blocked_address_rewrites_the_answer_with_two() {
    assert_eq!(
        policy().decide(&ips(&["104.16.0.1", "104.16.0.2"])),
        Verdict::Rewrite(ips(&["104.17.0.1", "104.17.0.2"]))
    );
}

#[test]
fn a_pool_of_one_rewrites_with_one() {
    let policy = policy_with(pool(&["104.17.0.1"], &[]));

    assert_eq!(
        policy.decide(&ips(&["104.16.0.2"])),
        Verdict::Rewrite(ips(&["104.17.0.1"]))
    );
}

#[test]
fn an_empty_pool_passes_a_blocked_answer_through() {
    let policy = policy_with(pool(&[], &POOL_V6));

    assert_eq!(policy.decide(&ips(&["104.16.0.2"])), Verdict::EmptyPool);
}

#[test]
fn blocked_ipv6_takes_ipv6_replacements() {
    assert_eq!(
        policy().decide(&ips(&["2606:4700::2"])),
        Verdict::Rewrite(ips(&["2606:4700:1::1", "2606:4700:1::2"]))
    );
}

#[test]
fn blocked_ipv6_is_stripped_while_only_ipv4_replacements_exist() {
    let policy = policy_with(pool(&POOL_V4, &[]));

    assert_eq!(policy.decide(&ips(&["2606:4700::2"])), Verdict::Strip);
}

#[test]
fn blocked_ipv6_passes_through_with_both_pools_empty() {
    let policy = policy_with(pool(&[], &[]));

    assert_eq!(policy.decide(&ips(&["2606:4700::2"])), Verdict::EmptyPool);
}

/// Blocked, clean, in a mixed answer or decided for the warm loop.
#[test]
fn the_pool_observes_every_cloudflare_ipv6_address() {
    let edge_pool = pool(&POOL_V4, &POOL_V6);
    let observed_v6 = Arc::clone(&edge_pool.observed_v6);
    let policy = policy_with(edge_pool);

    policy.decide(&ips(&["2606:4700::1", "2606:4700::2"]));
    policy.decide(&ips(&["2001:db8::1", "2606:4700::2"]));
    policy.decide(&ips(&["104.16.0.1", "104.16.0.2"]));
    policy.decide_uncounted(&ips(&["2606:4700::1"]));

    let expected: Vec<Ipv6Addr> = [
        "2606:4700::1",
        "2606:4700::2",
        "2606:4700::2",
        "2606:4700::1",
    ]
    .map(|addr| addr.parse().unwrap())
    .to_vec();
    assert_eq!(*observed_v6.lock().unwrap(), expected);
}

/// What the warm loop refreshes, so a verdict moving sides changes which
/// answers stay fresh.
#[test]
fn every_verdict_on_an_all_cloudflare_answer_is_cloudflares() {
    for verdict in [
        Verdict::Clean,
        Verdict::EmptyPool,
        Verdict::Strip,
        Verdict::Rewrite(ips(&POOL_V4)),
    ] {
        assert!(verdict.is_cloudflare(), "{verdict:?}");
    }
    for verdict in [Verdict::NonCloudflare, Verdict::Mixed] {
        assert!(!verdict.is_cloudflare(), "{verdict:?}");
    }
}

#[test]
fn each_verdict_is_counted_under_its_label() {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    ::metrics::with_local_recorder(&recorder, || {
        let policy = policy_with(pool(&POOL_V4, &[]));
        for addrs in [
            &["192.0.2.1"][..],
            &["104.16.0.1", "192.0.2.1"],
            &["104.16.0.1"],
            &["104.16.0.1"],
            &["104.16.0.2"],
            &["2606:4700::2"],
        ] {
            policy.decide(&ips(addrs));
        }
        policy_with(pool(&[], &[])).decide(&ips(&["104.16.0.2"]));
    });

    let mut counted: Vec<(String, u64)> = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .filter(|(key, ..)| key.key().name() == "regate53_verdicts_total")
        .map(|(key, _, _, value)| {
            let label = key.key().labels().next().unwrap().value().to_owned();
            let DebugValue::Counter(count) = value else {
                panic!("{label} isn't a counter");
            };
            (label, count)
        })
        .collect();

    counted.sort();
    assert_eq!(
        counted,
        [
            ("clean", 2),
            ("empty_pool", 1),
            ("mixed", 1),
            ("non_cloudflare", 1),
            ("rewritten", 1),
            ("stripped", 1),
        ]
        .map(|(label, count)| (label.to_owned(), count))
    );
}
