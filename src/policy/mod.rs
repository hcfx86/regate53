//! Decides whether an answer's addresses pass through or are swapped for
//! working edge addresses.

mod metrics;

use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Two, so a client has another address to try when one fails.
const REWRITTEN_ADDRESSES: usize = 2;

/// A set of addresses, such as Cloudflare's ranges or the blocklist.
///
/// A trait so tests can use fakes; `app::adapters` implements it for
/// `CloudflareRanges` and `Blocklist`.
pub(crate) trait AddressSet: Debug + Send + Sync {
    fn contains(&self, addr: IpAddr) -> bool;
}

/// Working edge addresses to answer with in place of blocked ones.
///
/// A trait so tests can use fakes; `app::adapters` implements it for
/// `EdgePool`.
pub(crate) trait Replacements: Debug + Send + Sync {
    /// Up to `count` distinct addresses; fewer, or none, while the pool is
    /// short.
    fn pick_v4(&self, count: usize) -> Vec<Ipv4Addr>;

    /// As `pick_v4`, for IPv6.
    fn pick_v6(&self, count: usize) -> Vec<Ipv6Addr>;

    /// Learns from a Cloudflare IPv6 address an answer holds, blocked or
    /// not, where IPv6 replacements are to be found.
    fn observe_v6(&self, addr: Ipv6Addr);
}

/// What to answer in place of an answer's addresses.
#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) enum Verdict {
    /// None of them is Cloudflare's: pass them through.
    NonCloudflare,
    /// Only some are Cloudflare's, as a multi-CDN setup might answer: pass
    /// them through rather than guess.
    Mixed,
    /// All Cloudflare's and none blocked: pass them through.
    Clean,
    /// Blocked, with nothing to replace them: pass them through, since a
    /// likely-blocked answer is no worse than none and works again once the
    /// block lifts.
    EmptyPool,
    /// Blocked IPv6 addresses with no IPv6 replacement while IPv4 ones
    /// exist: answer with none, so a dual-stack client goes straight to the
    /// rewritten IPv4 answer instead of trying blocked addresses first.
    Strip,
    /// Blocked: answer with these instead, one or two of the same family.
    Rewrite(Vec<IpAddr>),
}

impl Verdict {
    /// Whether every address in the answer was Cloudflare's. A mixed answer
    /// isn't, since it passes through like any other name's.
    pub(crate) fn is_cloudflare(&self) -> bool {
        match self {
            Self::NonCloudflare | Self::Mixed => false,
            Self::Clean | Self::EmptyPool | Self::Strip | Self::Rewrite(_) => true,
        }
    }
}

/// Holds its inputs as trait objects, which keeps `Resolver` free of a type
/// parameter per input.
#[derive(Debug)]
pub(crate) struct Policy {
    cloudflare_ranges: Box<dyn AddressSet>,
    blocklist: Box<dyn AddressSet>,
    edge_pool: Box<dyn Replacements>,
}

impl Policy {
    pub(crate) fn new(
        cloudflare_ranges: Box<dyn AddressSet>,
        blocklist: Box<dyn AddressSet>,
        edge_pool: Box<dyn Replacements>,
    ) -> Self {
        metrics::describe();
        Self {
            cloudflare_ranges,
            blocklist,
            edge_pool,
        }
    }

    /// The verdict on an answer's `addresses`, which are all of one family,
    /// as the records answering an A or AAAA question are. Replacements are
    /// of that family.
    pub(crate) fn decide(&self, addresses: &[IpAddr]) -> Verdict {
        let verdict = self.verdict(addresses);
        metrics::verdict(&verdict);
        verdict
    }

    /// As [`Policy::decide`], without counting the verdict: for answers
    /// no client asked for, so the count stays one per client answer.
    pub(crate) fn decide_uncounted(&self, addresses: &[IpAddr]) -> Verdict {
        self.verdict(addresses)
    }

    fn verdict(&self, addresses: &[IpAddr]) -> Verdict {
        let mut cloudflare_count = 0;
        for &addr in addresses {
            if self.cloudflare_ranges.contains(addr) {
                cloudflare_count += 1;
                if let IpAddr::V6(addr) = addr {
                    self.edge_pool.observe_v6(addr);
                }
            }
        }
        // An answer with no addresses lands here too: none of them is
        // Cloudflare's.
        if cloudflare_count == 0 {
            return Verdict::NonCloudflare;
        }
        if cloudflare_count < addresses.len() {
            return Verdict::Mixed;
        }
        if !addresses.iter().any(|&addr| self.blocklist.contains(addr)) {
            return Verdict::Clean;
        }

        // The first names the family, which they all share.
        let blocked_ipv6 = matches!(addresses.first(), Some(IpAddr::V6(_)));
        let replacements: Vec<IpAddr> = if blocked_ipv6 {
            self.edge_pool
                .pick_v6(REWRITTEN_ADDRESSES)
                .into_iter()
                .map(IpAddr::from)
                .collect()
        } else {
            self.edge_pool
                .pick_v4(REWRITTEN_ADDRESSES)
                .into_iter()
                .map(IpAddr::from)
                .collect()
        };
        if !replacements.is_empty() {
            return Verdict::Rewrite(replacements);
        }
        // Picked rather than counted: with every IPv4 member blocked too,
        // stripping would leave the client nothing at all.
        if blocked_ipv6 && !self.edge_pool.pick_v4(1).is_empty() {
            Verdict::Strip
        } else {
            Verdict::EmptyPool
        }
    }
}

#[cfg(test)]
mod tests {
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
}
