//! The IPv6 prefixes Cloudflare answers from, which IPv6 candidates are
//! drawn inside of.

use std::net::Ipv6Addr;
use std::sync::Arc;

use arc_swap::ArcSwap;

/// Any address inside a /48 that Cloudflare answers from accepts a
/// connection, while most /48s of its published ranges answer nothing.
const PREFIX_LEN: u32 = 48;

const PREFIX_MASK: u128 = u128::MAX << (128 - PREFIX_LEN);

/// Bounds the prefixes held between rounds whatever the traffic, far above
/// the few dozen Cloudflare answers from.
const MAX_SIGHTED: usize = 256;

/// The /48 around an address Cloudflare answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ServingPrefix(u128);

impl ServingPrefix {
    pub(super) fn of(addr: Ipv6Addr) -> Self {
        Self(u128::from(addr) & PREFIX_MASK)
    }

    /// A uniform pick among the prefix's addresses, without enumerating them.
    fn random_addr(self) -> Ipv6Addr {
        Ipv6Addr::from(self.0 | (rand::random::<u128>() & !PREFIX_MASK))
    }
}

/// Prefixes seen since the last `take`, each once, in the order first seen.
#[derive(Debug, Default)]
pub(super) struct SightedPrefixes {
    sighted: ArcSwap<Vec<ServingPrefix>>,
}

impl SightedPrefixes {
    /// Called for every Cloudflare IPv6 address a query is answered with, so
    /// it doesn't lock, and writes only for a prefix not yet seen since the
    /// last `take`. Past `MAX_SIGHTED` further prefixes are dropped.
    pub(super) fn record(&self, addr: Ipv6Addr) {
        let prefix = ServingPrefix::of(addr);
        let is_new =
            |sighted: &[ServingPrefix]| sighted.len() < MAX_SIGHTED && !sighted.contains(&prefix);
        if !is_new(&self.sighted.load()) {
            return;
        }
        self.sighted.rcu(|sighted| {
            if !is_new(sighted) {
                return Arc::clone(sighted);
            }
            let mut sighted = Vec::clone(sighted);
            sighted.push(prefix);
            Arc::new(sighted)
        });
    }

    /// Everything seen since the previous call, which starts afresh.
    pub(super) fn take(&self) -> Vec<ServingPrefix> {
        Arc::unwrap_or_clone(self.sighted.swap(Arc::default()))
    }
}

/// `count` random addresses, each inside one of `prefixes` picked with
/// equal odds, repeats possible. Empty when `prefixes` is.
pub(super) fn sample(prefixes: &[ServingPrefix], count: usize) -> Vec<Ipv6Addr> {
    if prefixes.is_empty() {
        return Vec::new();
    }
    (0..count)
        .map(|_| prefixes[rand::random_range(..prefixes.len())].random_addr())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn v6(addr: &str) -> Ipv6Addr {
        addr.parse().unwrap()
    }

    fn prefix(addr: &str) -> ServingPrefix {
        ServingPrefix::of(v6(addr))
    }

    #[test]
    fn a_prefix_is_the_48_around_an_address() {
        assert_eq!(
            prefix("2606:4700:20::681a:910"),
            prefix("2606:4700:20:ffff:ffff:ffff:ffff:ffff")
        );
        assert_ne!(prefix("2606:4700:20::681a:910"), prefix("2606:4700:21::"));
        assert_eq!(prefix("2606:4700:20::681a:910"), prefix("2606:4700:20::"));
    }

    #[test]
    fn random_addresses_spread_inside_their_prefix() {
        let serving_prefix = prefix("2606:4700:20::681a:910");

        let sampled: HashSet<Ipv6Addr> = (0..64).map(|_| serving_prefix.random_addr()).collect();

        assert!(
            sampled
                .iter()
                .all(|&addr| ServingPrefix::of(addr) == serving_prefix)
        );
        assert!(sampled.len() > 60, "{} distinct of 64", sampled.len());
    }

    #[test]
    fn sampling_draws_from_every_prefix() {
        let prefixes = [prefix("2606:4700:20::"), prefix("2a06:98c1:3120::")];

        let sampled_prefixes: Vec<ServingPrefix> = sample(&prefixes, 200)
            .into_iter()
            .map(ServingPrefix::of)
            .collect();

        assert_eq!(sampled_prefixes.len(), 200);
        for serving_prefix in prefixes {
            assert!(sampled_prefixes.contains(&serving_prefix));
        }
        assert!(
            sampled_prefixes
                .iter()
                .all(|found| prefixes.contains(found))
        );
    }

    #[test]
    fn no_prefixes_sample_nothing() {
        assert!(sample(&[], 4).is_empty());
    }

    #[test]
    fn each_prefix_is_recorded_once_until_taken() {
        let sighted = SightedPrefixes::default();

        for addr in ["2606:4700:20::1", "2606:4700::1", "2606:4700:20::2"] {
            sighted.record(v6(addr));
        }

        assert_eq!(
            sighted.take(),
            [prefix("2606:4700:20::"), prefix("2606:4700::")]
        );
        assert!(sighted.take().is_empty());
        sighted.record(v6("2606:4700:20::3"));
        assert_eq!(sighted.take(), [prefix("2606:4700:20::")]);
    }

    #[test]
    fn recording_stops_at_the_cap() {
        let sighted = SightedPrefixes::default();

        for subnet in 0..=u16::try_from(MAX_SIGHTED).unwrap() {
            sighted.record(Ipv6Addr::new(0x2606, 0x4700, subnet, 0, 0, 0, 0, 1));
        }

        let taken = sighted.take();
        assert_eq!(taken.len(), MAX_SIGHTED);
        assert!(!taken.contains(&ServingPrefix::of(Ipv6Addr::new(
            0x2606,
            0x4700,
            u16::try_from(MAX_SIGHTED).unwrap(),
            0,
            0,
            0,
            0,
            1
        ))));
    }
}
