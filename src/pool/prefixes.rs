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
#[path = "tests/prefixes.rs"]
mod tests;
