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
mod tests;
