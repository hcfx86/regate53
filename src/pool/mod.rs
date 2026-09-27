//! Pool of Cloudflare edge IPs verified to be unblocked, reachable and
//! unrestricted.

mod metrics;
mod prefixes;

use std::collections::HashSet;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use futures_util::{StreamExt, stream};
use tokio::time;
use tracing::{Instrument, Span, debug, info, info_span, warn};

use crate::blocklist::Blocklist;
use crate::cloudflare::CloudflareRanges;
use crate::error::ErrorChain;
use crate::http::{self, HttpError, ProbeHost};
use prefixes::{ServingPrefix, SightedPrefixes};

const HTTPS_PORT: u16 = 443;

/// Bounds a round in which nothing sampled is reachable, such as IPv6 on a
/// host without it.
const MAX_REFILL_BATCHES: usize = 4;

/// Candidates sampled per missing address, since some won't answer.
const CANDIDATES_PER_MISSING: usize = 4;

/// Probes at once: each builds its own HTTPS client and reads the system CA
/// store, so an uncapped batch would stall the runtime thread it starts on.
const MAX_CONCURRENT_PROBES: usize = 32;

/// How soon to try again while Cloudflare's ranges haven't arrived, which at
/// startup is only moments after the first round.
const RANGES_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// How many working edge IPs to keep of each address family.
    pub(crate) size: NonZeroUsize,
    /// How long to wait after a round before re-probing the pool and
    /// refilling it. Never zero.
    pub(crate) refresh: Duration,
    /// Restricted zones every edge IP must serve, asked in order. Never
    /// empty.
    pub(crate) probe_hosts: Vec<ProbeHost>,
    /// How long each probe host's request may take. Never zero.
    pub(crate) probe_timeout: Duration,
}

/// Empty until Cloudflare's ranges arrive and a probe succeeds, IPv6 also
/// until a query is answered with a Cloudflare IPv6 address, and a family
/// stays empty on a host that can't reach it. Clones share the members, the
/// pick rotation and the IPv6 prefixes seen.
#[derive(Debug, Clone)]
pub(crate) struct EdgePool {
    size: NonZeroUsize,
    refresh: Duration,
    probe_hosts: Vec<ProbeHost>,
    probe_timeout: Duration,
    cloudflare_ranges: CloudflareRanges,
    blocklist: Blocklist,
    v4: Arc<Family<Ipv4Addr>>,
    v6: Arc<Family<Ipv6Addr>>,
    sighted_v6_prefixes: Arc<SightedPrefixes>,
}

/// One address family's members, each distinct.
#[derive(Debug)]
struct Family<A> {
    label: &'static str,
    members: ArcSwap<Vec<A>>,
    next_pick: AtomicUsize,
}

/// Members dropped in one round, by cause.
#[derive(Debug)]
struct Evictions {
    blocked: usize,
    unreachable: usize,
    restricted: usize,
}

impl Evictions {
    /// `probed_members` must be a round's re-probe of its own members: a
    /// candidate that fails a probe was never a member, so it is no eviction.
    fn of_round<A>(blocked: usize, probed_members: &Probed<A>) -> Self {
        Self {
            blocked,
            unreachable: probed_members.unreachable,
            restricted: probed_members.restricted,
        }
    }
}

/// How an edge address answered a probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    Reachable,
    /// No response, or none for some probe host.
    Unreachable,
    /// Reachable, but it refuses a probe host with Cloudflare's error 1034.
    Restricted,
}

impl ProbeOutcome {
    fn of(probe_result: &http::Result<()>) -> Self {
        match probe_result {
            Ok(()) => Self::Reachable,
            Err(HttpError::EdgeRestricted { .. }) => Self::Restricted,
            Err(_) => Self::Unreachable,
        }
    }
}

/// A batch's reachable addresses, in the order probed, and how many failed
/// each way.
#[derive(Debug)]
struct Probed<A> {
    reachable: Vec<A>,
    unreachable: usize,
    restricted: usize,
}

impl<A> FromIterator<(A, ProbeOutcome)> for Probed<A> {
    fn from_iter<I: IntoIterator<Item = (A, ProbeOutcome)>>(outcomes: I) -> Self {
        let mut probed = Self {
            reachable: Vec::new(),
            unreachable: 0,
            restricted: 0,
        };
        for (addr, outcome) in outcomes {
            match outcome {
                ProbeOutcome::Reachable => probed.reachable.push(addr),
                ProbeOutcome::Unreachable => probed.unreachable += 1,
                ProbeOutcome::Restricted => probed.restricted += 1,
            }
        }
        probed
    }
}

impl EdgePool {
    pub(crate) fn new(
        settings: Settings,
        cloudflare_ranges: CloudflareRanges,
        blocklist: Blocklist,
    ) -> Self {
        metrics::describe();
        metrics::addresses(metrics::IPV4, 0);
        metrics::addresses(metrics::IPV6, 0);
        metrics::ipv6_prefixes(0);
        Self {
            size: settings.size,
            refresh: settings.refresh,
            probe_hosts: settings.probe_hosts,
            probe_timeout: settings.probe_timeout,
            cloudflare_ranges,
            blocklist,
            v4: Arc::new(Family::new(metrics::IPV4)),
            v6: Arc::new(Family::new(metrics::IPV6)),
            sighted_v6_prefixes: Arc::default(),
        }
    }

    /// Notes the /48 around a Cloudflare IPv6 address a query was answered
    /// with, blocked or not: the next round draws IPv6 candidates inside the
    /// /48s noted since the last one.
    pub(crate) fn observe_v6(&self, addr: Ipv6Addr) {
        self.sighted_v6_prefixes.record(addr);
    }

    /// Up to `count` distinct IPv4 members, starting further along the pool
    /// on each call to spread queries across it. Skips members the blocklist
    /// lists now, so a new block applies before the next round evicts them.
    pub(crate) fn pick_v4(&self, count: usize) -> Vec<Ipv4Addr> {
        self.v4.pick(count, |addr| self.blocklist.contains(addr))
    }

    /// As `pick_v4`, among the IPv6 members.
    pub(crate) fn pick_v6(&self, count: usize) -> Vec<Ipv6Addr> {
        self.v6.pick(count, |addr| self.blocklist.contains(addr))
    }

    /// Maintains the pool immediately, then again `refresh` after each round.
    /// Never returns; dropping it at any `.await` leaves each family's last
    /// published members intact.
    pub(crate) async fn maintain_loop(self) {
        loop {
            self.maintain().instrument(maintain_span()).await;
            let wait = if self.cloudflare_ranges.is_empty() {
                RANGES_WAIT
            } else {
                self.refresh
            };
            time::sleep(wait).await;
        }
    }

    async fn maintain(&self) {
        let v6_prefixes = self.v6_prefixes();
        tokio::join!(
            self.maintain_pool_family(&self.v4, |count| self.cloudflare_ranges.sample_v4(count))
                .instrument(family_span(&self.v4)),
            self.maintain_pool_family(&self.v6, |count| prefixes::sample(&v6_prefixes, count))
                .instrument(family_span(&self.v6)),
        );
    }

    /// The prefixes seen since the last round, plus the members' own, so a
    /// spell without IPv6 answers doesn't stop the family refilling. Each
    /// once.
    fn v6_prefixes(&self) -> Vec<ServingPrefix> {
        let mut v6_prefixes = self.sighted_v6_prefixes.take();
        for &member in self.v6.members.load().iter() {
            let member_prefix = ServingPrefix::of(member);
            if !v6_prefixes.contains(&member_prefix) {
                v6_prefixes.push(member_prefix);
            }
        }
        metrics::ipv6_prefixes(v6_prefixes.len());
        v6_prefixes
    }

    /// Evicts members now blocked, unreachable or restricted, then refills
    /// from `sample`.
    async fn maintain_pool_family<A>(&self, family: &Family<A>, sample: impl Fn(usize) -> Vec<A>)
    where
        A: Copy + Eq + Hash + Into<IpAddr>,
    {
        // Taken as an `Arc` rather than a snapshot guard, which held across
        // the probing below would stall a publisher for whole timeouts.
        let members_before = family.members.load_full();
        let (to_probe, blocked) = triage(&members_before, |addr| self.blocklist.contains(addr));
        let probed = self.probe_batch(family.label, &to_probe).await;
        let evictions = Evictions::of_round(blocked, &probed);
        let mut members = probed.reachable;

        self.refill(family.label, &mut members, sample).await;
        self.publish(family, members, &evictions);
    }

    /// Probes fresh candidates until the family is full. Stops after
    /// `MAX_REFILL_BATCHES`, which bounds a round where nothing answers, and
    /// as soon as a family with no ranges samples nothing.
    async fn refill<A>(
        &self,
        family_label: &'static str,
        members: &mut Vec<A>,
        sample: impl Fn(usize) -> Vec<A>,
    ) where
        A: Copy + Eq + Hash + Into<IpAddr>,
    {
        for _ in 0..MAX_REFILL_BATCHES {
            let missing = self.size.get().saturating_sub(members.len());
            if missing == 0 {
                break;
            }
            let sampled = sample(missing * CANDIDATES_PER_MISSING);
            if sampled.is_empty() {
                break;
            }
            let candidates =
                fresh_candidates(sampled, members, |addr| self.blocklist.contains(addr));
            let probed = self.probe_batch(family_label, &candidates).await;
            members.extend(probed.reachable.into_iter().take(missing));
        }
    }

    /// Probes `addrs` `MAX_CONCURRENT_PROBES` at a time, so a batch costs
    /// about one `probe_timeout` per wave.
    async fn probe_batch<A>(&self, family_label: &'static str, addrs: &[A]) -> Probed<A>
    where
        A: Copy + Into<IpAddr>,
    {
        let outcomes: Vec<(A, ProbeOutcome)> = stream::iter(addrs.iter().copied())
            .map(|addr| async move { (addr, self.probe(family_label, addr.into()).await) })
            .buffered(MAX_CONCURRENT_PROBES)
            .collect()
            .await;
        outcomes.into_iter().collect()
    }

    async fn probe(&self, family_label: &'static str, addr: IpAddr) -> ProbeOutcome {
        let started = Instant::now();
        let probe_result = http::probe_tls(
            &self.probe_hosts,
            SocketAddr::new(addr, HTTPS_PORT),
            self.probe_timeout,
        )
        .await;
        let outcome = ProbeOutcome::of(&probe_result);
        metrics::probe(family_label, outcome, started.elapsed());
        if let Err(err) = &probe_result {
            // Expected of many candidates, so not warnings.
            if outcome == ProbeOutcome::Restricted {
                debug!(error = %ErrorChain(err), "edge address restricted");
            } else {
                debug!(error = %ErrorChain(err), "edge address unreachable");
            }
        }
        outcome
    }

    /// Swaps in `members` whole, so readers never see a round half done.
    fn publish<A>(&self, family: &Family<A>, members: Vec<A>, evictions: &Evictions) {
        let was_empty = family.members.load().is_empty();
        debug!(
            addresses = members.len(),
            of = self.size.get(),
            blocked = evictions.blocked,
            unreachable = evictions.unreachable,
            restricted = evictions.restricted,
            "maintained edge pool"
        );
        match (was_empty, members.is_empty()) {
            (true, false) => {
                info!(addresses = members.len(), "edge addresses available");
            }
            (false, true) => warn!("no edge addresses left"),
            _ => {}
        }
        metrics::addresses(family.label, members.len());
        metrics::evicted(family.label, evictions);
        family.members.store(Arc::new(members));
    }
}

impl<A: Copy + Into<IpAddr>> Family<A> {
    fn new(label: &'static str) -> Self {
        Self {
            label,
            members: ArcSwap::from_pointee(Vec::new()),
            next_pick: AtomicUsize::new(0),
        }
    }

    fn pick(&self, count: usize, is_blocked: impl Fn(IpAddr) -> bool) -> Vec<A> {
        // Relaxed: the cursor only spreads picks, it orders nothing.
        let start = self.next_pick.fetch_add(1, Ordering::Relaxed);
        pick_from(&self.members.load(), start, count, is_blocked)
    }
}

/// Up to `count` of `members` that aren't blocked, in order from `start`,
/// wrapping around.
fn pick_from<A: Copy + Into<IpAddr>>(
    members: &[A],
    start: usize,
    count: usize,
    is_blocked: impl Fn(IpAddr) -> bool,
) -> Vec<A> {
    if members.is_empty() {
        return Vec::new();
    }
    let (before, after) = members.split_at(start % members.len());
    after
        .iter()
        .chain(before)
        .copied()
        .filter(|&member| !is_blocked(member.into()))
        .take(count)
        .collect()
}

/// The `members` to probe again, and how many the blocklist now lists.
fn triage<A: Copy + Into<IpAddr>>(
    members: &[A],
    is_blocked: impl Fn(IpAddr) -> bool,
) -> (Vec<A>, usize) {
    let to_probe: Vec<A> = members
        .iter()
        .copied()
        .filter(|&member| !is_blocked(member.into()))
        .collect();
    let blocked = members.len() - to_probe.len();
    (to_probe, blocked)
}

/// `sampled` without blocked addresses, repeats, or current `members`.
fn fresh_candidates<A: Copy + Eq + Hash + Into<IpAddr>>(
    sampled: Vec<A>,
    members: &[A],
    is_blocked: impl Fn(IpAddr) -> bool,
) -> Vec<A> {
    let mut seen: HashSet<A> = members.iter().copied().collect();
    sampled
        .into_iter()
        .filter(|&candidate| !is_blocked(candidate.into()) && seen.insert(candidate))
        .collect()
}

/// The root of each round's trace, since the loop runs outside any query.
/// `info`, like the feed refreshes: a round every few minutes is cheap to
/// trace.
fn maintain_span() -> Span {
    info_span!("maintain_edge_pool", sampling.priority = 1)
}

/// Each family's share of a round, since one can take several probe
/// timeouts longer than the other, such as IPv6 on a host without it.
fn family_span<A>(family: &Family<A>) -> Span {
    info_span!("maintain_edge_pool_family", family = %family.label)
}

#[cfg(test)]
mod tests;
