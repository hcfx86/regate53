//! Pool of Cloudflare edge IPs verified to be unblocked, reachable and
//! unrestricted.

mod metrics;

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

/// Empty until Cloudflare's ranges arrive and a probe succeeds, and a
/// family stays empty on a host that can't reach it. Clones share the
/// members and the pick rotation.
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

/// Not derived, which would ask the same of `A`.
impl<A> Default for Probed<A> {
    fn default() -> Self {
        Self {
            reachable: Vec::new(),
            unreachable: 0,
            restricted: 0,
        }
    }
}

/// With [`Default`], what `StreamExt::collect` needs to gather a batch
/// without an intermediate `Vec`.
impl<A> Extend<(A, ProbeOutcome)> for Probed<A> {
    fn extend<I: IntoIterator<Item = (A, ProbeOutcome)>>(&mut self, outcomes: I) {
        for (addr, outcome) in outcomes {
            match outcome {
                ProbeOutcome::Reachable => self.reachable.push(addr),
                ProbeOutcome::Unreachable => self.unreachable += 1,
                ProbeOutcome::Restricted => self.restricted += 1,
            }
        }
    }
}

impl<A> FromIterator<(A, ProbeOutcome)> for Probed<A> {
    fn from_iter<I: IntoIterator<Item = (A, ProbeOutcome)>>(outcomes: I) -> Self {
        let mut probed = Self::default();
        probed.extend(outcomes);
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
        Self {
            size: settings.size,
            refresh: settings.refresh,
            probe_hosts: settings.probe_hosts,
            probe_timeout: settings.probe_timeout,
            cloudflare_ranges,
            blocklist,
            v4: Arc::new(Family::new(metrics::IPV4)),
            v6: Arc::new(Family::new(metrics::IPV6)),
        }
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
        tokio::join!(
            self.maintain_pool_family(&self.v4, |count| self.cloudflare_ranges.sample_v4(count))
                .instrument(family_span(&self.v4)),
            self.maintain_pool_family(&self.v6, |count| self.cloudflare_ranges.sample_v6(count))
                .instrument(family_span(&self.v6)),
        );
    }

    /// Evicts members now blocked, unreachable or restricted, then refills
    /// from `sample`.
    async fn maintain_pool_family<A>(&self, family: &Family<A>, sample: impl Fn(usize) -> Vec<A>)
    where
        A: Copy + Eq + Hash + Into<IpAddr>,
    {
        let (to_probe, blocked) =
            triage(&family.members.load(), |addr| self.blocklist.contains(addr));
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
        stream::iter(addrs.iter().copied())
            .map(|addr| async move { (addr, self.probe(family_label, addr.into()).await) })
            .buffered(MAX_CONCURRENT_PROBES)
            .collect()
            .await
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
mod tests {
    use metrics_util::CompositeKey;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::*;
    use crate::{blocklist, cloudflare};

    const IPS_V4: &str = "https://www.cloudflare.com/ips-v4";

    fn v4(addr: &str) -> Ipv4Addr {
        addr.parse().unwrap()
    }

    fn edge_pool_with(size: usize, ranges_url: &str, probe_timeout: Duration) -> EdgePool {
        let http_client = http::Client::new().unwrap();
        let cloudflare_ranges = CloudflareRanges::new(
            cloudflare::Settings {
                ranges: vec![ranges_url.parse().unwrap()],
                refresh: Duration::from_hours(24),
            },
            http_client.clone(),
        );
        let blocklist = Blocklist::new(
            blocklist::Settings {
                feeds: vec!["https://127.0.0.1:1/blocked-any.txt".parse().unwrap()],
                refresh: Duration::from_mins(3),
            },
            http_client,
        );
        let settings = Settings {
            size: NonZeroUsize::new(size).unwrap(),
            refresh: Duration::from_mins(5),
            probe_hosts: vec!["cloudflare.com".parse().unwrap()],
            probe_timeout,
        };
        EdgePool::new(settings, cloudflare_ranges, blocklist)
    }

    /// Offline: its ranges URL is refused, and its probes fail fast.
    fn edge_pool(size: usize) -> EdgePool {
        edge_pool_with(
            size,
            "https://127.0.0.1:1/ips-v4",
            Duration::from_millis(200),
        )
    }

    fn blocking(blocked: &[&str]) -> impl Fn(IpAddr) -> bool {
        let blocked: HashSet<IpAddr> = blocked.iter().map(|addr| addr.parse().unwrap()).collect();
        move |addr| blocked.contains(&addr)
    }

    /// Everything `record` records into a recorder of its own, read in one
    /// snapshot, since taking one resets every value it reads.
    fn recorded(record: impl FnOnce()) -> Vec<(CompositeKey, DebugValue)> {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        ::metrics::with_local_recorder(&recorder, record);
        snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .map(|(key, _, _, value)| (key, value))
            .collect()
    }

    #[expect(clippy::cast_precision_loss, reason = "test counts are tiny")]
    fn value(
        recorded: &[(CompositeKey, DebugValue)],
        name: &str,
        labels: &[(&str, &str)],
    ) -> Option<f64> {
        recorded.iter().find_map(|(key, value)| {
            let key = key.key();
            let has_labels = labels.iter().all(|(label, label_value)| {
                key.labels()
                    .any(|found| found.key() == *label && found.value() == *label_value)
            });
            if key.name() != name || !has_labels {
                return None;
            }
            match value {
                DebugValue::Counter(counter) => Some(*counter as f64),
                DebugValue::Gauge(gauge) => Some(**gauge),
                DebugValue::Histogram(_) => None,
            }
        })
    }

    #[test]
    fn triage_evicts_blocked_members_and_probes_the_rest() {
        let members = [v4("104.16.0.1"), v4("104.16.0.2"), v4("104.16.0.3")];

        let (to_probe, blocked) = triage(&members, blocking(&["104.16.0.2"]));

        assert_eq!(to_probe, [v4("104.16.0.1"), v4("104.16.0.3")]);
        assert_eq!(blocked, 1);
    }

    #[test]
    fn candidates_exclude_blocked_repeated_and_current_members() {
        let sampled = [
            "104.16.0.1",
            "104.16.0.2",
            "104.16.0.1",
            "104.16.0.3",
            "104.16.0.4",
        ]
        .map(v4)
        .to_vec();

        let candidates = fresh_candidates(sampled, &[v4("104.16.0.3")], blocking(&["104.16.0.4"]));

        assert_eq!(candidates, [v4("104.16.0.1"), v4("104.16.0.2")]);
    }

    #[test]
    fn picks_rotate_across_the_pool() {
        let edge_pool = edge_pool(3);
        let members = ["104.16.0.1", "104.16.0.2", "104.16.0.3"].map(v4);
        edge_pool.v4.members.store(Arc::new(members.to_vec()));

        let picks: Vec<Vec<Ipv4Addr>> = (0..4).map(|_| edge_pool.pick_v4(2)).collect();

        let [a, b, c] = members;
        assert_eq!(picks, [vec![a, b], vec![b, c], vec![c, a], vec![a, b]]);
    }

    #[test]
    fn a_pick_skips_blocked_members_and_takes_what_is_left() {
        let members = ["104.16.0.1", "104.16.0.2", "104.16.0.3"].map(v4);

        let picked = pick_from(&members, 0, 3, blocking(&["104.16.0.2"]));

        assert_eq!(picked, [v4("104.16.0.1"), v4("104.16.0.3")]);
    }

    #[test]
    fn an_empty_family_picks_nothing() {
        let edge_pool = edge_pool(2);

        assert!(edge_pool.pick_v4(2).is_empty());
        assert!(edge_pool.pick_v6(2).is_empty());
    }

    /// `policy` picks through one clone while the maintenance task publishes
    /// through another.
    #[test]
    fn clones_share_members_and_rotation() {
        let edge_pool = edge_pool(2);
        let clone = edge_pool.clone();
        let members = ["104.16.0.1", "104.16.0.2"].map(v4);
        edge_pool.v4.members.store(Arc::new(members.to_vec()));

        assert_eq!(clone.pick_v4(1), [members[0]]);
        assert_eq!(edge_pool.pick_v4(1), [members[1]]);
    }

    #[test]
    fn publishing_records_the_family_and_its_evictions() {
        let edge_pool = edge_pool(8);
        let members = vec![v4("104.16.0.1"), v4("104.16.0.2")];
        let evictions = Evictions {
            blocked: 1,
            unreachable: 3,
            restricted: 2,
        };

        let recorded = recorded(|| edge_pool.publish(&edge_pool.v4, members.clone(), &evictions));

        let ipv4 = ("family", "ipv4");
        assert_eq!(**edge_pool.v4.members.load(), members);
        assert_eq!(
            value(&recorded, "regate53_pool_addresses", &[ipv4]),
            Some(2.0)
        );
        let evicted = |cause| {
            value(
                &recorded,
                "regate53_pool_evictions_total",
                &[ipv4, ("cause", cause)],
            )
        };
        assert_eq!(evicted("blocked"), Some(1.0));
        assert_eq!(evicted("unreachable"), Some(3.0));
        assert_eq!(evicted("restricted"), Some(2.0));
    }

    /// No offline edge can answer with error 1034, so the variant alone
    /// stands in for one.
    #[test]
    fn a_probe_result_is_classified_by_its_error() {
        let restricted = Err(HttpError::EdgeRestricted {
            addr: "173.245.58.73:443".parse().unwrap(),
            host: "hono.dev".to_owned(),
        });
        let failed = Err(HttpError::Status {
            url: "https://hono.dev/".parse().unwrap(),
            status: 500,
        });

        assert_eq!(ProbeOutcome::of(&Ok(())), ProbeOutcome::Reachable);
        assert_eq!(ProbeOutcome::of(&restricted), ProbeOutcome::Restricted);
        assert_eq!(ProbeOutcome::of(&failed), ProbeOutcome::Unreachable);
    }

    #[test]
    fn a_batch_keeps_reachable_addresses_in_order_and_counts_the_rest() {
        let addrs = [
            "104.16.0.1",
            "104.16.0.2",
            "104.16.0.3",
            "104.16.0.4",
            "104.16.0.5",
        ]
        .map(v4);
        let outcomes = [
            ProbeOutcome::Reachable,
            ProbeOutcome::Restricted,
            ProbeOutcome::Unreachable,
            ProbeOutcome::Reachable,
            ProbeOutcome::Restricted,
        ];

        let probed: Probed<Ipv4Addr> = addrs.into_iter().zip(outcomes).collect();

        assert_eq!(probed.reachable, [addrs[0], addrs[3]]);
        assert_eq!(probed.unreachable, 1);
        assert_eq!(probed.restricted, 2);
    }

    #[test]
    fn a_round_evicts_each_failed_member_under_its_cause() {
        let probed_members: Probed<Ipv4Addr> = Probed {
            reachable: vec![v4("104.16.0.1")],
            unreachable: 2,
            restricted: 3,
        };

        let evictions = Evictions::of_round(1, &probed_members);

        assert_eq!(
            (
                evictions.blocked,
                evictions.unreachable,
                evictions.restricted
            ),
            (1, 2, 3)
        );
    }

    #[test]
    fn each_probe_outcome_is_counted_under_its_label() {
        let recorded = recorded(|| {
            for outcome in [
                ProbeOutcome::Reachable,
                ProbeOutcome::Unreachable,
                ProbeOutcome::Restricted,
                ProbeOutcome::Restricted,
            ] {
                metrics::probe(metrics::IPV6, outcome, Duration::from_millis(10));
            }
        });

        let probes = |outcome| {
            value(
                &recorded,
                "regate53_pool_probes_total",
                &[("family", "ipv6"), ("outcome", outcome)],
            )
        };
        assert_eq!(probes("reachable"), Some(1.0));
        assert_eq!(probes("unreachable"), Some(1.0));
        assert_eq!(probes("restricted"), Some(2.0));
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// The cap bounds how many probes run at once, never how many addresses
    /// are probed.
    #[test]
    fn a_batch_past_the_concurrency_cap_probes_every_address() {
        let edge_pool = edge_pool(2);
        let addrs: Vec<Ipv4Addr> = (0..=u8::try_from(MAX_CONCURRENT_PROBES).unwrap())
            .map(|offset| Ipv4Addr::new(127, 0, 0, 2 + offset))
            .collect();

        let recorded = recorded(|| {
            runtime().block_on(edge_pool.probe_batch(metrics::IPV4, &addrs));
        });

        assert_eq!(
            value(
                &recorded,
                "regate53_pool_probes_total",
                &[("family", "ipv4"), ("outcome", "unreachable")]
            ),
            Some(f64::from(u32::try_from(addrs.len()).unwrap()))
        );
    }

    /// Nothing on loopback can present a certificate for `cloudflare.com`,
    /// so every probe fails, whether port 443 is open or not.
    #[test]
    fn a_round_evicts_unreachable_members_and_gives_up_refilling() {
        let edge_pool = edge_pool(2);
        edge_pool.v4.members.store(Arc::new(vec![v4("127.0.0.2")]));
        let runtime = runtime();

        let recorded =
            recorded(|| {
                runtime.block_on(edge_pool.maintain_pool_family(&edge_pool.v4, |_| {
                    vec![v4("127.0.0.3"), v4("127.0.0.4")]
                }));
            });

        let ipv4 = ("family", "ipv4");
        assert!(edge_pool.v4.members.load().is_empty());
        assert_eq!(
            value(
                &recorded,
                "regate53_pool_evictions_total",
                &[ipv4, ("cause", "unreachable")]
            ),
            Some(1.0)
        );
        // The member, then two candidates in each refill batch.
        let probes = 1 + 2 * u32::try_from(MAX_REFILL_BATCHES).unwrap();
        assert_eq!(
            value(
                &recorded,
                "regate53_pool_probes_total",
                &[ipv4, ("outcome", "unreachable")]
            ),
            Some(f64::from(probes))
        );
    }

    #[tokio::test]
    #[ignore = "needs network"]
    async fn fills_the_pool_from_the_published_ranges() {
        let edge_pool = edge_pool_with(2, IPS_V4, Duration::from_secs(3));
        let cloudflare_ranges = edge_pool.cloudflare_ranges.clone();
        let ranges_loaded = async {
            while cloudflare_ranges.is_empty() {
                time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::select! {
            () = cloudflare_ranges.clone().refresh_loop() => unreachable!("never returns"),
            () = ranges_loaded => {}
        }

        edge_pool.maintain().await;

        let picked = edge_pool.pick_v4(2);
        assert!(!picked.is_empty());
        assert!(
            picked
                .iter()
                .all(|&addr| cloudflare_ranges.contains(addr.into()))
        );
    }
}
