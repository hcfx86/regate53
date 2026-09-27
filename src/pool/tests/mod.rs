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

    let recorded = recorded(|| {
        runtime.block_on(
            edge_pool
                .maintain_pool_family(&edge_pool.v4, |_| vec![v4("127.0.0.3"), v4("127.0.0.4")]),
        );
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

/// `policy` observes through one clone while the maintenance task runs
/// the round through another.
#[test]
fn a_round_takes_the_ipv6_prefixes_seen_and_the_members_own() {
    let edge_pool = edge_pool(8);
    let policy_clone = edge_pool.clone();
    let v6 = |addr: &str| addr.parse::<Ipv6Addr>().unwrap();
    let prefix = |addr| ServingPrefix::of(v6(addr));
    edge_pool.v6.members.store(Arc::new(vec![
        v6("2606:4700::6810:85e5"),
        v6("2606:4700:20::5"),
    ]));
    for addr in [
        "2606:4700:20::681a:910",
        "2a06:98c1:3120::5",
        "2606:4700:20::1",
    ] {
        policy_clone.observe_v6(v6(addr));
    }

    let prefixes_gauge = |recorded: &[(CompositeKey, DebugValue)]| {
        value(recorded, "regate53_pool_ipv6_prefixes", &[])
    };
    let mut first_round = Vec::new();
    let recorded_first = recorded(|| first_round = edge_pool.v6_prefixes());
    let mut second_round = Vec::new();
    let recorded_second = recorded(|| second_round = edge_pool.v6_prefixes());

    assert_eq!(
        first_round,
        [
            prefix("2606:4700:20::"),
            prefix("2a06:98c1:3120::"),
            prefix("2606:4700::")
        ]
    );
    assert_eq!(prefixes_gauge(&recorded_first), Some(3.0));
    assert_eq!(
        second_round,
        [prefix("2606:4700::"), prefix("2606:4700:20::")]
    );
    assert_eq!(prefixes_gauge(&recorded_second), Some(2.0));
}

/// Candidates go to the documentation prefix, where nothing answers.
#[test]
fn ipv6_candidates_are_drawn_only_from_prefixes_seen() {
    let edge_pool = edge_pool(1);
    let runtime = runtime();
    let ipv6_unreachable = |recorded: &[(CompositeKey, DebugValue)]| {
        value(
            recorded,
            "regate53_pool_probes_total",
            &[("family", "ipv6"), ("outcome", "unreachable")],
        )
    };

    edge_pool.observe_v6("2001:db8::1".parse().unwrap());
    let recorded_seen = recorded(|| runtime.block_on(edge_pool.maintain()));
    let recorded_unseen = recorded(|| runtime.block_on(edge_pool.maintain()));

    let batches = u32::try_from(CANDIDATES_PER_MISSING * MAX_REFILL_BATCHES).unwrap();
    assert_eq!(ipv6_unreachable(&recorded_seen), Some(f64::from(batches)));
    assert_eq!(ipv6_unreachable(&recorded_unseen), None);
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
