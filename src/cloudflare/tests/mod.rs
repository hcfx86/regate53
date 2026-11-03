use std::collections::HashSet;

use metrics_util::CompositeKey;
use metrics_util::debugging::{DebugValue, DebuggingRecorder};

use super::*;

const IPS_V4: &str = "https://www.cloudflare.com/ips-v4";
const IPS_V6: &str = "https://www.cloudflare.com/ips-v6";

fn net(cidr: &str) -> IpNet {
    cidr.parse().unwrap()
}

fn addr(addr: &str) -> IpAddr {
    addr.parse().unwrap()
}

fn cloudflare_ranges(urls: &[&str]) -> CloudflareRanges {
    let settings = Settings {
        ranges: urls.iter().map(|url| url.parse().unwrap()).collect(),
        refresh: Duration::from_secs(60),
    };
    CloudflareRanges::new(settings, http::Client::new().unwrap())
}

fn fetch_failure(url: &str) -> CloudflareError {
    CloudflareError::Empty {
        url: url.parse().unwrap(),
    }
}

/// Publishes into a recorder of its own, whose snapshot it returns. Taken
/// once, because taking a snapshot resets every value it reads.
fn publish_recorded(
    cloudflare_ranges: &CloudflareRanges,
    last_good: &mut [Option<Vec<IpNet>>],
    fetched: Vec<Result<Vec<IpNet>>>,
) -> Vec<(CompositeKey, DebugValue)> {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    ::metrics::with_local_recorder(&recorder, || {
        cloudflare_ranges.publish(last_good, fetched);
    });
    snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .map(|(key, _, _, value)| (key, value))
        .collect()
}

fn gauge(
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
        match value {
            DebugValue::Gauge(gauge) if key.name() == name && has_labels => Some(**gauge),
            _ => None,
        }
    })
}

#[test]
fn contains_nothing_before_the_first_fetch() {
    let cloudflare_ranges = cloudflare_ranges(&[IPS_V4]);

    assert!(!cloudflare_ranges.contains(addr("104.16.0.1")));
    assert_eq!(cloudflare_ranges.sample_v4(4), [] as [Ipv4Addr; 0]);
}

#[test]
fn empty_until_a_fetch_succeeds() {
    let cloudflare_ranges = cloudflare_ranges(&[IPS_V4]);
    let mut last_good = vec![None];

    cloudflare_ranges.publish(&mut last_good, vec![Err(fetch_failure(IPS_V4))]);
    assert!(cloudflare_ranges.is_empty());

    cloudflare_ranges.publish(&mut last_good, vec![Ok(vec![net("2606:4700::/32")])]);
    assert!(!cloudflare_ranges.is_empty());
}

#[test]
fn contains_addresses_of_both_families() {
    let cloudflare_ranges = cloudflare_ranges(&[IPS_V4, IPS_V6]);
    let mut last_good = vec![None, None];

    cloudflare_ranges.publish(
        &mut last_good,
        vec![
            Ok(vec![net("104.16.0.0/13")]),
            Ok(vec![net("2606:4700::/32")]),
        ],
    );

    assert!(cloudflare_ranges.contains(addr("104.23.255.255")));
    assert!(cloudflare_ranges.contains(addr("2606:4700:1::1")));
    assert!(!cloudflare_ranges.contains(addr("104.24.0.0")));
    assert!(!cloudflare_ranges.contains(addr("2606:4701::1")));
}

#[test]
fn a_failed_feed_keeps_its_last_good_ranges_while_others_update() {
    let cloudflare_ranges = cloudflare_ranges(&[IPS_V4, IPS_V6]);
    let mut last_good = vec![None, None];
    cloudflare_ranges.publish(
        &mut last_good,
        vec![
            Ok(vec![net("104.16.0.0/13")]),
            Ok(vec![net("2606:4700::/32")]),
        ],
    );

    cloudflare_ranges.publish(
        &mut last_good,
        vec![Ok(vec![net("172.64.0.0/13")]), Err(fetch_failure(IPS_V6))],
    );

    assert!(!cloudflare_ranges.contains(addr("104.16.0.1")));
    assert!(cloudflare_ranges.contains(addr("172.64.0.1")));
    assert!(cloudflare_ranges.contains(addr("2606:4700::1")));
}

#[test]
fn records_each_good_fetch_and_the_merged_count() {
    let cloudflare_ranges = cloudflare_ranges(&[IPS_V4, IPS_V6]);
    let mut last_good = vec![None, Some(vec![net("2606:4700::/32")])];

    let recorded = publish_recorded(
        &cloudflare_ranges,
        &mut last_good,
        vec![
            Ok(vec![net("104.16.0.0/13"), net("172.64.0.0/13")]),
            Err(fetch_failure(IPS_V6)),
        ],
    );

    let feed = ("feed", "cloudflare");
    let last_success = |url| {
        gauge(
            &recorded,
            "regate53_feed_last_success_timestamp_seconds",
            &[feed, ("url", url)],
        )
    };
    assert!(last_success(IPS_V4).is_some_and(|timestamp| timestamp > 0.0));
    assert_eq!(last_success(IPS_V6), None);
    assert_eq!(
        gauge(&recorded, "regate53_feed_entries", &[feed]),
        Some(3.0)
    );
}

#[test]
fn a_bad_line_rejects_the_fetch_by_its_url_and_number() {
    let url: Url = IPS_V4.parse().unwrap();

    let err = ranges_from(&url, "104.16.0.0/13\n<html>").unwrap_err();

    assert!(
        matches!(err, CloudflareError::Parse { url: ref failed, line: 2, .. } if *failed == url)
    );
}

/// A truncated or wrong body must never empty the ranges.
#[test]
fn a_body_listing_no_ranges_rejects_the_fetch() {
    let url: Url = IPS_V4.parse().unwrap();

    let err = ranges_from(&url, "\n \n").unwrap_err();

    assert!(matches!(err, CloudflareError::Empty { url: failed } if failed == url));
}

/// Which of `ranges` each sampled address falls in, `None` for outside
/// them all.
fn ranges_hit(sampled: &[IpAddr], ranges: &[IpNet]) -> HashSet<Option<IpNet>> {
    sampled
        .iter()
        .map(|addr| ranges.iter().copied().find(|range| range.contains(addr)))
        .collect()
}

/// IPv6 ranges published beside them are never drawn from.
#[test]
fn samples_inside_the_ipv4_ranges_only() {
    let cloudflare_ranges = cloudflare_ranges(&[IPS_V4]);
    let v4_ranges = [net("104.16.0.0/12"), net("172.64.0.0/13")];
    let v6_ranges = [net("2606:4700::/32"), net("2803:f800::/32")];
    let all_ranges = [v4_ranges, v6_ranges].concat();
    cloudflare_ranges.publish(&mut [None], vec![Ok(all_ranges)]);

    let sampled: Vec<IpAddr> = cloudflare_ranges
        .sample_v4(200)
        .into_iter()
        .map(IpAddr::V4)
        .collect();

    assert_eq!(sampled.len(), 200);
    let every_range = v4_ranges.iter().copied().map(Some).collect();
    assert_eq!(ranges_hit(&sampled, &v4_ranges), every_range);
}

#[test]
fn no_ipv4_ranges_sample_nothing() {
    let cloudflare_ranges = cloudflare_ranges(&[IPS_V4]);
    cloudflare_ranges.publish(&mut [None], vec![Ok(vec![net("2606:4700::/32")])]);

    assert_eq!(cloudflare_ranges.sample_v4(4), [] as [Ipv4Addr; 0]);
}

#[test]
fn samples_spread_across_a_range() {
    let range = "104.16.0.0/12".parse().unwrap();

    let sampled: HashSet<Ipv4Addr> = (0..64).map(|_| random_v4_in(range)).collect();

    assert!(sampled.len() > 60, "{} distinct of 64", sampled.len());
}

#[test]
fn a_single_address_range_samples_itself() {
    assert_eq!(
        random_v4_in("1.2.3.4/32".parse().unwrap()),
        Ipv4Addr::new(1, 2, 3, 4)
    );
}

#[tokio::test]
#[ignore = "needs network"]
async fn fetches_the_published_ranges() {
    let cloudflare_ranges = cloudflare_ranges(&[IPS_V4, IPS_V6]);
    let mut fetched = Vec::new();
    for (url, _) in &cloudflare_ranges.feeds {
        fetched.push(cloudflare_ranges.fetch(url).await.unwrap());
    }

    cloudflare_ranges.publish(&mut [None, None], fetched.into_iter().map(Ok).collect());

    assert!(cloudflare_ranges.contains(addr("104.16.0.1")));
    assert!(cloudflare_ranges.contains(addr("2606:4700::1")));
}
