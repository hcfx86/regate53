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
    assert_eq!(sample(&[], 4), [] as [Ipv6Addr; 0]);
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
    assert_eq!(sighted.take(), []);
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
