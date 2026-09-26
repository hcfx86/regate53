use std::time::Duration;

use metrics::{
    Unit, counter, describe_counter, describe_gauge, describe_histogram, gauge, histogram,
};

use super::{Evictions, ProbeOutcome};

const POOL_ADDRESSES: &str = "regate53_pool_addresses";
const POOL_PROBES: &str = "regate53_pool_probes_total";
const POOL_PROBE_DURATION: &str = "regate53_pool_probe_duration_seconds";
const POOL_EVICTIONS: &str = "regate53_pool_evictions_total";
const POOL_IPV6_PREFIXES: &str = "regate53_pool_ipv6_prefixes";

/// The `family` label, also the log field.
pub(super) const IPV4: &str = "ipv4";
pub(super) const IPV6: &str = "ipv6";

pub(super) fn describe() {
    describe_gauge!(
        POOL_ADDRESSES,
        Unit::Count,
        "Edge addresses in the pool, by family."
    );
    describe_counter!(
        POOL_PROBES,
        Unit::Count,
        "Probes of edge addresses, by family and outcome."
    );
    describe_histogram!(
        POOL_PROBE_DURATION,
        Unit::Seconds,
        "Time each probe took, failures included."
    );
    describe_counter!(
        POOL_EVICTIONS,
        Unit::Count,
        "Edge addresses dropped from the pool, by family and cause."
    );
    describe_gauge!(
        POOL_IPV6_PREFIXES,
        Unit::Count,
        "IPv6 /48s the last round drew candidates from."
    );
}

#[expect(
    clippy::cast_precision_loss,
    reason = "exact up to 2^53 addresses, far past any pool"
)]
pub(super) fn addresses(family: &'static str, address_count: usize) {
    gauge!(POOL_ADDRESSES, "family" => family).set(address_count as f64);
}

#[expect(
    clippy::cast_precision_loss,
    reason = "exact up to 2^53 prefixes, far past the cap"
)]
pub(super) fn ipv6_prefixes(prefix_count: usize) {
    gauge!(POOL_IPV6_PREFIXES).set(prefix_count as f64);
}

pub(super) fn probe(family: &'static str, outcome: ProbeOutcome, elapsed: Duration) {
    let outcome = match outcome {
        ProbeOutcome::Reachable => "reachable",
        ProbeOutcome::Unreachable => "unreachable",
        ProbeOutcome::Restricted => "restricted",
    };
    counter!(POOL_PROBES, "family" => family, "outcome" => outcome).increment(1);
    histogram!(POOL_PROBE_DURATION, "family" => family).record(elapsed);
}

pub(super) fn evicted(family: &'static str, evictions: &Evictions) {
    for (cause, count) in [
        ("blocked", evictions.blocked),
        ("unreachable", evictions.unreachable),
        ("restricted", evictions.restricted),
    ] {
        counter!(POOL_EVICTIONS, "family" => family, "cause" => cause).increment(count as u64);
    }
}
