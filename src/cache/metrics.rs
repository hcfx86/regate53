use std::num::NonZeroUsize;

use metrics::{Unit, counter, describe_counter, describe_gauge, gauge};
use moka::notification::RemovalCause;

const CACHE_REQUESTS: &str = "regate53_cache_requests_total";
const CACHE_ENTRIES: &str = "regate53_cache_entries";
const CACHE_EVICTIONS: &str = "regate53_cache_evictions_total";
const CACHE_WARM_ENTRIES: &str = "regate53_cache_warm_entries";
const CACHE_CAPACITY: &str = "regate53_cache_capacity";
const CACHE_WARM_CAPACITY: &str = "regate53_cache_warm_capacity";

pub(super) fn describe() {
    describe_counter!(CACHE_REQUESTS, Unit::Count, "Cache lookups, by result.");
    describe_gauge!(CACHE_ENTRIES, Unit::Count, "Entries held in the cache.");
    describe_counter!(
        CACHE_EVICTIONS,
        Unit::Count,
        "Entries dropped from the cache, by cause."
    );
    describe_gauge!(
        CACHE_WARM_ENTRIES,
        Unit::Count,
        "Entries the warm loop keeps fresh: recently used, cached and warmable."
    );
    describe_gauge!(
        CACHE_CAPACITY,
        Unit::Count,
        "Entries the cache holds before evicting."
    );
    describe_gauge!(
        CACHE_WARM_CAPACITY,
        Unit::Count,
        "Recently used keys the warm set holds before evicting."
    );
}

/// The limits both caches were built with, so the entry counts can be
/// graphed against what they fill.
#[expect(
    clippy::cast_precision_loss,
    reason = "exact up to 2^53 entries, far past any configured size"
)]
pub(super) fn capacities(size: NonZeroUsize, warm_set_size: NonZeroUsize) {
    gauge!(CACHE_CAPACITY).set(size.get() as f64);
    gauge!(CACHE_WARM_CAPACITY).set(warm_set_size.get() as f64);
}

pub(super) fn hit() {
    counter!(CACHE_REQUESTS, "result" => "hit").increment(1);
}

pub(super) fn miss() {
    counter!(CACHE_REQUESTS, "result" => "miss").increment(1);
}

pub(super) fn stored() {
    gauge!(CACHE_ENTRIES).increment(1.0);
}

#[expect(
    clippy::cast_precision_loss,
    reason = "exact up to 2^53 entries, far past any warm set"
)]
pub(super) fn warm_entries(entry_count: usize) {
    gauge!(CACHE_WARM_ENTRIES).set(entry_count as f64);
}

/// Every removal leaves one entry fewer, a replaced one included, since
/// [`stored`] counted its replacement.
pub(super) fn removed(cause: RemovalCause) {
    gauge!(CACHE_ENTRIES).decrement(1.0);
    let cause = match cause {
        RemovalCause::Expired => "expired",
        RemovalCause::Size => "capacity",
        RemovalCause::Replaced | RemovalCause::Explicit => return,
    };
    counter!(CACHE_EVICTIONS, "cause" => cause).increment(1);
}
