use metrics::{Unit, counter, describe_counter, describe_gauge, gauge};
use moka::notification::RemovalCause;

const CACHE_REQUESTS: &str = "regate53_cache_requests_total";
const CACHE_ENTRIES: &str = "regate53_cache_entries";
const CACHE_EVICTIONS: &str = "regate53_cache_evictions_total";

pub(super) fn describe() {
    describe_counter!(CACHE_REQUESTS, Unit::Count, "Cache lookups, by result.");
    describe_gauge!(CACHE_ENTRIES, Unit::Count, "Entries held in the cache.");
    describe_counter!(
        CACHE_EVICTIONS,
        Unit::Count,
        "Entries dropped from the cache, by cause."
    );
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
