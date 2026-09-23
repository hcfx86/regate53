use metrics::{Unit, counter, describe_counter};

use super::coalesce::Waited;

const WARM_REFRESHES: &str = "regate53_warm_refreshes_total";
const COALESCED_QUERIES: &str = "regate53_coalesced_queries_total";

pub(super) fn describe() {
    describe_counter!(
        WARM_REFRESHES,
        Unit::Count,
        "Cached answers refreshed by the warm loop, by outcome."
    );
    describe_counter!(
        COALESCED_QUERIES,
        Unit::Count,
        "Queries that joined another query's forward, by what they got."
    );
}

/// `stored` is whether the refresh left a fresh entry behind.
pub(super) fn warm_refresh(stored: bool) {
    let outcome = if stored { "ok" } else { "error" };
    counter!(WARM_REFRESHES, "outcome" => outcome).increment(1);
}

pub(super) fn waited(waited: Waited) {
    counter!(COALESCED_QUERIES, "outcome" => waited_label(waited)).increment(1);
}

fn waited_label(waited: Waited) -> &'static str {
    match waited {
        Waited::Shared => "shared",
        Waited::Failed => "failed",
        Waited::Nothing => "forwarded",
    }
}
