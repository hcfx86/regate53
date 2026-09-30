use metrics::{Unit, counter, describe_counter};

use super::coalesce::Waited;
use super::synthesize::Synthesized;
use super::warm::RefreshOutcome;

const WARM_REFRESHES: &str = "regate53_warm_refreshes_total";
const COALESCED_QUERIES: &str = "regate53_coalesced_queries_total";
const SYNTHESIZED_REPLIES: &str = "regate53_synthesized_replies_total";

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
    describe_counter!(
        SYNTHESIZED_REPLIES,
        Unit::Count,
        "Replies written here instead of forwarded, by reason."
    );
}

pub(super) fn warm_refresh(outcome: RefreshOutcome) {
    counter!(WARM_REFRESHES, "outcome" => refresh_outcome_label(outcome)).increment(1);
}

fn refresh_outcome_label(outcome: RefreshOutcome) -> &'static str {
    match outcome {
        RefreshOutcome::Stored => "ok",
        RefreshOutcome::Failed => "failed",
        RefreshOutcome::Uncacheable => "uncacheable",
    }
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

pub(super) fn synthesized(synthesized: Synthesized) {
    counter!(SYNTHESIZED_REPLIES, "reason" => synthesized_label(synthesized)).increment(1);
}

fn synthesized_label(synthesized: Synthesized) -> &'static str {
    match synthesized {
        Synthesized::UnsupportedOpcode => "unsupported_opcode",
        Synthesized::AnyQuery => "any_query",
    }
}
