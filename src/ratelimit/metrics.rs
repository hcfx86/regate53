use metrics::{Unit, counter, describe_counter};

use super::{Decision, ReplyKind};

const RATE_LIMITED: &str = "regate53_rate_limited_total";
const COLLISIONS: &str = "regate53_rate_limit_collisions_total";

pub(super) fn describe() {
    describe_counter!(
        RATE_LIMITED,
        Unit::Count,
        "Replies the rate limit withheld, by what became of them and which budget ran out."
    );
    describe_counter!(
        COLLISIONS,
        Unit::Count,
        "Client prefixes turned out of a bucket another prefix wanted."
    );
}

pub(super) fn limited(decision: Decision, kind: ReplyKind) {
    counter!(
        RATE_LIMITED,
        "action" => action_label(decision),
        "budget" => budget_label(kind),
    )
    .increment(1);
}

pub(super) fn collided() {
    counter!(COLLISIONS).increment(1);
}

/// `Send` never reaches here, so it is grouped with the drops rather than
/// given a label of its own, which would count sent replies twice.
fn action_label(decision: Decision) -> &'static str {
    match decision {
        Decision::Truncate => "truncated",
        Decision::Send | Decision::Drop => "dropped",
    }
}

fn budget_label(kind: ReplyKind) -> &'static str {
    match kind {
        ReplyKind::Answer => "responses",
        ReplyKind::Negative => "negative",
    }
}
