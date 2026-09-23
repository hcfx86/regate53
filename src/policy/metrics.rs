use metrics::{Unit, counter, describe_counter};

use super::Verdict;

const VERDICTS: &str = "regate53_verdicts_total";

pub(super) fn describe() {
    describe_counter!(
        VERDICTS,
        Unit::Count,
        "Answers the policy decided on, by verdict."
    );
}

pub(super) fn verdict(verdict: &Verdict) {
    counter!(VERDICTS, "verdict" => verdict_label(verdict)).increment(1);
}

fn verdict_label(verdict: &Verdict) -> &'static str {
    match verdict {
        Verdict::NonCloudflare => "non_cloudflare",
        Verdict::Mixed => "mixed",
        Verdict::Clean => "clean",
        Verdict::EmptyPool => "empty_pool",
        Verdict::Strip => "stripped",
        Verdict::Rewrite(_) => "rewritten",
    }
}
