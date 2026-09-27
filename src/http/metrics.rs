use std::time::Duration;

use metrics::{Unit, counter, describe_counter, describe_histogram, histogram};

use super::{HttpError, Result, Url};

const HTTP_FETCHES: &str = "regate53_http_fetches_total";
const HTTP_FETCH_DURATION: &str = "regate53_http_fetch_duration_seconds";
const HTTP_FETCH_RETRIES: &str = "regate53_http_fetch_retries_total";

pub(super) fn describe() {
    describe_counter!(
        HTTP_FETCHES,
        Unit::Count,
        "Fetch attempts of each URL, by outcome, retries included."
    );
    describe_counter!(
        HTTP_FETCH_RETRIES,
        Unit::Count,
        "Retries of each URL after a transient failure."
    );
    describe_histogram!(
        HTTP_FETCH_DURATION,
        Unit::Seconds,
        "Time each fetch took, failures included."
    );
}

pub(super) fn fetch(url: &Url, fetch_result: &Result<String>, elapsed: Duration) {
    let url = url.to_string();
    counter!(HTTP_FETCHES, "url" => url.clone(), "outcome" => outcome(fetch_result)).increment(1);
    histogram!(HTTP_FETCH_DURATION, "url" => url).record(elapsed);
}

pub(super) fn retry(url: &Url) {
    counter!(HTTP_FETCH_RETRIES, "url" => url.to_string()).increment(1);
}

fn outcome(fetch_result: &Result<String>) -> &'static str {
    match fetch_result {
        Ok(_) => "ok",
        Err(HttpError::Status { .. }) => "status",
        Err(HttpError::TooLarge { .. }) => "too_large",
        Err(HttpError::Fetch { source, .. }) if source.is_timeout() => "timeout",
        Err(_) => "error",
    }
}

#[cfg(test)]
#[path = "tests/metrics.rs"]
mod tests;
