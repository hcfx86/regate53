use metrics::{Unit, counter, describe_counter};

use super::ClientCookie;

const CLIENT_COOKIES: &str = "regate53_client_cookies_total";

pub(super) fn describe() {
    describe_counter!(
        CLIENT_COOKIES,
        Unit::Count,
        "Requests by what their DNS cookie proved."
    );
}

pub(super) fn inspected(inspected: ClientCookie) {
    counter!(CLIENT_COOKIES, "result" => result_label(inspected)).increment(1);
}

fn result_label(inspected: ClientCookie) -> &'static str {
    match inspected {
        ClientCookie::Absent => "absent",
        ClientCookie::Malformed => "malformed",
        ClientCookie::ClientOnly(_) => "client_only",
        ClientCookie::Unrecognised(_) => "unrecognised",
        ClientCookie::Verified(_) => "verified",
    }
}
