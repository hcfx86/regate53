use std::net::Ipv4Addr;

use metrics_util::CompositeKey;
use metrics_util::debugging::{DebugValue, DebuggingRecorder};

use super::*;

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
const HALF: [u8; CLIENT_COOKIE] = [1, 2, 3, 4, 5, 6, 7, 8];

/// A full cookie this keeper would accept back from `CLIENT`.
fn issued_to(keeper: &CookieKeeper, client: IpAddr) -> Vec<u8> {
    keeper
        .issue(ClientCookie::ClientOnly(HALF), client)
        .expect("a client half is answered with a cookie")
}

#[test]
fn a_request_without_a_cookie_is_answered_without_one() {
    let keeper = CookieKeeper::default();

    let inspected = keeper.inspect(None, CLIENT);

    assert_eq!(inspected, ClientCookie::Absent);
    assert!(!inspected.proves_address());
    assert_eq!(keeper.issue(inspected, CLIENT), None);
}

/// RFC 7873 §5.2.2: valid lengths are 8 and 16 to 40 inclusive.
#[test]
fn only_the_lengths_rfc_7873_allows_are_accepted() {
    let keeper = CookieKeeper::default();

    for length in [0, 1, 7, 9, 15, 41, 64] {
        let cookie = vec![0_u8; length];

        assert_eq!(
            keeper.inspect(Some(&cookie), CLIENT),
            ClientCookie::Malformed,
            "{length} bytes"
        );
    }
    for length in [8, 16, 24, 40] {
        let cookie = vec![0_u8; length];

        assert_ne!(
            keeper.inspect(Some(&cookie), CLIENT),
            ClientCookie::Malformed,
            "{length} bytes"
        );
    }
}

#[test]
fn a_malformed_cookie_is_answered_with_none() {
    let keeper = CookieKeeper::default();

    assert_eq!(keeper.issue(ClientCookie::Malformed, CLIENT), None);
}

#[test]
fn a_client_half_alone_is_not_yet_proof() {
    let keeper = CookieKeeper::default();

    let inspected = keeper.inspect(Some(&HALF), CLIENT);

    assert_eq!(inspected, ClientCookie::ClientOnly(HALF));
    assert!(!inspected.proves_address());
}

/// RFC 9018 §4: 8 client bytes, then version, 3 reserved, 4 timestamp and 8
/// of hash.
#[test]
fn an_issued_cookie_has_the_rfc_9018_shape() {
    let keeper = CookieKeeper::default();

    let cookie = issued_to(&keeper, CLIENT);

    assert_eq!(cookie.len(), CLIENT_COOKIE + SERVER_COOKIE);
    assert_eq!(&cookie[..CLIENT_COOKIE], &HALF);
    assert_eq!(cookie[CLIENT_COOKIE], VERSION);
    assert_eq!(&cookie[CLIENT_COOKIE + 1..CLIENT_COOKIE + 4], &RESERVED);
    let timestamp = u32::from_be_bytes(
        cookie[CLIENT_COOKIE + 4..CLIENT_COOKIE + 8]
            .try_into()
            .unwrap(),
    );
    assert!(seconds_since(timestamp, unix_seconds()).abs() < 5);
}

#[test]
fn a_cookie_this_server_issued_proves_the_address() {
    let keeper = CookieKeeper::default();
    let cookie = issued_to(&keeper, CLIENT);

    let inspected = keeper.inspect(Some(&cookie), CLIENT);

    assert_eq!(inspected, ClientCookie::Verified(HALF));
    assert!(inspected.proves_address());
}

/// The whole point: a cookie is worth nothing from an address it wasn't
/// issued to, so a spoofer can't replay one it saw.
#[test]
fn a_cookie_proves_nothing_from_another_address() {
    let keeper = CookieKeeper::default();
    let cookie = issued_to(&keeper, CLIENT);

    let inspected = keeper.inspect(Some(&cookie), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)));

    assert_eq!(inspected, ClientCookie::Unrecognised(HALF));
    assert!(!inspected.proves_address());
}

#[test]
fn another_servers_cookie_proves_nothing() {
    let keeper = CookieKeeper::default();
    let elsewhere = CookieKeeper::default();
    let cookie = issued_to(&elsewhere, CLIENT);

    assert_eq!(
        keeper.inspect(Some(&cookie), CLIENT),
        ClientCookie::Unrecognised(HALF)
    );
}

/// A client half is part of the hash, so a cookie can't be reused under a
/// different one.
#[test]
fn a_cookie_proves_nothing_under_a_different_client_half() {
    let keeper = CookieKeeper::default();
    let mut cookie = issued_to(&keeper, CLIENT);
    cookie[0] ^= 0xFF;

    assert!(!keeper.inspect(Some(&cookie), CLIENT).proves_address());
}

#[test]
fn a_tampered_cookie_proves_nothing() {
    let keeper = CookieKeeper::default();

    for byte in CLIENT_COOKIE..CLIENT_COOKIE + SERVER_COOKIE {
        let mut cookie = issued_to(&keeper, CLIENT);
        cookie[byte] ^= 0xFF;

        assert!(
            !keeper.inspect(Some(&cookie), CLIENT).proves_address(),
            "byte {byte} should not pass"
        );
    }
}

/// A server cookie of a length RFC 7873 allows but this server never issues.
#[test]
fn a_server_half_of_another_length_proves_nothing() {
    let keeper = CookieKeeper::default();
    let mut cookie = issued_to(&keeper, CLIENT);
    cookie.extend_from_slice(&[0; 8]);

    assert!(!keeper.inspect(Some(&cookie), CLIENT).proves_address());
}

/// RFC 9018 §4.3: an hour in the past and five minutes ahead. The offsets
/// stay a few seconds clear of each edge, since the clock moves on between
/// stamping a cookie and checking it.
#[test]
fn a_cookie_is_in_date_for_the_window_rfc_9018_allows() {
    let keeper = CookieKeeper::default();

    for (offset, expected) in [
        (0, true),
        (-MAX_AGE + 5, true),
        (-MAX_AGE - 5, false),
        (MAX_SKEW - 5, true),
        (MAX_SKEW + 5, false),
    ] {
        let issued_at = unix_seconds().wrapping_add_signed(offset);
        let cookie = keeper.cookie_at(HALF, issued_at, CLIENT);

        assert_eq!(
            keeper.inspect(Some(&cookie), CLIENT).proves_address(),
            expected,
            "stamped {offset}s from now"
        );
    }
}

/// A verified client is answered with a fresh cookie, so it never ages out
/// while it keeps asking.
#[test]
fn a_verified_client_is_reissued() {
    let keeper = CookieKeeper::default();
    let cookie = issued_to(&keeper, CLIENT);

    let reissued = keeper
        .issue(keeper.inspect(Some(&cookie), CLIENT), CLIENT)
        .expect("a verified client is answered with a cookie");

    assert_eq!(&reissued[..CLIENT_COOKIE], &HALF);
    assert!(keeper.inspect(Some(&reissued), CLIENT).proves_address());
}

#[test]
fn every_cookie_result_is_counted() {
    let keeper = CookieKeeper::default();
    let verified = issued_to(&keeper, CLIENT);
    let recorded = recorded(|| {
        keeper.inspect(None, CLIENT);
        keeper.inspect(Some(&[0; 3]), CLIENT);
        keeper.inspect(Some(&HALF), CLIENT);
        keeper.inspect(Some(&[0; 24]), CLIENT);
        keeper.inspect(Some(&verified), CLIENT);
    });

    for result in [
        "absent",
        "malformed",
        "client_only",
        "unrecognised",
        "verified",
    ] {
        assert_eq!(counted(&recorded, result), 1, "{result}");
    }
}

fn recorded(inspect: impl FnOnce()) -> Vec<(CompositeKey, DebugValue)> {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    ::metrics::with_local_recorder(&recorder, inspect);
    snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .map(|(key, _, _, value)| (key, value))
        .collect()
}

fn counted(recorded: &[(CompositeKey, DebugValue)], result: &str) -> u64 {
    recorded
        .iter()
        .find_map(|(key, value)| {
            let key = key.key();
            let labelled = key
                .labels()
                .any(|label| label.key() == "result" && label.value() == result);
            match value {
                DebugValue::Counter(count)
                    if key.name() == "regate53_client_cookies_total" && labelled =>
                {
                    Some(*count)
                }
                _ => None,
            }
        })
        .unwrap_or_default()
}
