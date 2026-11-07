use std::net::Ipv4Addr;

use tokio::time::{advance, sleep};

use super::*;
use crate::metrics_testing::{counted, recorded};

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

/// 2 replies a second with a 1-second window, so the burst is 2 and every
/// count in these tests is small enough to read.
fn settings() -> Settings {
    Settings {
        responses_per_second: NonZeroU32::new(2).unwrap(),
        negative_responses_per_second: NonZeroU32::new(1).unwrap(),
        window: Duration::from_secs(1),
    }
}

/// The decisions for `count` replies in a row, as a string of `s` for sent
/// and `t` for truncated, so a test reads as the pattern it expects.
fn decisions(limiter: &RateLimiter, client: IpAddr, kind: ReplyKind, count: usize) -> String {
    (0..count)
        .map(|_| match limiter.admit(client, kind) {
            Admission::Send => 's',
            Admission::Truncate => 't',
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_client_spends_its_burst_and_is_then_refused() {
    let limiter = RateLimiter::new(settings());

    assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Answer, 4), "sstt");
}

#[tokio::test(start_paused = true)]
async fn waiting_earns_replies_back_at_the_configured_rate() {
    let limiter = RateLimiter::new(settings());
    assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Answer, 2), "ss");

    // 2 a second, so half a second earns exactly one back.
    advance(Duration::from_millis(500)).await;

    assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Answer, 2), "st");
}

#[tokio::test(start_paused = true)]
async fn a_bucket_refills_no_further_than_the_burst() {
    let limiter = RateLimiter::new(settings());
    assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Answer, 2), "ss");

    advance(Duration::from_secs(60)).await;

    // The burst, not 60 seconds' worth.
    assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Answer, 3), "sst");
}

#[tokio::test(start_paused = true)]
async fn one_client_spending_its_budget_leaves_another_untouched() {
    let limiter = RateLimiter::new(settings());
    let other: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

    assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Answer, 3), "sst");

    assert_eq!(decisions(&limiter, other, ReplyKind::Answer, 2), "ss");
}

/// Spreading a flood over a victim's addresses must not multiply what the
/// victim is sent.
#[tokio::test(start_paused = true)]
async fn addresses_in_one_prefix_share_a_budget() {
    let limiter = RateLimiter::new(settings());

    for last_octet in 1..=3 {
        let spoofed = IpAddr::V4(Ipv4Addr::new(192, 0, 2, last_octet));

        let expected = if last_octet <= 2 { "s" } else { "t" };
        assert_eq!(
            decisions(&limiter, spoofed, ReplyKind::Answer, 1),
            expected,
            "192.0.2.{last_octet}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn addresses_in_different_prefixes_do_not() {
    let limiter = RateLimiter::new(settings());

    for third_octet in 0..=2 {
        let client = IpAddr::V4(Ipv4Addr::new(192, 0, third_octet, 1));

        assert_eq!(
            decisions(&limiter, client, ReplyKind::Answer, 2),
            "ss",
            "192.0.{third_octet}.1"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn ipv6_clients_share_a_budget_across_a_56() {
    let limiter = RateLimiter::new(settings());
    let inside: IpAddr = "2001:db8:0:ff::1".parse().unwrap();
    let outside: IpAddr = "2001:db8:1::1".parse().unwrap();

    assert_eq!(
        decisions(
            &limiter,
            "2001:db8::1".parse().unwrap(),
            ReplyKind::Answer,
            2
        ),
        "ss"
    );

    assert_eq!(decisions(&limiter, inside, ReplyKind::Answer, 1), "t");
    assert_eq!(decisions(&limiter, outside, ReplyKind::Answer, 1), "s");
}

/// An IPv4-mapped source is the same client as its IPv4 form, so it must
/// not be handed a second budget.
#[tokio::test(start_paused = true)]
async fn a_v4_mapped_client_shares_the_v4_budget() {
    let limiter = RateLimiter::new(settings());
    assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Answer, 2), "ss");

    let mapped: IpAddr = "::ffff:192.0.2.9".parse().unwrap();

    assert_eq!(decisions(&limiter, mapped, ReplyKind::Answer, 1), "t");
}

#[tokio::test(start_paused = true)]
async fn negative_answers_have_a_budget_of_their_own() {
    let limiter = RateLimiter::new(settings());

    // Its own burst of 1, spent without touching the answer budget.
    assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Negative, 2), "st");

    assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Answer, 2), "ss");
}

#[tokio::test(start_paused = true)]
async fn a_first_reply_is_never_refused() {
    let limiter = RateLimiter::new(settings());

    // However long the process has been up before this client is heard.
    advance(Duration::from_secs(3600)).await;

    assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Answer, 1), "s");
}

/// A client whose answers keep getting through is still told to use TCP for
/// the names it makes up.
#[tokio::test(start_paused = true)]
async fn answers_getting_through_do_not_restore_the_negative_budget() {
    let limiter = RateLimiter::new(Settings {
        // A roomy answer budget beside a negative burst of 1, so answers go
        // on being sent for as long as negatives are refused.
        responses_per_second: NonZeroU32::new(10).unwrap(),
        ..settings()
    });
    let mut decided = String::new();

    for _ in 0..3 {
        decided.push_str(&decisions(&limiter, CLIENT, ReplyKind::Answer, 1));
        decided.push_str(&decisions(&limiter, CLIENT, ReplyKind::Negative, 1));
    }

    // One negative gets through, and the two after it are truncated however
    // many answers were sent in between.
    assert_eq!(decided, "ssstst");
}

const COLLISIONS: &str = "regate53_rate_limit_collisions_total";
const LIMITED: &str = "regate53_rate_limited_total";

/// The bucket table is fixed, so past its size two prefixes want the same
/// bucket; the one arriving second takes it over with a full budget.
#[tokio::test(start_paused = true)]
async fn a_prefix_turned_out_of_its_bucket_is_counted() {
    let limiter = RateLimiter::new(settings());

    let recorded = recorded(|| {
        for index in 0..=u32::try_from(BUCKETS).unwrap() {
            // Each index is a /24 of its own.
            limiter.admit(IpAddr::V4(Ipv4Addr::from(index << 8)), ReplyKind::Answer);
        }
    });

    assert!(
        counted(&recorded, COLLISIONS, &[]) > 0,
        "{BUCKETS} buckets for {} prefixes",
        BUCKETS + 1
    );
}

#[tokio::test(start_paused = true)]
async fn one_bucket_is_enough_for_a_client_that_keeps_asking() {
    let limiter = RateLimiter::new(settings());

    let recorded = recorded(|| {
        decisions(&limiter, CLIENT, ReplyKind::Answer, 100);
    });

    assert_eq!(counted(&recorded, COLLISIONS, &[]), 0);
}

#[tokio::test(start_paused = true)]
async fn a_truncated_reply_is_counted_against_its_budget() {
    let limiter = RateLimiter::new(settings());

    let recorded = recorded(|| {
        assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Answer, 4), "sstt");
    });

    assert_eq!(counted(&recorded, LIMITED, &[("budget", "responses")]), 2);
}

#[tokio::test(start_paused = true)]
async fn the_negative_budget_is_counted_as_its_own() {
    let limiter = RateLimiter::new(settings());

    let recorded = recorded(|| {
        // A burst of 1, so the other two are withheld.
        assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Negative, 3), "stt");
    });

    assert_eq!(counted(&recorded, LIMITED, &[("budget", "negative")]), 2);
    assert_eq!(counted(&recorded, LIMITED, &[("budget", "responses")]), 0);
}

#[tokio::test(start_paused = true)]
async fn a_reply_that_gets_through_is_not_counted() {
    let limiter = RateLimiter::new(settings());

    let recorded = recorded(|| {
        assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Answer, 2), "ss");
    });

    assert_eq!(counted(&recorded, LIMITED, &[]), 0);
}

/// Real time, not the paused clock, so the refill arithmetic is exercised
/// against `Instant::now()` as the server calls it.
#[tokio::test]
async fn the_limiter_works_without_a_paused_clock() {
    let limiter = RateLimiter::new(Settings {
        responses_per_second: NonZeroU32::new(50).unwrap(),
        window: Duration::from_millis(40),
        ..settings()
    });

    // A burst of 2, then a wait long enough to earn one back.
    assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Answer, 3), "sst");
    sleep(Duration::from_millis(40)).await;

    assert_eq!(decisions(&limiter, CLIENT, ReplyKind::Answer, 1), "s");
}
