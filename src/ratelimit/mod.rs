//! How much any one client may be sent, so a spoofed query can't aim a
//! stream of replies at someone else.
//!
//! A token bucket per client prefix, charged one token per reply. Over the
//! limit, a share of replies goes out truncated so a real client behind the
//! same prefix retries over TCP, and the rest are dropped.

mod metrics;

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// The prefix a limit applies to, not the address: an attacker spreads a
/// victim's /24 over 256 sources, so per-address buckets would limit
/// nothing.
const IPV4_PREFIX: u32 = 24;
const IPV6_PREFIX: u32 = 56;

/// Buckets held at once, fixed so a flood can't grow this table. An attack
/// concentrates on one victim by design, so what 1.5 MiB has to cover is the
/// legitimate traffic's diversity; `regate53_rate_limit_collisions_total`
/// shows it being outgrown.
const BUCKETS: usize = 16_384;

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// Replies per second, per client prefix. Never zero.
    pub(crate) responses_per_second: NonZeroU32,
    /// The same for answers that name nothing (see [`ReplyKind`]). Never
    /// zero.
    pub(crate) negative_responses_per_second: NonZeroU32,
    /// How long a client may go unheard and still spend its whole budget at
    /// once, which is what the bucket holds. Never zero, and never so short
    /// that either rate leaves a budget holding under one reply.
    pub(crate) window: Duration,
    /// One refusal in this many is truncated rather than dropped; 0 drops
    /// every one.
    pub(crate) slip: u32,
}

/// What a reply says, which picks the budget it is charged to.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ReplyKind {
    /// An answer carrying records.
    Answer,
    /// NXDOMAIN, NODATA, or a code describing the moment rather than the
    /// name: cheap to draw in bulk from names made up on the spot, and for
    /// a forwarder each one is an upstream query too.
    Negative,
}

/// What became of a reply its client's budget turned away.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) enum Refusal {
    /// Sent empty, with TC set.
    Truncate,
    Drop,
}

#[derive(Debug)]
pub(crate) struct RateLimiter {
    settings: Settings,
    /// `None` where no prefix has claimed the bucket yet.
    buckets: Box<[Mutex<Option<Bucket>>]>,
    /// Seeded per process, so which prefixes share a bucket can't be chosen
    /// from outside.
    bucket_hasher: RandomState,
}

impl RateLimiter {
    pub(crate) fn new(settings: Settings) -> Self {
        metrics::describe();
        let buckets = (0..BUCKETS).map(|_| Mutex::new(None)).collect();
        Self {
            settings,
            buckets,
            bucket_hasher: RandomState::new(),
        }
    }

    /// Charges a reply of `kind` to `client`'s prefix: how the prefix's
    /// budget turned it away, or `None` to send it.
    ///
    /// Deciding and spending are one step, so asking has already spent.
    pub(crate) fn admit(&self, client: IpAddr, kind: ReplyKind) -> Option<Refusal> {
        let prefix = prefix_of(client);
        let index =
            usize::try_from(self.bucket_hasher.hash_one(prefix) % self.buckets.len() as u64)
                .unwrap_or_default();
        let now = Instant::now();

        // A panic in one query must not fail every query after it.
        let mut held = self.buckets[index]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let bucket = held.get_or_insert_with(|| Bucket::new(prefix, now));
        if bucket.prefix != prefix {
            metrics::collided();
            *bucket = Bucket::new(prefix, now);
        }
        let refusal = bucket.charge(kind, &self.settings, now);
        // The recorder takes locks of its own, so this one goes first.
        drop(held);

        if let Some(refusal) = refusal {
            metrics::limited(refusal, kind);
        }
        refusal
    }
}

/// One prefix's budgets, until another prefix takes the bucket over with
/// budgets of its own.
#[derive(Debug)]
struct Bucket {
    prefix: IpAddr,
    answers: Budget,
    negatives: Budget,
}

impl Bucket {
    fn new(prefix: IpAddr, now: Instant) -> Self {
        Self {
            prefix,
            answers: Budget::new(now),
            negatives: Budget::new(now),
        }
    }

    fn charge(&mut self, kind: ReplyKind, settings: &Settings, now: Instant) -> Option<Refusal> {
        let (budget, per_second) = match kind {
            ReplyKind::Answer => (&mut self.answers, settings.responses_per_second),
            ReplyKind::Negative => (&mut self.negatives, settings.negative_responses_per_second),
        };
        budget.charge(per_second, settings.window, settings.slip, now)
    }
}

/// One budget's replies left and its run of refusals, which each budget
/// counts for itself: a client sent the answers it asked for is still owed a
/// truncated reply for the names it made up.
#[derive(Debug)]
struct Budget {
    left: f64,
    refilled_at: Instant,
    refused: u32,
}

impl Budget {
    /// Full until the first reply is spent, so a client heard from for the
    /// first time isn't charged for the silence before it. The first refill
    /// lowers this to the burst.
    fn new(refilled_at: Instant) -> Self {
        Self {
            left: f64::INFINITY,
            refilled_at,
            refused: 0,
        }
    }

    /// Takes one reply from this budget, refilling it first for the time
    /// since the last charge.
    ///
    /// `None` where there was a reply left to take, so it may be sent.
    fn charge(
        &mut self,
        per_second: NonZeroU32,
        window: Duration,
        slip: u32,
        now: Instant,
    ) -> Option<Refusal> {
        let burst = f64::from(per_second.get()) * window.as_secs_f64();
        let refill = (now - self.refilled_at).as_secs_f64() * f64::from(per_second.get());
        self.left = (self.left + refill).min(burst);
        self.refilled_at = now;

        if self.left >= 1.0 {
            self.left -= 1.0;
            self.refused = 0;
            return None;
        }

        self.refused += 1;
        if slip != 0 && self.refused.is_multiple_of(slip) {
            Some(Refusal::Truncate)
        } else {
            Some(Refusal::Drop)
        }
    }
}

/// The prefix `client` shares its budget with.
fn prefix_of(client: IpAddr) -> IpAddr {
    match client.to_canonical() {
        IpAddr::V4(v4) => {
            let masked = u32::from(v4) & (u32::MAX << (32 - IPV4_PREFIX));
            IpAddr::V4(Ipv4Addr::from(masked))
        }
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & (u128::MAX << (128 - IPV6_PREFIX));
            IpAddr::V6(Ipv6Addr::from(masked))
        }
    }
}

#[cfg(test)]
mod tests;
