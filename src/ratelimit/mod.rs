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
/// collapses to few prefixes by design — its point is to concentrate on one
/// victim — so what this really has to cover is how many prefixes reach the
/// server legitimately, and about 1 MB covers far more than any home
/// network has. `regate53_rate_limit_collisions_total` shows it being
/// outgrown.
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
    /// once, which is what the bucket holds. Never zero.
    pub(crate) window: Duration,
    /// One reply in this many over the limit is truncated rather than
    /// dropped; 0 drops every one.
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

/// What to do with a reply the limiter was asked about.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) enum Decision {
    Send,
    /// Send it empty with TC set, so a real client asks again over TCP,
    /// which a spoofed one cannot.
    Truncate,
    Drop,
}

#[derive(Debug)]
pub(crate) struct RateLimiter {
    settings: Settings,
    buckets: Box<[Mutex<Bucket>]>,
    /// Seeded per process, so which prefixes share a bucket can't be chosen
    /// from outside.
    bucket_index: RandomState,
}

impl RateLimiter {
    pub(crate) fn new(settings: Settings) -> Self {
        metrics::describe();
        let buckets = (0..BUCKETS)
            .map(|_| Mutex::new(Bucket::default()))
            .collect();
        Self {
            settings,
            buckets,
            bucket_index: RandomState::new(),
        }
    }

    /// Whether a reply of `kind` may be sent to `client`.
    ///
    /// Charges the reply to the client's prefix, so calling this decides and
    /// spends in one step.
    pub(crate) fn admit(&self, client: IpAddr, kind: ReplyKind) -> Decision {
        let prefix = prefix_of(client);
        let hash = usize::try_from(self.bucket_index.hash_one(prefix) % self.buckets.len() as u64)
            .unwrap_or_default();

        // A panic in one query must not fail every query after it.
        let mut bucket = self.buckets[hash]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if bucket.claim(prefix) {
            metrics::collided();
        }

        let decision = bucket.charge(kind, &self.settings, Instant::now());
        drop(bucket);
        if let Decision::Truncate | Decision::Drop = decision {
            metrics::limited(decision, kind);
        }
        decision
    }
}

/// One prefix's budgets, or nobody's until a first reply claims it.
#[derive(Debug)]
struct Bucket {
    prefix: Option<IpAddr>,
    answers: Tokens,
    negatives: Tokens,
    /// Replies turned away since the last one that slipped through
    /// truncated.
    refused: u32,
}

impl Default for Bucket {
    fn default() -> Self {
        Self {
            prefix: None,
            answers: Tokens::Unspent,
            negatives: Tokens::Unspent,
            refused: 0,
        }
    }
}

impl Bucket {
    /// Takes this bucket over for `prefix` unless it already holds it,
    /// returning whether another prefix was turned out of it.
    fn claim(&mut self, prefix: IpAddr) -> bool {
        if self.prefix == Some(prefix) {
            return false;
        }
        let collided = self.prefix.is_some();
        *self = Self {
            prefix: Some(prefix),
            ..Self::default()
        };
        collided
    }

    fn charge(&mut self, kind: ReplyKind, settings: &Settings, now: Instant) -> Decision {
        let (tokens, per_second) = match kind {
            ReplyKind::Answer => (&mut self.answers, settings.responses_per_second),
            ReplyKind::Negative => (&mut self.negatives, settings.negative_responses_per_second),
        };
        if tokens.spend(per_second, settings.window, now) {
            self.refused = 0;
            return Decision::Send;
        }

        self.refused += 1;
        // Every `slip`th refusal is answered truncated instead, so a real
        // client sharing this prefix still resolves, over TCP.
        if settings.slip != 0 && self.refused.is_multiple_of(settings.slip) {
            Decision::Truncate
        } else {
            Decision::Drop
        }
    }
}

/// A budget's remaining replies, full until the first is spent so a client
/// heard from for the first time isn't charged for the silence before it.
#[derive(Debug)]
enum Tokens {
    Unspent,
    Spent { left: f64, refilled_at: Instant },
}

impl Tokens {
    /// Takes one token, refilling first for the time since the last spend,
    /// and reports whether there was one to take.
    fn spend(&mut self, per_second: NonZeroU32, window: Duration, now: Instant) -> bool {
        let burst = f64::from(per_second.get()) * window.as_secs_f64();
        let left = match *self {
            Self::Unspent => burst,
            Self::Spent { left, refilled_at } => {
                let refill = (now - refilled_at).as_secs_f64() * f64::from(per_second.get());
                (left + refill).min(burst)
            }
        };

        let spent = left >= 1.0;
        *self = Self::Spent {
            left: if spent { left - 1.0 } else { left },
            refilled_at: now,
        };
        spent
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
