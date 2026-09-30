//! Server cookies (RFC 7873, RFC 9018), which let a client prove the
//! address it claims so its replies need no rate limiting.
//!
//! Cookies are only issued and checked here, never demanded: a client that
//! sends none is served as if this server had none either (RFC 7873
//! §5.2.1), and one whose cookie doesn't check out is served as if it had
//! sent no cookie at all (§5.2.4). What a verified cookie buys is an
//! exemption from the rate limit, nothing else.

mod metrics;

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// RFC 7873 §4: the client half is always this long.
const CLIENT_COOKIE: usize = 8;

/// RFC 9018 §4: a version octet, three reserved, a 4-octet timestamp and an
/// 8-octet hash.
const SERVER_COOKIE: usize = 16;

/// The version, reserved and timestamp octets that precede the hash, which
/// covers them as they arrived.
const STAMP: usize = 8;

/// RFC 7873 §4: a client cookie alone, or one followed by a server cookie of
/// 8 to 32 bytes.
const VALID_LENGTHS: (usize, std::ops::RangeInclusive<usize>) = (CLIENT_COOKIE, 16..=40);

/// The structure and hash RFC 9018 §4.1 defines.
const VERSION: u8 = 1;
const RESERVED: [u8; 3] = [0; 3];

/// RFC 9018 §4.3, which allows an hour in the past for low-volume clients
/// and five minutes into the future for clock skew.
const MAX_AGE: i32 = 3600;
const MAX_SKEW: i32 = 300;

/// What a request's COOKIE option turned out to be.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) enum ClientCookie {
    /// No COOKIE option, which RFC 7873 §5.2.1 answers as if this server
    /// didn't implement them.
    Absent,
    /// A length RFC 7873 §5.2.2 makes a FORMERR: neither 8 nor 16 to 40.
    Malformed,
    /// A client cookie alone, so this client has not been told a server
    /// cookie yet (RFC 7873 §5.2.3).
    ClientOnly([u8; CLIENT_COOKIE]),
    /// A server cookie this server didn't issue for this address, or one out
    /// of date. RFC 7873 §5.2.4 answers as if it were absent, so it proves
    /// nothing but is not an error.
    Unrecognised([u8; CLIENT_COOKIE]),
    /// A server cookie this server issued for this address, in date: the
    /// source address is the client's own.
    Verified([u8; CLIENT_COOKIE]),
}

impl ClientCookie {
    /// Whether the client answered a cookie only its own address could have
    /// received, which is what exempts it from the rate limit.
    pub(crate) fn proves_address(self) -> bool {
        matches!(self, Self::Verified(_))
    }

    /// The client half to echo, or `None` where there is nothing to answer
    /// with.
    fn client_half(self) -> Option<[u8; CLIENT_COOKIE]> {
        match self {
            Self::ClientOnly(half) | Self::Unrecognised(half) | Self::Verified(half) => Some(half),
            Self::Absent | Self::Malformed => None,
        }
    }
}

/// Issues and checks server cookies under one secret.
///
/// Cloning keeps the secret, so every listener checks the cookies the others
/// issued.
#[derive(Debug, Clone)]
pub(crate) struct CookieKeeper {
    /// Seeded per process: cookies don't outlive a restart, which costs a
    /// client one unverified exchange to learn the new one.
    secret: RandomState,
}

impl Default for CookieKeeper {
    fn default() -> Self {
        metrics::describe();
        Self {
            secret: RandomState::new(),
        }
    }
}

impl CookieKeeper {
    /// Classifies `cookie`, the value of the request's COOKIE option, as
    /// sent by `client`.
    pub(crate) fn inspect(&self, cookie: Option<&[u8]>, client: IpAddr) -> ClientCookie {
        let inspected = self.classify(cookie, client);
        metrics::inspected(inspected);
        inspected
    }

    fn classify(&self, cookie: Option<&[u8]>, client: IpAddr) -> ClientCookie {
        let Some(cookie) = cookie else {
            return ClientCookie::Absent;
        };
        let (client_only, with_server) = VALID_LENGTHS;
        if cookie.len() != client_only && !with_server.contains(&cookie.len()) {
            return ClientCookie::Malformed;
        }

        let Ok(half) = <[u8; CLIENT_COOKIE]>::try_from(&cookie[..CLIENT_COOKIE]) else {
            // Unreachable: every valid length is at least `CLIENT_COOKIE`.
            return ClientCookie::Malformed;
        };
        let server_half = &cookie[CLIENT_COOKIE..];
        if server_half.is_empty() {
            return ClientCookie::ClientOnly(half);
        }
        if self.issued(server_half, half, client) {
            ClientCookie::Verified(half)
        } else {
            ClientCookie::Unrecognised(half)
        }
    }

    /// Whether `server_half` is one of ours for `client`, still in date.
    fn issued(&self, server_half: &[u8], client_half: [u8; CLIENT_COOKIE], client: IpAddr) -> bool {
        if server_half.len() != SERVER_COOKIE || server_half[0] != VERSION {
            return false;
        }
        let (stamp, hash) = server_half.split_at(STAMP);
        let Ok(timestamp) = <[u8; 4]>::try_from(&stamp[4..]) else {
            return false;
        };
        let age = seconds_since(u32::from_be_bytes(timestamp), unix_seconds());
        if !(-MAX_SKEW..=MAX_AGE).contains(&age) {
            return false;
        }
        hash == self.hash(client_half, stamp, client)
    }

    /// The COOKIE option to answer `inspected` with, or `None` where the
    /// client sent nothing to answer.
    ///
    /// Always a fresh timestamp, which RFC 9018 §4.3 allows ("MAY generate a
    /// new cookie more often") and which keeps a talking client's cookie
    /// from ageing out mid-conversation.
    pub(crate) fn issue(&self, inspected: ClientCookie, client: IpAddr) -> Option<Vec<u8>> {
        let client_half = inspected.client_half()?;
        Some(self.cookie_at(client_half, unix_seconds(), client))
    }

    fn cookie_at(
        &self,
        client_half: [u8; CLIENT_COOKIE],
        timestamp: u32,
        client: IpAddr,
    ) -> Vec<u8> {
        let mut stamp = [0_u8; STAMP];
        stamp[0] = VERSION;
        stamp[1..4].copy_from_slice(&RESERVED);
        stamp[4..].copy_from_slice(&timestamp.to_be_bytes());

        let mut cookie = Vec::with_capacity(CLIENT_COOKIE + SERVER_COOKIE);
        cookie.extend_from_slice(&client_half);
        cookie.extend_from_slice(&stamp);
        cookie.extend_from_slice(&self.hash(client_half, &stamp, client));
        cookie
    }

    /// RFC 9018 §4.4's hash, over
    /// `Client Cookie | Version | Reserved | Timestamp | Client-IP`, where
    /// `stamp` is those middle three fields exactly as they arrived, so
    /// tampering with any of them fails the check.
    ///
    /// Keyed with `RandomState` rather than the SipHash-2-4 the RFC names:
    /// that algorithm is there so an anycast set can share one secret, and
    /// this server is one process checking only the cookies it issued
    /// itself.
    fn hash(&self, client_half: [u8; CLIENT_COOKIE], stamp: &[u8], client: IpAddr) -> [u8; 8] {
        // Built in place: 32 bytes is the largest RFC 9018 §4.4 input, and
        // this runs on the query path.
        let mut input = [0_u8; 32];
        input[..CLIENT_COOKIE].copy_from_slice(&client_half);
        input[CLIENT_COOKIE..CLIENT_COOKIE + STAMP].copy_from_slice(stamp);

        let address_at = CLIENT_COOKIE + STAMP;
        let len = match client.to_canonical() {
            IpAddr::V4(v4) => {
                input[address_at..address_at + 4].copy_from_slice(&v4.octets());
                address_at + 4
            }
            IpAddr::V6(v6) => {
                input[address_at..].copy_from_slice(&v6.octets());
                input.len()
            }
        };
        self.secret.hash_one(&input[..len]).to_be_bytes()
    }
}

/// RFC 1982 serial arithmetic, which RFC 9018 §4.3 requires for timestamps:
/// the signed distance from `timestamp` to `now`, positive for a cookie
/// issued in the past.
fn seconds_since(timestamp: u32, now: u32) -> i32 {
    i32::from_ne_bytes(now.wrapping_sub(timestamp).to_ne_bytes())
}

/// RFC 9018 §4.3's timestamp: seconds since 1 January 1970 UTC, wrapping in
/// 2106, which serial arithmetic handles.
fn unix_seconds() -> u32 {
    const WRAP: u64 = 1 << 32;
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    u32::try_from(since_epoch.as_secs() % WRAP).unwrap_or_default()
}

#[cfg(test)]
mod tests;
