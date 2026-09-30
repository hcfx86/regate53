//! Answers queries on the listener's behalf: serves repeats from the
//! cache, forwards the rest upstream once per question however many ask it
//! at a time, makes each reply match its request, swaps blocked Cloudflare
//! addresses in it for working ones, and keeps recently used Cloudflare
//! answers fresh.

mod cached;
mod coalesce;
mod error;
mod metrics;
mod rewrite;
mod synthesize;
mod warm;

use std::future::Future;
use std::num::NonZeroUsize;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType};
use tracing::trace;

use crate::cache::{self, Cache};
use crate::policy::{Policy, Verdict};
use cached::{CacheKey, CachedReply};
use coalesce::{InFlight, Leader, Place, Replies, Shared, Waited};

pub(crate) use error::{ResolverError, Result};

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// Upper bound on the TTL of rewritten answers. At least one second.
    pub(crate) rewritten_ttl: Duration,
    /// How many recently queried Cloudflare names are refreshed before they
    /// expire.
    pub(crate) warm_set_size: NonZeroUsize,
}

/// The transport a query is forwarded over: the one it arrived on, with `DoT`
/// and `DoH` as TCP, whose replies aren't truncated either.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) enum Transport {
    Udp,
    Tcp,
}

/// Sends a query to an upstream resolver and returns its answer.
///
/// A trait so tests can use fakes; `app::adapters` implements it for
/// `Upstream`.
pub(crate) trait Forward: Send + Sync + 'static {
    /// Reported as the cause of [`ResolverError::Forward`].
    type Error: std::error::Error + Send + Sync + 'static;

    fn forward(
        &self,
        query: &Message,
        transport: Transport,
    ) -> impl Future<Output = std::result::Result<Message, Self::Error>> + Send;
}

/// The pipeline between the listener and the upstream resolvers.
///
/// Shared through an `Arc` rather than cloned, between the listeners and
/// the warm loop, so the cache stays one.
#[derive(Debug)]
pub(crate) struct Resolver<F> {
    settings: Settings,
    forwarder: F,
    policy: Policy,
    cache: Cache<CacheKey, CachedReply>,
    in_flight: InFlight,
}

/// Who a reply is fetched for, which decides whether its verdict counts.
#[derive(Debug, Clone, Copy)]
enum Requester {
    Client,
    WarmLoop,
}

impl<F: Forward> Resolver<F> {
    pub(crate) fn new(
        settings: Settings,
        cache_settings: &cache::Settings,
        forwarder: F,
        policy: Policy,
    ) -> Self {
        metrics::describe();
        let cache = Cache::new(
            cache_settings,
            settings.warm_set_size,
            warm::WARM_IDLE,
            CachedReply::is_cloudflare,
        );
        Self {
            settings,
            forwarder,
            policy,
            cache,
            in_flight: InFlight::default(),
        }
    }

    /// Answers `query`, which arrived over `transport`: here where the
    /// operation isn't one this server performs, from the cache when it
    /// holds a reply to the same question, and from the query already
    /// forwarding that question when one is in flight.
    ///
    /// # Errors
    ///
    /// Fails only if the query could not be forwarded; answers such as
    /// NXDOMAIN are successes.
    pub(crate) async fn resolve(&self, query: &Message, transport: Transport) -> Result<Message> {
        if let Some(reply) = synthesize::reply(query) {
            return Ok(reply);
        }
        let Some(cache_key) = CacheKey::of(query) else {
            // Without one question to key on there is nothing to decide,
            // keep or share.
            return self.fetch(query, transport).await;
        };
        if let Some((cached_reply, remaining)) = self.cache.get(&cache_key) {
            trace!("answered from cache");
            let mut reply = cached_reply.replay(remaining);
            match_to_request(&mut reply, query);
            return Ok(reply);
        }

        match self.in_flight.join(cache_key.clone()) {
            Place::Leading(leader) => self.lead(leader, cache_key, query, transport).await,
            Place::Waiting(replies) => self.wait(replies, cache_key, query, transport).await,
        }
    }

    /// Forwards for every query asking this question at once, handing them
    /// the reply it gets.
    async fn lead(
        &self,
        mut leader: Leader<'_>,
        cache_key: CacheKey,
        query: &Message,
        transport: Transport,
    ) -> Result<Message> {
        let resolved = self.forward_and_keep(cache_key, query, transport).await;
        match &resolved {
            // Transport isn't part of the cache key, so a UDP truncation
            // must not reach a query that may have arrived over TCP.
            Ok(reply) if !reply.metadata.truncation => {
                // Cloned only for a query that is waiting: with none, the
                // next one finds the cache filled anyway.
                if leader.has_waiters() {
                    leader.share(Shared::Reply(Box::new(reply.clone())));
                }
            }
            Ok(_) => {}
            Err(_) => leader.share(Shared::Failure),
        }
        resolved
    }

    /// Answers from the query already forwarding this question, or forwards
    /// after all if that query ends with nothing to hand over.
    ///
    /// # Errors
    ///
    /// [`ResolverError::SharedForward`] if that query's forward failed; the
    /// cause was logged where it happened.
    async fn wait(
        &self,
        mut replies: Replies,
        cache_key: CacheKey,
        query: &Message,
        transport: Transport,
    ) -> Result<Message> {
        match replies.recv().await {
            Ok(Shared::Reply(reply)) => {
                metrics::waited(Waited::Shared);
                trace!("answered from a query in flight");
                let mut reply = *reply;
                // Matched to the leading query's request, not to this one's.
                match_to_request(&mut reply, query);
                Ok(reply)
            }
            Ok(Shared::Failure) => {
                metrics::waited(Waited::Failed);
                Err(ResolverError::SharedForward)
            }
            Err(_) => {
                metrics::waited(Waited::Nothing);
                self.forward_and_keep(cache_key, query, transport).await
            }
        }
    }

    /// Forwards `query`, applies the policy to its reply, and keeps the
    /// reply for the queries that ask the same question later.
    async fn forward_and_keep(
        &self,
        cache_key: CacheKey,
        query: &Message,
        transport: Transport,
    ) -> Result<Message> {
        let mut reply = self.fetch(query, transport).await?;
        if let Some(cached_reply) = self.decide(&mut reply, Requester::Client) {
            let ttl = cached_reply.ttl();
            self.cache.insert(cache_key, cached_reply, ttl);
        }
        Ok(reply)
    }

    /// Forwards `query` and returns its reply matched to it, so what is
    /// decided and rewritten follows the client's question rather than
    /// whichever one the upstream echoed back.
    async fn fetch(&self, query: &Message, transport: Transport) -> Result<Message> {
        let mut reply = self
            .forwarder
            .forward(query, transport)
            .await
            .map_err(|source| ResolverError::Forward {
                source: Box::new(source),
            })?;
        match_to_request(&mut reply, query);
        Ok(reply)
    }

    /// Rewrites `reply` as the policy's verdict on it says, and returns the
    /// entry to cache, or `None` if it mustn't be kept.
    fn decide(&self, reply: &mut Message, requester: Requester) -> Option<CachedReply> {
        let mut stripped = false;
        let mut cloudflare = false;
        if let Some(addresses) = rewrite::answer_addresses(reply) {
            let verdict = match requester {
                Requester::Client => self.policy.decide(&addresses),
                Requester::WarmLoop => self.policy.decide_uncounted(&addresses),
            };
            stripped = matches!(verdict, Verdict::Strip);
            cloudflare = verdict.is_cloudflare();
            rewrite::apply(reply, verdict, self.settings.rewritten_ttl);
        }

        let ttl = cached::cache_ttl(reply, stripped, self.settings.rewritten_ttl)?;
        Some(CachedReply::new(reply.clone(), ttl, cloudflare))
    }
}

/// Upstream used its own ID, and the cache replays replies to other
/// requests, so every reply is matched to its request here, not in `server`.
fn match_to_request(reply: &mut Message, query: &Message) {
    reply.metadata.id = query.metadata.id;
    reply.queries.clone_from(&query.queries);
    reply.metadata.recursion_desired = query.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    // `server` encodes this header as it comes, so an upstream answering
    // with QR unset would otherwise reach the client as a query.
    reply.metadata.message_type = MessageType::Response;
}

/// Saturates, since a TTL past `u32::MAX` seconds is as good as forever.
fn whole_seconds(duration: Duration) -> u32 {
    u32::try_from(duration.as_secs()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests;
