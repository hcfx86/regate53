//! Per-query pipeline: cache, upstream, policy decision and answer rewrite.
//!
//! For now it only forwards: the cache, the policy decision and the rewrite
//! step slot into [`Resolver::resolve`] without touching any other module.

mod error;

use std::future::Future;
use std::num::NonZeroUsize;
use std::time::Duration;

use hickory_net::proto::op::Message;

pub(crate) use error::{ResolverError, Result};

/// Resolver settings.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "read once the cache and the rewrite step are built"
    )
)]
pub(crate) struct Settings {
    /// Upper bound on the TTL of rewritten answers. At least one second.
    pub(crate) poisoned_ttl: Duration,
    /// How many recently queried Cloudflare hostnames are kept warm.
    pub(crate) warm_set_size: NonZeroUsize,
}

/// The transport a query arrived over, which it is also forwarded over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Udp,
    Tcp,
}

/// Sends a query to an upstream resolver and returns its answer.
///
/// Implemented for the concrete upstream client in `app::adapters`, and by
/// fakes in tests.
pub(crate) trait Forward: Send + Sync + 'static {
    /// Why forwarding failed. Reported as the cause of
    /// [`ResolverError::Forward`].
    type Error: std::error::Error + Send + Sync + 'static;

    fn forward(
        &self,
        query: &Message,
        transport: Transport,
    ) -> impl Future<Output = std::result::Result<Message, Self::Error>> + Send;
}

/// Answers a single query.
#[derive(Debug, Clone)]
pub(crate) struct Resolver<F> {
    #[expect(
        dead_code,
        reason = "read once the cache and the rewrite step are built"
    )]
    settings: Settings,
    forward: F,
}

impl<F: Forward> Resolver<F> {
    pub(crate) fn new(settings: Settings, forward: F) -> Self {
        Self { settings, forward }
    }

    /// Answers `query`, which arrived over `transport`.
    ///
    /// # Errors
    ///
    /// Fails if the query could not be forwarded. Answers that report a DNS
    /// error, such as NXDOMAIN, are successes here and pass through
    /// unmodified.
    pub(crate) async fn resolve(&self, query: &Message, transport: Transport) -> Result<Message> {
        let mut response = self
            .forward
            .forward(query, transport)
            .await
            .map_err(|source| ResolverError::Forward {
                source: Box::new(source),
            })?;

        // A reply must match its request: same ID and question, RD copied
        // back, RA set because this resolver recurses on the client's behalf.
        // The upstream exchange used an ID of its own, so this is not
        // cosmetic.
        response.metadata.id = query.metadata.id;
        response.queries.clone_from(&query.queries);
        response.metadata.recursion_desired = query.metadata.recursion_desired;
        response.metadata.recursion_available = true;

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use hickory_net::proto::op::{Query, ResponseCode};
    use hickory_net::proto::rr::{Name, RecordType};
    use thiserror::Error;

    use super::*;

    fn settings() -> Settings {
        Settings {
            poisoned_ttl: Duration::from_secs(60),
            warm_set_size: NonZeroUsize::new(512).unwrap(),
        }
    }

    fn query(id: u16, name: &str) -> Message {
        let mut message = Message::query();
        message.metadata.id = id;
        message.metadata.recursion_desired = true;
        message
            .queries
            .push(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        message
    }

    /// A `Forward` that answers with `response` whatever it is asked.
    struct Canned(Message);

    impl Forward for Canned {
        type Error = Unavailable;

        fn forward(
            &self,
            _query: &Message,
            _transport: Transport,
        ) -> impl Future<Output = std::result::Result<Message, Self::Error>> + Send {
            ready(Ok(self.0.clone()))
        }
    }

    /// A `Forward` that always fails.
    struct Failing;

    #[derive(Debug, Error)]
    #[error("no upstream answered")]
    struct Unavailable;

    impl Forward for Failing {
        type Error = Unavailable;

        fn forward(
            &self,
            _query: &Message,
            _transport: Transport,
        ) -> impl Future<Output = std::result::Result<Message, Self::Error>> + Send {
            ready(Err(Unavailable))
        }
    }

    #[tokio::test]
    async fn reply_matches_the_request() {
        // The upstream answer carries a different ID and question, as the
        // real exchange does.
        let mut upstream_answer = query(0xFFFF, "elsewhere.example.");
        upstream_answer.metadata.recursion_desired = false;

        let resolver = Resolver::new(settings(), Canned(upstream_answer));
        let request = query(0x1234, "example.com.");

        let reply = resolver.resolve(&request, Transport::Udp).await.unwrap();

        assert_eq!(reply.metadata.id, 0x1234);
        assert_eq!(reply.queries, request.queries);
        assert!(reply.metadata.recursion_desired);
        assert!(reply.metadata.recursion_available);
    }

    #[tokio::test]
    async fn upstream_errors_pass_through_as_answers() {
        let mut upstream_answer = query(0, "example.com.");
        upstream_answer.metadata.response_code = ResponseCode::NXDomain;

        let resolver = Resolver::new(settings(), Canned(upstream_answer));
        let reply = resolver
            .resolve(&query(7, "example.com."), Transport::Tcp)
            .await
            .unwrap();

        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
    }

    #[tokio::test]
    async fn forward_failure_is_an_error() {
        let resolver = Resolver::new(settings(), Failing);
        let err = resolver
            .resolve(&query(1, "example.com."), Transport::Udp)
            .await
            .unwrap_err();

        assert_eq!(
            crate::ErrorChain(&err).to_string(),
            "failed to forward query: no upstream answered"
        );
    }
}
