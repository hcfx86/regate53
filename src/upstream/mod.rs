//! Forwards queries to the configured upstream resolvers, with failover.
//!
//! Each query gets its own connection: a fresh UDP socket, or a TCP
//! connection that lives only as long as the query. Reusing connections
//! across queries is a later optimization.

mod error;

use std::fmt;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use hickory_net::NetError;
use hickory_net::proto::op::{DnsRequest, DnsRequestOptions, DnsResponse, Message, ResponseCode};
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::tcp::TcpClientStream;
use hickory_net::udp::UdpClientStream;
use hickory_net::xfer::{DnsHandle, DnsRequestSender};
use tracing::{debug, warn};

use crate::error::ErrorChain;
pub(crate) use error::{Result, UpstreamError};

/// Upstream resolver settings.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// Resolvers to forward to, tried in order. Never empty.
    pub(crate) servers: Vec<SocketAddr>,
    /// How long to wait for each resolver to answer. Never zero.
    pub(crate) timeout: Duration,
}

/// The transport a query is forwarded over, which is the one it arrived on.
///
/// `resolver` has its own copy of this enum, since it may not depend on this
/// module; `app::adapters` maps between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Udp,
    Tcp,
}

/// Forwards queries to the configured resolvers.
///
/// Cheap to clone; every clone shares the same settings and runtime.
#[derive(Clone)]
pub(crate) struct Upstream {
    settings: Arc<Settings>,
    /// hickory's runtime handle, which owns the background task driving each
    /// TCP exchange. Dropping it aborts those tasks mid-query, so it is kept
    /// here and lives as long as this handle does.
    runtime: TokioRuntimeProvider,
}

// hickory's runtime handle has no `Debug`.
impl fmt::Debug for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upstream")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl Upstream {
    pub(crate) fn new(settings: Settings) -> Self {
        Self {
            settings: Arc::new(settings),
            runtime: TokioRuntimeProvider::new(),
        }
    }

    /// Forwards `query` to each configured resolver in turn and returns the
    /// first real answer.
    ///
    /// A resolver is skipped both when it fails to answer at all and when it
    /// answers SERVFAIL or REFUSED, which describe the resolver rather than
    /// the name. NXDOMAIN and empty answers *are* answers about the name, so
    /// they are returned as they come.
    ///
    /// # Errors
    ///
    /// Fails with [`UpstreamError::AllFailed`] when no resolver answered at
    /// all. If they all answered, but only with failures, the first of those
    /// answers is returned instead: it says more than a reply we invent
    /// here, and it may carry an EDNS error code explaining why.
    pub(crate) async fn forward(&self, query: &Message, transport: Transport) -> Result<Message> {
        let servers = &self.settings.servers;
        let mut first_failure = None;

        for (index, &server) in servers.iter().enumerate() {
            let attempt = index + 1;
            match self.forward_to(server, query, transport).await {
                Ok(response) if reports_failure(&response) => {
                    warn!(
                        attempt,
                        of = servers.len(),
                        %server,
                        code = %response.metadata.response_code,
                        "upstream reported a failure"
                    );
                    first_failure.get_or_insert(response);
                }
                Ok(response) => return Ok(response),
                Err(err) => warn!(
                    attempt,
                    of = servers.len(),
                    error = %ErrorChain(&err),
                    "upstream attempt failed"
                ),
            }
        }

        first_failure.ok_or_else(|| UpstreamError::AllFailed {
            servers: servers.clone(),
        })
    }

    /// Forwards `query` to one resolver.
    async fn forward_to(
        &self,
        server: SocketAddr,
        query: &Message,
        transport: Transport,
    ) -> Result<Message> {
        debug!(%server, ?transport, "forwarding query");

        // hickory swaps in a query ID of its own for the exchange, which is
        // why `resolver` puts the client's ID back on the reply.
        let request = DnsRequest::new(query.clone(), request_options());

        match transport {
            Transport::Udp => self.send_udp(server, request).await,
            Transport::Tcp => self.send_tcp(server, request).await,
        }
    }

    /// Sends `request` from a UDP socket of its own.
    async fn send_udp(&self, server: SocketAddr, request: DnsRequest) -> Result<Message> {
        // hickory binds a new socket per request, which keeps the source
        // port unpredictable and so the answer hard to spoof.
        let mut stream = UdpClientStream::builder(server, self.runtime.clone())
            .with_timeout(Some(self.settings.timeout))
            // Moving on to the next server replaces retrying this one.
            .with_max_retries(0)
            .build();

        first_response(server, stream.send_message(request)).await
    }

    /// Sends `request` over a TCP connection that lasts for the query.
    async fn send_tcp(&self, server: SocketAddr, request: DnsRequest) -> Result<Message> {
        // hickory takes these positionally, so they are named here rather
        // than left as two bare `None`s.
        let bind_any: Option<SocketAddr> = None;
        let hickory_default_limit: Option<usize> = None;

        // This spawns the task driving the connection onto `self.runtime`,
        // which is why `Upstream` holds one. The timeout covers connecting
        // and the exchange separately, not both together.
        let exchange = TcpClientStream::exchange(
            server,
            bind_any,
            self.settings.timeout,
            hickory_default_limit,
            self.runtime.clone(),
        )
        .await
        .map_err(|source| UpstreamError::Connect { server, source })?;

        first_response(server, exchange.send(request)).await
    }
}

/// The first response from `stream`, or why there wasn't one.
///
/// A query is answered once, but hickory models an exchange as a stream
/// because some transports, such as zone transfers, answer with several
/// messages.
async fn first_response(
    server: SocketAddr,
    stream: impl Stream<Item = std::result::Result<DnsResponse, NetError>>,
) -> Result<Message> {
    // The stream may hold references into itself, so it cannot be polled
    // until it is pinned.
    match pin!(stream).next().await {
        Some(Ok(response)) => Ok(response.into_message()),
        Some(Err(source)) => Err(UpstreamError::Query { server, source }),
        None => Err(UpstreamError::NoResponse { server }),
    }
}

/// Whether `response` reports a failure of the resolver itself, in which
/// case another resolver may still answer the query.
///
/// Every other response code, including NXDOMAIN, is an answer about the
/// name and means the same from any resolver.
fn reports_failure(response: &Message) -> bool {
    matches!(
        response.metadata.response_code,
        ResponseCode::ServFail | ResponseCode::Refused
    )
}

/// Options for the forwarded exchange.
///
/// These govern how hickory runs the exchange, never the contents of the
/// forwarded message. Only `case_randomization` is set, and only to pin the
/// current default: turning it on would rewrite the query name we were asked
/// to forward.
fn request_options() -> DnsRequestOptions {
    let mut options = DnsRequestOptions::default();
    options.case_randomization = false;
    options
}

#[cfg(test)]
mod tests {
    use hickory_net::proto::op::OpCode;

    use super::*;

    fn response(code: ResponseCode) -> Message {
        let mut message = Message::response(0, OpCode::Query);
        message.metadata.response_code = code;
        message
    }

    #[test]
    fn resolver_failures_move_on_to_the_next_server() {
        assert!(reports_failure(&response(ResponseCode::ServFail)));
        assert!(reports_failure(&response(ResponseCode::Refused)));
    }

    #[test]
    fn answers_about_the_name_are_returned_as_they_come() {
        for code in [
            ResponseCode::NoError,
            ResponseCode::NXDomain,
            ResponseCode::NotImp,
            ResponseCode::FormErr,
        ] {
            assert!(!reports_failure(&response(code)), "{code} should be kept");
        }
    }
}
