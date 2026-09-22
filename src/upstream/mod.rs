//! Forwards queries to the configured upstream resolvers, with failover.

mod error;
mod metrics;

use std::fmt;
use std::net::SocketAddr;
use std::pin::pin;
use std::time::{Duration, Instant};

use futures_util::{Stream, StreamExt};
use hickory_net::NetError;
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::tcp::TcpClientStream;
use hickory_net::udp::UdpClientStream;
use hickory_net::xfer::{DnsHandle, DnsRequestSender};
use hickory_proto::op::{DnsRequest, DnsRequestOptions, DnsResponse, Message, ResponseCode};
use tracing::{debug, warn};

use crate::error::ErrorChain;
pub(crate) use error::{Result, UpstreamError};

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// Resolvers to forward to, tried in order. Never empty.
    pub(crate) servers: Vec<SocketAddr>,
    /// How long to wait for each resolver to answer. Never zero.
    pub(crate) timeout: Duration,
}

/// `resolver` keeps its own copy of this enum, since it may not depend on
/// this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Udp,
    Tcp,
}

impl Transport {
    /// Shared by logs and metric labels, so both spell it the same.
    fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

pub(crate) struct Upstream {
    settings: Settings,
    /// One per `settings.servers`, in the same order.
    server_labels: Vec<metrics::ServerLabel>,
    /// Must outlive every query: it owns the tasks driving TCP exchanges, and
    /// dropping it aborts them.
    runtime_provider: TokioRuntimeProvider,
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
        metrics::describe();
        Self {
            server_labels: metrics::server_labels(&settings.servers),
            settings,
            runtime_provider: TokioRuntimeProvider::new(),
        }
    }

    /// Tries each resolver in order and returns the first real answer,
    /// skipping resolvers that don't answer or that `reports_failure` rejects.
    ///
    /// # Errors
    ///
    /// [`UpstreamError::AllFailed`] if no resolver answered at all. If they
    /// all answered with failures, the first of those is returned instead,
    /// since it may carry an EDNS error code saying why.
    pub(crate) async fn forward(&self, query: &Message, transport: Transport) -> Result<Message> {
        let servers = &self.settings.servers;
        let mut first_failure = None;

        for (index, (&server, server_label)) in servers.iter().zip(&self.server_labels).enumerate()
        {
            let attempt = index + 1;
            let started = Instant::now();
            let attempt_result = self.forward_to(server, query, transport).await;
            let elapsed = started.elapsed();
            metrics::attempt(server_label, transport, &attempt_result, elapsed);

            match attempt_result {
                Ok(response) if reports_failure(&response) => {
                    warn!(
                        attempt,
                        of = servers.len(),
                        %server,
                        code = ?response.metadata.response_code,
                        ?elapsed,
                        "upstream reported a failure"
                    );
                    first_failure.get_or_insert(response);
                }
                Ok(response) => {
                    debug!(
                        attempt,
                        of = servers.len(),
                        %server,
                        code = ?response.metadata.response_code,
                        ?elapsed,
                        "upstream answered"
                    );
                    return Ok(response);
                }
                Err(err) => warn!(
                    attempt,
                    of = servers.len(),
                    %server,
                    ?elapsed,
                    error = %ErrorChain(&err),
                    "upstream attempt failed"
                ),
            }
        }

        metrics::exhausted(transport);
        first_failure.ok_or_else(|| UpstreamError::AllFailed {
            servers: servers.clone(),
        })
    }

    async fn forward_to(
        &self,
        server: SocketAddr,
        query: &Message,
        transport: Transport,
    ) -> Result<Message> {
        debug!(%server, transport = %transport.as_str(), "forwarding query");

        // hickory replaces the query ID; `resolver` restores it.
        let request = DnsRequest::new(query.clone(), request_options());

        match transport {
            Transport::Udp => self.send_udp(server, request).await,
            Transport::Tcp => self.send_tcp(server, request).await,
        }
    }

    async fn send_udp(&self, server: SocketAddr, request: DnsRequest) -> Result<Message> {
        // A socket per query: an unpredictable source port makes answers
        // hard to spoof.
        let mut udp_stream = UdpClientStream::builder(server, self.runtime_provider.clone())
            .with_timeout(Some(self.settings.timeout))
            // Moving on to the next server replaces retrying this one.
            .with_max_retries(0)
            .build();

        first_response(server, udp_stream.send_message(request)).await
    }

    async fn send_tcp(&self, server: SocketAddr, request: DnsRequest) -> Result<Message> {
        let bind_any: Option<SocketAddr> = None;
        let hickory_default_limit: Option<usize> = None;

        // The timeout applies to connecting and to the exchange separately.
        let tcp_exchange = TcpClientStream::exchange(
            server,
            bind_any,
            self.settings.timeout,
            hickory_default_limit,
            self.runtime_provider.clone(),
        )
        .await
        .map_err(|source| UpstreamError::Connect { server, source })?;

        first_response(server, tcp_exchange.send(request)).await
    }
}

/// The first response from `stream`, or why there wasn't one.
///
/// A query gets one answer; hickory uses a stream because zone transfers get
/// several.
async fn first_response(
    server: SocketAddr,
    stream: impl Stream<Item = std::result::Result<DnsResponse, NetError>>,
) -> Result<Message> {
    // Pinned because the stream may borrow from itself.
    match pin!(stream).next().await {
        Some(Ok(response)) => Ok(response.into_message()),
        Some(Err(source)) => Err(UpstreamError::Query { server, source }),
        None => Err(UpstreamError::NoResponse { server }),
    }
}

/// SERVFAIL and REFUSED describe the resolver, so another may still answer.
/// Every other code, NXDOMAIN included, describes the name and would be the
/// same from any resolver.
fn reports_failure(response: &Message) -> bool {
    matches!(
        response.metadata.response_code,
        ResponseCode::ServFail | ResponseCode::Refused
    )
}

/// Pins `case_randomization` off even though it's the default: turned on,
/// it would rewrite the query name we were asked to forward.
fn request_options() -> DnsRequestOptions {
    let mut options = DnsRequestOptions::default();
    options.case_randomization = false;
    options
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::OpCode;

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
