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

use futures_util::StreamExt;
use hickory_net::proto::op::{DnsRequest, DnsRequestOptions, Message};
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

/// The transport a query is forwarded over.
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
    /// first answer.
    ///
    /// # Errors
    ///
    /// Fails with [`UpstreamError::AllFailed`] once every resolver has
    /// failed. Individual failures are logged, since one dead resolver is
    /// not a failure of the query.
    pub(crate) async fn forward(&self, query: &Message, transport: Transport) -> Result<Message> {
        for &server in &self.settings.servers {
            match self.forward_to(server, query, transport).await {
                Ok(response) => return Ok(response),
                Err(err) => warn!("{}", ErrorChain(&err)),
            }
        }
        Err(UpstreamError::AllFailed {
            servers: self.settings.servers.len(),
        })
    }

    async fn forward_to(
        &self,
        server: SocketAddr,
        query: &Message,
        transport: Transport,
    ) -> Result<Message> {
        debug!(%server, ?transport, "forwarding query");

        // The message is forwarded as it arrived. hickory replaces the query
        // ID with one of its own for the exchange; `resolver` puts the
        // client's ID back on the reply.
        let request = DnsRequest::new(query.clone(), request_options());

        let response = match transport {
            Transport::Udp => {
                // A `UdpClientStream` is just configuration: it binds a fresh
                // socket per request, which is what keeps queries unspoofable.
                let mut stream = UdpClientStream::builder(server, self.runtime.clone())
                    .with_timeout(Some(self.settings.timeout))
                    // Failover across servers replaces retrying one server.
                    .with_max_retries(0)
                    .build();
                pin!(stream.send_message(request)).next().await
            }
            Transport::Tcp => {
                let exchange = TcpClientStream::exchange(
                    server,
                    None,
                    self.settings.timeout,
                    None,
                    self.runtime.clone(),
                )
                .await
                .map_err(|source| UpstreamError::Connect { server, source })?;
                pin!(exchange.send(request)).next().await
            }
        };

        match response {
            Some(Ok(response)) => Ok(response.into_message()),
            Some(Err(source)) => Err(UpstreamError::Query { server, source }),
            None => Err(UpstreamError::NoResponse { server }),
        }
    }
}

/// Options for the forwarded exchange.
///
/// They govern how hickory runs the exchange, not the contents of the
/// forwarded message: case randomization would rewrite the query name, and
/// retrying is handled by trying the next server instead.
fn request_options() -> DnsRequestOptions {
    let mut options = DnsRequestOptions::default();
    options.case_randomization = false;
    options
}
