use std::iter;

use hickory_server::net::runtime::Time;
use hickory_server::net::xfer::Protocol;
use hickory_server::proto::op::{Header, HeaderCounts, Message, Metadata, ResponseCode};
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponseBuilder;
use tracing::{debug, warn};

use crate::error::ErrorChain;
use crate::resolver::{Forward, Resolver, Transport};

/// Answers hickory's requests out of the [`Resolver`].
#[derive(Debug)]
pub(super) struct Handler<F> {
    resolver: Resolver<F>,
}

impl<F: Forward> Handler<F> {
    pub(super) fn new(resolver: Resolver<F>) -> Self {
        Self { resolver }
    }
}

// hickory declares `RequestHandler` with `#[async_trait]`, so the impl must
// use it too.
#[async_trait::async_trait]
impl<F: Forward + Unpin> RequestHandler for Handler<F> {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> ResponseInfo {
        let Some(transport) = transport(request) else {
            return send_error(request, ResponseCode::NotImp, response_handle).await;
        };

        let query = match Message::from_vec(request.as_slice()) {
            Ok(query) => query,
            Err(source) => {
                // hickory already parsed this request, so failing here is
                // close to impossible and not worth a louder level.
                debug!(error = %ErrorChain(&source), "query did not parse");
                return send_error(request, ResponseCode::FormErr, response_handle).await;
            }
        };

        let response = match self.resolver.resolve(&query, transport).await {
            Ok(response) => response,
            Err(err) => {
                warn!(error = %ErrorChain(&err), "failed to resolve query");
                return send_error(request, ResponseCode::ServFail, response_handle).await;
            }
        };

        let mut builder = MessageResponseBuilder::from_message_request(request);
        if let Some(edns) = response.edns.as_ref() {
            builder.edns(edns);
        }
        let message = builder.build(
            response.metadata,
            response.answers.iter(),
            response.authorities.iter(),
            iter::empty(),
            response.additionals.iter(),
        );

        match response_handle.send_response(message).await {
            Ok(info) => info,
            Err(source) => {
                warn!(error = %ErrorChain(&source), "failed to send response");
                failed(request, ResponseCode::ServFail)
            }
        }
    }
}

/// The transport `request` arrived over, or `None` for a protocol this
/// server doesn't serve.
fn transport(request: &Request) -> Option<Transport> {
    match request.protocol() {
        Protocol::Udp => Some(Transport::Udp),
        Protocol::Tcp => Some(Transport::Tcp),
        other => {
            // Unreachable while only UDP and TCP listeners are registered.
            warn!(?other, "query arrived over an unsupported protocol");
            None
        }
    }
}

/// Replies with `code` and no records.
///
/// Built by hand rather than with hickory's `error_msg`, which leaves RA
/// unset: even a failed reply has to say this server recurses.
async fn send_error<R: ResponseHandler>(
    request: &Request,
    code: ResponseCode,
    mut response_handle: R,
) -> ResponseInfo {
    let mut metadata = Metadata::response_from_request(&request.metadata);
    metadata.response_code = code;
    metadata.recursion_available = true;

    let message = MessageResponseBuilder::from_message_request(request).build(
        metadata,
        iter::empty(),
        iter::empty(),
        iter::empty(),
        iter::empty(),
    );
    match response_handle.send_response(message).await {
        Ok(info) => info,
        Err(source) => {
            warn!(error = %ErrorChain(&source), code = %code, "failed to send error response");
            failed(request, code)
        }
    }
}

/// What to report when the reply could not even be sent.
fn failed(request: &Request, code: ResponseCode) -> ResponseInfo {
    let mut metadata = Metadata::response_from_request(&request.metadata);
    metadata.response_code = code;
    ResponseInfo::from(Header {
        metadata,
        counts: HeaderCounts::default(),
    })
}
