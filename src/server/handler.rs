use std::iter;
use std::sync::Arc;

use hickory_net::runtime::Time;
use hickory_net::xfer::Protocol;
use hickory_proto::op::{Header, HeaderCounts, Message, Metadata, ResponseCode};
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponseBuilder;
use tracing::{debug, warn};

use crate::error::ErrorChain;
use crate::resolver::{Forward, Resolver, Transport};

/// Answers hickory's requests out of the [`Resolver`], which every listener
/// shares.
#[derive(Debug)]
pub(super) struct Handler<F> {
    resolver: Arc<Resolver<F>>,
}

// Not derived, which would demand `F: Clone` when only the `Arc` is cloned.
impl<F> Clone for Handler<F> {
    fn clone(&self) -> Self {
        Self {
            resolver: Arc::clone(&self.resolver),
        }
    }
}

impl<F: Forward> Handler<F> {
    pub(super) fn new(resolver: Resolver<F>) -> Self {
        Self {
            resolver: Arc::new(resolver),
        }
    }
}

// Required because hickory declares `RequestHandler` with it.
#[async_trait::async_trait]
impl<F: Forward> RequestHandler for Handler<F> {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> ResponseInfo {
        let Some(transport) = transport(request) else {
            return send_error(request, ResponseCode::NotImp, response_handle).await;
        };

        // Parsed again because forwarding needs a `Message`, and hickory only
        // exposes its own `MessageRequest`.
        let query = match Message::from_vec(request.as_slice()) {
            Ok(query) => query,
            Err(source) => {
                // Near impossible, since hickory already parsed this request.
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

        // The question comes from `request`, but the ID and flags from
        // `response`, so `resolver` must already have fixed those up.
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
                unsent_reply_info(request, ResponseCode::ServFail)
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
/// Not hickory's `error_msg`, which leaves RA unset.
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
            unsent_reply_info(request, code)
        }
    }
}

/// What to report when the reply could not even be sent.
fn unsent_reply_info(request: &Request, code: ResponseCode) -> ResponseInfo {
    let mut metadata = Metadata::response_from_request(&request.metadata);
    metadata.response_code = code;
    ResponseInfo::from(Header {
        metadata,
        counts: HeaderCounts::default(),
    })
}
