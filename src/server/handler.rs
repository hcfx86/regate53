use std::iter;
use std::sync::Arc;
use std::time::Instant;

use hickory_net::runtime::Time;
use hickory_net::xfer::Protocol;
use hickory_proto::op::{Edns, Header, HeaderCounts, Message, Metadata, ResponseCode};
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponseBuilder;
use tracing::{Instrument, Span, debug, info_span, trace, warn};

use super::metrics;
use crate::error::ErrorChain;
use crate::resolver::{Forward, Resolver, Transport};

/// Whether a reply reached the client. A reply that couldn't be sent is still
/// counted, so the failure shows up in the metrics rather than only in a log.
#[derive(Debug, Clone, Copy)]
pub(super) enum Delivery {
    Sent,
    Unsent,
}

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
    pub(super) fn new(resolver: Arc<Resolver<F>>) -> Self {
        metrics::describe();
        Self { resolver }
    }

    async fn answer<R: ResponseHandler>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> (ResponseInfo, Delivery) {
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

        let resolved_message = match self.resolver.resolve(&query, transport).await {
            Ok(resolved_message) => resolved_message,
            Err(err) => {
                warn!(error = %ErrorChain(&err), "failed to resolve query");
                return send_error(request, ResponseCode::ServFail, response_handle).await;
            }
        };

        // The question comes from `request`, but the ID and flags from
        // `resolved_message`, so `resolver` must already have fixed those up.
        let reply_edns = reply_edns(request, &resolved_message);
        let mut reply_builder = MessageResponseBuilder::from_message_request(request);
        if let Some(edns) = reply_edns.as_ref() {
            reply_builder.edns(edns);
        }
        let reply = reply_builder.build(
            resolved_message.metadata,
            resolved_message.answers.iter(),
            resolved_message.authorities.iter(),
            iter::empty(),
            resolved_message.additionals.iter(),
        );

        trace!(
            code = ?resolved_message.metadata.response_code,
            answers = resolved_message.answers.len(),
            "sending reply"
        );
        match response_handle.send_response(reply).await {
            Ok(response_info) => (response_info, Delivery::Sent),
            Err(source) => {
                warn!(error = %ErrorChain(&source), "failed to send response");
                (
                    unsent_reply_info(request, ResponseCode::ServFail),
                    Delivery::Unsent,
                )
            }
        }
    }
}

// Required because hickory declares `RequestHandler` with it.
#[async_trait::async_trait]
impl<F: Forward> RequestHandler for Handler<F> {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        response_handle: R,
    ) -> ResponseInfo {
        async {
            let started = Instant::now();
            let (response_info, delivery) = self.answer(request, response_handle).await;
            let elapsed = started.elapsed();
            metrics::reply(
                request.protocol(),
                response_info.response_code,
                delivery,
                elapsed,
            );
            debug!(
                code = ?response_info.response_code,
                answers = response_info.counts().answers,
                ?elapsed,
                "answered query"
            );
            response_info
        }
        .instrument(query_span(request))
        .await
    }
}

/// The OPT record to answer with, or `None` for a client that sent none,
/// which RFC 6891 §7 says must not get one back.
///
/// The upstream's, capped at what the client advertised: hickory sizes the
/// UDP reply from this record, so passing the upstream's size through would
/// let a reply outgrow what the client can reassemble. Neither size needs
/// flooring at 512: hickory applies RFC 6891 §6.2.3 itself, both when parsing
/// an OPT record and in `set_max_payload`.
fn reply_edns(request: &Request, resolved_message: &Message) -> Option<Edns> {
    let client_payload = request.edns.as_ref()?.max_payload();
    let mut reply_edns = resolved_message.edns.clone()?;
    reply_edns.set_max_payload(reply_edns.max_payload().min(client_payload));
    Some(reply_edns)
}

/// The transport to forward `request` over, or `None` for a protocol this
/// server doesn't serve. `DoT` and `DoH` replies aren't truncated, as TCP's
/// aren't, so they are forwarded over TCP.
fn transport(request: &Request) -> Option<Transport> {
    match request.protocol() {
        Protocol::Udp => Some(Transport::Udp),
        Protocol::Tcp | Protocol::Tls | Protocol::Https => Some(Transport::Tcp),
        other => {
            // Unreachable while only UDP, TCP, DoT and DoH listeners are registered.
            warn!(transport = %other, "query arrived over an unsupported protocol");
            None
        }
    }
}

/// Every event logged while answering carries the query, upstream warnings
/// included.
fn query_span(request: &Request) -> Span {
    let question = request.queries.queries().first();
    info_span!(
        "handle_query",
        client = %request.src(),
        transport = %request.protocol(),
        id = request.metadata.id,
        name = question.map(|question| tracing::field::display(question.name())),
        qtype = question.map(|question| tracing::field::display(question.query_type())),
    )
}

/// Replies with `code` and no records.
///
/// Not hickory's `error_msg`, which leaves RA unset.
async fn send_error<R: ResponseHandler>(
    request: &Request,
    code: ResponseCode,
    mut response_handle: R,
) -> (ResponseInfo, Delivery) {
    let mut reply_metadata = error_metadata(request, code);
    // Even a failed reply reports that this server recurses.
    reply_metadata.recursion_available = true;

    trace!(?code, "sending error reply");
    let reply = MessageResponseBuilder::from_message_request(request).build(
        reply_metadata,
        iter::empty(),
        iter::empty(),
        iter::empty(),
        iter::empty(),
    );
    match response_handle.send_response(reply).await {
        Ok(response_info) => (response_info, Delivery::Sent),
        Err(source) => {
            warn!(error = %ErrorChain(&source), ?code, "failed to send error response");
            (unsent_reply_info(request, code), Delivery::Unsent)
        }
    }
}

/// Metadata for a reply carrying `code` and no records.
fn error_metadata(request: &Request, code: ResponseCode) -> Metadata {
    let mut reply_metadata = Metadata::response_from_request(&request.metadata);
    reply_metadata.response_code = code;
    reply_metadata
}

/// What to report when the reply could not even be sent. RA is left unset
/// because this is never encoded; only its response code is read.
fn unsent_reply_info(request: &Request, code: ResponseCode) -> ResponseInfo {
    ResponseInfo::from(Header {
        metadata: error_metadata(request, code),
        counts: HeaderCounts::default(),
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use hickory_proto::op::Query;
    use hickory_proto::rr::{Name, RecordType};

    use super::*;

    const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353);

    #[test]
    fn stream_transports_forward_over_tcp() {
        for (protocol, expected) in [
            (Protocol::Udp, Transport::Udp),
            (Protocol::Tcp, Transport::Tcp),
            (Protocol::Tls, Transport::Tcp),
            (Protocol::Https, Transport::Tcp),
        ] {
            let query = Message::query().to_vec().unwrap();
            let request = Request::from_bytes(query, CLIENT, protocol).unwrap();

            assert_eq!(transport(&request), Some(expected), "{protocol}");
        }
    }

    /// Round-tripped through the wire, so the OPT record is parsed the way a
    /// real query's is.
    fn request_advertising(max_payload: Option<u16>) -> Request {
        let mut query = Message::query();
        query.queries.push(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        if let Some(max_payload) = max_payload {
            query.set_edns(edns(max_payload));
        }
        Request::from_bytes(query.to_vec().unwrap(), CLIENT, Protocol::Udp).unwrap()
    }

    fn answer_advertising(max_payload: u16) -> Message {
        let mut answer = Message::query();
        answer.set_edns(edns(max_payload));
        answer
    }

    fn edns(max_payload: u16) -> Edns {
        let mut edns = Edns::new();
        edns.set_max_payload(max_payload);
        edns
    }

    #[test]
    fn a_client_that_sent_no_opt_record_gets_none_back() {
        assert!(reply_edns(&request_advertising(None), &answer_advertising(4096)).is_none());
    }

    #[test]
    fn an_upstream_may_not_raise_the_size_the_client_asked_for() {
        let reply_edns = reply_edns(&request_advertising(Some(1232)), &answer_advertising(4096));

        assert_eq!(reply_edns.map(|edns| edns.max_payload()), Some(1232));
    }

    #[test]
    fn a_smaller_upstream_size_is_kept() {
        let reply_edns = reply_edns(&request_advertising(Some(4096)), &answer_advertising(1232));

        assert_eq!(reply_edns.map(|edns| edns.max_payload()), Some(1232));
    }

    #[test]
    fn an_upstream_without_an_opt_record_yields_none() {
        let reply_edns = reply_edns(&request_advertising(Some(1232)), &Message::query());

        assert!(reply_edns.is_none());
    }
}
