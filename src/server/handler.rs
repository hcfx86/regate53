use std::iter;
use std::sync::Arc;
use std::time::Instant;

use hickory_net::runtime::Time;
use hickory_net::xfer::Protocol;
use hickory_proto::op::{Edns, Message, Metadata, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_server::server::{Request, RequestHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponseBuilder;
use tracing::{Instrument, Span, debug, info_span, trace, warn};

use super::metrics;
use crate::cookies::{ClientCookie, CookieKeeper};
use crate::error::ErrorChain;
use crate::ratelimit::{Admission, RateLimiter, ReplyKind};
use crate::resolver::{Forward, Resolver, Transport};

/// Answers hickory's requests out of the [`Resolver`], which every listener
/// shares.
#[derive(Debug)]
pub(super) struct Handler<F> {
    resolver: Arc<Resolver<F>>,
    udp_payload_max: u16,
    /// `None` while `[ratelimit]` is unconfigured, which serves every client
    /// whatever it asks for.
    rate_limiter: Option<Arc<RateLimiter>>,
    /// Shared by every listener, so a cookie issued over one socket is
    /// honoured on the others.
    cookies: CookieKeeper,
}

// Not derived, which would demand `F: Clone` when only the `Arc`s are cloned.
impl<F> Clone for Handler<F> {
    fn clone(&self) -> Self {
        Self {
            resolver: Arc::clone(&self.resolver),
            udp_payload_max: self.udp_payload_max,
            rate_limiter: self.rate_limiter.clone(),
            cookies: self.cookies.clone(),
        }
    }
}

impl<F: Forward> Handler<F> {
    pub(super) fn new(
        resolver: Arc<Resolver<F>>,
        udp_payload_max: u16,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) -> Self {
        metrics::describe();
        Self {
            resolver,
            udp_payload_max,
            rate_limiter,
            cookies: CookieKeeper::default(),
        }
    }

    /// The encoded reply to `request`, which hickory sends once this returns.
    async fn answer(&self, request: &Request) -> ResponseInfo {
        let client = request.src().ip();
        let client_cookie = self.cookies.inspect(request_cookie(request), client);
        let resolved = self.resolved(request, client_cookie).await;

        // An error this server writes itself is still a reply a spoofed source
        // receives, and it names nothing, so it costs the negative budget.
        let (code, answers) = match &resolved {
            Ok(resolved_message) => (
                resolved_message.metadata.response_code,
                resolved_message.answers.len(),
            ),
            Err(code) => (*code, 0),
        };
        if let Admission::Truncate = admit(
            self.rate_limiter.as_deref(),
            request,
            client_cookie,
            reply_kind(code, answers),
        ) {
            trace!(?code, "truncated reply over the rate limit");
            return bare_reply(request, code, Truncated::Yes);
        }
        let Ok(resolved_message) = resolved else {
            trace!(?code, "sending error reply");
            return bare_reply(request, code, Truncated::No);
        };

        // The question comes from `request`, but the ID and flags from
        // `resolved_message`, so `resolver` must already have fixed those up.
        let mut reply_edns = reply_edns(request, &resolved_message, self.udp_payload_max);
        if let Some(edns) = reply_edns.as_mut()
            && let Some(cookie) = self.cookies.issue(client_cookie, client)
        {
            // Replacing rather than adding: a passed-through OPT record may
            // carry the upstream's own cookie, which means nothing here.
            edns.options_mut().remove(EdnsCode::Cookie);
            edns.options_mut()
                .insert(EdnsOption::Unknown(u16::from(EdnsCode::Cookie), cookie));
        }
        // A UDP reply is encoded to the size this argument gives, so it takes
        // the record's own: the ceiling `reply_edns` applied would otherwise
        // be advertised to the client and never enforced on the wire.
        let reply = MessageResponseBuilder::new(
            &request.queries,
            reply_edns.as_ref(),
            reply_edns.as_ref().map(Edns::max_payload),
        )
        .build(
            resolved_message.metadata,
            resolved_message.answers.iter(),
            resolved_message.authorities.iter(),
            iter::empty(),
            resolved_message.additionals.iter(),
        );

        trace!(?code, answers, "sending reply");
        reply.encode(request.protocol())
    }

    /// The reply `request` resolves to.
    ///
    /// # Errors
    ///
    /// The response code to answer with instead where there is nothing to
    /// resolve: a cookie of a length RFC 7873 §5.2.2 rejects, a protocol this
    /// server doesn't serve, a request that didn't parse, or a forward that
    /// failed.
    async fn resolved(
        &self,
        request: &Request,
        client_cookie: ClientCookie,
    ) -> Result<Message, ResponseCode> {
        if let ClientCookie::Malformed = client_cookie {
            trace!("cookie option of an invalid length");
            return Err(ResponseCode::FormErr);
        }
        let Some(transport) = transport(request) else {
            return Err(ResponseCode::NotImp);
        };

        // Parsed again because forwarding needs a `Message`, and hickory only
        // exposes its own `MessageRequest`.
        let query = Message::from_vec(request.as_slice()).map_err(|source| {
            // Near impossible, since hickory already parsed this request.
            debug!(error = %ErrorChain(&source), "query did not parse");
            ResponseCode::FormErr
        })?;

        self.resolver
            .resolve(&query, transport)
            .await
            .map_err(|err| {
                warn!(error = %ErrorChain(&err), "failed to resolve query");
                ResponseCode::ServFail
            })
    }
}

/// How a reply the budget allows is decided, which only a UDP client's budget
/// can refuse: TCP, `DoT` and `DoH` clients completed a handshake, so nothing
/// they are sent can have been aimed at someone else. Without a
/// `rate_limiter` every client is served whatever it asks for.
fn admit(
    rate_limiter: Option<&RateLimiter>,
    request: &Request,
    client_cookie: ClientCookie,
    kind: ReplyKind,
) -> Admission {
    let Some(rate_limiter) = rate_limiter else {
        return Admission::Send;
    };
    if request.protocol() != Protocol::Udp {
        return Admission::Send;
    }
    // A client that answered a cookie only its own address could have been
    // sent has proved that address, so its replies reach nobody else.
    if client_cookie.proves_address() {
        return Admission::Send;
    }
    rate_limiter.admit(request.src().ip(), kind)
}

/// The value of the request's COOKIE option, if it sent one.
fn request_cookie(request: &Request) -> Option<&[u8]> {
    match request.edns.as_ref()?.option(EdnsCode::Cookie)? {
        EdnsOption::Unknown(_, cookie) => Some(cookie),
        // hickory has no COOKIE variant, so nothing else reaches here; an
        // end-to-end test fails if a release gains one.
        _ => None,
    }
}

/// Which budget a reply is charged to. A NOERROR carrying no record is
/// negative too (RFC 2308 §2.2), and as cheap to draw in bulk as NXDOMAIN.
fn reply_kind(code: ResponseCode, answers: usize) -> ReplyKind {
    match code {
        ResponseCode::NoError if answers > 0 => ReplyKind::Answer,
        _ => ReplyKind::Negative,
    }
}

// Required because hickory declares `RequestHandler` with it.
#[async_trait::async_trait]
impl<F: Forward> RequestHandler for Handler<F> {
    async fn handle_request<T: Time>(&self, request: &Request) -> ResponseInfo {
        async {
            let started = Instant::now();
            let response_info = self.answer(request).await;
            let elapsed = started.elapsed();
            metrics::reply(request.protocol(), response_info.response_code, elapsed);
            debug!(
                code = ?response_info.response_code,
                answers = response_info.header.counts.answers,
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
/// The upstream's, capped at what the client advertised and, over UDP, at
/// `udp_payload_max` as well: hickory sizes the UDP reply from this record,
/// so the upstream's size passed through would let a reply outgrow what the
/// client can reassemble, and the client's own would let a spoofed query
/// name the size of the answer someone else receives. Neither size needs
/// flooring at 512: hickory applies RFC 6891 §6.2.3 itself, both when parsing
/// an OPT record and in `set_max_payload`.
fn reply_edns(request: &Request, resolved_message: &Message, udp_payload_max: u16) -> Option<Edns> {
    let client_payload = request.edns.as_ref()?.max_payload();
    let mut reply_edns = resolved_message.edns.clone()?;
    let agreed_payload = reply_edns.max_payload().min(client_payload);
    // Only a UDP reply is sized from this record, and only UDP is spoofable.
    let payload = if request.protocol() == Protocol::Udp {
        agreed_payload.min(udp_payload_max)
    } else {
        agreed_payload
    };
    if payload < agreed_payload {
        metrics::udp_payload_capped();
    }
    reply_edns.set_max_payload(payload);
    Some(reply_edns)
}

/// The transport to forward `request` over, or `None` for a protocol this
/// server doesn't serve. `DoT` and `DoH` replies aren't truncated, as TCP's
/// aren't, so they are forwarded over TCP.
fn transport(request: &Request) -> Option<Transport> {
    match request.protocol() {
        Protocol::Udp => Some(Transport::Udp),
        Protocol::Tcp | Protocol::Tls | Protocol::Https => Some(Transport::Tcp),
        _ => {
            // Unreachable while only UDP, TCP, DoT and DoH listeners are registered.
            warn!("query arrived over an unsupported protocol");
            None
        }
    }
}

/// Every event logged while answering carries the query, upstream warnings
/// included.
fn query_span(request: &Request) -> Span {
    info_span!(
        "handle_query",
        client = %request.src(),
        transport = %request.protocol(),
        id = request.metadata.id,
        name = %request.queries.name(),
        qtype = %request.queries.query_type(),
    )
}

/// Whether a reply tells the client to ask again over TCP, which a spoofed
/// source cannot complete.
#[derive(Debug, Clone, Copy)]
enum Truncated {
    Yes,
    No,
}

/// A reply carrying `code` and no records.
///
/// Not hickory's `error_msg`, which leaves RA unset. No OPT record goes with
/// it either: the reply is empty, so nothing needs sizing, and where TC is
/// set that is what the client acts on.
fn bare_reply(request: &Request, code: ResponseCode, truncated: Truncated) -> ResponseInfo {
    let mut reply_metadata = error_metadata(request, code);
    reply_metadata.truncation = matches!(truncated, Truncated::Yes);

    MessageResponseBuilder::new(&request.queries, None, None)
        .build_no_records(reply_metadata)
        .encode(request.protocol())
}

/// Metadata for a reply carrying `code` and no records.
fn error_metadata(request: &Request, code: ResponseCode) -> Metadata {
    let mut reply_metadata = Metadata::response_from_request(&request.metadata);
    reply_metadata.response_code = code;
    // Even a failed reply reports that this server recurses.
    reply_metadata.recursion_available = true;
    reply_metadata
}

#[cfg(test)]
#[path = "tests/handler.rs"]
mod tests;
