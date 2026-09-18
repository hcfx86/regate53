//! Trait impls for the concrete handles, kept here so the adapted modules
//! never see the traits.

use std::future::Future;

use hickory_proto::op::Message;

use crate::resolver::{Forward, Transport as ResolverTransport};
use crate::upstream::{Transport as UpstreamTransport, Upstream, UpstreamError};

impl Forward for Upstream {
    type Error = UpstreamError;

    fn forward(
        &self,
        query: &Message,
        transport: ResolverTransport,
    ) -> impl Future<Output = Result<Message, Self::Error>> + Send {
        let transport = match transport {
            ResolverTransport::Udp => UpstreamTransport::Udp,
            ResolverTransport::Tcp => UpstreamTransport::Tcp,
        };
        Upstream::forward(self, query, transport)
    }
}
