//! Trait impls for the concrete handles, kept here so the adapted modules
//! never see the traits.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hickory_proto::op::Message;

use crate::blocklist::Blocklist;
use crate::cloudflare::CloudflareRanges;
use crate::policy::{AddressSet, Replacements};
use crate::pool::EdgePool;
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

impl AddressSet for CloudflareRanges {
    fn contains(&self, addr: IpAddr) -> bool {
        CloudflareRanges::contains(self, addr)
    }
}

impl AddressSet for Blocklist {
    fn contains(&self, addr: IpAddr) -> bool {
        Blocklist::contains(self, addr)
    }
}

impl Replacements for EdgePool {
    fn pick_v4(&self, count: usize) -> Vec<Ipv4Addr> {
        EdgePool::pick_v4(self, count)
    }

    fn pick_v6(&self, count: usize) -> Vec<Ipv6Addr> {
        EdgePool::pick_v6(self, count)
    }

    fn observe_v6(&self, addr: Ipv6Addr) {
        EdgePool::observe_v6(self, addr);
    }
}
