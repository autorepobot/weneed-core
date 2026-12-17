// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::CoreHostPolicy;
#[cfg(feature = "udp-relay")]
use crate::TcpDispatchError;
use crate::inbound::InboundSecurity;
use crate::inbound::transport::{
    InboundTransport, InboundTransportError, PreparedTransport, TransportRequirements,
};
use crate::plain_vless_server::PlainVlessServerPolicy;
#[cfg(feature = "udp-relay")]
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_handshake::SocksConnectHost;
#[cfg(feature = "udp-relay")]
use crate::socks_session::SocksSessionError;
use crate::trojan_accounts::TrojanInboundRuntime;
use crate::trojan_protocol::{
    Address as TrojanAddress, Destination as TrojanDest, PASSWORD_HASH_HEX_LEN,
};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use weneed_config_adapter::{
    GeneralQuicLimits, InboundHandlerPlan, NativeQuicGeneralPlan, NativeTrojanInboundPlan,
    VlessFlow,
};
use weneed_dns::config_driven_dns::state_store::sha256_bytes;
use weneed_platform_net::ntp_clock::NtpClock;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::{DomainName, Host, Network};
use weneed_routing_core::{InboundIdentity, InboundProtocol};

pub(super) const TROJAN_PREFIX_LEN: usize = PASSWORD_HASH_HEX_LEN + 2;

pub(super) fn is_forbidden_sing_uot_domain(dest: &TrojanDest) -> bool {
    matches!(
        &dest.address,
        TrojanAddress::Domain(raw)
            if raw.eq_ignore_ascii_case(b"sp.udp-over-tcp.arpa")
                || raw.eq_ignore_ascii_case(b"sp.v2.udp-over-tcp.arpa")
    )
}

pub(super) fn is_sing_mux_trojan_dest(dest: &TrojanDest) -> bool {
    dest.port == 444
        && matches!(
            &dest.address,
            TrojanAddress::Domain(raw) if raw.eq_ignore_ascii_case(b"sp.mux.sing-box.arpa")
        )
}

pub(super) fn is_mux_cool_trojan_dest(dest: &TrojanDest) -> bool {
    matches!(
        &dest.address,
        TrojanAddress::Domain(raw) if raw.eq_ignore_ascii_case(b"v1.mux.cool")
    )
}

pub(super) fn is_forbidden_mux_substream_dest(dest: &TrojanDest) -> bool {
    let TrojanAddress::Domain(raw) = &dest.address else {
        return false;
    };
    let mut trimmed = raw.as_ref();
    while let Some(prefix) = trimmed.strip_suffix(b".") {
        trimmed = prefix;
    }
    trimmed.eq_ignore_ascii_case(b"sp.udp-over-tcp.arpa")
        || trimmed.eq_ignore_ascii_case(b"sp.v2.udp-over-tcp.arpa")
        || trimmed.eq_ignore_ascii_case(b"sp.mux.sing-box.arpa")
        || trimmed.eq_ignore_ascii_case(b"v1.mux.cool")
        || trimmed.eq_ignore_ascii_case(b"sp.packet-addr.v2fly.arpa")
}

pub(super) fn trojan_mux_user_id(account_id: &str) -> [u8; 16] {
    let digest = sha256_bytes(account_id.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

pub(super) fn trojan_addr_to_socks_host(addr: &TrojanAddress) -> SocksConnectHost {
    match addr {
        TrojanAddress::Ipv4(ip) => SocksConnectHost::Ip(IpAddr::V4(*ip)),
        TrojanAddress::Ipv6(ip) => SocksConnectHost::Ip(IpAddr::V6(*ip)),
        TrojanAddress::Domain(bytes) => SocksConnectHost::Domain(bytes.clone()),
    }
}

#[cfg(feature = "udp-relay")]
pub(super) fn trojan_dest_to_route_udp(
    dest: &TrojanDest,
) -> Result<weneed_routing_core::Destination, AsyncSocksSessionError> {
    let host = match &dest.address {
        TrojanAddress::Ipv4(v4) => Host::Ip(IpAddr::V4(*v4)),
        TrojanAddress::Ipv6(v6) => Host::Ip(IpAddr::V6(*v6)),
        TrojanAddress::Domain(raw) => {
            let text = std::str::from_utf8(raw)
                .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination))?;
            let dom = DomainName::new(text.to_owned())
                .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination))?;
            Host::Domain(dom)
        }
    };
    Ok(weneed_routing_core::Destination::new(
        Network::Udp,
        host,
        dest.port,
    ))
}

/// Prepared immutable configuration and live account handle for one `trojan` inbound.
#[derive(Clone)]
pub struct PreparedTrojanInbound {
    pub tag: Box<str>,
    pub plan: NativeTrojanInboundPlan,
    pub runtime: TrojanInboundRuntime,
    pub identity: Arc<InboundIdentity>,
    pub trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    pub security: InboundSecurity,
    pub transport: InboundTransport,
    pub is_pure_tcp: bool,
    pub limits: PlainVlessServerPolicy,
    pub establishment_timeout: Duration,
    pub shutdown_timeout: Duration,
}

impl PreparedTrojanInbound {
    /// Prepares an immutable Trojan inbound configuration and live account runtime from a validated handler plan.
    ///
    /// # Errors
    ///
    /// Returns a static error description if the handler plan is missing Trojan/transport/security settings,
    /// requires a disabled transport feature, or fails TLS/REALITY configuration preparation.
    pub fn prepare(
        handler: &InboundHandlerPlan,
        policy: CoreHostPolicy,
        quic_general: NativeQuicGeneralPlan,
        quic_limits: GeneralQuicLimits,
        ntp_clock: &Arc<NtpClock>,
    ) -> Result<Self, &'static str> {
        let plan = handler
            .trojan()
            .ok_or("expected validated Trojan inbound plan")?
            .clone();
        let requirements = TransportRequirements {
            vision: plan.default_flow() == Some(VlessFlow::Vision)
                || plan.users().iter().any(|u| u.flow() == VlessFlow::Vision),
            alpn_fallback: plan.fallbacks().iter().any(|fb| !fb.alpn.is_empty()),
            ..TransportRequirements::default()
        };
        let PreparedTransport {
            security,
            transport,
            limits,
            establishment_timeout,
        } = PreparedTransport::prepare(handler, policy, quic_general, quic_limits, requirements)
            .map_err(InboundTransportError::description)?;
        let is_pure_tcp = matches!(transport, InboundTransport::Tcp(None));
        let stream = handler.stream();
        let runtime = TrojanInboundRuntime::from_plan(&plan, Some(Arc::clone(ntp_clock)));
        let tag: Box<str> = handler.tag().into();
        let identity = Arc::new(InboundIdentity::new(tag.clone(), InboundProtocol::Trojan));
        let trusted_proxies = stream.and_then(|s| s.trusted_proxies().cloned());
        Ok(Self {
            tag,
            plan,
            runtime,
            identity,
            trusted_proxies,
            security,
            transport,
            is_pure_tcp,
            limits,
            establishment_timeout,
            shutdown_timeout: policy.listener().shutdown_timeout(),
        })
    }
}

#[cfg(test)]
mod trojan_prepare_edge_tests {
    use super::*;

    fn trojan_domain_dest(host: &[u8], port: u16) -> TrojanDest {
        TrojanDest {
            address: TrojanAddress::Domain(host.to_vec().into_boxed_slice()),
            port,
        }
    }

    #[test]
    fn trojan_rejects_packet_addr_and_all_nested_mux_uot_magic_domains() {
        for (host, port) in [
            (b"sp.packet-addr.v2fly.arpa".as_slice(), 0),
            (b"SP.PACKET-ADDR.V2FLY.ARPA.".as_slice(), 443),
            (b"sp.udp-over-tcp.arpa".as_slice(), 0),
            (b"sp.v2.udp-over-tcp.arpa.".as_slice(), 443),
            (b"sp.mux.sing-box.arpa".as_slice(), 444),
            (b"sp.mux.sing-box.arpa".as_slice(), 666),
            (b"v1.mux.cool".as_slice(), 9527),
        ] {
            assert!(
                is_forbidden_mux_substream_dest(&trojan_domain_dest(host, port)),
                "expected {:?}:{port} to be rejected as forbidden Trojan mux substream target",
                String::from_utf8_lossy(host)
            );
        }
    }

    #[test]
    fn trojan_allows_normal_domain_and_ip_substream_targets() {
        assert!(!is_forbidden_mux_substream_dest(&trojan_domain_dest(
            b"example.com",
            443
        )));
        assert!(!is_forbidden_mux_substream_dest(&TrojanDest {
            address: TrojanAddress::Ipv4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
            port: 53,
        }));
    }
}
