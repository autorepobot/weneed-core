// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! RFC 5389 STUN reflexive address discovery over [`RealmDemuxUdpSocket`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::AsyncUdpSocket as _;
use tokio::task::JoinSet;
use weneed_config_adapter::{Hysteria2RealmIpMode, Hysteria2RealmStunServer};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, DnsResolverId, DomainName, Host, ResolveQuery};

use super::punch::{RealmDemuxUdpSocket, fill_random_bytes};
use crate::server_resolution::ServerResolutionBackend;
use crate::ws_resolution::ResolutionBlockingBridge;

const STUN_MSG_BINDING_REQUEST: u16 = 0x0001;
const STUN_MSG_BINDING_RESPONSE: u16 = 0x0101;
const STUN_MAGIC_COOKIE_U32: u32 = 0x2112_A442;
const STUN_MAGIC_COOKIE_BYTES: [u8; 4] = STUN_MAGIC_COOKIE_U32.to_be_bytes();
const STUN_HEADER_LEN: usize = 20;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Encodes one RFC 5389 STUN Binding Request packet (`20` bytes) with the given 12B transaction ID.
#[must_use]
pub fn encode_stun_binding_request(tx_id: &[u8; 12]) -> [u8; STUN_HEADER_LEN] {
    let mut pkt = [0u8; STUN_HEADER_LEN];
    pkt[0..2].copy_from_slice(&STUN_MSG_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
    pkt[8..20].copy_from_slice(tx_id);
    pkt
}

/// Parses one RFC 5389 STUN Binding Response, preferring `XOR-MAPPED-ADDRESS` (`0x0020`).
#[must_use]
pub fn parse_stun_binding_response(pkt: &[u8], expected_tx_id: &[u8; 12]) -> Option<SocketAddr> {
    let (hdr, rest) = pkt.split_first_chunk::<STUN_HEADER_LEN>()?;
    let msg_type = u16::from_be_bytes([hdr[0], hdr[1]]);
    if msg_type != STUN_MSG_BINDING_RESPONSE {
        return None;
    }
    if hdr.get(4..8) != Some(STUN_MAGIC_COOKIE_BYTES.as_slice())
        || hdr.get(8..20) != Some(expected_tx_id.as_slice())
    {
        return None;
    }
    let body_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    if body_len != rest.len() || !body_len.is_multiple_of(4) {
        return None;
    }
    let mut cursor = rest;
    let mut fallback_mapped: Option<SocketAddr> = None;
    let mut found_xor: Option<SocketAddr> = None;
    while let Some((&[t0, t1, l0, l1], after_hdr)) = cursor.split_first_chunk::<4>() {
        let attr_type = u16::from_be_bytes([t0, t1]);
        let attr_len = usize::from(u16::from_be_bytes([l0, l1]));
        let val = after_hdr.get(..attr_len)?;
        if is_unknown_comprehension_required(attr_type) {
            return None;
        }
        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS
            && found_xor.is_none()
            && let Some(addr) = parse_stun_addr_attr(val, true, expected_tx_id)
        {
            found_xor = Some(addr);
        }
        if attr_type == STUN_ATTR_MAPPED_ADDRESS
            && fallback_mapped.is_none()
            && let Some(addr) = parse_stun_addr_attr(val, false, expected_tx_id)
        {
            fallback_mapped = Some(addr);
        }
        let padded = attr_len.saturating_add(3) & !3;
        cursor = after_hdr.get(padded..)?;
    }
    found_xor.or(fallback_mapped)
}

// RFC 5389 sections 7.3.3 and 18.2, keeping section 12.1 Reserved attributes ignorable.
fn is_unknown_comprehension_required(attr_type: u16) -> bool {
    attr_type < 0x8000 && !matches!(attr_type, 0x0001..=0x000B | 0x0014..=0x0015 | 0x0020)
}

fn parse_stun_addr_attr(val: &[u8], xor: bool, tx_id: &[u8; 12]) -> Option<SocketAddr> {
    let (&[_, family, p0, p1], body) = val.split_first_chunk::<4>()?;
    let raw_port = u16::from_be_bytes([p0, p1]);
    let port = if xor {
        raw_port ^ (STUN_MAGIC_COOKIE_U32 >> 16) as u16
    } else {
        raw_port
    };
    match family {
        0x01 => {
            let mut octets = *body.first_chunk::<4>()?;
            if xor {
                for (o, m) in octets.iter_mut().zip(STUN_MAGIC_COOKIE_BYTES.iter()) {
                    *o ^= *m;
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        0x02 => {
            let mut octets = *body.first_chunk::<16>()?;
            if xor {
                let mut xor_key = [0u8; 16];
                xor_key[..4].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
                xor_key[4..16].copy_from_slice(tx_id);
                for (o, k) in octets.iter_mut().zip(xor_key.iter()) {
                    *o ^= *k;
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

/// Resolves STUN server hostnames using configured `domainResolver` (or system lookup fallback).
pub async fn resolve_stun_targets(
    servers: &[Hysteria2RealmStunServer],
    ip_mode: Hysteria2RealmIpMode,
    backend: Option<&ServerResolutionBackend>,
    selector: &Arc<dyn AddressSelector>,
    domain_resolver: Option<DnsResolverId>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let query = match ip_mode {
        Hysteria2RealmIpMode::V4 => ResolveQuery::IPV4,
        Hysteria2RealmIpMode::V6 => ResolveQuery::IPV6,
        Hysteria2RealmIpMode::Dual => ResolveQuery::BOTH,
    };
    for srv in servers {
        if cancel.is_cancelled() || Instant::now() >= deadline {
            break;
        }
        match &srv.host {
            Host::Ip(ip) => {
                let addr = SocketAddr::new(*ip, srv.port);
                if ip_mode_matches_ip(ip_mode, addr.ip()) && !out.contains(&addr) {
                    out.push(addr);
                }
            }
            Host::Domain(domain) => {
                let ips = resolve_domain_ips(
                    domain,
                    srv.port,
                    query,
                    backend,
                    domain_resolver,
                    deadline,
                    cancel,
                )
                .await;
                let filtered: Vec<IpAddr> = ips
                    .into_iter()
                    .filter(|ip| ip_mode_matches_ip(ip_mode, *ip))
                    .collect();
                if filtered.is_empty() {
                    continue;
                }
                let idx = selector.select(&filtered).min(filtered.len().saturating_sub(1));
                if let Some(&primary_ip) = filtered.get(idx) {
                    let primary = SocketAddr::new(primary_ip, srv.port);
                    if !out.contains(&primary) {
                        out.push(primary);
                    }
                }
                for ip in filtered {
                    let cand = SocketAddr::new(ip, srv.port);
                    if !out.contains(&cand) {
                        out.push(cand);
                    }
                }
            }
        }
    }
    out
}

async fn resolve_domain_ips(
    domain: &DomainName,
    port: u16,
    query: ResolveQuery,
    backend: Option<&ServerResolutionBackend>,
    resolver_id: Option<DnsResolverId>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Vec<IpAddr> {
    if let Some(backend) = backend {
        let bridge = ResolutionBlockingBridge::default();
        let backend_c = backend.clone();
        let dom_c = domain.clone();
        let can_c = cancel.clone();
        if let Ok(mut ips) = bridge
            .run(deadline, cancel, move || {
                backend_c.lookup_with_context_selected(
                    &dom_c,
                    query,
                    resolver_id,
                    deadline,
                    &can_c,
                    None,
                )
            })
            .await
        {
            ips.dedup();
            return ips;
        }
        return Vec::new();
    }
    let dom_str = domain.as_str().to_owned();
    let rem = deadline.saturating_duration_since(Instant::now());
    let Ok(Ok(addrs)) = tokio::time::timeout(rem, tokio::net::lookup_host((dom_str, port))).await
    else {
        return Vec::new();
    };
    let mut ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
    ips.dedup();
    ips
}

#[must_use]
pub const fn ip_mode_matches_ip(mode: Hysteria2RealmIpMode, ip: IpAddr) -> bool {
    match mode {
        Hysteria2RealmIpMode::V4 => ip.is_ipv4(),
        Hysteria2RealmIpMode::V6 => ip.is_ipv6(),
        Hysteria2RealmIpMode::Dual => true,
    }
}

/// Discovers external reflexive UDP `SocketAddr` candidates over `demux`.
///
/// Set `pre_quic = true` when no `quinn::Endpoint` is polling `demux` yet (client before QUIC dial);
/// set `pre_quic = false` on the server where `run_hysteria2_endpoint` actively polls `demux`.
pub async fn discover_stun_addresses(
    demux: &Arc<RealmDemuxUdpSocket>,
    targets: &[SocketAddr],
    ip_mode: Hysteria2RealmIpMode,
    timeout: Duration,
    pre_quic: bool,
    cancel: &CancellationToken,
) -> Vec<SocketAddr> {
    let local_ip = demux.local_addr().ok().map(|a| a.ip());
    let mut probes = JoinSet::new();
    for &target in targets {
        if let Some(lip) = local_ip {
            let compatible = match (lip, target.ip()) {
                (IpAddr::V4(_), IpAddr::V4(_)) => true,
                (IpAddr::V6(v6), IpAddr::V6(_)) => v6.to_ipv4_mapped().is_none(),
                (IpAddr::V6(v6), IpAddr::V4(_)) => v6.is_unspecified(),
                _ => false,
            };
            if !compatible {
                continue;
            }
        }
        let demux_c = Arc::clone(demux);
        let cancel_c = cancel.clone();
        probes.spawn(async move {
            probe_one_stun(&demux_c, target, timeout, pre_quic, &cancel_c).await
        });
    }

    let mut discovered = Vec::new();
    if pre_quic {
        // When driving socket reads before Endpoint exists, one shared pump task services
        // every STUN waiter concurrently.
        let pump_cancel = CancellationToken::new();
        let pump_child = pump_cancel.clone();
        let parent_cancel = cancel.clone();
        let demux_p = Arc::clone(demux);
        let pump_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = pump_child.cancelled() => break,
                    () = parent_cancel.cancelled() => break,
                    res = demux_p.pump_pre_quic() => {
                        if res.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        while let Some(res) = probes.join_next().await {
            if let Ok(Some(addr)) = res
                && addr.port() != 0
                && ip_mode_matches_ip(ip_mode, addr.ip())
                && !discovered.contains(&addr)
            {
                discovered.push(addr);
            }
        }
        pump_cancel.cancel();
        let _ = pump_task.await;
    } else {
        while let Some(res) = probes.join_next().await {
            if let Ok(Some(addr)) = res
                && addr.port() != 0
                && ip_mode_matches_ip(ip_mode, addr.ip())
                && !discovered.contains(&addr)
            {
                discovered.push(addr);
            }
        }
    }
    discovered
}

async fn probe_one_stun(
    demux: &Arc<RealmDemuxUdpSocket>,
    target: SocketAddr,
    timeout: Duration,
    _pre_quic: bool,
    cancel: &CancellationToken,
) -> Option<SocketAddr> {
    let mut tx_id = [0u8; 12];
    fill_random_bytes(&mut tx_id);
    let mut rx = demux.register_stun(tx_id);
    let req = encode_stun_binding_request(&tx_id);
    let deadline = Instant::now() + timeout;

    let mut retry_tick = tokio::time::interval(Duration::from_millis(250));
    retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let out = loop {
        if Instant::now() >= deadline || cancel.is_cancelled() {
            break None;
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => break None,
            () = tokio::time::sleep_until(deadline.into()) => break None,
            res = &mut rx => {
                match res {
                    Ok((_, raw)) => break parse_stun_binding_response(&raw, &tx_id),
                    Err(_) => break None,
                }
            }
            _ = retry_tick.tick() => {
                let _ = demux.try_send_raw(&req, target);
            }
        }
    };
    demux.unregister_stun(&tx_id);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xor_mapped_ipv4_and_ipv6_and_mapped_fallback() {
        let tx_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        // XOR-MAPPED-ADDRESS 203.0.113.9:51820 (0xca6c)
        let port_xor = 0xca6cu16 ^ 0x2112;
        let ip_raw = [0xcbu8 ^ 0x21, 0x12, 0x71 ^ 0xa4, 0x09 ^ 0x42];
        let mut resp4 = vec![0x01, 0x01, 0x00, 12, 0x21, 0x12, 0xA4, 0x42];
        resp4.extend_from_slice(&tx_id);
        resp4.extend_from_slice(&[0x00, 0x20, 0x00, 8, 0x00, 0x01]);
        resp4.extend_from_slice(&port_xor.to_be_bytes());
        resp4.extend_from_slice(&ip_raw);
        assert_eq!(
            parse_stun_binding_response(&resp4, &tx_id),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 51820))
        );

        // XOR-MAPPED-ADDRESS IPv6 [2001:db8::1]:4433
        let v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
        let mut v6_xor = v6.octets();
        let mut mask = [0u8; 16];
        mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
        mask[4..16].copy_from_slice(&tx_id);
        for (b, m) in v6_xor.iter_mut().zip(mask.iter()) {
            *b ^= *m;
        }
        let mut resp6 = vec![0x01, 0x01, 0x00, 24, 0x21, 0x12, 0xA4, 0x42];
        resp6.extend_from_slice(&tx_id);
        resp6.extend_from_slice(&[0x00, 0x20, 0x00, 20, 0x00, 0x02]);
        resp6.extend_from_slice(&(0x1151u16 ^ 0x2112).to_be_bytes());
        resp6.extend_from_slice(&v6_xor);
        assert_eq!(
            parse_stun_binding_response(&resp6, &tx_id),
            Some(SocketAddr::new(IpAddr::V6(v6), 4433))
        );

        // MAPPED-ADDRESS fallback
        let mut mapped = vec![0x01, 0x01, 0x00, 12, 0x21, 0x12, 0xA4, 0x42];
        mapped.extend_from_slice(&tx_id);
        mapped.extend_from_slice(&[0x00, 0x01, 0x00, 8, 0x00, 0x01]);
        mapped.extend_from_slice(&24000u16.to_be_bytes());
        mapped.extend_from_slice(&[198, 51, 100, 4]);
        assert_eq!(
            parse_stun_binding_response(&mapped, &tx_id),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)), 24000))
        );
    }
}

#[cfg(test)]
mod stun_comprehension_tests {
    use super::*;

    // XOR-MAPPED-ADDRESS (0x0020), value length 8: port 0xeb7e ^ 0x2112 = 0xca6c (51820),
    // address (ea,12,d5,4b) ^ (21,12,a4,42) = (cb,00,71,09) = 203.0.113.9.
    const XOR_TLV_V4: [u8; 12] = [
        0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xeb, 0x7e, 0xea, 0x12, 0xd5, 0x4b,
    ];
    // Unassigned comprehension-required attribute 0x7000 (RFC 5389 0x0000..=0x7FFF range).
    const UNKNOWN_REQ_TLV: [u8; 8] = [0x70, 0x00, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef];
    // Registered comprehension-optional SOFTWARE attribute (0x8022, RFC 5389 section 18.2).
    const OPTIONAL_TLV: [u8; 8] = [0x80, 0x22, 0x00, 0x04, b't', b'e', b's', b't'];
    // Reserved RFC 3489 RESPONSE-ADDRESS (0x0002): RFC 5389 section 12.1 says client MUST ignore it.
    const RESERVED_TLV: [u8; 12] = [0x00, 0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0x35, 192, 0, 2, 1];

    fn wrap_stun_success(tlvs: &[u8], tx_id: &[u8; 12]) -> Vec<u8> {
        let body_len = u16::try_from(tlvs.len())
            .expect("STUN TLV body fits u16")
            .to_be_bytes();
        let mut frame = Vec::with_capacity(STUN_HEADER_LEN + tlvs.len());
        frame.extend_from_slice(&[0x01, 0x01]);
        frame.extend_from_slice(&body_len);
        frame.extend_from_slice(&STUN_MAGIC_COOKIE_BYTES);
        frame.extend_from_slice(tx_id);
        frame.extend_from_slice(tlvs);
        frame
    }

    #[test]
    fn unknown_comp_required_before_or_after_xor_discards_response() {
        let tx_id: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let mut body_sets: Vec<Vec<u8>> = Vec::with_capacity(4);
        body_sets.push([XOR_TLV_V4.as_slice(), &[0, 0, 0, 0]].concat());
        body_sets.push([XOR_TLV_V4.as_slice(), &[0x80, 0x22, 0, 4]].concat());
        body_sets.push([XOR_TLV_V4.as_slice(), UNKNOWN_REQ_TLV.as_slice()].concat());
        body_sets.push([UNKNOWN_REQ_TLV.as_slice(), XOR_TLV_V4.as_slice()].concat());

        for chunk_list in body_sets {
            let frame_bytes = wrap_stun_success(&chunk_list, &tx_id);
            let outcome = parse_stun_binding_response(&frame_bytes, &tx_id);
            assert!(
                outcome.is_none(),
                "unknown comprehension-required STUN attribute must discard success response: got {outcome:?}"
            );
        }
    }

    #[test]
    fn comprehension_optional_and_reserved_stun_attributes_still_accept_xor() {
        let tx_id: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let expected_addr = Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            51_820,
        ));
        let valid_cases = [
            [OPTIONAL_TLV.as_slice(), XOR_TLV_V4.as_slice()].concat(),
            [XOR_TLV_V4.as_slice(), OPTIONAL_TLV.as_slice()].concat(),
            [RESERVED_TLV.as_slice(), XOR_TLV_V4.as_slice()].concat(),
        ];
        for item in valid_cases {
            let wire_ok = wrap_stun_success(&item, &tx_id);
            let parsed_ok = parse_stun_binding_response(&wire_ok, &tx_id);
            assert_eq!(parsed_ok, expected_addr);
        }
    }
}
