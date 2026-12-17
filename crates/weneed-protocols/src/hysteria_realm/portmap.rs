// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Best-effort NAT-PMP (`RFC 6886`), PCP (`RFC 6887`), and `UPnP` IGD UDP port mapping.
//!
//! All probes use short bounded timeouts so environments without a gateway router (VPS, CI,
//! loopback, Windows Sandbox) return cleanly without delaying Realm registration or shutdown.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use weneed_config_adapter::Hysteria2RealmPortMappingPlan;
use weneed_reality_server_flight::CancellationToken;

use crate::{PlatformNetwork, PlatformNetworkPurpose};

const NAT_PMP_PORT: u16 = 5351;
const NAT_PMP_OP_EXTERNAL_ADDR: u8 = 0;
const NAT_PMP_OP_MAP_UDP: u8 = 1;
const PCP_VERSION: u8 = 2;
const PCP_OP_MAP: u8 = 1;

const SSDP_MULTICAST: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const SSDP_PORT: u16 = 1900;

#[derive(Clone, Debug, Eq, PartialEq)]
enum MappingKind {
    NatPmp { gateway: Ipv4Addr },
    Pcp { gateway: Ipv4Addr, nonce: [u8; 12] },
    Upnp { control_url: String, service_type: String },
}

/// Active best-effort port mapping guard + background renewal task.
pub struct PortMappingGuard {
    kind: Option<MappingKind>,
    internal_port: u16,
    mapped_addr: Option<SocketAddr>,
    platform: PlatformNetwork,
    renew_cancel: CancellationToken,
    renew_task: Option<JoinHandle<()>>,
}

fn effective_port_mapping_params(plan: Hysteria2RealmPortMappingPlan) -> (Duration, u32) {
    let timeout = Duration::from_secs(plan.timeout_secs.max(1));
    let lifetime = u32::try_from(plan.lifetime_secs.max(1)).unwrap_or(u32::MAX);
    (timeout, lifetime)
}

impl Drop for PortMappingGuard {
    fn drop(&mut self) {
        // Dial cancellation can drop the rendezvous future before shutdown.
        self.renew_cancel.cancel();
        if let Some(task) = self.renew_task.take() {
            task.abort();
        }
    }
}

impl PortMappingGuard {
    #[must_use]
    pub const fn mapped_addr(&self) -> Option<SocketAddr> {
        self.mapped_addr
    }

    pub async fn start(
        plan: Hysteria2RealmPortMappingPlan,
        local_addr: SocketAddr,
        platform: PlatformNetwork,
        parent_cancel: CancellationToken,
    ) -> Self {
        if !plan.enabled || local_addr.port() == 0 {
            return Self {
                kind: None,
                internal_port: local_addr.port(),
                mapped_addr: None,
                platform,
                renew_cancel: CancellationToken::new(),
                renew_task: None,
            };
        }
        let (timeout, lifetime) = effective_port_mapping_params(plan);
        let internal_port = local_addr.port();

        let (kind, mapped_addr) = match tokio::time::timeout(
            timeout,
            try_map_once(&platform, local_addr, internal_port, lifetime),
        )
        .await
        {
            Ok(Some((k, ext))) => (Some(k), Some(ext)),
            Ok(None) => {
                weneed_platform_net::log_runtime::emit_global_runtime_warn(
                    "protocol.hysteria2",
                    &format!(
                        "hysteria2 realm port mapping failed for {local_addr}; continuing with STUN candidates only"
                    ),
                );
                (None, None)
            }
            Err(_) => {
                weneed_platform_net::log_runtime::emit_global_runtime_warn(
                    "protocol.hysteria2",
                    &format!(
                        "hysteria2 realm port mapping timed out after {}s for {local_addr}; continuing with STUN candidates only",
                        timeout.as_secs()
                    ),
                );
                (None, None)
            }
        };

        let renew_cancel = CancellationToken::new();
        let renew_task = kind.as_ref().map(|k| {
            let k_c = k.clone();
            let p_net = platform.clone();
            let stop_c = renew_cancel.clone();
            let p_c = parent_cancel;
            let interval_secs = (u64::from(lifetime) / 2).max(1);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
                ticker.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        () = stop_c.cancelled() => break,
                        () = p_c.cancelled() => break,
                        _ = ticker.tick() => {
                            let renewed = tokio::time::timeout(
                                timeout,
                                renew_mapping(&p_net, &k_c, internal_port, lifetime),
                            )
                            .await;
                            if !matches!(renewed, Ok(true)) {
                                weneed_platform_net::log_runtime::emit_global_runtime_warn(
                                    "protocol.hysteria2",
                                    &format!(
                                        "hysteria2 realm port mapping renewal failed for internal UDP port {internal_port}"
                                    ),
                                );
                            }
                        }
                    }
                }
            })
        });

        Self {
            kind,
            internal_port,
            mapped_addr,
            platform,
            renew_cancel,
            renew_task,
        }
    }

    pub async fn shutdown(mut self) {
        self.renew_cancel.cancel();
        if let Some(task) = self.renew_task.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(kind) = self.kind.take() {
            let _ = tokio::time::timeout(
                Duration::from_millis(600),
                delete_mapping(&self.platform, &kind, self.internal_port),
            )
            .await;
        }
    }
}

/// Encodes a NAT-PMP UDP mapping request (`12` bytes, `RFC 6886`).
#[must_use]
pub fn encode_natpmp_map_request(
    internal_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
) -> [u8; 12] {
    let mut pkt = [0u8; 12];
    pkt[0] = 0; // version 0
    pkt[1] = NAT_PMP_OP_MAP_UDP;
    pkt[4..6].copy_from_slice(&internal_port.to_be_bytes());
    pkt[6..8].copy_from_slice(&suggested_external_port.to_be_bytes());
    pkt[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
    pkt
}

/// Decodes a NAT-PMP UDP mapping response (`16` bytes), returning external port on success.
#[must_use]
pub fn decode_natpmp_map_response(pkt: &[u8]) -> Option<u16> {
    let (&[ver, op, r0, r1, _, _, _, _, _, _, p0, p1, _, _, _, _], _) =
        pkt.split_first_chunk::<16>()?;
    if ver != 0 || op != (NAT_PMP_OP_MAP_UDP | 0x80) {
        return None;
    }
    let result_code = u16::from_be_bytes([r0, r1]);
    if result_code != 0 {
        return None;
    }
    let external_port = u16::from_be_bytes([p0, p1]);
    (external_port != 0).then_some(external_port)
}

/// Encodes a PCP `MAP` UDP request (`60` bytes, `RFC 6887`).
#[must_use]
pub fn encode_pcp_map_request(
    client_ip: IpAddr,
    nonce: &[u8; 12],
    internal_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
) -> [u8; 60] {
    let mut pkt = [0u8; 60];
    pkt[0] = PCP_VERSION;
    pkt[1] = PCP_OP_MAP;
    pkt[4..8].copy_from_slice(&lifetime_secs.to_be_bytes());
    let mapped = match client_ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    pkt[8..24].copy_from_slice(&mapped);
    pkt[24..36].copy_from_slice(nonce);
    pkt[36] = 17; // UDP
    pkt[40..42].copy_from_slice(&internal_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&suggested_external_port.to_be_bytes());
    // Suggested external IP left all-zeros (:: / unspecified).
    pkt
}

/// Decodes a PCP `MAP` response (`60` bytes), returning mapped `SocketAddr`.
#[must_use]
pub fn decode_pcp_map_response(pkt: &[u8], expected_nonce: &[u8; 12]) -> Option<SocketAddr> {
    let (hdr, _) = pkt.split_first_chunk::<60>()?;
    if hdr[0] != PCP_VERSION || hdr[1] != (PCP_OP_MAP | 0x80) || hdr[3] != 0 {
        return None;
    }
    if hdr.get(24..36) != Some(expected_nonce.as_slice()) {
        return None;
    }
    let ext_port = u16::from_be_bytes([hdr[42], hdr[43]]);
    if ext_port == 0 {
        return None;
    }
    let v6_octets: [u8; 16] = hdr.get(44..60)?.try_into().ok()?;
    let v6 = std::net::Ipv6Addr::from(v6_octets);
    let ip = match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    };
    Some(SocketAddr::new(ip, ext_port))
}

async fn try_map_once(
    platform: &PlatformNetwork,
    local_addr: SocketAddr,
    internal_port: u16,
    lifetime: u32,
) -> Option<(MappingKind, SocketAddr)> {
    // Do not attempt multicast/gateway probes if bound strictly to loopback.
    if local_addr.ip().is_loopback() {
        return None;
    }
    if let Some(gw) = detect_gateway_ipv4(local_addr) {
        let mut nonce = [0u8; 12];
        super::punch::fill_random_bytes(&mut nonce);
        if let Some(ext) = try_pcp(platform, gw, local_addr.ip(), &nonce, internal_port, lifetime).await {
            return Some((MappingKind::Pcp { gateway: gw, nonce }, ext));
        }
        if let Some(ext) = try_natpmp(platform, gw, internal_port, lifetime).await {
            return Some((MappingKind::NatPmp { gateway: gw }, ext));
        }
    }
    try_upnp_add(platform, local_addr.ip(), internal_port, lifetime).await
}

fn detect_gateway_ipv4(local_addr: SocketAddr) -> Option<Ipv4Addr> {
    #[cfg(target_os = "linux")]
    if let Ok(route_txt) = std::fs::read_to_string("/proc/net/route") {
        for line in route_txt.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.get(1).copied() == Some("00000000")
                && let Some(gw_hex) = cols.get(2)
                && let Ok(gw) = u32::from_str_radix(gw_hex, 16)
            {
                let ip = Ipv4Addr::from(gw.to_ne_bytes());
                if !ip.is_unspecified() {
                    return Some(ip);
                }
            }
        }
    }
    if let IpAddr::V4(v4) = local_addr.ip()
        && !v4.is_unspecified()
        && !v4.is_loopback()
    {
        let o = v4.octets();
        return Some(Ipv4Addr::new(o[0], o[1], o[2], 1));
    }
    None
}

fn bind_platform_udp(
    platform: &PlatformNetwork,
    bind_addr: SocketAddr,
    remote_ip: IpAddr,
) -> Option<UdpSocket> {
    if platform.check_tun_self_loop(remote_ip).is_err() {
        return None;
    }
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    let std_sock = platform
        .create_bound_udp(PlatformNetworkPurpose::FreedomUdp, bind_addr, deadline, &cancel)
        .ok()?;
    std_sock.set_nonblocking(true).ok()?;
    UdpSocket::from_std(std_sock).ok()
}

async fn try_natpmp(
    platform: &PlatformNetwork,
    gateway: Ipv4Addr,
    internal_port: u16,
    lifetime: u32,
) -> Option<SocketAddr> {
    let target = SocketAddrV4::new(gateway, NAT_PMP_PORT);
    let sock = bind_platform_udp(
        platform,
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        IpAddr::V4(gateway),
    )?;
    let addr_req = [0u8, NAT_PMP_OP_EXTERNAL_ADDR];
    sock.send_to(&addr_req, target).await.ok()?;
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_millis(350), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n < 12 || buf[0] != 0 || buf[1] != 0x80 || u16::from_be_bytes([buf[2], buf[3]]) != 0 {
        return None;
    }
    let ext_ip = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    let map_req = encode_natpmp_map_request(internal_port, internal_port, lifetime);
    sock.send_to(&map_req, target).await.ok()?;
    let (n, _) = tokio::time::timeout(Duration::from_millis(350), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    let ext_port = decode_natpmp_map_response(buf.get(..n)?)?;
    Some(SocketAddr::new(IpAddr::V4(ext_ip), ext_port))
}

async fn try_pcp(
    platform: &PlatformNetwork,
    gateway: Ipv4Addr,
    local_ip: IpAddr,
    nonce: &[u8; 12],
    internal_port: u16,
    lifetime: u32,
) -> Option<SocketAddr> {
    if local_ip.is_unspecified() {
        return None;
    }
    let sock = bind_platform_udp(
        platform,
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        IpAddr::V4(gateway),
    )?;
    let req = encode_pcp_map_request(local_ip, nonce, internal_port, internal_port, lifetime);
    sock.send_to(&req, SocketAddrV4::new(gateway, NAT_PMP_PORT))
        .await
        .ok()?;
    let mut buf = [0u8; 128];
    let (n, _) = tokio::time::timeout(Duration::from_millis(350), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    decode_pcp_map_response(buf.get(..n)?, nonce)
}

async fn try_upnp_add(
    platform: &PlatformNetwork,
    local_ip: IpAddr,
    internal_port: u16,
    lifetime: u32,
) -> Option<(MappingKind, SocketAddr)> {
    let IpAddr::V4(v4) = local_ip else {
        return None;
    };
    if v4.is_unspecified() || v4.is_loopback() {
        return None;
    }
    let sock = bind_platform_udp(
        platform,
        SocketAddr::from(SocketAddrV4::new(v4, 0)),
        IpAddr::V4(SSDP_MULTICAST),
    )?;
    let search = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 1\r\n",
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    );
    sock.send_to(search.as_bytes(), SocketAddrV4::new(SSDP_MULTICAST, SSDP_PORT))
        .await
        .ok()?;
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_millis(450), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    let text = std::str::from_utf8(buf.get(..n)?).ok()?;
    let location = text
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim().eq_ignore_ascii_case("location").then(|| v.trim())
        })?
        .to_owned();
    let (host_port, desc_path) = parse_http_url_host_path(&location)?;
    let desc_xml = http_simple_request(platform, &host_port, "GET", &desc_path, None, "").await?;
    let (ctrl_path, service_type) = extract_upnp_wan_control(&desc_xml)?;
    let control_url = if ctrl_path.starts_with("http://") {
        ctrl_path
    } else if ctrl_path.starts_with('/') {
        format!("http://{host_port}{ctrl_path}")
    } else {
        format!("http://{host_port}/{ctrl_path}")
    };
    let (ctrl_host_port, ctrl_req_path) = parse_http_url_host_path(&control_url)?;
    let soap_add = build_upnp_add_port_mapping_soap(&service_type, internal_port, &v4.to_string(), lifetime);
    let _ = http_simple_request(
        platform,
        &ctrl_host_port,
        "POST",
        &ctrl_req_path,
        Some(&format!("{service_type}#AddPortMapping")),
        &soap_add,
    )
    .await?;
    let soap_ip = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:GetExternalIPAddress xmlns:u=\"{service_type}\"></u:GetExternalIPAddress></s:Body></s:Envelope>"
    );
    let ip_resp = http_simple_request(
        platform,
        &ctrl_host_port,
        "POST",
        &ctrl_req_path,
        Some(&format!("{service_type}#GetExternalIPAddress")),
        &soap_ip,
    )
    .await?;
    let ext_ip: IpAddr = extract_xml_tag(&ip_resp, "NewExternalIPAddress")?
        .trim()
        .parse()
        .ok()?;
    Some((
        MappingKind::Upnp {
            control_url,
            service_type,
        },
        SocketAddr::new(ext_ip, internal_port),
    ))
}

async fn renew_mapping(
    platform: &PlatformNetwork,
    kind: &MappingKind,
    internal_port: u16,
    lifetime: u32,
) -> bool {
    match kind {
        MappingKind::NatPmp { gateway } => {
            try_natpmp(platform, *gateway, internal_port, lifetime)
                .await
                .is_some()
        }
        MappingKind::Pcp { gateway, nonce } => {
            if let Some(sock) = bind_platform_udp(
                platform,
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                IpAddr::V4(*gateway),
            ) {
                let req = encode_pcp_map_request(
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    nonce,
                    internal_port,
                    internal_port,
                    lifetime,
                );
                sock.send_to(&req, SocketAddrV4::new(*gateway, NAT_PMP_PORT))
                    .await
                    .is_ok()
            } else {
                false
            }
        }
        MappingKind::Upnp {
            control_url,
            service_type,
        } => {
            if let Some((hp, p)) = parse_http_url_host_path(control_url) {
                let body = build_upnp_add_port_mapping_soap(service_type, internal_port, "", lifetime);
                http_simple_request(
                    platform,
                    &hp,
                    "POST",
                    &p,
                    Some(&format!("{service_type}#AddPortMapping")),
                    &body,
                )
                .await
                .is_some()
            } else {
                false
            }
        }
    }
}

async fn delete_mapping(platform: &PlatformNetwork, kind: &MappingKind, internal_port: u16) {
    match kind {
        MappingKind::NatPmp { gateway } => {
            if let Some(sock) = bind_platform_udp(
                platform,
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                IpAddr::V4(*gateway),
            ) {
                let req = encode_natpmp_map_request(internal_port, 0, 0);
                let _ = sock
                    .send_to(&req, SocketAddrV4::new(*gateway, NAT_PMP_PORT))
                    .await;
            }
        }
        MappingKind::Pcp { gateway, nonce } => {
            if let Some(sock) = bind_platform_udp(
                platform,
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                IpAddr::V4(*gateway),
            ) {
                let req = encode_pcp_map_request(
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    nonce,
                    internal_port,
                    0,
                    0,
                );
                let _ = sock
                    .send_to(&req, SocketAddrV4::new(*gateway, NAT_PMP_PORT))
                    .await;
            }
        }
        MappingKind::Upnp {
            control_url,
            service_type,
        } => {
            if let Some((hp, p)) = parse_http_url_host_path(control_url) {
                let body = format!(
                    "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:DeletePortMapping xmlns:u=\"{service_type}\"><NewRemoteHost></NewRemoteHost><NewExternalPort>{internal_port}</NewExternalPort><NewProtocol>UDP</NewProtocol></u:DeletePortMapping></s:Body></s:Envelope>"
                );
                let _ = http_simple_request(
                    platform,
                    &hp,
                    "POST",
                    &p,
                    Some(&format!("{service_type}#DeletePortMapping")),
                    &body,
                )
                .await;
            }
        }
    }
}

fn parse_http_url_host_path(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("http://")?;
    match rest.split_once('/') {
        Some((hp, path)) => Some((hp.to_owned(), format!("/{path}"))),
        None => Some((rest.to_owned(), "/".to_owned())),
    }
}

fn extract_upnp_wan_control(xml: &str) -> Option<(String, String)> {
    for st in [
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ] {
        if let Some(pos) = xml.find(st)
            && let Some(sub) = xml.get(pos..xml.len().min(pos + 2048))
            && let Some(ctrl) = extract_xml_tag(sub, "controlURL")
        {
            return Some((ctrl.trim().to_owned(), st.to_owned()));
        }
    }
    None
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml.get(start..)?.find(&close)? + start;
    xml.get(start..end)
}

fn parse_nonzero_ascii_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port_str.parse::<u16>().ok().filter(|&port| port != 0)
}

fn parse_upnp_host_port(host_port: &str) -> Option<(&str, u16)> {
    if host_port.is_empty() || host_port.contains('@') {
        return None;
    }
    if let Some(rest) = host_port.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        let port = if tail.is_empty() {
            80
        } else {
            parse_nonzero_ascii_port(tail.strip_prefix(':')?)?
        };
        return Some((host, port));
    }
    if host_port.contains(['[', ']']) {
        return None;
    }
    if let Some((host, port_str)) = host_port.split_once(':') {
        if host.is_empty() {
            return None;
        }
        let port = parse_nonzero_ascii_port(port_str)?;
        return Some((host, port));
    }
    Some((host_port, 80))
}

async fn http_simple_request(
    platform: &PlatformNetwork,
    host_port: &str,
    method: &str,
    path: &str,
    soap_action: Option<&str>,
    body: &str,
) -> Option<String> {
    let deadline = Instant::now() + Duration::from_millis(450);
    let cancel = CancellationToken::new();
    let addrs: Vec<SocketAddr> = if let Ok(addr) = host_port.parse::<SocketAddr>() {
        vec![addr]
    } else {
        let (host, port) = parse_upnp_host_port(host_port)?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            let domain = weneed_routing_core::DomainName::from_hostname(host).ok()?;
            let cancel_c = cancel.clone();
            let ips = tokio::task::spawn_blocking(move || {
                crate::server_resolution::lookup_system(
                    &domain,
                    weneed_routing_core::ResolveQuery::BOTH,
                    deadline,
                    &cancel_c,
                )
            })
            .await
            .ok()?
            .ok()?;
            ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
        }
    };
    let mut connected = None;
    for addr in addrs {
        let Ok(_permit) = platform.reserve_outbound_socket() else {
            continue;
        };
        if let Ok(pair) = platform
            .connect_tcp_tokio_event_with_lease_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                addr,
                None,
                deadline,
                || {
                    if cancel.is_cancelled() {
                        Err(weneed_platform_net::platform_network::PlatformNetworkError::Cancelled)
                    } else if Instant::now() >= deadline {
                        Err(weneed_platform_net::platform_network::PlatformNetworkError::DeadlineExceeded)
                    } else {
                        Ok(())
                    }
                },
                cancel.cancelled(),
                None,
            )
            .await
        {
            connected = Some(pair);
            break;
        }
    }
    let (mut stream, _lease) = connected?;
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n"
    );
    if let Some(action) = soap_action {
        use std::fmt::Write as _;
        let _ = write!(
            req,
            "Content-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{action}\"\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.ok()?;
    let mut resp = Vec::with_capacity(4096);
    let _ = tokio::time::timeout(Duration::from_millis(450), stream.read_to_end(&mut resp)).await;
    let text = String::from_utf8(resp).ok()?;
    let (head, body_part) = text.split_once("\r\n\r\n")?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return None;
    }
    Some(body_part.to_owned())
}

fn build_upnp_add_port_mapping_soap(
    service_type: &str,
    internal_port: u16,
    internal_client: &str,
    lifetime: u32,
) -> String {
    format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:AddPortMapping xmlns:u=\"{service_type}\"><NewRemoteHost></NewRemoteHost><NewExternalPort>{internal_port}</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>{internal_port}</NewInternalPort><NewInternalClient>{internal_client}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>nat-mapping</NewPortMappingDescription><NewLeaseDuration>{lifetime}</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upnp_add_port_mapping_uses_neutral_nat_mapping_description() {
        let xml = build_upnp_add_port_mapping_soap(
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            24000,
            "192.168.1.2",
            1200,
        );
        assert!(
            xml.contains("<NewPortMappingDescription>nat-mapping</NewPortMappingDescription>"),
            "{xml}"
        );
        assert!(!xml.contains("weneed"), "{xml}");
    }

    #[test]
    fn natpmp_and_pcp_packet_roundtrips() {
        let req = encode_natpmp_map_request(24000, 24000, 1200);
        assert_eq!(req[0], 0);
        assert_eq!(req[1], 1);
        assert_eq!(u16::from_be_bytes([req[4], req[5]]), 24000);
        let mut resp = [0u8; 16];
        resp[0] = 0;
        resp[1] = 0x81;
        resp[10..12].copy_from_slice(&24001u16.to_be_bytes());
        assert_eq!(decode_natpmp_map_response(&resp), Some(24001));

        let nonce = [0xab; 12];
        let pcp_req = encode_pcp_map_request(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            &nonce,
            24000,
            24000,
            600,
        );
        assert_eq!(pcp_req[0], 2);
        assert_eq!(pcp_req[1], 1);
        assert_eq!(&pcp_req[24..36], &nonce);
        let mut pcp_resp = pcp_req;
        pcp_resp[1] = 0x81;
        pcp_resp[44..60].copy_from_slice(&Ipv4Addr::new(203, 0, 113, 8).to_ipv6_mapped().octets());
        assert_eq!(
            decode_pcp_map_response(&pcp_resp, &nonce),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)), 24000))
        );
    }

    #[test]
    fn port_mapping_preserves_configured_timeout_and_lifetime_without_clamping() {
        let (timeout, lifetime) = effective_port_mapping_params(Hysteria2RealmPortMappingPlan {
            enabled: true,
            timeout_secs: 10,
            lifetime_secs: 15,
        });
        assert_eq!(timeout, Duration::from_secs(10));
        assert_eq!(lifetime, 15);

        let (timeout_big, lifetime_big) = effective_port_mapping_params(Hysteria2RealmPortMappingPlan {
            enabled: true,
            timeout_secs: 25,
            lifetime_secs: 172_800,
        });
        assert_eq!(timeout_big, Duration::from_secs(25));
        assert_eq!(lifetime_big, 172_800);
    }

    #[test]
    fn parse_upnp_host_port_rejects_malformed_ports_and_ipv6_suffixes() {
        assert_eq!(parse_upnp_host_port("192.168.1.1"), Some(("192.168.1.1", 80)));
        assert_eq!(
            parse_upnp_host_port("192.168.1.1:5000"),
            Some(("192.168.1.1", 5000))
        );
        assert_eq!(parse_upnp_host_port("[::1]"), Some(("::1", 80)));
        assert_eq!(parse_upnp_host_port("[::1]:5000"), Some(("::1", 5000)));
        for bad in [
            "",
            ":5000",
            "user@192.168.1.1:5000",
            "192.168.1.1:0",
            "192.168.1.1:65536",
            "192.168.1.1:abc",
            "192.168.1.1:+5000",
            "192.168.1.1:",
            "[::1]:0",
            "[::1]:65536",
            "[::1]:abc",
            "[::1]:+5000",
            "[::1]garbage",
            "[::1]garbage:5000",
            "[not-ipv6]",
        ] {
            assert_eq!(
                parse_upnp_host_port(bad),
                None,
                "expected parse_upnp_host_port to reject {bad:?}"
            );
        }
    }
}
