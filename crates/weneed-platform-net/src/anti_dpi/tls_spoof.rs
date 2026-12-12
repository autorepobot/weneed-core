// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pre-ClientHello raw-socket decoy packet injection (`tlsSpoof`, `Spec L1217`).

use std::io;
use std::net::SocketAddr;

use weneed_network_source::{TcpSpoofCorruptKind, TcpSpoofDecoyRequest};
use weneed_routing_core::{TlsSpoofMethod, TlsSpoofPlan};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TcpSpoofBindContext {
    pub bind_interface: Option<Box<str>>,
    pub routing_mark: u32,
    pub routing_table: Option<i32>,
    pub netns: Option<Box<str>>,
}

fn read_u16_be(buf: &[u8], pos: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(pos..pos.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

/// Inspects a TLS Handshake record (`0x16, 0x03, ..`) carrying a `ClientHello` (`0x01`)
/// and extracts `(sni_bytes_start, sni_bytes_end, sni_host)` if present.
#[must_use]
pub fn extract_tls_client_hello_sni(buf: &[u8]) -> Option<(usize, usize, &str)> {
    if buf.len() < 48 {
        return None;
    }
    let [0x16, 0x03, _, len_hi, len_lo, 0x01] = *buf.first_chunk::<6>()? else {
        return None;
    };
    let rec_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    let rec_end = 5_usize.checked_add(rec_len)?.min(buf.len());
    // Handshake header(4) + LegacyVersion(2) + Random(32) = 38 bytes starting at offset 5 -> 43
    let mut pos = 5 + 4 + 2 + 32;
    let sid_len = usize::from(*buf.get(pos)?);
    pos = pos.checked_add(1 + sid_len)?;
    if pos.checked_add(2)? > rec_end {
        return None;
    }
    let cs_len = usize::from(read_u16_be(buf, pos)?);
    pos = pos.checked_add(2 + cs_len)?;
    let comp_len = usize::from(*buf.get(pos)?);
    pos = pos.checked_add(1 + comp_len)?;
    if pos.checked_add(2)? > rec_end {
        return None;
    }
    let ext_len = usize::from(read_u16_be(buf, pos)?);
    pos += 2;
    let ext_end = pos.checked_add(ext_len)?.min(rec_end);
    while pos.checked_add(4).is_some_and(|end| end <= ext_end) {
        let ext_type = read_u16_be(buf, pos)?;
        let data_len = usize::from(read_u16_be(buf, pos + 2)?);
        let data_start = pos + 4;
        let data_end = data_start.checked_add(data_len)?;
        if data_end > ext_end {
            break;
        }
        if ext_type == 0x0000 && data_len >= 5 {
            let list_len = usize::from(read_u16_be(buf, data_start)?);
            let mut epos = data_start + 2;
            let list_end = epos.checked_add(list_len)?.min(data_end);
            while epos.checked_add(3).is_some_and(|end| end <= list_end) {
                let name_type = *buf.get(epos)?;
                let name_len = usize::from(read_u16_be(buf, epos + 1)?);
                let n_start = epos + 3;
                let n_end = n_start.checked_add(name_len)?;
                if n_end > list_end {
                    break;
                }
                if name_type == 0x00 && name_len > 0 {
                    return std::str::from_utf8(buf.get(n_start..n_end)?)
                        .ok()
                        .map(|s| (n_start, n_end, s));
                }
                epos = n_end;
            }
        }
        pos = data_end;
    }
    None
}

/// Builds a compact syntactically valid TLS `ClientHello` decoy carrying `fake_sni`.
#[must_use]
pub fn build_decoy_client_hello(fake_sni: &str) -> Vec<u8> {
    let raw_sni = fake_sni.as_bytes();
    let sni_bytes = raw_sni
        .split_at_checked(255)
        .map_or(raw_sni, |(head, _)| head);
    let sni_len = u16::try_from(sni_bytes.len()).unwrap_or(255);
    let mut random = [0_u8; 32];
    let _ = aws_lc_rs::rand::fill(&mut random);

    // SNI extension payload: list_len(2) + type(1) + name_len(2) + name
    let sni_ext_data_len = 5_u16 + sni_len;
    let total_ext_len = 4_u16 + sni_ext_data_len;
    // ClientHello body: version(2) + random(32) + sid_len(1) + cs_len(2) + 4 + comp(2) + ext_len(2) + exts
    let hello_body_len = 45_u16 + total_ext_len;
    let rec_len = 4_u16 + hello_body_len;

    let mut out = Vec::with_capacity(5 + usize::from(rec_len));
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&rec_len.to_be_bytes());
    out.push(0x01); // ClientHello
    let [_, b1, b2, b3] = u32::from(hello_body_len).to_be_bytes();
    out.extend_from_slice(&[b1, b2, b3]);
    out.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    out.extend_from_slice(&random);
    out.push(0x00); // empty session_id
    out.extend_from_slice(&4_u16.to_be_bytes()); // 2 cipher suites
    out.extend_from_slice(&[0x13, 0x01, 0xc0, 0x2f]);
    out.extend_from_slice(&[0x01, 0x00]); // 1 compression: null
    out.extend_from_slice(&total_ext_len.to_be_bytes());
    out.extend_from_slice(&0x0000_u16.to_be_bytes()); // server_name
    out.extend_from_slice(&sni_ext_data_len.to_be_bytes());
    out.extend_from_slice(&(sni_len + 3).to_be_bytes());
    out.push(0x00);
    out.extend_from_slice(&sni_len.to_be_bytes());
    out.extend_from_slice(sni_bytes);
    out
}

const fn map_corrupt_kind(method: TlsSpoofMethod) -> TcpSpoofCorruptKind {
    match method {
        TlsSpoofMethod::WrongSequence => TcpSpoofCorruptKind::WrongSequence,
        TlsSpoofMethod::WrongChecksum => TcpSpoofCorruptKind::WrongChecksum,
        TlsSpoofMethod::WrongAck => TcpSpoofCorruptKind::WrongAck,
        TlsSpoofMethod::WrongMd5 => TcpSpoofCorruptKind::WrongMd5,
        TlsSpoofMethod::WrongTimestamp => TcpSpoofCorruptKind::WrongTimestamp,
    }
}

/// Injects a fail-closed raw TCP decoy packet before writing `first_write`.
///
/// For `is_direct == true`, non-TLS traffic and TLS whose `ClientHello` SNI matches
/// `plan.server_name` pass through transparently (`Spec L1217`).
///
/// # Errors
/// Returns `io::ErrorKind::InvalidInput` if `tlsSpoof` is enabled without a non-empty `serverName`,
/// or propagates any socket query or raw decoy injection OS error.
pub fn inject_pre_hello_spoof(
    stream: &tokio::net::TcpStream,
    plan: &TlsSpoofPlan,
    is_direct: bool,
    first_write: &[u8],
    bind_ctx: &TcpSpoofBindContext,
) -> io::Result<()> {
    inject_pre_hello_spoof_with_netns(
        stream,
        plan,
        is_direct,
        first_write,
        bind_ctx,
        #[cfg(target_os = "linux")]
        None,
    )
}

pub(crate) fn inject_pre_hello_spoof_with_netns(
    stream: &tokio::net::TcpStream,
    plan: &TlsSpoofPlan,
    is_direct: bool,
    first_write: &[u8],
    bind_ctx: &TcpSpoofBindContext,
    #[cfg(target_os = "linux")] netns_handle: Option<&crate::netns_runtime::LinuxNetnsHandle>,
) -> io::Result<()> {
    if !plan.enabled {
        return Ok(());
    }
    let Some(fake_sni) = plan.server_name.as_deref().filter(|s| !s.is_empty()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tlsSpoof.serverName must be non-empty when tlsSpoof is enabled",
        ));
    };
    if is_direct {
        let Some((_, _, real_sni)) = extract_tls_client_hello_sni(first_write) else {
            return Ok(());
        };
        if real_sni.eq_ignore_ascii_case(fake_sni) {
            return Ok(());
        }
    }
    let src_raw = stream.local_addr()?;
    let dst_raw = stream.peer_addr()?;
    let src = canonicalize_socket_addr_preserving_scope(src_raw);
    let dst = canonicalize_socket_addr_preserving_scope(dst_raw);
    let decoy = build_decoy_client_hello(fake_sni);
    #[cfg(target_os = "linux")]
    if let Some(handle) = netns_handle {
        use std::os::fd::AsRawFd as _;
        let tcp_fd = stream.as_raw_fd();
        let corrupt = map_corrupt_kind(plan.method);
        let bind_iface = bind_ctx.bind_interface.clone();
        let routing_mark = bind_ctx.routing_mark;
        let routing_table = bind_ctx.routing_table;
        return handle.run(move || {
            let req = TcpSpoofDecoyRequest {
                src,
                dst,
                seq_num: 1,
                ack_num: 1,
                ttl: 4,
                corrupt,
                payload: &decoy,
                bind_interface: bind_iface.as_deref(),
                routing_mark,
                routing_table,
                netns: None,
            };
            weneed_network_source::inject_tcp_spoof_decoy_fd(tcp_fd, &req)
        });
    }
    let req = TcpSpoofDecoyRequest {
        src,
        dst,
        seq_num: 1,
        ack_num: 1,
        ttl: 4,
        corrupt: map_corrupt_kind(plan.method),
        payload: &decoy,
        bind_interface: bind_ctx.bind_interface.as_deref(),
        routing_mark: bind_ctx.routing_mark,
        routing_table: bind_ctx.routing_table,
        netns: bind_ctx.netns.as_deref(),
    };
    #[cfg(not(windows))]
    {
        use std::os::fd::AsRawFd as _;
        weneed_network_source::inject_tcp_spoof_decoy_fd(stream.as_raw_fd(), &req)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsSocket as _;
        weneed_network_source::inject_tcp_spoof_decoy_socket(stream.as_socket(), &req)
    }
}

fn canonicalize_socket_addr_preserving_scope(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(std::net::IpAddr::V4(v4), v6.port())
            } else {
                SocketAddr::V6(v6)
            }
        }
    }
}
