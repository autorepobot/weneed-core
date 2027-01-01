// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Safe boundary around OS network/socket/route APIs. Notifications are hints, never facts.
#![forbid(unsafe_op_in_unsafe_fn)]
#![forbid(clippy::undocumented_unsafe_blocks)]
#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]
use std::collections::BTreeMap;

/// Outcome of a non-blocking Unix TFO connect (`connectx` on Darwin, `sendto`/`connect` on FreeBSD).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TfoConnectOutcome {
    Connected { bytes_sent: usize },
    InProgress { bytes_sent: usize },
}

/// Outcome of a blocking Windows `ConnectEx` SYN-with-data connect attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowsTfoConnectResult {
    pub bytes_sent: usize,
    pub used_connect_ex: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixedIpv4ValidationError {
    InterfaceUnavailable,
    SourceAddressUnavailable,
    QueryFailed(u32),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum FactScope {
    Interface,
    Address,
    Route,
    Resolver,
    Selection,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completeness {
    Complete,
    Partial,
    Unknown,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeSnapshot {
    pub scope: FactScope,
    pub completeness: Completeness,
    pub query_scope: String,
    pub facts: BTreeMap<String, BTreeMap<String, String>>,
}
#[derive(Clone, Debug)]
pub struct Observation {
    pub epoch: u64,
    pub sequence: u64,
    pub scopes: Vec<ScopeSnapshot>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "adapter metadata carries orthogonal interface state and route presence flags"
)]
pub struct AdapterDnsInfo {
    pub name: String,
    pub friendly_name: String,
    pub if_index: u32,
    pub ipv6_if_index: u32,
    pub luid: u64,
    pub is_up: bool,
    pub is_loopback: bool,
    pub is_tunnel: bool,
    pub ipv4_addresses: Vec<std::net::Ipv4Addr>,
    pub ipv6_addresses: Vec<std::net::Ipv6Addr>,
    pub dns_servers: Vec<std::net::IpAddr>,
    pub has_default_route_v4: bool,
    pub has_default_route_v6: bool,
    pub ipv4_metric: u32,
    pub ipv6_metric: u32,
    pub if_type: u32,
}

pub mod host_routes;
#[cfg(target_os = "android")]
pub mod android_timezone;
#[cfg(windows)]
pub mod windows_timezone;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod linux;
#[cfg(unix)]
pub mod unix_protect;
pub mod pf_natlook;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub mod darwin;
#[cfg(any(test, target_os = "macos"))]
pub mod macos_proxy;
#[cfg(target_os = "ios")]
pub mod ios_timezone;
#[cfg(target_os = "freebsd")]
pub mod freebsd;
#[cfg(any(target_os = "freebsd", test))]
mod freebsd_owner;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub mod windows_wlan;
#[cfg(windows)]
pub mod windows_wininet;
#[cfg(windows)]
pub use windows::{
    NativeWatcher, PipeDaclReport, apply_windows_socket_tuning, bind_windows_unicast_if,
    collect_snapshot, connect_windows_tfo_blocking, create_with_strict_pipe_dacl,
    create_with_strict_pipe_security_attributes, inspect_pipe_dacl_allowed_sids,
    load_windows_system_root_certs, process_open_handles, query_adapter_dns_info,
    query_windows_host_interfaces, validate_fixed_ipv4, validate_fixed_ipv6,
    verify_strict_pipe_dacl,
};
#[cfg(all(windows, any(test, feature = "test-support")))]
pub use windows::bind_windows_test_tcp_stream;

#[cfg(windows)]
#[doc(hidden)]
pub mod pinned_file;

/// Cross-platform socket tuning options shared by inbound listeners and outbound dials.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "maps independent OS socket tuning booleans (TCP/IPv6/reuse/TFO/MPTCP/transparent/freebind)"
)]
pub struct SocketTuningOptions<'a> {
    pub is_tcp: bool,
    pub is_ipv6: bool,
    pub ipv6_only: Option<bool>,
    pub reuse_addr: bool,
    pub reuse_port: bool,
    pub bind_interface: Option<&'a str>,
    pub routing_mark: u32,
    pub routing_table: Option<i32>,
    pub udp_fragment: Option<bool>,
    pub tcp_no_delay: Option<bool>,
    pub tcp_keep_alive: Option<(u64, u64)>,
    pub tcp_fast_open: bool,
    pub tcp_fast_open_queue_length: u32,
    pub tcp_multi_path: bool,
    pub tcp_congestion: Option<&'a str>,
    pub tcp_user_timeout_ms: u64,
    pub tcp_window_clamp: u32,
    pub tcp_max_seg: u32,
    pub rx_buffer_bytes: Option<u64>,
    pub tx_buffer_bytes: Option<u64>,
    pub transparent: bool,
    pub recv_origdst: bool,
    pub bind_address_no_port: bool,
    pub freebind: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostInterfaceKind {
    Ethernet,
    Wifi,
    Cellular,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostInterfaceInfo {
    pub index: u32,
    pub name: String,
    pub friendly_name: Option<String>,
    pub is_up: bool,
    pub is_loopback: bool,
    pub is_tunnel: bool,
    pub kind: HostInterfaceKind,
    pub ips: Vec<std::net::IpAddr>,
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
))]
fn classify_unix_interface(name: &str, flags: u32, iff_pointopoint: u32) -> (bool, HostInterfaceKind) {
    let lower = name.to_ascii_lowercase();
    let is_tun_name = lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("utun")
        || lower.starts_with("wg")
        || lower.starts_with("ppp")
        || lower.starts_with("ipsec")
        || lower.starts_with("gif")
        || lower.starts_with("stf")
        || lower.starts_with("weneed");
    let is_tunnel = (flags & iff_pointopoint) != 0 || is_tun_name;
    let kind = if lower.starts_with("wlan")
        || lower.starts_with("wlp")
        || lower.starts_with("wl")
        || lower.starts_with("wifi")
        || lower.starts_with("iwm")
        || lower.starts_with("ath")
    {
        HostInterfaceKind::Wifi
    } else if lower.starts_with("rmnet")
        || lower.starts_with("ccmni")
        || lower.starts_with("wwan")
        || lower.starts_with("pdp_ip")
        || lower.starts_with("cell")
    {
        HostInterfaceKind::Cellular
    } else if lower.starts_with("eth")
        || lower.starts_with("enp")
        || lower.starts_with("ens")
        || lower.starts_with("eno")
        || lower.starts_with("en")
        || lower.starts_with("em")
        || lower.starts_with("igb")
        || lower.starts_with("ix")
        || lower.starts_with("re")
    {
        HostInterfaceKind::Ethernet
    } else {
        HostInterfaceKind::Other
    };
    (is_tunnel, kind)
}

/// Enumerates host network interfaces and their configured IP addresses across OSes.
///
/// # Errors
/// Returns OS interface enumeration failures.
pub fn query_host_interfaces() -> std::io::Result<Vec<HostInterfaceInfo>> {
    #[cfg(windows)]
    {
        query_windows_host_interfaces()
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let ifaces = linux::query_linux_interfaces()?;
        Ok(ifaces
            .into_iter()
            .map(|iface| {
                let (is_tunnel, kind) =
                    classify_unix_interface(&iface.name, iface.flags, linux::IFF_POINTOPOINT);
                let is_up = iface.is_up();
                let is_loopback = iface.is_loopback();
                HostInterfaceInfo {
                    index: iface.index,
                    name: iface.name,
                    friendly_name: None,
                    is_up,
                    is_loopback,
                    is_tunnel,
                    kind,
                    ips: iface.addresses.into_iter().map(|a| a.addr).collect(),
                }
            })
            .collect())
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let ifaces = darwin::query_darwin_interfaces()?;
        Ok(ifaces
            .into_iter()
            .map(|iface| {
                let (is_tunnel, _) =
                    classify_unix_interface(&iface.name, iface.flags, darwin::IFF_POINTOPOINT);
                let is_tunnel = is_tunnel && iface.kind != HostInterfaceKind::Cellular;
                let is_up = iface.is_up();
                let is_loopback = (iface.flags & darwin::IFF_LOOPBACK) != 0;
                HostInterfaceInfo {
                    index: iface.index,
                    name: iface.name,
                    friendly_name: None,
                    is_up,
                    is_loopback,
                    is_tunnel,
                    kind: iface.kind,
                    ips: iface.addresses.into_iter().map(|a| a.addr).collect(),
                }
            })
            .collect())
    }
    #[cfg(target_os = "freebsd")]
    {
        let ifaces = freebsd::query_freebsd_interfaces()?;
        Ok(ifaces
            .into_iter()
            .map(|iface| {
                let (is_tunnel, kind) =
                    classify_unix_interface(&iface.name, iface.flags, freebsd::IFF_POINTOPOINT);
                let is_up = iface.is_up();
                let is_loopback = (iface.flags & freebsd::IFF_LOOPBACK) != 0;
                HostInterfaceInfo {
                    index: iface.index,
                    name: iface.name,
                    friendly_name: None,
                    is_up,
                    is_loopback,
                    is_tunnel,
                    kind,
                    ips: iface.addresses.into_iter().map(|a| a.addr).collect(),
                }
            })
            .collect())
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    {
        Ok(Vec::new())
    }
}

/// Sets the host OS UTC wall clock in Unix epoch milliseconds (`SetSystemTime` on Windows,
/// `clock_settime(CLOCK_REALTIME)` on Unix).
///
/// # Errors
/// Returns `InvalidInput` for out-of-range timestamps, `Unsupported` on unsupported OSes,
/// or OS privilege/clock-setting errors.
pub fn set_system_clock_unix_ms(unix_ms: i64) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        windows::set_system_clock_unix_ms(unix_ms)
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::set_system_clock_unix_ms(unix_ms)
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::set_system_clock_unix_ms(unix_ms)
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        darwin::set_system_clock_unix_ms(unix_ms)
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        let _ = unix_ms;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "system clock setting unsupported on this OS",
        ))
    }
}

/// Queries current process resident memory in bytes (when exposed by OS APIs).
#[must_use]
pub fn process_rss_bytes() -> Option<u64> {
    #[cfg(windows)]
    {
        windows::process_rss_bytes()
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::process_rss_bytes()
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::process_rss_bytes()
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        darwin::process_rss_bytes()
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        None
    }
}

// A directory opened to enumerate our own file descriptors is itself in that
// directory. A partial enumeration cannot establish a trustworthy count.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))]
fn count_descriptor_directory(path: &str) -> Option<u64> {
    std::fs::read_dir(path).ok()?.try_fold(0_u64, |count, entry| {
        entry.ok()?;
        count.checked_add(1)
    })?.checked_sub(1)
}

/// Queries open file descriptor / OS handle count for the current process.
#[must_use]
pub fn process_open_fds() -> Option<u64> {
    #[cfg(windows)]
    {
        windows::process_open_handles()
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::process_open_fds()
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::process_open_fds()
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        darwin::process_open_fds()
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        None
    }
}

/// Returns the effective UID of the current process on Unix hosts.
#[cfg(unix)]
#[must_use]
pub fn effective_uid() -> u32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::effective_uid()
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::effective_uid()
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        darwin::effective_uid()
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        0
    }
}

/// Returns the peer effective UID on an `AF_UNIX` stream socket fd (`SO_PEERCRED` / `getpeereid`).
///
/// # Errors
/// Returns `Unsupported` on unsupported OSes or the OS socket query error.
#[cfg(unix)]
pub fn unix_stream_peer_uid(fd: std::os::fd::RawFd) -> std::io::Result<u32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::unix_stream_peer_uid(fd)
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::unix_stream_peer_uid(fd)
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        darwin::unix_stream_peer_uid(fd)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        let _ = fd;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "AF_UNIX peer UID lookup unsupported on this OS",
        ))
    }
}

/// Transport protocol of a local socket owner lookup (`TCP` or `UDP`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocketTransport {
    Tcp,
    Udp,
}

/// Best-effort local socket owner facts resolved from OS socket and process tables.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SocketProcessOwner {
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub package_name: Option<String>,
    pub os_user: Option<String>,
    pub os_uid: Option<u32>,
}

/// Resolves the local owning process, Android package, or OS user/UID for a socket's
/// local endpoint (`source`) and optional peer endpoint (`destination`).
///
/// Returns `None` when `source.port() == 0`, the host platform does not expose socket
/// ownership metadata (such as iOS), or no matching local socket owner could be found.
#[must_use]
pub fn find_socket_process_owner(
    transport: SocketTransport,
    source: std::net::SocketAddr,
    destination: Option<std::net::SocketAddr>,
) -> Option<SocketProcessOwner> {
    if source.port() == 0 {
        return None;
    }
    let source = std::net::SocketAddr::new(source.ip().to_canonical(), source.port());
    let destination = destination.map(|d| std::net::SocketAddr::new(d.ip().to_canonical(), d.port()));
    #[cfg(windows)]
    {
        windows::find_windows_socket_process_owner(transport, source, destination)
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::find_linux_socket_process_owner(transport, source, destination)
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        darwin::find_darwin_socket_process_owner(transport, source, destination)
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::find_freebsd_socket_process_owner(transport, source, destination)
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    {
        let _ = (transport, source, destination);
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
pub(crate) fn lookup_passwd_user(uid: u32) -> Option<String> {
    let contents = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split(':');
        let Some(name) = parts.next() else {
            continue;
        };
        let _pw = parts.next();
        let Some(uid_str) = parts.next() else {
            continue;
        };
        if uid_str.parse::<u32>().ok() == Some(uid) && !name.is_empty() {
            return Some(name.to_owned());
        }
    }
    None
}

#[cfg(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd"
))]
pub(crate) fn extract_process_name(path: &str, windows_separators: bool) -> Option<String> {
    let name = if windows_separators {
        path.rsplit(['\\', '/']).next()
    } else {
        path.rsplit('/').next()
    }?;
    (!name.is_empty()).then(|| name.to_owned())
}

/// Decoy packet corruption mode for pre-ClientHello TCP spoof injection (`tlsSpoof`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpSpoofCorruptKind {
    WrongSequence,
    WrongChecksum,
    WrongAck,
    WrongMd5,
    WrongTimestamp,
}

/// Request parameters for building and injecting a TTL-limited TCP decoy packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpSpoofDecoyRequest<'a> {
    pub src: std::net::SocketAddr,
    pub dst: std::net::SocketAddr,
    pub seq_num: u32,
    pub ack_num: u32,
    pub ttl: u8,
    pub corrupt: TcpSpoofCorruptKind,
    pub payload: &'a [u8],
    pub bind_interface: Option<&'a str>,
    pub routing_mark: u32,
    pub routing_table: Option<i32>,
    pub netns: Option<&'a str>,
}

fn internet_checksum_accumulate(mut sum: u32, bytes: &[u8]) -> u32 {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for &chunk in chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes(chunk)));
    }
    if let Some(&last) = remainder.first() {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([last, 0])));
    }
    sum
}

fn internet_checksum_finalize(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff).wrapping_add(sum >> 16);
    }
    !u16::try_from(sum & 0xffff).unwrap_or(0)
}

fn build_tcp_spoof_segment(
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    corrupt: TcpSpoofCorruptKind,
    payload: &[u8],
) -> Vec<u8> {
    let effective_seq = match corrupt {
        TcpSpoofCorruptKind::WrongSequence => seq_num.wrapping_sub(65_536),
        _ => seq_num,
    };
    let effective_ack = match corrupt {
        TcpSpoofCorruptKind::WrongAck => ack_num ^ 0xffff_ffff,
        _ => ack_num,
    };
    let tcp_options: &[u8] = match corrupt {
        TcpSpoofCorruptKind::WrongMd5 => &[
            19, 18, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x01, 0x23, 0x45, 0x67, 0x89,
            0xab, 0xcd, 0xef, 1, 1,
        ],
        TcpSpoofCorruptKind::WrongTimestamp => &[1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0],
        _ => &[],
    };
    let data_offset_byte: u8 = match corrupt {
        TcpSpoofCorruptKind::WrongMd5 => 0xa0,
        TcpSpoofCorruptKind::WrongTimestamp => 0x80,
        _ => 0x50,
    };
    let tcp_flags: u8 = if payload.is_empty() { 0x10 } else { 0x18 };

    let mut tcp = Vec::with_capacity(20 + tcp_options.len() + payload.len());
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&effective_seq.to_be_bytes());
    tcp.extend_from_slice(&effective_ack.to_be_bytes());
    tcp.push(data_offset_byte);
    tcp.push(tcp_flags);
    tcp.extend_from_slice(&64_240_u16.to_be_bytes()); // window
    tcp.extend_from_slice(&0_u16.to_be_bytes()); // checksum placeholder
    tcp.extend_from_slice(&0_u16.to_be_bytes()); // urgent pointer
    tcp.extend_from_slice(tcp_options);
    tcp.extend_from_slice(payload);
    tcp
}

/// Serializes a complete IPv4 or IPv6 + TCP decoy packet with RFC 791/8200/9293 checksums
/// and optional corruption (`Checksum`, `Ack`, `Keepalive`).
///
/// # Errors
/// Returns `InvalidInput` if `ttl == 0`, `payload.len() > 1400`, or address families mismatch.
pub fn build_tcp_spoof_packet(
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    seq_num: u32,
    ack_num: u32,
    ttl: u8,
    corrupt: TcpSpoofCorruptKind,
    payload: &[u8],
) -> std::io::Result<Vec<u8>> {
    if ttl == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "tlsSpoof ttl must be at least 1",
        ));
    }
    if payload.len() > 1400 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "tlsSpoof fakePayload length must not exceed 1400 bytes",
        ));
    }
    let mut tcp = build_tcp_spoof_segment(src.port(), dst.port(), seq_num, ack_num, corrupt, payload);
    let tcp_len_u16 = u16::try_from(tcp.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "TCP segment too large")
    })?;

    match (src, dst) {
        (std::net::SocketAddr::V4(v4_src), std::net::SocketAddr::V4(v4_dst)) => {
            let mut sum = 0_u32;
            sum = internet_checksum_accumulate(sum, &v4_src.ip().octets());
            sum = internet_checksum_accumulate(sum, &v4_dst.ip().octets());
            sum = internet_checksum_accumulate(sum, &[0, 6]);
            sum = internet_checksum_accumulate(sum, &tcp_len_u16.to_be_bytes());
            sum = internet_checksum_accumulate(sum, &tcp);
            let mut tcp_csum = internet_checksum_finalize(sum);
            if corrupt == TcpSpoofCorruptKind::WrongChecksum {
                tcp_csum ^= 0xffff;
            }
            if let Some(csum_slot) = tcp.get_mut(16..18) {
                csum_slot.copy_from_slice(&tcp_csum.to_be_bytes());
            }

            let total_len = u16::try_from(20 + tcp.len()).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "IPv4 packet too large")
            })?;
            let mut ip = Vec::with_capacity(usize::from(total_len));
            ip.push(0x45); // version=4, ihl=5
            ip.push(0x00);
            ip.extend_from_slice(&total_len.to_be_bytes());
            ip.extend_from_slice(&0_u16.to_be_bytes()); // identification
            ip.extend_from_slice(&0x4000_u16.to_be_bytes()); // DF
            ip.push(ttl);
            ip.push(6); // IPPROTO_TCP
            ip.extend_from_slice(&0_u16.to_be_bytes()); // IP checksum placeholder
            ip.extend_from_slice(&v4_src.ip().octets());
            ip.extend_from_slice(&v4_dst.ip().octets());
            let ip_csum = internet_checksum_finalize(internet_checksum_accumulate(0, &ip));
            if let Some(csum_slot) = ip.get_mut(10..12) {
                csum_slot.copy_from_slice(&ip_csum.to_be_bytes());
            }
            ip.extend_from_slice(&tcp);
            Ok(ip)
        }
        (std::net::SocketAddr::V6(v6_src), std::net::SocketAddr::V6(v6_dst)) => {
            let mut sum = 0_u32;
            sum = internet_checksum_accumulate(sum, &v6_src.ip().octets());
            sum = internet_checksum_accumulate(sum, &v6_dst.ip().octets());
            sum = internet_checksum_accumulate(sum, &u32::from(tcp_len_u16).to_be_bytes());
            sum = internet_checksum_accumulate(sum, &[0, 0, 0, 6]);
            sum = internet_checksum_accumulate(sum, &tcp);
            let mut tcp_csum = internet_checksum_finalize(sum);
            if corrupt == TcpSpoofCorruptKind::WrongChecksum {
                tcp_csum ^= 0xffff;
            }
            if let Some(csum_slot) = tcp.get_mut(16..18) {
                csum_slot.copy_from_slice(&tcp_csum.to_be_bytes());
            }

            let mut ip6 = Vec::with_capacity(40 + tcp.len());
            ip6.extend_from_slice(&0x6000_0000_u32.to_be_bytes()); // version=6
            ip6.extend_from_slice(&tcp_len_u16.to_be_bytes());
            ip6.push(6); // Next Header = TCP
            ip6.push(ttl);
            ip6.extend_from_slice(&v6_src.ip().octets());
            ip6.extend_from_slice(&v6_dst.ip().octets());
            ip6.extend_from_slice(&tcp);
            Ok(ip6)
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "tlsSpoof source and destination address families must match",
        )),
    }
}

/// Queries unsent/unacknowledged bytes remaining in the OS TCP send buffer, if supported.
#[cfg(not(windows))]
#[must_use]
pub fn query_tcp_unacked_bytes_fd(fd: std::os::fd::RawFd) -> Option<u32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::linux_socket_outq_bytes(fd)
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        darwin::darwin_socket_nwrite_bytes(fd)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        let _ = fd;
        None
    }
}

/// Queries unsent/unacknowledged bytes remaining in the OS TCP send buffer, if supported.
#[cfg(windows)]
#[must_use]
pub fn query_tcp_unacked_bytes_socket(_sock: std::os::windows::io::BorrowedSocket<'_>) -> Option<u32> {
    None
}

/// Injects a TTL-limited / corrupted TCP decoy packet referencing `tcp_fd`. Fails closed when unsupported.
///
/// # Errors
/// Returns parameter validation, privilege, raw-socket, or `Unsupported` errors.
#[cfg(not(windows))]
pub fn inject_tcp_spoof_decoy_fd(
    tcp_fd: std::os::fd::RawFd,
    req: &TcpSpoofDecoyRequest<'_>,
) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::inject_linux_tcp_spoof_decoy_fd(tcp_fd, req)
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        darwin::inject_darwin_tcp_spoof_decoy_fd(tcp_fd, req)
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::inject_freebsd_tcp_spoof_decoy_fd(tcp_fd, req)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    {
        let _ = (tcp_fd, req);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "tlsSpoof raw TCP decoy injection is unsupported on this host OS",
        ))
    }
}

/// Injects a TTL-limited / corrupted TCP decoy packet referencing `sock`. Fails closed when unsupported.
///
/// # Errors
/// Returns parameter validation errors or `Unsupported` on Windows without a privileged driver.
#[cfg(windows)]
pub fn inject_tcp_spoof_decoy_socket(
    sock: std::os::windows::io::BorrowedSocket<'_>,
    req: &TcpSpoofDecoyRequest<'_>,
) -> std::io::Result<()> {
    windows::inject_windows_tcp_spoof_decoy(sock, req)
}

/// Minimum TCP Brutal send rate in bytes per second (`65_536` B/s = `512` Kbps per `sing-mux`).
pub const TCP_BRUTAL_MIN_SPEED_BPS: u64 = 65_536;
/// Default `tcp-brutal` CWND gain in tenths (`20` = `2.0x` per `sing-mux`).
pub const TCP_BRUTAL_DEFAULT_CWND_GAIN: u32 = 20;

/// Encodes the `__packed` 12-byte `struct brutal_params { u64 rate; u32 cwnd_gain; }` ABI payload
/// in native byte order, clamping `send_bps` up to [`TCP_BRUTAL_MIN_SPEED_BPS`].
#[must_use]
pub const fn encode_tcp_brutal_params(send_bps: u64) -> [u8; 12] {
    let clamped = if send_bps < TCP_BRUTAL_MIN_SPEED_BPS {
        TCP_BRUTAL_MIN_SPEED_BPS
    } else {
        send_bps
    };
    let rate_bytes = clamped.to_ne_bytes();
    let gain_bytes = TCP_BRUTAL_DEFAULT_CWND_GAIN.to_ne_bytes();
    [
        rate_bytes[0],
        rate_bytes[1],
        rate_bytes[2],
        rate_bytes[3],
        rate_bytes[4],
        rate_bytes[5],
        rate_bytes[6],
        rate_bytes[7],
        gain_bytes[0],
        gain_bytes[1],
        gain_bytes[2],
        gain_bytes[3],
    ]
}

/// Probes whether the current host supports the Linux `tcp_brutal` congestion control module.
///
/// Always returns `Err(ErrorKind::Unsupported)` on non-Linux hosts.
///
/// # Errors
/// Returns `Unsupported` on non-Linux platforms or OS socket errors when `tcp_brutal` is unavailable.
pub fn probe_tcp_brutal_available() -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::probe_tcp_brutal_available()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TCP Brutal is Linux-only",
        ))
    }
}

/// Applies Linux `TCP_CONGESTION="brutal"` and `TCP_BRUTAL_PARAMS` (`23301`) to a borrowed TCP fd.
///
/// # Errors
/// Returns OS `setsockopt` failures if `tcp_brutal` is unavailable or rejects parameters.
#[cfg(target_os = "linux")]
pub fn set_tcp_brutal_rate_fd(
    fd: std::os::fd::BorrowedFd<'_>,
    send_bps: u64,
) -> std::io::Result<()> {
    linux::set_tcp_brutal_rate_fd(std::os::fd::AsRawFd::as_raw_fd(&fd), send_bps)
}

#[cfg(test)]
mod spoof_packet_tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::{
        TcpSpoofCorruptKind, TcpSpoofDecoyRequest, build_tcp_spoof_packet,
        internet_checksum_accumulate, internet_checksum_finalize,
    };

    #[test]
    fn builds_valid_ipv4_across_all_five_spoof_modes() {
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 44444);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 443);

        let wrong_seq = build_tcp_spoof_packet(
            src,
            dst,
            0x1122_3344,
            0x5566_7788,
            3,
            TcpSpoofCorruptKind::WrongSequence,
            b"FAKE",
        )
        .expect("wrongSequence v4 packet should build");
        assert_eq!(wrong_seq.len(), 44);
        assert_eq!(wrong_seq[8], 3); // TTL
        assert_eq!(&wrong_seq[24..28], &(0x1122_3344_u32.wrapping_sub(65_536)).to_be_bytes());
        assert_eq!(internet_checksum_finalize(internet_checksum_accumulate(0, &wrong_seq[..20])), 0);

        let wrong_csum = build_tcp_spoof_packet(
            src,
            dst,
            0x1122_3344,
            0x5566_7788,
            3,
            TcpSpoofCorruptKind::WrongChecksum,
            b"FAKE",
        )
        .expect("wrongChecksum packet should build");
        assert_ne!(wrong_csum[36..38], wrong_seq[36..38]);

        let wrong_ack = build_tcp_spoof_packet(
            src,
            dst,
            0x1122_3344,
            0x5566_7788,
            3,
            TcpSpoofCorruptKind::WrongAck,
            b"FAKE",
        )
        .expect("wrongAck packet should build");
        assert_eq!(&wrong_ack[28..32], &(!0x5566_7788_u32).to_be_bytes());

        let wrong_md5 = build_tcp_spoof_packet(
            src,
            dst,
            0x1122_3344,
            0x5566_7788,
            3,
            TcpSpoofCorruptKind::WrongMd5,
            b"FAKE",
        )
        .expect("wrongMd5 packet should build");
        assert_eq!(wrong_md5.len(), 64);
        assert_eq!(wrong_md5[32], 0xa0); // data offset = 10 words
        assert_eq!(&wrong_md5[40..42], &[19, 18]);

        let wrong_ts = build_tcp_spoof_packet(
            src,
            dst,
            0x1122_3344,
            0x5566_7788,
            3,
            TcpSpoofCorruptKind::WrongTimestamp,
            b"FAKE",
        )
        .expect("wrongTimestamp packet should build");
        assert_eq!(wrong_ts.len(), 56);
        assert_eq!(wrong_ts[32], 0x80); // data offset = 8 words
        assert_eq!(&wrong_ts[40..44], &[1, 1, 8, 10]);
    }

    #[test]
    fn builds_ipv6_modes_and_rejects_family_mismatch() {
        let src6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 12345);
        let dst6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
        let pkt = build_tcp_spoof_packet(
            src6,
            dst6,
            100_000,
            2,
            4,
            TcpSpoofCorruptKind::WrongMd5,
            b"HI",
        )
        .expect("v6 wrongMd5 packet should build");
        assert_eq!(pkt.len(), 82);
        assert_eq!(pkt[7], 4); // Hop Limit
        assert_eq!(pkt[52], 0xa0); // TCP data offset

        let pkt_ts = build_tcp_spoof_packet(
            src6,
            dst6,
            100_000,
            2,
            5,
            TcpSpoofCorruptKind::WrongTimestamp,
            b"HI",
        )
        .expect("v6 wrongTimestamp packet should build");
        assert_eq!(pkt_ts.len(), 74);
        assert_eq!(pkt_ts[52], 0x80);

        let src4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
        assert!(
            build_tcp_spoof_packet(src4, dst6, 1, 2, 4, TcpSpoofCorruptKind::WrongSequence, b"HI")
                .is_err(),
            "family mismatch must fail closed"
        );
        let _unused = TcpSpoofDecoyRequest {
            src: src4,
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            seq_num: 1,
            ack_num: 2,
            ttl: 2,
            corrupt: TcpSpoofCorruptKind::WrongChecksum,
            payload: b"test",
            bind_interface: None,
            routing_mark: 0,
            routing_table: None,
            netns: None,
        };
    }

    #[test]
    fn encodes_packed_12_byte_tcp_brutal_params_and_probes_platform() {
        let clamped = super::encode_tcp_brutal_params(1_000);
        assert_eq!(clamped.len(), 12);
        assert_eq!(
            u64::from_ne_bytes(clamped[..8].try_into().unwrap()),
            super::TCP_BRUTAL_MIN_SPEED_BPS
        );
        assert_eq!(
            u32::from_ne_bytes(clamped[8..12].try_into().unwrap()),
            super::TCP_BRUTAL_DEFAULT_CWND_GAIN
        );

        let high = super::encode_tcp_brutal_params(12_500_000);
        assert_eq!(
            u64::from_ne_bytes(high[..8].try_into().unwrap()),
            12_500_000
        );
        assert_eq!(u32::from_ne_bytes(high[8..12].try_into().unwrap()), 20);

        #[cfg(not(target_os = "linux"))]
        {
            let err = super::probe_tcp_brutal_available().unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        }
    }
}

/// Pure Darwin `NET_RT_DUMP` routing-table parser and interface media/type classifier.
/// Compiled on macOS/iOS and under `cfg(test)` on all targets so unit tests verify the
/// binary routing parser and media classifier on Windows hosts too.
#[cfg(any(target_os = "macos", target_os = "ios", test))]
pub(crate) mod darwin_parse {
    use crate::HostInterfaceKind;

    const AF_INET: u8 = 2;
    const AF_INET6: u8 = 30;

    // Darwin `struct rt_msghdr` ABI offsets (92 bytes on both macOS and iOS).
    const RT_MSGHDR_SIZE: usize = 92;
    const RTM_MSGLEN_OFF: usize = 0;
    const RTM_INDEX_OFF: usize = 4;
    const RTM_FLAGS_OFF: usize = 8;
    const RTM_ADDRS_OFF: usize = 12;

    const RTF_UP: i32 = 0x1;
    const RTF_HOST: i32 = 0x4;
    const RTF_REJECT: i32 = 0x8;
    const RTF_BLACKHOLE: i32 = 0x1000;
    const RTF_IFSCOPE: i32 = 0x0100_0000;

    const RTA_DST: i32 = 0x1;
    const RTA_NETMASK: i32 = 0x4;

    const SOCKADDR_IN_SIZE: usize = 16;
    const SOCKADDR_IN_ADDR_OFF: usize = 4;
    const SOCKADDR_IN6_SIZE: usize = 28;
    const SOCKADDR_IN6_ADDR_OFF: usize = 8;

    // XNU `<net/if_types.h>` `if_data.ifi_type` constants.
    const IFT_ETHER: u8 = 0x06;
    const IFT_ISO88023: u8 = 0x07;
    const IFT_IEEE80211: u8 = 0x47;
    const IFT_CELLULAR: u8 = 0xff;

    // XNU `<net/if_media.h>` `IFM_TYPE(ifm_active)` constants (`IFM_TMASK = 0xe0`).
    const IFM_TMASK: i32 = 0x0000_00e0;
    const IFM_ETHER: i32 = 0x0000_0020;
    const IFM_IEEE80211: i32 = 0x0000_0080;

    // XNU `<net/if.h>` `SIOCGIFFUNCTIONALTYPE` (`IFRTYPE_FUNCTIONAL_*`) constants.
    const IFRTYPE_FUNCTIONAL_WIRED: u32 = 2;
    const IFRTYPE_FUNCTIONAL_WIFI_INFRA: u32 = 3;
    const IFRTYPE_FUNCTIONAL_CELLULAR: u32 = 5;

    /// Classifies a Darwin network interface using kernel-reported `if_data.ifi_type`,
    /// `SIOCGIFMEDIA` (`IFM_TYPE(ifm_active)`), and `SIOCGIFFUNCTIONALTYPE`, instead of
    /// assuming `en0 == Wifi`.
    #[must_use]
    pub(crate) fn classify_darwin_interface_kind(
        name: &str,
        ifi_type: u8,
        media_type: Option<i32>,
        functional_type: Option<u32>,
    ) -> HostInterfaceKind {
        if ifi_type == IFT_CELLULAR {
            return HostInterfaceKind::Cellular;
        }
        if ifi_type == IFT_IEEE80211 {
            return HostInterfaceKind::Wifi;
        }
        if let Some(media) = media_type {
            match media & IFM_TMASK {
                IFM_IEEE80211 => return HostInterfaceKind::Wifi,
                IFM_ETHER => {
                    if functional_type == Some(IFRTYPE_FUNCTIONAL_WIFI_INFRA) {
                        return HostInterfaceKind::Wifi;
                    }
                    if functional_type == Some(IFRTYPE_FUNCTIONAL_CELLULAR) {
                        return HostInterfaceKind::Cellular;
                    }
                    return HostInterfaceKind::Ethernet;
                }
                _ => {}
            }
        }
        if let Some(func) = functional_type {
            match func {
                IFRTYPE_FUNCTIONAL_WIFI_INFRA => return HostInterfaceKind::Wifi,
                IFRTYPE_FUNCTIONAL_CELLULAR => return HostInterfaceKind::Cellular,
                IFRTYPE_FUNCTIONAL_WIRED => return HostInterfaceKind::Ethernet,
                _ => {}
            }
        }
        if matches!(ifi_type, IFT_ETHER | IFT_ISO88023) {
            return HostInterfaceKind::Ethernet;
        }
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("pdp_ip") || lower.starts_with("wwan") || lower.starts_with("cell") {
            HostInterfaceKind::Cellular
        } else if lower.starts_with("wlan") || lower.starts_with("wifi") {
            HostInterfaceKind::Wifi
        } else if lower.starts_with("en") || lower.starts_with("eth") {
            HostInterfaceKind::Ethernet
        } else {
            HostInterfaceKind::Other
        }
    }

    // XNU `bsd/net/rtsock.c`: `ROUNDUP(a)` rounds sockaddr sizes to 4-byte (`uint32_t`) boundaries.
    const fn rt_sa_roundup(sa_len: usize) -> usize {
        if sa_len == 0 {
            4
        } else {
            (sa_len + 3) & !3
        }
    }

    fn read_ne_u16(slice: &[u8], off: usize) -> Option<u16> {
        let bytes = slice.get(off..off.checked_add(2)?)?;
        Some(u16::from_ne_bytes([bytes[0], bytes[1]]))
    }

    fn read_ne_i32(slice: &[u8], off: usize) -> Option<i32> {
        let bytes = slice.get(off..off.checked_add(4)?)?;
        Some(i32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn is_zero_destination(sa: &[u8], sa_len: usize, ipv6: bool) -> bool {
        if sa_len < 2 || sa.len() < sa_len {
            return false;
        }
        let family = sa[1];
        if ipv6 {
            family == AF_INET6
                && sa_len >= SOCKADDR_IN6_SIZE
                && sa
                    .get(SOCKADDR_IN6_ADDR_OFF..SOCKADDR_IN6_ADDR_OFF + 16)
                    .is_some_and(|addr| addr.iter().all(|&b| b == 0))
        } else {
            family == AF_INET
                && sa_len >= SOCKADDR_IN_SIZE
                && sa
                    .get(SOCKADDR_IN_ADDR_OFF..SOCKADDR_IN_ADDR_OFF + 4)
                    .is_some_and(|addr| addr == [0, 0, 0, 0])
        }
    }

    fn is_zero_netmask(sa: &[u8], sa_len: usize, ipv6: bool) -> bool {
        if sa_len == 0 {
            return true;
        }
        if sa.len() < sa_len {
            return false;
        }
        let addr_off = if ipv6 {
            SOCKADDR_IN6_ADDR_OFF
        } else {
            SOCKADDR_IN_ADDR_OFF
        };
        if sa_len <= addr_off {
            return true;
        }
        let max_bytes = if ipv6 { 16 } else { 4 };
        let check_len = (sa_len - addr_off).min(max_bytes);
        sa.get(addr_off..addr_off + check_len)
            .is_some_and(|mask| mask.iter().all(|&b| b == 0))
    }

    /// Parses a Darwin `sysctl([CTL_NET, PF_ROUTE, 0, AF_INET|AF_INET6, NET_RT_DUMP, 0])`
    /// buffer and returns the `rtm_index` of the active default route (`0.0.0.0/0` or `::/0`).
    ///
    /// Unscoped global default routes take priority over interface-scoped (`RTF_IFSCOPE`)
    /// default routes; rejected, blackhole, down, host, and non-zero-prefix routes are ignored.
    #[must_use]
    pub(crate) fn parse_darwin_rt_dump_default_ifindex(buf: &[u8], ipv6: bool) -> Option<u32> {
        let mut offset = 0_usize;
        let mut scoped_fallback: Option<u32> = None;

        while let Some(header_end) = offset.checked_add(RT_MSGHDR_SIZE)
            && header_end <= buf.len()
        {
            let msg_tail = buf.get(offset..)?;
            let msg_len = usize::from(read_ne_u16(msg_tail, RTM_MSGLEN_OFF)?);
            if msg_len < RT_MSGHDR_SIZE {
                break;
            }
            let Some(msg) = msg_tail.get(..msg_len) else {
                break;
            };
            let Some(next_offset) = offset.checked_add(msg_len) else {
                break;
            };
            offset = next_offset;

            let if_index = u32::from(read_ne_u16(msg, RTM_INDEX_OFF)?);
            let flags = read_ne_i32(msg, RTM_FLAGS_OFF)?;
            let addrs = read_ne_i32(msg, RTM_ADDRS_OFF)?;

            if if_index == 0
                || (flags & RTF_UP) == 0
                || (flags & (RTF_REJECT | RTF_BLACKHOLE | RTF_HOST)) != 0
                || (addrs & (RTA_DST | RTA_NETMASK)) != (RTA_DST | RTA_NETMASK)
            {
                continue;
            }

            let mut pos = RT_MSGHDR_SIZE;
            let mut dst_is_default = false;
            let mut mask_is_default = false;
            let mut malformed = false;

            for bit in 0..3 {
                if (addrs & (1 << bit)) == 0 {
                    continue;
                }
                let Some(&raw_len) = msg.get(pos) else {
                    malformed = true;
                    break;
                };
                let sa_len = usize::from(raw_len);
                let step = rt_sa_roundup(sa_len);
                let Some(sa_end) = pos.checked_add(step) else {
                    malformed = true;
                    break;
                };
                if sa_end > msg.len() {
                    malformed = true;
                    break;
                }
                let sa_slice = &msg[pos..sa_end];
                if bit == 0 {
                    dst_is_default = is_zero_destination(sa_slice, sa_len, ipv6);
                } else if bit == 2 {
                    mask_is_default = is_zero_netmask(sa_slice, sa_len, ipv6);
                }
                pos = sa_end;
            }

            if malformed || !dst_is_default || !mask_is_default {
                continue;
            }
            if (flags & RTF_IFSCOPE) == 0 {
                return Some(if_index);
            }
            scoped_fallback.get_or_insert(if_index);
        }

        scoped_fallback
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn encode_rt_entry(
            if_index: u16,
            flags: i32,
            addrs: i32,
            sockaddrs: &[Vec<u8>],
        ) -> Vec<u8> {
            let mut body = Vec::new();
            for sa in sockaddrs {
                let sa_len = sa.first().copied().map_or(0, usize::from);
                let padded = rt_sa_roundup(sa_len);
                let start = body.len();
                body.resize(start + padded, 0);
                let copy_len = sa.len().min(padded);
                body[start..start + copy_len].copy_from_slice(&sa[..copy_len]);
            }
            let total_len = u16::try_from(RT_MSGHDR_SIZE + body.len()).unwrap();
            let mut msg = vec![0_u8; RT_MSGHDR_SIZE];
            msg[RTM_MSGLEN_OFF..RTM_MSGLEN_OFF + 2].copy_from_slice(&total_len.to_ne_bytes());
            msg[RTM_INDEX_OFF..RTM_INDEX_OFF + 2].copy_from_slice(&if_index.to_ne_bytes());
            msg[RTM_FLAGS_OFF..RTM_FLAGS_OFF + 4].copy_from_slice(&flags.to_ne_bytes());
            msg[RTM_ADDRS_OFF..RTM_ADDRS_OFF + 4].copy_from_slice(&addrs.to_ne_bytes());
            msg.extend_from_slice(&body);
            msg
        }

        fn sockaddr_v4(ip: [u8; 4]) -> Vec<u8> {
            let mut sa = vec![0_u8; SOCKADDR_IN_SIZE];
            sa[0] = u8::try_from(SOCKADDR_IN_SIZE).unwrap();
            sa[1] = AF_INET;
            sa[SOCKADDR_IN_ADDR_OFF..SOCKADDR_IN_ADDR_OFF + 4].copy_from_slice(&ip);
            sa
        }

        fn sockaddr_v6(ip: [u8; 16]) -> Vec<u8> {
            let mut sa = vec![0_u8; SOCKADDR_IN6_SIZE];
            sa[0] = u8::try_from(SOCKADDR_IN6_SIZE).unwrap();
            sa[1] = AF_INET6;
            sa[SOCKADDR_IN6_ADDR_OFF..SOCKADDR_IN6_ADDR_OFF + 16].copy_from_slice(&ip);
            sa
        }

        #[test]
        fn classifies_darwin_interfaces_from_media_and_functional_type_not_hardcoded_en0() {
            // Mac Studio / Mac mini wired Ethernet on `en0` MUST be classified as Ethernet, not Wifi.
            assert_eq!(
                classify_darwin_interface_kind(
                    "en0",
                    IFT_ETHER,
                    Some(IFM_ETHER),
                    Some(IFRTYPE_FUNCTIONAL_WIRED),
                ),
                HostInterfaceKind::Ethernet
            );
            // MacBook / iPhone Wi-Fi on `en0` or `en1` classified via IFM_IEEE80211 / WIFI_INFRA.
            assert_eq!(
                classify_darwin_interface_kind("en0", IFT_ETHER, Some(IFM_IEEE80211), None),
                HostInterfaceKind::Wifi
            );
            assert_eq!(
                classify_darwin_interface_kind(
                    "en1",
                    IFT_ETHER,
                    Some(IFM_ETHER),
                    Some(IFRTYPE_FUNCTIONAL_WIFI_INFRA),
                ),
                HostInterfaceKind::Wifi
            );
            assert_eq!(
                classify_darwin_interface_kind("en2", IFT_IEEE80211, None, None),
                HostInterfaceKind::Wifi
            );
            // iPhone cellular interface (`pdp_ip0` / `IFT_CELLULAR` / `IFRTYPE_FUNCTIONAL_CELLULAR`).
            assert_eq!(
                classify_darwin_interface_kind("pdp_ip0", IFT_CELLULAR, None, None),
                HostInterfaceKind::Cellular
            );
            assert_eq!(
                classify_darwin_interface_kind(
                    "pdp_ip1",
                    0,
                    None,
                    Some(IFRTYPE_FUNCTIONAL_CELLULAR),
                ),
                HostInterfaceKind::Cellular
            );
        }

        #[test]
        fn parses_darwin_rt_dump_v4_and_v6_prefers_unscoped_and_rejects_invalid() {
            let gw4 = sockaddr_v4([192, 168, 1, 1]);
            let zero_mask = vec![0_u8; 4]; // BSD sa_len == 0 default netmask
            let slash24_mask = sockaddr_v4([255, 255, 255, 0]);

            // Entry 1: non-default /24 route (ifindex 2) — must be ignored.
            let mut dump = encode_rt_entry(
                2,
                RTF_UP,
                RTA_DST | 0x2 | RTA_NETMASK,
                &[sockaddr_v4([192, 168, 1, 0]), gw4.clone(), slash24_mask],
            );
            // Entry 2: blackhole default route (ifindex 3) — must be ignored.
            dump.extend_from_slice(&encode_rt_entry(
                3,
                RTF_UP | RTF_BLACKHOLE,
                RTA_DST | 0x2 | RTA_NETMASK,
                &[sockaddr_v4([0, 0, 0, 0]), gw4.clone(), zero_mask.clone()],
            ));
            // Entry 3: scoped default route (RTF_IFSCOPE, ifindex 7) — fallback only.
            dump.extend_from_slice(&encode_rt_entry(
                7,
                RTF_UP | RTF_IFSCOPE,
                RTA_DST | 0x2 | RTA_NETMASK,
                &[sockaddr_v4([0, 0, 0, 0]), gw4.clone(), zero_mask.clone()],
            ));
            assert_eq!(parse_darwin_rt_dump_default_ifindex(&dump, false), Some(7));

            // Entry 4: global unscoped default route (ifindex 11) — must take priority over scoped 7!
            dump.extend_from_slice(&encode_rt_entry(
                11,
                RTF_UP,
                RTA_DST | 0x2 | RTA_NETMASK,
                &[sockaddr_v4([0, 0, 0, 0]), gw4, zero_mask.clone()],
            ));
            assert_eq!(parse_darwin_rt_dump_default_ifindex(&dump, false), Some(11));

            // IPv6 default route (::/0 on ifindex 14, e.g. pdp_ip0 on iOS cellular).
            let dump6 = encode_rt_entry(
                14,
                RTF_UP,
                RTA_DST | 0x2 | RTA_NETMASK,
                &[
                    sockaddr_v6([0; 16]),
                    sockaddr_v6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                    zero_mask,
                ],
            );
            assert_eq!(parse_darwin_rt_dump_default_ifindex(&dump6, true), Some(14));
            assert_eq!(parse_darwin_rt_dump_default_ifindex(&dump6, false), None);

            // Truncated buffer must return None cleanly without panicking.
            assert_eq!(parse_darwin_rt_dump_default_ifindex(&dump[..20], false), None);
        }
    }
}
