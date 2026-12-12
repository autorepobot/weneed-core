#![allow(
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

    unsafe_code,
    reason = "C ABI entry points for Swift NEPacketTunnelFlow host bridge require raw pointer FFI"
)]

//! Embedded iOS `NEPacketTunnelProvider` (`NEPacketTunnelFlow`) FFI packet channel and
//! atomic `(prefixes, captureScope, dns, httpProxy)` handoff registry (`L06-09` & `L02-06`).
//!
//! Unlike POSIX file descriptors, Apple's public `NEPacketTunnelFlow` API exposes discrete L3
//! packets without exposing an internal kernel utun file descriptor. The Swift host extension
//! registers a channel per TUN tag via `weneed_ios_packet_flow_open`, pushes packets read from
//! `readPacketsWithCompletionHandler:` via `weneed_ios_packet_flow_push_inbound`, polls
//! `weneed_ios_packet_flow_pop_outbound` to write packets back via `writePackets:withProtocols:`,
//! and reads `weneed_ios_packet_flow_get_handoff_json` to apply `NEPacketTunnelNetworkSettings`
//! atomically without touching any private KVC APIs.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::{CStr, c_char};
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex};

use super::PacketIo;

const DEFAULT_QUEUE_CAPACITY: usize = 512;

/// Resolved interface prefixes and attached `PacketFlow` device returned by [`take_or_attach_ios_packet_flow`].
pub type PacketFlowAttachResult = (PacketFlowPacketIo, Vec<(Ipv4Addr, u8)>, Vec<(Ipv6Addr, u8)>);
type ParsedCidrs = (Vec<(Ipv4Addr, u8)>, Vec<(Ipv6Addr, u8)>);

/// Atomic configuration metadata published for an iOS `NEPacketTunnelProvider` host shell.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IosPacketFlowHandoff {
    pub tag: String,
    pub ipv4_addresses: Vec<(Ipv4Addr, u8)>,
    pub ipv6_addresses: Vec<(Ipv6Addr, u8)>,
    pub mtu: u16,
    pub dns_mode: String,
    pub published_dns_ips: Vec<IpAddr>,
    pub dns_host_routes: Vec<String>,
    pub http_proxy_endpoint: Option<SocketAddr>,
    pub http_proxy_match_domains: Vec<String>,
    pub http_proxy_bypass_domains: Vec<String>,
}

fn push_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_json_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(out, item);
    }
    out.push(']');
}

impl IosPacketFlowHandoff {
    /// Serializes this handoff contract into a compact JSON string for Swift/ObjC callers.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut out = String::from("{");
        out.push_str("\"tag\":");
        push_json_escaped(&mut out, &self.tag);

        let v4_list: Vec<String> = self
            .ipv4_addresses
            .iter()
            .map(|(ip, plen)| format!("{ip}/{plen}"))
            .collect();
        out.push_str(",\"ipv4Addresses\":");
        push_json_str_array(&mut out, &v4_list);

        let v6_list: Vec<String> = self
            .ipv6_addresses
            .iter()
            .map(|(ip, plen)| format!("{ip}/{plen}"))
            .collect();
        out.push_str(",\"ipv6Addresses\":");
        push_json_str_array(&mut out, &v6_list);

        let _ = write!(out, ",\"mtu\":{}", self.mtu);
        out.push_str(",\"dnsMode\":");
        push_json_escaped(&mut out, &self.dns_mode);

        let dns_list: Vec<String> = self
            .published_dns_ips
            .iter()
            .map(ToString::to_string)
            .collect();
        out.push_str(",\"publishedDnsIps\":");
        push_json_str_array(&mut out, &dns_list);

        out.push_str(",\"dnsHostRoutes\":");
        push_json_str_array(&mut out, &self.dns_host_routes);

        out.push_str(",\"httpProxy\":");
        if let Some(ep) = self.http_proxy_endpoint {
            out.push_str("{\"enabled\":true,\"endpoint\":");
            push_json_escaped(&mut out, &ep.to_string());
            out.push_str(",\"matchDomains\":");
            push_json_str_array(&mut out, &self.http_proxy_match_domains);
            out.push_str(",\"bypassDomains\":");
            push_json_str_array(&mut out, &self.http_proxy_bypass_domains);
            out.push('}');
        } else {
            out.push_str("null");
        }
        out.push('}');
        out
    }
}

struct PacketFlowInner {
    mtu: usize,
    capacity: usize,
    closed: bool,
    attached: bool,
    ipv4_addresses: Vec<(Ipv4Addr, u8)>,
    ipv6_addresses: Vec<(Ipv6Addr, u8)>,
    inbound: VecDeque<Vec<u8>>,
    outbound: VecDeque<Vec<u8>>,
    handoff: Option<IosPacketFlowHandoff>,
}

static IOS_PACKET_FLOW_REGISTRY: LazyLock<Mutex<BTreeMap<String, Arc<Mutex<PacketFlowInner>>>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// Thread-safe embedded iOS `PacketFlow` backend implementing nonblocking [`PacketIo`].
pub struct PacketFlowPacketIo {
    tag: String,
    mtu: usize,
    inner: Arc<Mutex<PacketFlowInner>>,
}

impl PacketFlowPacketIo {
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }
}

impl PacketIo for PacketFlowPacketIo {
    fn mtu(&self) -> usize {
        self.mtu
    }

    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pkt) = guard.inbound.pop_front() {
            return Ok(Some(pkt));
        }
        if guard.closed {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(None)
    }

    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.try_send_parts(&[packet])
    }

    fn supports_send_parts(&self) -> bool {
        true
    }

    fn try_send_parts(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        let mut total = 0usize;
        for slice in parts {
            total = total
                .checked_add(slice.len())
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if total == 0 || total > guard.mtu {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if guard.outbound.len() >= guard.capacity {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let mut packet = Vec::with_capacity(total);
        for slice in parts {
            packet.extend_from_slice(slice);
        }
        guard.outbound.push_back(packet);
        Ok(())
    }

    fn close(&mut self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.closed = true;
        guard.inbound.clear();
    }
}

impl Drop for PacketFlowPacketIo {
    fn drop(&mut self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.attached = false;
        guard.closed = true;
    }
}

/// Registers an embedded iOS `PacketFlow` channel for `tag` with explicit interface prefixes.
///
/// # Errors
/// Returns `InvalidInput` on empty tag, unsupported MTU (`< 576`, or `< 1280` with IPv6),
/// `> 8` prefixes, or invalid IP/prefix pairs, and `AlreadyExists` if already registered.
pub fn register_ios_packet_flow(
    tag: &str,
    mtu: usize,
    ipv4_addresses: Vec<(Ipv4Addr, u8)>,
    ipv6_addresses: Vec<(Ipv6Addr, u8)>,
) -> io::Result<()> {
    if tag.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "iOS PacketFlow tag cannot be empty",
        ));
    }
    if !(576..=65_535).contains(&mtu) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "iOS PacketFlow MTU must be in 576..=65535",
        ));
    }
    let total = ipv4_addresses.len() + ipv6_addresses.len();
    if total > 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "iOS PacketFlow supports at most 8 interface prefixes",
        ));
    }
    if !ipv6_addresses.is_empty() && mtu < 1280 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "iOS PacketFlow with IPv6 requires MTU >= 1280",
        ));
    }
    for &(ip4, plen) in &ipv4_addresses {
        if plen > 32 || ip4.is_unspecified() || ip4.is_multicast() || ip4.is_broadcast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid iOS PacketFlow IPv4 prefix",
            ));
        }
    }
    for &(ip6, plen) in &ipv6_addresses {
        if plen > 128 || ip6.is_unspecified() || ip6.is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid iOS PacketFlow IPv6 prefix",
            ));
        }
    }

    let mut reg = IOS_PACKET_FLOW_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if reg.contains_key(tag) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "iOS PacketFlow channel is already registered for tag",
        ));
    }
    reg.insert(
        tag.to_owned(),
        Arc::new(Mutex::new(PacketFlowInner {
            mtu,
            capacity: DEFAULT_QUEUE_CAPACITY,
            closed: false,
            attached: false,
            ipv4_addresses,
            ipv6_addresses,
            inbound: VecDeque::with_capacity(64),
            outbound: VecDeque::with_capacity(64),
            handoff: None,
        })),
    );
    Ok(())
}

/// Attaches the Core [`PacketFlowPacketIo`] handle to a previously registered iOS `PacketFlow`
/// channel and returns the registered `(io, ipv4_addresses, ipv6_addresses)`.
///
/// # Errors
/// Returns `NotFound` if the tag is unregistered, `BrokenPipe` if already closed, or
/// `ResourceBusy` / `AddrInUse` if another TUN runtime already attached this channel.
pub fn take_or_attach_ios_packet_flow(tag: &str) -> io::Result<PacketFlowAttachResult> {
    let state = {
        let reg = IOS_PACKET_FLOW_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reg.get(tag).cloned().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "iOS PacketFlow channel not registered for TUN tag",
            )
        })?
    };
    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.closed {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "iOS PacketFlow channel is closed",
        ));
    }
    if guard.attached {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "iOS PacketFlow channel is already attached",
        ));
    }
    guard.attached = true;
    let mtu = guard.mtu;
    let v4 = guard.ipv4_addresses.clone();
    let v6 = guard.ipv6_addresses.clone();
    drop(guard);
    Ok((
        PacketFlowPacketIo {
            tag: tag.to_owned(),
            mtu,
            inner: state,
        },
        v4,
        v6,
    ))
}

/// Pushes an L3 IP packet read from `NEPacketTunnelFlow` into Core's inbound queue.
///
/// # Errors
/// Returns `NotFound` if unregistered, `BrokenPipe` if closed, `InvalidInput` if empty/oversized,
/// or `WouldBlock` if the queue is full.
pub fn push_ios_packet_flow_inbound(tag: &str, packet: &[u8]) -> io::Result<()> {
    let state = {
        let reg = IOS_PACKET_FLOW_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reg.get(tag)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown iOS PacketFlow tag"))?
    };
    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.closed {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "iOS PacketFlow channel is closed",
        ));
    }
    if packet.is_empty() || packet.len() > guard.mtu {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "packet empty or exceeds iOS PacketFlow MTU",
        ));
    }
    if guard.inbound.len() >= guard.capacity {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    guard.inbound.push_back(packet.to_vec());
    Ok(())
}

/// Pops the next Core-emitted outbound IP packet destined for `NEPacketTunnelFlow.writePackets`.
///
/// # Errors
/// Returns `NotFound` if unregistered, or `BrokenPipe` if closed and empty.
pub fn pop_ios_packet_flow_outbound(tag: &str) -> io::Result<Option<Vec<u8>>> {
    let state = {
        let reg = IOS_PACKET_FLOW_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reg.get(tag)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown iOS PacketFlow tag"))?
    };
    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(pkt) = guard.outbound.pop_front() {
        return Ok(Some(pkt));
    }
    if guard.closed {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "iOS PacketFlow channel is closed",
        ));
    }
    Ok(None)
}

/// Records the validated atomic handoff metadata for an active iOS `PacketFlow` TUN.
///
/// # Errors
/// Returns `NotFound` if the `PacketFlow` tag is not registered.
pub fn record_ios_packet_flow_runtime_handoff(
    tag: &str,
    handoff: IosPacketFlowHandoff,
) -> io::Result<()> {
    let state = {
        let reg = IOS_PACKET_FLOW_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reg.get(tag)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown iOS PacketFlow tag"))?
    };
    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.handoff = Some(handoff);
    Ok(())
}

/// Returns the JSON-serialized runtime handoff metadata recorded for `tag`, if present.
#[must_use]
pub fn get_ios_packet_flow_handoff_json(tag: &str) -> Option<String> {
    let state = {
        let reg = IOS_PACKET_FLOW_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reg.get(tag).cloned()?
    };
    let guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.handoff.as_ref().map(IosPacketFlowHandoff::to_json_string)
}

/// Closes and removes an iOS `PacketFlow` channel from the process registry.
pub fn close_ios_packet_flow(tag: &str) {
    let removed = {
        let mut reg = IOS_PACKET_FLOW_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reg.remove(tag)
    };
    if let Some(state) = removed {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.closed = true;
        guard.inbound.clear();
        guard.outbound.clear();
    }
}

const MAX_IOS_PACKET_BYTES: usize = 65_535;

fn ffi_catch(f: impl FnOnce() -> i32) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(-1)
}

fn ranges_overlap(a_start: usize, a_len: usize, b_start: usize, b_len: usize) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let Some(a_end) = a_start.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return true;
    };
    a_start < b_end && b_start < a_end
}

/// Converts a non-null C string pointer to `&str`.
///
/// # Safety
/// If non-null, `ptr` must point to a valid NUL-terminated C string living for `'a`.
unsafe fn parse_cstr<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` is a valid NUL-terminated C string per FFI contract.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str().ok()
}

fn parse_cidrs_csv(csv: &str) -> Result<ParsedCidrs, ()> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    if csv.trim().is_empty() {
        return Ok((v4, v6));
    }
    for raw in csv.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            return Err(());
        }
        let (ip_s, plen_s) = token.split_once('/').ok_or(())?;
        let ip = ip_s.parse::<IpAddr>().map_err(|_| ())?;
        let plen = plen_s.parse::<u8>().map_err(|_| ())?;
        match ip {
            IpAddr::V4(addr4) => v4.push((addr4, plen)),
            IpAddr::V6(addr6) => v6.push((addr6, plen)),
        }
    }
    Ok((v4, v6))
}

/// Writes `bytes` into the caller-provided output buffer and stores `bytes.len()` in `*out_len`.
///
/// # Safety
/// If non-null and aligned, `out_len` must be valid for writing one `usize`; if non-null,
/// `out_buf` must be writable for `out_cap` bytes and disjoint from `out_len`.
unsafe fn write_bytes_to_out(
    bytes: &[u8],
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out_len.is_null() || !out_len.is_aligned() {
        return -1;
    }
    if !out_buf.is_null()
        && ranges_overlap(
            out_buf.addr(),
            out_cap,
            out_len.addr(),
            std::mem::size_of::<usize>(),
        )
    {
        return -1;
    }
    // SAFETY: `out_len` is non-null, aligned, and disjoint from `out_buf` per FFI contract.
    unsafe {
        *out_len = bytes.len();
    }
    if out_buf.is_null() || out_cap < bytes.len() || out_buf.addr().checked_add(bytes.len()).is_none()
    {
        return -1;
    }
    if !bytes.is_empty() {
        // SAFETY: `out_buf` is non-null, writable for `out_cap >= bytes.len()`, and disjoint from `bytes`.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, bytes.len());
        }
    }
    1
}

/// Opens and registers an iOS embedded `PacketFlow` channel from Swift/C host code.
/// Returns `0` on success, `-1` on invalid arguments or colliding tag.
///
/// # Safety
/// `tag_ptr` must be a valid NUL-terminated UTF-8 C string. `cidrs_csv_ptr` may be NULL or a
/// valid NUL-terminated comma-separated UTF-8 CIDR list (for example `"172.25.0.1/30,fd25::1/126"`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_ios_packet_flow_open(
    tag_ptr: *const c_char,
    mtu: u16,
    cidrs_csv_ptr: *const c_char,
) -> i32 {
    ffi_catch(|| {
        // SAFETY: Caller guarantees `tag_ptr` is either null or a valid NUL-terminated C string.
        let Some(tag) = (unsafe { parse_cstr(tag_ptr) }) else {
            return -1;
        };
        let cidrs_csv = if cidrs_csv_ptr.is_null() {
            ""
        // SAFETY: Caller guarantees non-null `cidrs_csv_ptr` is a valid NUL-terminated C string.
        } else if let Some(s) = unsafe { parse_cstr(cidrs_csv_ptr) } {
            s
        } else {
            return -1;
        };
        let Ok((v4, v6)) = parse_cidrs_csv(cidrs_csv) else {
            return -1;
        };
        if register_ios_packet_flow(tag, usize::from(mtu), v4, v6).is_ok() {
            0
        } else {
            -1
        }
    })
}

/// Pushes an L3 IP packet received from `NEPacketTunnelFlow` into the registered Core channel.
/// Returns `0` on success, `-1` on invalid args/oversized packet, `-2` on full queue, `-3` if missing/closed.
///
/// # Safety
/// `tag_ptr` must be a valid NUL-terminated UTF-8 C string, and `data_ptr` must point to at least
/// `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_ios_packet_flow_push_inbound(
    tag_ptr: *const c_char,
    data_ptr: *const u8,
    len: usize,
) -> i32 {
    ffi_catch(|| {
        // SAFETY: Caller guarantees `tag_ptr` is either null or a valid NUL-terminated C string.
        let Some(tag) = (unsafe { parse_cstr(tag_ptr) }) else {
            return -1;
        };
        if data_ptr.is_null()
            || len == 0
            || len > MAX_IOS_PACKET_BYTES
            || data_ptr.addr().checked_add(len).is_none()
        {
            return -1;
        }
        // SAFETY: `data_ptr` is non-null, `1 <= len <= MAX_IOS_PACKET_BYTES`, address does not wrap,
        // and caller guarantees `len` readable bytes.
        let slice = unsafe { std::slice::from_raw_parts(data_ptr, len) };
        match push_ios_packet_flow_inbound(tag, slice) {
            Ok(()) => 0,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => -2,
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => -1,
            Err(_) => -3,
        }
    })
}

/// Pops the next Core outbound packet into caller-provided buffer.
/// Returns `1` if a packet was written, `0` if empty, `-1` if buffer too small/invalid (`*out_len` set to required size), `-3` if missing/closed.
///
/// # Safety
/// `tag_ptr` must be a valid NUL-terminated UTF-8 C string; `out_len` must be non-null and aligned;
/// if non-null, `out_buf` must be writable for at least `out_cap` bytes and disjoint from `out_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_ios_packet_flow_pop_outbound(
    tag_ptr: *const c_char,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    ffi_catch(|| {
        // SAFETY: Caller guarantees `tag_ptr` is either null or a valid NUL-terminated C string.
        let Some(tag) = (unsafe { parse_cstr(tag_ptr) }) else {
            return -1;
        };
        let state = {
            let reg = IOS_PACKET_FLOW_REGISTRY
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = reg.get(tag).cloned() else {
                return -3;
            };
            entry
        };
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(front_len) = guard.outbound.front().map(Vec::len) else {
            return if guard.closed { -3 } else { 0 };
        };
        if out_len.is_null() || !out_len.is_aligned() {
            return -1;
        }
        if !out_buf.is_null()
            && ranges_overlap(
                out_buf.addr(),
                out_cap,
                out_len.addr(),
                std::mem::size_of::<usize>(),
            )
        {
            return -1;
        }
        if out_buf.is_null() || out_cap < front_len {
            // SAFETY: `out_len` is non-null, aligned, and writable per FFI contract.
            unsafe {
                *out_len = front_len;
            }
            return -1;
        }
        let Some(pkt) = guard.outbound.pop_front() else {
            return 0;
        };
        drop(guard);
        // SAFETY: Caller pointers were validated non-null, aligned, and disjoint above.
        unsafe { write_bytes_to_out(&pkt, out_buf, out_cap, out_len) }
    })
}

/// Copies the recorded atomic handoff JSON for `tag` into caller-provided buffer.
/// Returns `1` on success, `0` if not yet recorded, `-1` if invalid/buffer too small, `-3` if missing.
///
/// # Safety
/// `tag_ptr` must be a valid NUL-terminated UTF-8 C string; `out_len` must be non-null and aligned;
/// if non-null, `out_buf` must be writable for at least `out_cap` bytes and disjoint from `out_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_ios_packet_flow_get_handoff_json(
    tag_ptr: *const c_char,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    ffi_catch(|| {
        // SAFETY: Caller guarantees `tag_ptr` is either null or a valid NUL-terminated C string.
        let Some(tag) = (unsafe { parse_cstr(tag_ptr) }) else {
            return -1;
        };
        let state = {
            let reg = IOS_PACKET_FLOW_REGISTRY
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = reg.get(tag).cloned() else {
                return -3;
            };
            entry
        };
        let guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(handoff) = guard.handoff.as_ref() else {
            return 0;
        };
        let json = handoff.to_json_string();
        drop(guard);
        // SAFETY: Caller guarantees `out_buf`/`out_len` validity per FFI contract.
        unsafe { write_bytes_to_out(json.as_bytes(), out_buf, out_cap, out_len) }
    })
}

/// Closes and destroys an iOS `PacketFlow` channel by tag.
///
/// # Safety
/// `tag_ptr` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_ios_packet_flow_close(tag_ptr: *const c_char) -> i32 {
    ffi_catch(|| {
        // SAFETY: Caller guarantees `tag_ptr` is either null or a valid NUL-terminated C string.
        let Some(tag) = (unsafe { parse_cstr(tag_ptr) }) else {
            return -1;
        };
        close_ios_packet_flow(tag);
        0
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;

    use super::*;

    #[test]
    fn ios_packet_flow_c_ffi_roundtrip_and_handoff_json() {
        let tag = "ios-pf-ffi-test";
        close_ios_packet_flow(tag);
        let c_tag = CString::new(tag).unwrap();
        let c_cidrs = CString::new("172.25.0.1/30,fd25::1/126").unwrap();

        assert_eq!(
            // SAFETY: Valid NUL-terminated C strings.
            unsafe { weneed_ios_packet_flow_open(c_tag.as_ptr(), 1500, c_cidrs.as_ptr()) },
            0
        );
        let (mut io, v4, v6) = take_or_attach_ios_packet_flow(tag).unwrap();
        assert_eq!(io.mtu(), 1500);
        assert_eq!(v4, vec![(Ipv4Addr::new(172, 25, 0, 1), 30)]);
        assert_eq!(v6, vec![("fd25::1".parse::<Ipv6Addr>().unwrap(), 126)]);

        let sample_in = [0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 17];
        assert_eq!(
            // SAFETY: `sample_in` points to valid bytes matching length.
            unsafe {
                weneed_ios_packet_flow_push_inbound(
                    c_tag.as_ptr(),
                    sample_in.as_ptr(),
                    sample_in.len(),
                )
            },
            0
        );
        assert_eq!(io.try_recv().unwrap(), Some(sample_in.to_vec()));

        let sample_out = [0x60u8, 0, 0, 0, 0, 8, 17, 64];
        io.try_send(&sample_out).unwrap();
        let mut out_buf = [0u8; 64];
        let mut out_len = 0usize;
        assert_eq!(
            // SAFETY: `out_buf` and `out_len` are valid writable buffers.
            unsafe {
                weneed_ios_packet_flow_pop_outbound(
                    c_tag.as_ptr(),
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &raw mut out_len,
                )
            },
            1
        );
        assert_eq!(&out_buf[..out_len], &sample_out);

        record_ios_packet_flow_runtime_handoff(
            tag,
            IosPacketFlowHandoff {
                tag: tag.to_owned(),
                ipv4_addresses: v4,
                ipv6_addresses: v6,
                mtu: 1500,
                dns_mode: "native".to_owned(),
                published_dns_ips: vec!["172.25.0.2".parse().unwrap()],
                dns_host_routes: vec!["172.25.0.2/32".to_owned()],
                http_proxy_endpoint: Some("127.0.0.1:8080".parse().unwrap()),
                http_proxy_match_domains: vec!["corp.example".to_owned()],
                http_proxy_bypass_domains: vec!["localhost".to_owned()],
            },
        )
        .unwrap();

        let mut tiny_buf = [0u8; 8];
        let mut needed = 0usize;
        assert_eq!(
            // SAFETY: `tiny_buf` too small; expects `-1` with exact size in `needed`.
            unsafe {
                weneed_ios_packet_flow_get_handoff_json(
                    c_tag.as_ptr(),
                    tiny_buf.as_mut_ptr(),
                    tiny_buf.len(),
                    &raw mut needed,
                )
            },
            -1
        );
        let mut json_buf = vec![0u8; needed];
        let mut actual = 0usize;
        assert_eq!(
            // SAFETY: `json_buf` is sized to `needed`.
            unsafe {
                weneed_ios_packet_flow_get_handoff_json(
                    c_tag.as_ptr(),
                    json_buf.as_mut_ptr(),
                    json_buf.len(),
                    &raw mut actual,
                )
            },
            1
        );
        let json_str = std::str::from_utf8(&json_buf[..actual]).unwrap();
        assert!(json_str.contains("\"dnsMode\":\"native\""));
        assert!(json_str.contains("\"matchDomains\":[\"corp.example\"]"));

        drop(io);
        // SAFETY: valid C string.
        assert_eq!(unsafe { weneed_ios_packet_flow_close(c_tag.as_ptr()) }, 0);
        assert!(get_ios_packet_flow_handoff_json(tag).is_none());
    }

    #[test]
    #[allow(
        clippy::cast_ptr_alignment,
        reason = "regression test intentionally verifies FFI rejects misaligned out_len pointers"
    )]
    fn ios_packet_flow_ffi_rejects_oversized_len_and_misaligned_out_len() {
        let tag = "ios-pf-ffi-bounds-test";
        close_ios_packet_flow(tag);
        let c_tag = CString::new(tag).unwrap();
        assert_eq!(
            // SAFETY: valid C string.
            unsafe { weneed_ios_packet_flow_open(c_tag.as_ptr(), 1500, std::ptr::null()) },
            0
        );
        let (mut io, _, _) = take_or_attach_ios_packet_flow(tag).unwrap();
        let sample = [0x45u8; 20];
        // Oversized length must be rejected before constructing a slice.
        assert_eq!(
            // SAFETY: `weneed_ios_packet_flow_push_inbound` rejects `len > MAX_IOS_PACKET_BYTES` before reading.
            unsafe {
                weneed_ios_packet_flow_push_inbound(c_tag.as_ptr(), sample.as_ptr(), usize::MAX)
            },
            -1
        );
        io.try_send(&sample).unwrap();
        let mut out_buf = [0u8; 32];
        let mut raw_storage = [0u8; std::mem::size_of::<usize>() + 2];
        let misaligned_len = raw_storage.as_mut_ptr().wrapping_add(1).cast::<usize>();
        assert_eq!(
            // SAFETY: misaligned `out_len` must be rejected before dereferencing.
            unsafe {
                weneed_ios_packet_flow_pop_outbound(
                    c_tag.as_ptr(),
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    misaligned_len,
                )
            },
            -1
        );
        drop(io);
        // SAFETY: valid C string.
        assert_eq!(unsafe { weneed_ios_packet_flow_close(c_tag.as_ptr()) }, 0);
    }

    #[test]
    fn ios_packet_flow_supports_send_parts_and_enforces_bounds() {
        let tag = "ios-pf-step18-send-parts";
        close_ios_packet_flow(tag);
        register_ios_packet_flow(tag, 1500, vec![(Ipv4Addr::new(198, 18, 0, 1), 24)], vec![])
            .unwrap();
        let (mut io, _, _) = take_or_attach_ios_packet_flow(tag).unwrap();
        assert!(io.supports_send_parts());

        let head = [0x45u8; 20];
        let payload = [0x5au8; 32];
        io.try_send_parts(&[&head, &payload]).unwrap();
        let popped = pop_ios_packet_flow_outbound(tag).unwrap().unwrap();
        assert_eq!(popped.len(), 52);
        assert_eq!(&popped[..20], &head);
        assert_eq!(&popped[20..], &payload);

        assert_eq!(
            io.try_send_parts(&[&[], &[]]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            io.try_send_parts(&[&[0x45u8; 1000], &[0x11u8; 501]])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        drop(io);
        close_ios_packet_flow(tag);
    }
}
