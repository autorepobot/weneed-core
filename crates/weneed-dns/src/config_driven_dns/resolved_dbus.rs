// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure-Rust D-Bus v1 wire codec and `org.freedesktop.resolve1` bus client.
//!
//! The wire framing and marshaling engine is platform-independent so unit
//! tests verify D-Bus v1 padding and array-struct alignment rules on all
//! platforms, while the Unix/abstract socket client runs on Linux.

use std::io;
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
#[cfg(target_os = "linux")]
use tokio::net::UnixStream;
#[cfg(target_os = "linux")]
use tokio::sync::watch;
#[cfg(target_os = "linux")]
use weneed_reality_server_flight::CancellationToken;
#[cfg(target_os = "linux")]
use weneed_routing_core::{DomainName, ResolveQuery};

#[cfg(target_os = "linux")]
use super::resolved::ResolvedState;
#[cfg(target_os = "linux")]
use super::wire_records::RecordQuestion;
#[cfg(target_os = "linux")]
use super::{LookupContext, LookupFailure, LookupRoute, SharedOwner, encode_name, normalize_query_domain};

const MSG_METHOD_CALL: u8 = 1;
#[cfg(target_os = "linux")]
const MSG_METHOD_RETURN: u8 = 2;
#[cfg(target_os = "linux")]
const MSG_ERROR: u8 = 3;
const DBUS_PROTOCOL_VERSION: u8 = 1;
#[cfg(target_os = "linux")]
const MAX_DBUS_BODY_BYTES: usize = 4 * 1024 * 1024;
#[cfg(target_os = "linux")]
const DBUS_NAME_FLAG_DO_NOT_QUEUE: u32 = 0x4;
#[cfg(target_os = "linux")]
const DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER: u32 = 1;

const HDR_PATH: u8 = 1;
const HDR_INTERFACE: u8 = 2;
const HDR_MEMBER: u8 = 3;
const HDR_ERROR_NAME: u8 = 4;
const HDR_REPLY_SERIAL: u8 = 5;
const HDR_DESTINATION: u8 = 6;
const HDR_SENDER: u8 = 7;
const HDR_SIGNATURE: u8 = 8;
const HDR_UNIX_FDS: u8 = 9;

// `systemd/src/resolve/resolved-def.h` D-Bus `org.freedesktop.resolve1` flag bits.
pub(super) const SD_RESOLVED_DNS: u64 = 1 << 0;
pub(super) const SD_RESOLVED_LLMNR_IPV4: u64 = 1 << 1;
pub(super) const SD_RESOLVED_LLMNR_IPV6: u64 = 1 << 2;
pub(super) const SD_RESOLVED_MDNS_IPV4: u64 = 1 << 3;
pub(super) const SD_RESOLVED_MDNS_IPV6: u64 = 1 << 4;
pub(super) const SD_RESOLVED_AUTHENTICATED: u64 = 1 << 9;
pub(super) const SD_RESOLVED_SYNTHETIC: u64 = 1 << 19;
#[cfg(test)]
pub(super) const SD_RESOLVED_FROM_CACHE: u64 = 1 << 20;
pub(super) const SD_RESOLVED_FROM_ZONE: u64 = 1 << 21;
#[cfg(test)]
pub(super) const SD_RESOLVED_FROM_TRUST_ANCHOR: u64 = 1 << 22;
#[cfg(test)]
pub(super) const SD_RESOLVED_FROM_NETWORK: u64 = 1 << 23;

const SD_RESOLVED_NON_DNS_OR_LOCAL_MASK: u64 = SD_RESOLVED_LLMNR_IPV4
    | SD_RESOLVED_LLMNR_IPV6
    | SD_RESOLVED_MDNS_IPV4
    | SD_RESOLVED_MDNS_IPV6
    | SD_RESOLVED_SYNTHETIC
    | SD_RESOLVED_FROM_ZONE;

/// Evaluates whether a `systemd-resolved` D-Bus reply `flags: u64` proves DNSSEC
/// authentication for an actual unicast DNS response (preserving `SD_RESOLVED_FROM_CACHE`,
/// `SD_RESOLVED_FROM_NETWORK`, and `SD_RESOLVED_FROM_TRUST_ANCHOR`, while excluding
/// LLMNR, mDNS, synthetic, and local-zone/hosts answers).
#[must_use]
pub(super) const fn dbus_flags_confirm_dnssec_authenticated(flags: u64) -> bool {
    (flags & SD_RESOLVED_AUTHENTICATED) != 0
        && (flags & SD_RESOLVED_DNS) != 0
        && (flags & SD_RESOLVED_NON_DNS_OR_LOCAL_MASK) == 0
}

/// Encodes reply `flags: u64` for Weneed Core's `org.freedesktop.resolve1.Manager` server:
/// always marks unicast DNS (`SD_RESOLVED_DNS`), and adds `SD_RESOLVED_AUTHENTICATED` only
/// when the answer carries verified DNSSEC authentication.
#[must_use]
pub(super) const fn encode_dbus_reply_flags(dnssec_authenticated: bool) -> u64 {
    if dnssec_authenticated {
        SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED
    } else {
        SD_RESOLVED_DNS
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn from_byte(b: u8) -> io::Result<Self> {
        match b {
            b'l' => Ok(Self::Little),
            b'B' => Ok(Self::Big),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid D-Bus endian marker",
            )),
        }
    }

    const fn u16_from_bytes(self, bytes: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        }
    }

    const fn u32_from_bytes(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }

    const fn u64_from_bytes(self, bytes: [u8; 8]) -> u64 {
        match self {
            Self::Little => u64::from_le_bytes(bytes),
            Self::Big => u64::from_be_bytes(bytes),
        }
    }
}

const fn align_up(pos: usize, align: usize) -> usize {
    if align <= 1 {
        return pos;
    }
    let rem = pos % align;
    if rem == 0 {
        pos
    } else {
        pos + (align - rem)
    }
}

fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let target = align_up(buf.len(), align);
    if target > buf.len() {
        buf.resize(target, 0);
    }
}

struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    #[cfg(test)]
    fn write_bool(&mut self, v: bool) {
        self.write_u32(u32::from(v));
    }

    fn write_u16(&mut self, v: u16) {
        pad_to(&mut self.buf, 2);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_i32(&mut self, v: i32) {
        pad_to(&mut self.buf, 4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u32(&mut self, v: u32) {
        pad_to(&mut self.buf, 4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        pad_to(&mut self.buf, 8);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_string(&mut self, s: &str) -> io::Result<()> {
        let len = u32::try_from(s.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "D-Bus string exceeds u32")
        })?;
        self.write_u32(len);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        Ok(())
    }

    fn write_signature(&mut self, sig: &str) -> io::Result<()> {
        let len = u8::try_from(sig.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "D-Bus signature exceeds u8")
        })?;
        self.write_u8(len);
        self.buf.extend_from_slice(sig.as_bytes());
        self.buf.push(0);
        Ok(())
    }

    fn write_byte_array(&mut self, data: &[u8]) -> io::Result<()> {
        let len = u32::try_from(data.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "D-Bus byte array exceeds u32")
        })?;
        self.write_u32(len);
        self.buf.extend_from_slice(data);
        Ok(())
    }

    fn write_array<F>(&mut self, elem_align: usize, f: F) -> io::Result<()>
    where
        F: FnOnce(&mut Self) -> io::Result<()>,
    {
        pad_to(&mut self.buf, 4);
        let len_offset = self.buf.len();
        self.buf.extend_from_slice(&0_u32.to_le_bytes());
        // D-Bus spec: array byte-length counts from the element-aligned start,
        // so element padding MUST be emitted even for empty arrays (e.g. a(iiay)).
        pad_to(&mut self.buf, elem_align);
        let start = self.buf.len();
        f(self)?;
        let len = u32::try_from(self.buf.len() - start).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "D-Bus array exceeds u32")
        })?;
        let len_end = len_offset.checked_add(4).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "D-Bus array length offset overflow")
        })?;
        let len_slot = self.buf.get_mut(len_offset..len_end).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "D-Bus array length slot out of bounds")
        })?;
        len_slot.copy_from_slice(&len.to_le_bytes());
        Ok(())
    }

    fn write_struct<F>(&mut self, f: F) -> io::Result<()>
    where
        F: FnOnce(&mut Self) -> io::Result<()>,
    {
        pad_to(&mut self.buf, 8);
        f(self)
    }

    fn finish(self) -> Vec<u8> {
        self.buf
    }
}

struct WireReader<'a> {
    endian: Endian,
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    const fn new(endian: Endian, data: &'a [u8]) -> Self {
        Self {
            endian,
            data,
            pos: 0,
        }
    }

    fn align(&mut self, align: usize) -> io::Result<()> {
        let next = align_up(self.pos, align);
        if next > self.data.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus alignment padding",
            ));
        }
        self.pos = next;
        Ok(())
    }

    fn take_exact(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "D-Bus offset overflow")
        })?;
        let slice = self.data.get(self.pos..end).ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated D-Bus payload")
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn take_array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let slice = self.take_exact(N)?;
        <[u8; N]>::try_from(slice).map_err(|_| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated D-Bus fixed field")
        })
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        let [byte] = self.take_array::<1>()?;
        Ok(byte)
    }

    fn read_bool(&mut self) -> io::Result<bool> {
        match self.read_u32()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-boolean D-Bus bool value",
            )),
        }
    }

    fn read_u16(&mut self) -> io::Result<u16> {
        self.align(2)?;
        let raw = self.take_array::<2>()?;
        Ok(self.endian.u16_from_bytes(raw))
    }

    fn read_u32(&mut self) -> io::Result<u32> {
        self.align(4)?;
        let raw = self.take_array::<4>()?;
        Ok(self.endian.u32_from_bytes(raw))
    }

    fn read_i32(&mut self) -> io::Result<i32> {
        let raw = self.read_u32()?;
        Ok(i32::from_ne_bytes(raw.to_ne_bytes()))
    }

    fn read_u64(&mut self) -> io::Result<u64> {
        self.align(8)?;
        let raw = self.take_array::<8>()?;
        Ok(self.endian.u64_from_bytes(raw))
    }

    fn read_string(&mut self) -> io::Result<String> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus string len")
        })?;
        let bytes = self.take_exact(len)?;
        let nul = self.read_u8()?;
        if nul != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing NUL terminator on D-Bus string",
            ));
        }
        String::from_utf8(bytes.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 string"))
    }

    fn read_signature(&mut self) -> io::Result<String> {
        let len = usize::from(self.read_u8()?);
        let bytes = self.take_exact(len)?;
        let nul = self.read_u8()?;
        if nul != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing NUL terminator on D-Bus signature",
            ));
        }
        String::from_utf8(bytes.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 signature"))
    }

    fn read_byte_array(&mut self) -> io::Result<Vec<u8>> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus array len")
        })?;
        Ok(self.take_exact(len)?.to_vec())
    }

    fn read_array<T, F>(&mut self, elem_align: usize, mut f: F) -> io::Result<Vec<T>>
    where
        F: FnMut(&mut Self) -> io::Result<T>,
    {
        let byte_len = usize::try_from(self.read_u32()?).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus array byte_len")
        })?;
        self.align(elem_align)?;
        let end = self.pos.checked_add(byte_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "D-Bus array end overflow")
        })?;
        if end > self.data.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus array",
            ));
        }
        let mut out = Vec::new();
        while self.pos < end {
            let before = self.pos;
            out.push(f(self)?);
            if self.pos <= before || self.pos > end {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed D-Bus array element boundary",
                ));
            }
        }
        if self.pos != end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus array element overran array bounds",
            ));
        }
        Ok(out)
    }

    fn read_struct<T, F>(&mut self, f: F) -> io::Result<T>
    where
        F: FnOnce(&mut Self) -> io::Result<T>,
    {
        self.align(8)?;
        f(self)
    }

    fn skip_variant(&mut self, sig: &str) -> io::Result<()> {
        match sig {
            "y" => {
                let _ = self.read_u8()?;
            }
            "b" => {
                let _ = self.read_bool()?;
            }
            "n" | "q" => {
                let _ = self.read_u16()?;
            }
            "i" | "u" | "h" => {
                let _ = self.read_u32()?;
            }
            "x" | "t" => {
                let _ = self.read_u64()?;
            }
            "s" | "o" => {
                let _ = self.read_string()?;
            }
            "g" => {
                let _ = self.read_signature()?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported D-Bus header variant signature: {sig}"),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct DbusHeaderFields {
    path: Option<String>,
    interface: Option<String>,
    member: Option<String>,
    error_name: Option<String>,
    reply_serial: Option<u32>,
    destination: Option<String>,
    sender: Option<String>,
    signature: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DbusMessage {
    endian: Endian,
    msg_type: u8,
    flags: u8,
    serial: u32,
    fields: DbusHeaderFields,
    body: Vec<u8>,
}

impl DbusMessage {
    fn encode(&self) -> io::Result<Vec<u8>> {
        let body_len = u32::try_from(self.body.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "D-Bus body exceeds u32")
        })?;
        let mut msg = WireWriter::new();
        msg.buf.reserve(64 + self.body.len());
        msg.write_u8(b'l');
        msg.write_u8(self.msg_type);
        msg.write_u8(self.flags);
        msg.write_u8(DBUS_PROTOCOL_VERSION);
        msg.write_u32(body_len);
        msg.write_u32(self.serial);
        // Header fields array starts at byte offset 12, so offset 16 (after u32 byte_len)
        // is already 8-byte aligned without extra padding before field 0.
        msg.write_array(8, |w| {
            if let Some(ref p) = self.fields.path {
                w.write_struct(|sw| {
                    sw.write_u8(HDR_PATH);
                    sw.write_signature("o")?;
                    sw.write_string(p)
                })?;
            }
            if let Some(ref iface) = self.fields.interface {
                w.write_struct(|sw| {
                    sw.write_u8(HDR_INTERFACE);
                    sw.write_signature("s")?;
                    sw.write_string(iface)
                })?;
            }
            if let Some(ref member) = self.fields.member {
                w.write_struct(|sw| {
                    sw.write_u8(HDR_MEMBER);
                    sw.write_signature("s")?;
                    sw.write_string(member)
                })?;
            }
            if let Some(ref err_name) = self.fields.error_name {
                w.write_struct(|sw| {
                    sw.write_u8(HDR_ERROR_NAME);
                    sw.write_signature("s")?;
                    sw.write_string(err_name)
                })?;
            }
            if let Some(reply_serial) = self.fields.reply_serial {
                w.write_struct(|sw| {
                    sw.write_u8(HDR_REPLY_SERIAL);
                    sw.write_signature("u")?;
                    sw.write_u32(reply_serial);
                    Ok(())
                })?;
            }
            if let Some(ref dest) = self.fields.destination {
                w.write_struct(|sw| {
                    sw.write_u8(HDR_DESTINATION);
                    sw.write_signature("s")?;
                    sw.write_string(dest)
                })?;
            }
            if let Some(ref sender) = self.fields.sender {
                w.write_struct(|sw| {
                    sw.write_u8(HDR_SENDER);
                    sw.write_signature("s")?;
                    sw.write_string(sender)
                })?;
            }
            if let Some(ref sig) = self.fields.signature {
                w.write_struct(|sw| {
                    sw.write_u8(HDR_SIGNATURE);
                    sw.write_signature("g")?;
                    sw.write_signature(sig)
                })?;
            }
            Ok(())
        })?;
        pad_to(&mut msg.buf, 8);
        let mut out = msg.finish();
        out.extend_from_slice(&self.body);
        Ok(out)
    }

    fn decode_from_parts(fixed16: [u8; 16], tail: &[u8]) -> io::Result<Self> {
        let endian = Endian::from_byte(fixed16[0])?;
        let msg_type = fixed16[1];
        let flags = fixed16[2];
        let version = fixed16[3];
        if version != DBUS_PROTOCOL_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported D-Bus protocol version",
            ));
        }
        let body_len = usize::try_from(endian.u32_from_bytes([
            fixed16[4],
            fixed16[5],
            fixed16[6],
            fixed16[7],
        ]))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus body len"))?;
        let serial = endian.u32_from_bytes([fixed16[8], fixed16[9], fixed16[10], fixed16[11]]);
        let fields_len = usize::try_from(endian.u32_from_bytes([
            fixed16[12],
            fixed16[13],
            fixed16[14],
            fixed16[15],
        ]))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus fields len"))?;
        let header_total = align_up(16 + fields_len, 8);
        let expected_tail = (header_total - 16) + body_len;
        if tail.len() != expected_tail {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mismatched D-Bus message tail length",
            ));
        }
        let fields_slice = tail.get(..fields_len).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus header fields length exceeds tail",
            )
        })?;
        let mut reader = WireReader::new(endian, fields_slice);
        let mut fields = DbusHeaderFields::default();
        while reader.pos < fields_slice.len() {
            reader.align(8)?;
            if reader.pos >= fields_slice.len() {
                break;
            }
            let code = reader.read_u8()?;
            let sig = reader.read_signature()?;
            match code {
                HDR_PATH if sig == "o" => fields.path = Some(reader.read_string()?),
                HDR_INTERFACE if sig == "s" => fields.interface = Some(reader.read_string()?),
                HDR_MEMBER if sig == "s" => fields.member = Some(reader.read_string()?),
                HDR_ERROR_NAME if sig == "s" => fields.error_name = Some(reader.read_string()?),
                HDR_REPLY_SERIAL if sig == "u" => {
                    fields.reply_serial = Some(reader.read_u32()?);
                }
                HDR_DESTINATION if sig == "s" => {
                    fields.destination = Some(reader.read_string()?);
                }
                HDR_SENDER if sig == "s" => fields.sender = Some(reader.read_string()?),
                HDR_SIGNATURE if sig == "g" => fields.signature = Some(reader.read_signature()?),
                HDR_UNIX_FDS if sig == "u" => reader.skip_variant(&sig)?,
                0..=HDR_UNIX_FDS => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "D-Bus header field code or type mismatch",
                    ));
                }
                _ => reader.skip_variant(&sig)?,
            }
        }
        let body_offset = header_total.checked_sub(16).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus header total")
        })?;
        let body = tail
            .get(body_offset..)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "D-Bus body offset out of bounds")
            })?
            .to_vec();
        Ok(Self {
            endian,
            msg_type,
            flags,
            serial,
            fields,
            body,
        })
    }
}

fn encode_method_call(
    serial: u32,
    dest: &str,
    path: &str,
    iface: &str,
    member: &str,
    signature: Option<&str>,
    body: Vec<u8>,
) -> io::Result<Vec<u8>> {
    DbusMessage {
        endian: Endian::Little,
        msg_type: MSG_METHOD_CALL,
        flags: 0,
        serial,
        fields: DbusHeaderFields {
            path: Some(path.to_owned()),
            interface: Some(iface.to_owned()),
            member: Some(member.to_owned()),
            error_name: None,
            reply_serial: None,
            destination: Some(dest.to_owned()),
            sender: None,
            signature: signature.filter(|s| !s.is_empty()).map(str::to_owned),
        },
        body,
    }
    .encode()
}

type LinkDnsEntry = (i32, Vec<u8>);
type LinkDnsExEntry = (i32, Vec<u8>, u16, String);
type ResolvedHostAddr = (i32, i32, Vec<u8>);
type ResolvedRecordEntry = (i32, u16, u16, Vec<u8>);

#[cfg(target_os = "linux")]
fn encode_method_return(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
    signature: Option<&str>,
    body: Vec<u8>,
) -> io::Result<Vec<u8>> {
    DbusMessage {
        endian: Endian::Little,
        msg_type: MSG_METHOD_RETURN,
        flags: 0,
        serial,
        fields: DbusHeaderFields {
            path: None,
            interface: None,
            member: None,
            error_name: None,
            reply_serial: Some(reply_serial),
            destination: destination.map(str::to_owned),
            sender: None,
            signature: signature.filter(|s| !s.is_empty()).map(str::to_owned),
        },
        body,
    }
    .encode()
}

#[cfg(target_os = "linux")]
fn encode_error_reply(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
    error_name: &str,
    message: &str,
) -> io::Result<Vec<u8>> {
    let mut w = WireWriter::new();
    w.write_string(message)?;
    DbusMessage {
        endian: Endian::Little,
        msg_type: MSG_ERROR,
        flags: 0,
        serial,
        fields: DbusHeaderFields {
            path: None,
            interface: None,
            member: None,
            error_name: Some(error_name.to_owned()),
            reply_serial: Some(reply_serial),
            destination: destination.map(str::to_owned),
            sender: None,
            signature: Some("s".to_owned()),
        },
        body: w.finish(),
    }
    .encode()
}

#[cfg(target_os = "linux")]
fn encode_request_name_body(name: &str, flags: u32) -> io::Result<Vec<u8>> {
    let mut w = WireWriter::new();
    w.write_string(name)?;
    w.write_u32(flags);
    Ok(w.finish())
}

fn decode_set_link_dns_body(endian: Endian, body: &[u8]) -> io::Result<(i32, Vec<LinkDnsEntry>)> {
    let mut r = WireReader::new(endian, body);
    let ifindex = r.read_i32()?;
    let servers = r.read_array(8, |ar| {
        ar.read_struct(|sr| {
            let family = sr.read_i32()?;
            let bytes = sr.read_byte_array()?;
            Ok((family, bytes))
        })
    })?;
    Ok((ifindex, servers))
}

fn decode_set_link_dns_ex_body(
    endian: Endian,
    body: &[u8],
) -> io::Result<(i32, Vec<LinkDnsExEntry>)> {
    let mut r = WireReader::new(endian, body);
    let ifindex = r.read_i32()?;
    let servers = r.read_array(8, |ar| {
        ar.read_struct(|sr| {
            let family = sr.read_i32()?;
            let bytes = sr.read_byte_array()?;
            let port = sr.read_u16()?;
            let name = sr.read_string()?;
            Ok((family, bytes, port, name))
        })
    })?;
    Ok((ifindex, servers))
}

fn decode_set_link_domains_body(
    endian: Endian,
    body: &[u8],
) -> io::Result<(i32, Vec<(String, bool)>)> {
    let mut r = WireReader::new(endian, body);
    let ifindex = r.read_i32()?;
    let domains = r.read_array(8, |ar| {
        ar.read_struct(|sr| {
            let domain = sr.read_string()?;
            let routing_only = sr.read_bool()?;
            Ok((domain, routing_only))
        })
    })?;
    Ok((ifindex, domains))
}

#[cfg(target_os = "linux")]
fn decode_set_link_default_route_body(endian: Endian, body: &[u8]) -> io::Result<(i32, bool)> {
    let mut r = WireReader::new(endian, body);
    Ok((r.read_i32()?, r.read_bool()?))
}

#[cfg(target_os = "linux")]
fn decode_set_link_string_body(endian: Endian, body: &[u8]) -> io::Result<(i32, String)> {
    let mut r = WireReader::new(endian, body);
    Ok((r.read_i32()?, r.read_string()?))
}

#[cfg(target_os = "linux")]
fn decode_resolve_hostname_body(
    endian: Endian,
    body: &[u8],
) -> io::Result<(i32, String, i32, u64)> {
    let mut r = WireReader::new(endian, body);
    Ok((r.read_i32()?, r.read_string()?, r.read_i32()?, r.read_u64()?))
}

fn encode_resolve_hostname_reply(
    addrs: &[ResolvedHostAddr],
    canonical: &str,
    flags: u64,
) -> io::Result<Vec<u8>> {
    let mut w = WireWriter::new();
    w.write_array(8, |aw| {
        for (ifindex, family, bytes) in addrs {
            aw.write_struct(|sw| {
                sw.write_i32(*ifindex);
                sw.write_i32(*family);
                sw.write_byte_array(bytes)
            })?;
        }
        Ok(())
    })?;
    w.write_string(canonical)?;
    w.write_u64(flags);
    Ok(w.finish())
}

#[cfg(target_os = "linux")]
fn decode_resolve_record_body(
    endian: Endian,
    body: &[u8],
) -> io::Result<(i32, String, u16, u16, u64)> {
    let mut r = WireReader::new(endian, body);
    Ok((
        r.read_i32()?,
        r.read_string()?,
        r.read_u16()?,
        r.read_u16()?,
        r.read_u64()?,
    ))
}

fn encode_resolve_record_reply(records: &[ResolvedRecordEntry], flags: u64) -> io::Result<Vec<u8>> {
    let mut w = WireWriter::new();
    w.write_array(8, |aw| {
        for (ifindex, class, rtype, rr_wire) in records {
            aw.write_struct(|sw| {
                sw.write_i32(*ifindex);
                sw.write_u16(*class);
                sw.write_u16(*rtype);
                sw.write_byte_array(rr_wire)
            })?;
        }
        Ok(())
    })?;
    w.write_u64(flags);
    Ok(w.finish())
}

#[cfg(target_os = "linux")]
const fn hex_nibble(n: u8) -> char {
    match n & 0x0f {
        v @ 0..=9 => (b'0' + v) as char,
        v => (b'a' + (v - 10)) as char,
    }
}

#[cfg(target_os = "linux")]
fn hex_encode_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for &b in s.as_bytes() {
        out.push(hex_nibble(b >> 4));
        out.push(hex_nibble(b));
    }
    out
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum DbusTransportTarget {
    UnixPath(String),
    UnixAbstract(String),
}

fn decode_dbus_escaped(raw: &str) -> String {
    let mut rest = raw.as_bytes();
    let mut out = Vec::with_capacity(rest.len());
    while let Some((&b, tail)) = rest.split_first() {
        if b == b'%'
            && let Some((hex_pair, after_hex)) = tail.split_first_chunk::<2>()
            && let Ok(hex) = std::str::from_utf8(hex_pair)
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            rest = after_hex;
            continue;
        }
        out.push(b);
        rest = tail;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_dbus_bus_addresses(spec: &str) -> Vec<DbusTransportTarget> {
    let mut out = Vec::new();
    for entry in spec.split(';') {
        let entry = entry.trim();
        if let Some(params) = entry.strip_prefix("unix:") {
            for kv in params.split(',') {
                if let Some(val) = kv.strip_prefix("path=") {
                    out.push(DbusTransportTarget::UnixPath(decode_dbus_escaped(val)));
                    break;
                }
                if let Some(val) = kv.strip_prefix("abstract=") {
                    out.push(DbusTransportTarget::UnixAbstract(decode_dbus_escaped(val)));
                    break;
                }
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
static ACTIVE_RESOLVED_OWNERS: std::sync::Mutex<Vec<(String, String)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(target_os = "linux")]
struct ActiveResolvedOwnerGuard {
    addr_spec: String,
    unique_name: String,
}

#[cfg(target_os = "linux")]
impl ActiveResolvedOwnerGuard {
    fn register(addr_spec: String, unique_name: String) -> Self {
        let mut guard = ACTIVE_RESOLVED_OWNERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push((addr_spec.clone(), unique_name.clone()));
        Self {
            addr_spec,
            unique_name,
        }
    }

    fn is_self_owned(addr_spec: &str, owner: &str) -> bool {
        let guard = ACTIVE_RESOLVED_OWNERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .any(|(spec, name)| spec == addr_spec && name == owner)
    }
}

#[cfg(target_os = "linux")]
impl Drop for ActiveResolvedOwnerGuard {
    fn drop(&mut self) {
        let mut guard = ACTIVE_RESOLVED_OWNERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pos) = guard
            .iter()
            .position(|(spec, name)| *spec == self.addr_spec && *name == self.unique_name)
        {
            guard.swap_remove(pos);
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) struct ResolvedDbusService {
    stream: UnixStream,
    next_serial: u32,
    state: Arc<ResolvedState>,
    shared: Arc<SharedOwner>,
    owner_guard: ActiveResolvedOwnerGuard,
}

#[cfg(target_os = "linux")]
const INTROSPECT_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node name="/org/freedesktop/resolve1">
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg name="xml_data" type="s" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="property_name" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="GetAll">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="properties" type="a{sv}" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.resolve1.Manager">
    <method name="ResolveHostname">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="family" type="i" direction="in"/>
      <arg name="flags" type="t" direction="in"/>
      <arg name="addresses" type="a(iiay)" direction="out"/>
      <arg name="name" type="s" direction="out"/>
      <arg name="flags" type="t" direction="out"/>
    </method>
    <method name="ResolveRecord">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="class" type="q" direction="in"/>
      <arg name="type" type="q" direction="in"/>
      <arg name="flags" type="t" direction="in"/>
      <arg name="records" type="a(iqqay)" direction="out"/>
      <arg name="flags" type="t" direction="out"/>
    </method>
    <method name="SetLinkDNS">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="addresses" type="a(iay)" direction="in"/>
    </method>
    <method name="SetLinkDNSEx">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="addresses" type="a(iayqs)" direction="in"/>
    </method>
    <method name="SetLinkDomains">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="domains" type="a(sb)" direction="in"/>
    </method>
    <method name="SetLinkDefaultRoute">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="enable" type="b" direction="in"/>
    </method>
    <method name="SetLinkDNSOverTLS">
      <arg name="ifindex" type="i" direction="in"/>
      <arg name="mode" type="s" direction="in"/>
    </method>
    <method name="RevertLink">
      <arg name="ifindex" type="i" direction="in"/>
    </method>
    <method name="FlushCaches"/>
  </interface>
</node>
"#;

#[cfg(target_os = "linux")]
async fn connect_bus_target(target: &DbusTransportTarget) -> io::Result<UnixStream> {
    match target {
        DbusTransportTarget::UnixPath(path) => UnixStream::connect(path).await,
        DbusTransportTarget::UnixAbstract(name) => {
            use std::os::linux::net::SocketAddrExt as _;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
            let std_stream = std::os::unix::net::UnixStream::connect_addr(&addr)?;
            std_stream.set_nonblocking(true)?;
            UnixStream::from_std(std_stream)
        }
    }
}

#[cfg(target_os = "linux")]
async fn authenticate_dbus(stream: &mut UnixStream) -> io::Result<()> {
    let uid_str = weneed_network_source::linux::effective_uid().to_string();
    let uid_hex = hex_encode_ascii(&uid_str);
    stream.write_all(b"\0").await?;
    let auth_cmd = format!("AUTH EXTERNAL {uid_hex}\r\n");
    stream.write_all(auth_cmd.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(&mut *stream);
    let mut line = String::new();
    for _ in 0..4 {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "D-Bus SASL stream closed",
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.starts_with("OK ") {
            break;
        }
        if trimmed.starts_with("DATA") {
            drop(reader);
            stream.write_all(b"DATA\r\n").await?;
            stream.flush().await?;
            reader = BufReader::new(&mut *stream);
            continue;
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("D-Bus SASL authentication failed: {trimmed}"),
        ));
    }
    drop(reader);
    stream.write_all(b"BEGIN\r\n").await?;
    stream.flush().await
}

#[cfg(target_os = "linux")]
async fn read_dbus_message<R: AsyncReadExt + Unpin>(reader: &mut R) -> io::Result<DbusMessage> {
    let mut fixed16 = [0_u8; 16];
    reader.read_exact(&mut fixed16).await?;
    let endian = Endian::from_byte(fixed16[0])?;
    let body_len = usize::try_from(endian.u32_from_bytes([
        fixed16[4],
        fixed16[5],
        fixed16[6],
        fixed16[7],
    ]))
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus body len"))?;
    let fields_len = usize::try_from(endian.u32_from_bytes([
        fixed16[12],
        fixed16[13],
        fixed16[14],
        fixed16[15],
    ]))
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus fields len"))?;
    if body_len > MAX_DBUS_BODY_BYTES || fields_len > 65_536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "D-Bus message exceeds bounded limit",
        ));
    }
    let header_total = align_up(16 + fields_len, 8);
    let tail_len = (header_total - 16) + body_len;
    let mut tail = vec![0_u8; tail_len];
    reader.read_exact(&mut tail).await?;
    DbusMessage::decode_from_parts(fixed16, &tail)
}

#[cfg(target_os = "linux")]
struct DbusCallTarget<'a> {
    dest: &'a str,
    path: &'a str,
    iface: &'a str,
    member: &'a str,
}

#[cfg(target_os = "linux")]
async fn call_object_method(
    stream: &mut UnixStream,
    serial: u32,
    target: DbusCallTarget<'_>,
    signature: Option<&str>,
    body: Vec<u8>,
) -> io::Result<DbusMessage> {
    let wire = encode_method_call(
        serial,
        target.dest,
        target.path,
        target.iface,
        target.member,
        signature,
        body,
    )?;
    stream.write_all(&wire).await?;
    stream.flush().await?;
    loop {
        let msg = read_dbus_message(stream).await?;
        if msg.fields.reply_serial == Some(serial)
            && matches!(msg.msg_type, MSG_METHOD_RETURN | MSG_ERROR)
        {
            return Ok(msg);
        }
    }
}

#[cfg(target_os = "linux")]
async fn call_bus_method(
    stream: &mut UnixStream,
    serial: u32,
    member: &str,
    signature: Option<&str>,
    body: Vec<u8>,
) -> io::Result<DbusMessage> {
    call_object_method(
        stream,
        serial,
        DbusCallTarget {
            dest: "org.freedesktop.DBus",
            path: "/org/freedesktop/DBus",
            iface: "org.freedesktop.DBus",
            member,
        },
        signature,
        body,
    )
    .await
}

#[cfg(target_os = "linux")]
fn system_dbus_addr_spec(prefer_server_override: bool) -> String {
    if prefer_server_override
        && let Ok(val) = std::env::var("WENEED_RESOLVED_DBUS_ADDRESS")
        && !val.trim().is_empty()
    {
        return val;
    }
    if !prefer_server_override
        && let Ok(val) = std::env::var("WENEED_SYSTEM_RESOLVED_DBUS_ADDRESS")
        && !val.trim().is_empty()
    {
        return val;
    }
    std::env::var("DBUS_SYSTEM_BUS_ADDRESS")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "unix:path=/run/dbus/system_bus_socket".to_owned())
}

#[cfg(target_os = "linux")]
async fn open_system_resolved_client(
    connect_timeout: std::time::Duration,
    allow_self_service: bool,
) -> io::Result<(UnixStream, u32)> {
    let addr_spec = system_dbus_addr_spec(false);
    let targets = parse_dbus_bus_addresses(&addr_spec);
    if targets.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no supported unix: transport in D-Bus system bus address",
        ));
    }
    let connect_fut = async {
        let mut last_err = None;
        let mut stream = None;
        for target in &targets {
            match connect_bus_target(target).await {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(err) => last_err = Some(err),
            }
        }
        let mut stream = stream.ok_or_else(|| {
            last_err.unwrap_or_else(|| io::Error::other("D-Bus connect failed"))
        })?;
        authenticate_dbus(&mut stream).await?;
        let hello = call_bus_method(&mut stream, 1, "Hello", None, Vec::new()).await?;
        if hello.msg_type != MSG_METHOD_RETURN {
            return Err(io::Error::other("org.freedesktop.DBus.Hello failed"));
        }
        let mut serial = 2_u32;
        if !allow_self_service {
            let mut w = WireWriter::new();
            w.write_string("org.freedesktop.resolve1")?;
            let owner_reply = call_bus_method(
                &mut stream,
                serial,
                "GetNameOwner",
                Some("s"),
                w.finish(),
            )
            .await?;
            serial += 1;
            if owner_reply.msg_type == MSG_METHOD_RETURN {
                let mut r = WireReader::new(owner_reply.endian, &owner_reply.body);
                if let Ok(owner) = r.read_string()
                    && ActiveResolvedOwnerGuard::is_self_owned(&addr_spec, &owner)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "systemd-resolved D-Bus name is owned by active Weneed Core service",
                    ));
                }
            }
        }
        Ok((stream, serial))
    };
    if connect_timeout.is_zero() {
        connect_fut.await
    } else {
        tokio::time::timeout(connect_timeout, connect_fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "systemd-resolved D-Bus connect timed out"))?
    }
}

#[cfg(target_os = "linux")]
fn dbus_error_to_io(reply: &DbusMessage) -> io::Error {
    let err_name = reply
        .fields
        .error_name
        .as_deref()
        .unwrap_or("org.freedesktop.DBus.Error.Failed");
    let detail = WireReader::new(reply.endian, &reply.body)
        .read_string()
        .unwrap_or_default();
    let msg = if detail.is_empty() {
        err_name.to_owned()
    } else {
        format!("{err_name}: {detail}")
    };
    io::Error::other(msg)
}

#[cfg(target_os = "linux")]
pub(super) async fn resolve_record_via_dbus(
    ifindex: i32,
    name: &str,
    class: u16,
    rtype: u16,
    flags: u64,
    connect_timeout: std::time::Duration,
    io_timeout: std::time::Duration,
) -> io::Result<(Vec<ResolvedRecordEntry>, u64)> {
    let (mut stream, serial) = open_system_resolved_client(connect_timeout, false).await?;
    let mut w = WireWriter::new();
    w.write_i32(ifindex);
    w.write_string(name)?;
    w.write_u16(class);
    w.write_u16(rtype);
    w.write_u64(flags);
    let fut = call_object_method(
        &mut stream,
        serial,
        DbusCallTarget {
            dest: "org.freedesktop.resolve1",
            path: "/org/freedesktop/resolve1",
            iface: "org.freedesktop.resolve1.Manager",
            member: "ResolveRecord",
        },
        Some("isqqt"),
        w.finish(),
    );
    let reply = if io_timeout.is_zero() {
        fut.await?
    } else {
        tokio::time::timeout(io_timeout, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ResolveRecord D-Bus timed out"))??
    };
    if reply.msg_type == MSG_ERROR {
        return Err(dbus_error_to_io(&reply));
    }
    let mut r = WireReader::new(reply.endian, &reply.body);
    let records = r.read_array(8, |er| {
        er.read_struct(|sr| {
            Ok((
                sr.read_i32()?,
                sr.read_u16()?,
                sr.read_u16()?,
                sr.read_byte_array()?,
            ))
        })
    })?;
    let out_flags = r.read_u64()?;
    Ok((records, out_flags))
}

#[cfg(target_os = "linux")]
pub(super) async fn resolve_hostname_via_dbus(
    ifindex: i32,
    name: &str,
    family: i32,
    flags: u64,
    connect_timeout: std::time::Duration,
    io_timeout: std::time::Duration,
) -> io::Result<(Vec<ResolvedHostAddr>, String, u64)> {
    let (mut stream, serial) = open_system_resolved_client(connect_timeout, false).await?;
    let mut w = WireWriter::new();
    w.write_i32(ifindex);
    w.write_string(name)?;
    w.write_i32(family);
    w.write_u64(flags);
    let fut = call_object_method(
        &mut stream,
        serial,
        DbusCallTarget {
            dest: "org.freedesktop.resolve1",
            path: "/org/freedesktop/resolve1",
            iface: "org.freedesktop.resolve1.Manager",
            member: "ResolveHostname",
        },
        Some("isit"),
        w.finish(),
    );
    let reply = if io_timeout.is_zero() {
        fut.await?
    } else {
        tokio::time::timeout(io_timeout, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ResolveHostname D-Bus timed out"))??
    };
    if reply.msg_type == MSG_ERROR {
        return Err(dbus_error_to_io(&reply));
    }
    let mut r = WireReader::new(reply.endian, &reply.body);
    let addrs = r.read_array(8, |er| {
        er.read_struct(|sr| Ok((sr.read_i32()?, sr.read_i32()?, sr.read_byte_array()?)))
    })?;
    let canonical = r.read_string()?;
    let out_flags = r.read_u64()?;
    Ok((addrs, canonical, out_flags))
}

#[cfg(target_os = "linux")]
pub(super) async fn query_resolved_domains_via_dbus(
    timeout: std::time::Duration,
) -> io::Result<Vec<(i32, String, bool)>> {
    let (mut stream, serial) = open_system_resolved_client(timeout, false).await?;
    let mut w = WireWriter::new();
    w.write_string("org.freedesktop.resolve1.Manager")?;
    w.write_string("Domains")?;
    let reply = tokio::time::timeout(
        timeout,
        call_object_method(
            &mut stream,
            serial,
            DbusCallTarget {
                dest: "org.freedesktop.resolve1",
                path: "/org/freedesktop/resolve1",
                iface: "org.freedesktop.DBus.Properties",
                member: "Get",
            },
            Some("ss"),
            w.finish(),
        ),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "systemd-resolved Domains query timed out"))??;
    if reply.msg_type == MSG_ERROR {
        return Err(dbus_error_to_io(&reply));
    }
    let mut r = WireReader::new(reply.endian, &reply.body);
    let sig = r.read_signature()?;
    if sig != "a(isb)" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected Domains property signature: {sig}"),
        ));
    }
    r.read_array(8, |er| {
        er.read_struct(|sr| Ok((sr.read_i32()?, sr.read_string()?, sr.read_bool()?)))
    })
}

#[cfg(target_os = "linux")]
pub(super) async fn query_resolved_dns_servers_via_dbus(
    timeout: std::time::Duration,
) -> io::Result<Vec<(i32, std::net::IpAddr, u16)>> {
    let (mut stream, mut serial) = open_system_resolved_client(timeout, false).await?;
    let mut w = WireWriter::new();
    w.write_string("org.freedesktop.resolve1.Manager")?;
    w.write_string("DNSEx")?;
    let reply = tokio::time::timeout(
        timeout,
        call_object_method(
            &mut stream,
            serial,
            DbusCallTarget {
                dest: "org.freedesktop.resolve1",
                path: "/org/freedesktop/resolve1",
                iface: "org.freedesktop.DBus.Properties",
                member: "Get",
            },
            Some("ss"),
            w.finish(),
        ),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "systemd-resolved DNSEx query timed out"))??;
    if reply.msg_type == MSG_METHOD_RETURN {
        let mut r = WireReader::new(reply.endian, &reply.body);
        if r.read_signature()? == "a(iiayqs)" {
            let rows = r.read_array(8, |er| {
                er.read_struct(|sr| {
                    Ok((
                        sr.read_i32()?,
                        sr.read_i32()?,
                        sr.read_byte_array()?,
                        sr.read_u16()?,
                        sr.read_string()?,
                    ))
                })
            })?;
            let mut out = Vec::new();
            for (ifindex, family, bytes, port, _) in rows {
                if let Some(ip) = decode_dbus_ip(family, &bytes) {
                    out.push((ifindex, ip, if port == 0 { 53 } else { port }));
                }
            }
            return Ok(out);
        }
    }
    serial += 1;
    let mut w = WireWriter::new();
    w.write_string("org.freedesktop.resolve1.Manager")?;
    w.write_string("DNS")?;
    let reply = tokio::time::timeout(
        timeout,
        call_object_method(
            &mut stream,
            serial,
            DbusCallTarget {
                dest: "org.freedesktop.resolve1",
                path: "/org/freedesktop/resolve1",
                iface: "org.freedesktop.DBus.Properties",
                member: "Get",
            },
            Some("ss"),
            w.finish(),
        ),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "systemd-resolved DNS query timed out"))??;
    if reply.msg_type == MSG_ERROR {
        return Err(dbus_error_to_io(&reply));
    }
    let mut r = WireReader::new(reply.endian, &reply.body);
    if r.read_signature()? != "a(iiay)" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected DNS property signature",
        ));
    }
    let rows = r.read_array(8, |er| {
        er.read_struct(|sr| Ok((sr.read_i32()?, sr.read_i32()?, sr.read_byte_array()?)))
    })?;
    let mut out = Vec::new();
    for (ifindex, family, bytes) in rows {
        if let Some(ip) = decode_dbus_ip(family, &bytes) {
            out.push((ifindex, ip, 53));
        }
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
fn decode_dbus_ip(family: i32, bytes: &[u8]) -> Option<std::net::IpAddr> {
    match (family, bytes.len()) {
        (2, 4) => Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
            <[u8; 4]>::try_from(bytes).ok()?,
        ))),
        (10, 16) => Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes).ok()?,
        ))),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
pub(super) async fn start_service(
    state: Arc<ResolvedState>,
    shared: Arc<SharedOwner>,
) -> io::Result<ResolvedDbusService> {
    let addr_spec = system_dbus_addr_spec(true);
    let targets = parse_dbus_bus_addresses(&addr_spec);
    if targets.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no supported unix: transport in D-Bus system bus address",
        ));
    }

    let mut last_err = None;
    let mut stream = None;
    for target in &targets {
        match connect_bus_target(target).await {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        last_err.unwrap_or_else(|| io::Error::other("D-Bus connect failed"))
    })?;

    authenticate_dbus(&mut stream).await?;

    let hello_reply = call_bus_method(&mut stream, 1, "Hello", None, Vec::new()).await?;
    if hello_reply.msg_type != MSG_METHOD_RETURN {
        return Err(io::Error::other("org.freedesktop.DBus.Hello failed"));
    }
    let unique_name = WireReader::new(hello_reply.endian, &hello_reply.body)
        .read_string()
        .unwrap_or_default();

    let req_body = encode_request_name_body(
        "org.freedesktop.resolve1",
        DBUS_NAME_FLAG_DO_NOT_QUEUE,
    )?;
    let req_reply = call_bus_method(
        &mut stream,
        2,
        "RequestName",
        Some("su"),
        req_body,
    )
    .await?;
    if req_reply.msg_type != MSG_METHOD_RETURN {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "org.freedesktop.DBus.RequestName rejected org.freedesktop.resolve1",
        ));
    }
    let mut r = WireReader::new(req_reply.endian, &req_reply.body);
    let reply_code = r.read_u32()?;
    if reply_code != DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("org.freedesktop.resolve1 already owned (reply={reply_code})"),
        ));
    }

    let owner_guard = ActiveResolvedOwnerGuard::register(addr_spec, unique_name);

    Ok(ResolvedDbusService {
        stream,
        next_serial: 3,
        state,
        shared,
        owner_guard,
    })
}

#[cfg(target_os = "linux")]
impl ResolvedDbusService {
    pub(super) async fn run(self, mut cancellation: watch::Receiver<bool>) {
        let _owner_guard = self.owner_guard;
        let (mut reader, writer) = self.stream.into_split();
        let writer = Arc::new(tokio::sync::Mutex::new(writer));
        let serial_alloc = Arc::new(std::sync::atomic::AtomicU32::new(self.next_serial));
        let mut workers = tokio::task::JoinSet::new();

        loop {
            if *cancellation.borrow() {
                break;
            }
            while workers.try_join_next().is_some() {}
            let msg = tokio::select! {
                biased;
                _ = cancellation.changed() => break,
                res = read_dbus_message(&mut reader) => {
                    let Ok(msg) = res else { break };
                    msg
                }
            };
            if msg.msg_type != MSG_METHOD_CALL {
                continue;
            }
            let reply_serial = msg.serial;
            let destination = msg.fields.sender.clone();
            let path = msg.fields.path.as_deref().unwrap_or("");
            let iface = msg.fields.interface.as_deref().unwrap_or("");
            let member = msg.fields.member.as_deref().unwrap_or("");

            if iface == "org.freedesktop.resolve1.Manager"
                && path == "/org/freedesktop/resolve1"
                && matches!(member, "ResolveHostname" | "ResolveRecord")
            {
                let writer = Arc::clone(&writer);
                let serial_alloc = Arc::clone(&serial_alloc);
                let shared = Arc::clone(&self.shared);
                let is_hostname = member == "ResolveHostname";
                let body = msg.body;
                let endian = msg.endian;
                workers.spawn(async move {
                    let wire = if is_hostname {
                        handle_resolve_hostname(
                            endian,
                            &body,
                            shared,
                            serial_alloc.fetch_add(1, std::sync::atomic::Ordering::AcqRel),
                            reply_serial,
                            destination.as_deref(),
                        )
                        .await
                    } else {
                        handle_resolve_record(
                            endian,
                            &body,
                            shared,
                            serial_alloc.fetch_add(1, std::sync::atomic::Ordering::AcqRel),
                            reply_serial,
                            destination.as_deref(),
                        )
                        .await
                    };
                    if let Ok(bytes) = wire {
                        let mut guard = writer.lock().await;
                        let _ = guard.write_all(&bytes).await;
                        let _ = guard.flush().await;
                    }
                });
                continue;
            }

            let serial = serial_alloc.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            let reply_wire = dispatch_sync_method(
                &self.state,
                &msg,
                serial,
                reply_serial,
                destination.as_deref(),
            );
            if let Ok(bytes) = reply_wire {
                let mut guard = writer.lock().await;
                if guard.write_all(&bytes).await.is_err() {
                    break;
                }
                let _ = guard.flush().await;
            }
        }

        workers.abort_all();
        while workers.join_next().await.is_some() {}
    }
}

#[cfg(target_os = "linux")]
fn encode_invalid_args_or_ok(
    res: io::Result<()>,
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
) -> io::Result<Vec<u8>> {
    match res {
        Ok(()) => encode_method_return(serial, reply_serial, destination, None, Vec::new()),
        Err(err) => encode_error_reply(
            serial,
            reply_serial,
            destination,
            "org.freedesktop.DBus.Error.InvalidArgs",
            &err.to_string(),
        ),
    }
}

#[cfg(target_os = "linux")]
fn dispatch_manager_sync_method(
    state: &ResolvedState,
    member: &str,
    msg: &DbusMessage,
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
) -> Option<io::Result<Vec<u8>>> {
    let result = match member {
        "SetLinkDNS" => decode_set_link_dns_body(msg.endian, &msg.body)
            .map(|(ifindex, entries)| state.set_link_dns(ifindex, entries)),
        "SetLinkDNSEx" => decode_set_link_dns_ex_body(msg.endian, &msg.body)
            .map(|(ifindex, entries)| state.set_link_dns_ex(ifindex, entries)),
        "SetLinkDomains" => decode_set_link_domains_body(msg.endian, &msg.body)
            .map(|(ifindex, domains)| state.set_link_domains(ifindex, domains)),
        "SetLinkDefaultRoute" => decode_set_link_default_route_body(msg.endian, &msg.body)
            .map(|(ifindex, default_route)| state.set_link_default_route(ifindex, default_route)),
        "SetLinkDNSOverTLS" => decode_set_link_string_body(msg.endian, &msg.body)
            .map(|(ifindex, mode)| state.set_link_dot(ifindex, &mode)),
        "SetLinkLLMNR" | "SetLinkMulticastDNS" | "SetLinkDNSSEC" => {
            decode_set_link_string_body(msg.endian, &msg.body).map(|_| ())
        }
        "SetLinkDNSSECNegativeTrustAnchors" => Ok(()),
        "RevertLink" => WireReader::new(msg.endian, &msg.body)
            .read_i32()
            .map(|ifindex| state.revert_link(ifindex)),
        "FlushCaches" | "ResetServerFeatures" => {
            state.bump_generation();
            Ok(())
        }
        _ => return None,
    };
    Some(encode_invalid_args_or_ok(
        result,
        serial,
        reply_serial,
        destination,
    ))
}

#[cfg(target_os = "linux")]
fn dispatch_sync_method(
    state: &ResolvedState,
    msg: &DbusMessage,
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
) -> io::Result<Vec<u8>> {
    let iface = msg.fields.interface.as_deref().unwrap_or("");
    let member = msg.fields.member.as_deref().unwrap_or("");

    if iface == "org.freedesktop.resolve1.Manager"
        && let Some(reply) =
            dispatch_manager_sync_method(state, member, msg, serial, reply_serial, destination)
    {
        return reply;
    }

    match (iface, member) {
        ("org.freedesktop.DBus.Introspectable", "Introspect") => {
            let mut w = WireWriter::new();
            w.write_string(INTROSPECT_XML)?;
            encode_method_return(serial, reply_serial, destination, Some("s"), w.finish())
        }
        ("org.freedesktop.DBus.Properties", "GetAll") => {
            let mut w = WireWriter::new();
            w.write_array(8, |_| Ok(()))?;
            encode_method_return(serial, reply_serial, destination, Some("a{sv}"), w.finish())
        }
        ("org.freedesktop.DBus.Properties", "Get") => encode_error_reply(
            serial,
            reply_serial,
            destination,
            "org.freedesktop.DBus.Error.UnknownProperty",
            "unknown property",
        ),
        _ => encode_error_reply(
            serial,
            reply_serial,
            destination,
            "org.freedesktop.DBus.Error.UnknownMethod",
            &format!("unknown D-Bus method {iface}.{member}"),
        ),
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct ReplyMeta<'a> {
    serial: u32,
    reply_serial: u32,
    destination: Option<&'a str>,
}

#[cfg(target_os = "linux")]
fn encode_hostname_reply(
    ifindex: i32,
    family: i32,
    ips: Vec<std::net::IpAddr>,
    canonical: &str,
    meta: ReplyMeta<'_>,
) -> io::Result<Vec<u8>> {
    let addr_ifindex = ifindex.max(0);
    let mut entries = Vec::with_capacity(ips.len());
    for ip in ips {
        match (family, ip.to_canonical()) {
            (0 | 2, std::net::IpAddr::V4(v4)) => {
                entries.push((addr_ifindex, 2_i32, v4.octets().to_vec()));
            }
            (0 | 10, std::net::IpAddr::V6(v6)) => {
                entries.push((addr_ifindex, 10_i32, v6.octets().to_vec()));
            }
            _ => {}
        }
    }
    if entries.is_empty() {
        return encode_error_reply(
            meta.serial,
            meta.reply_serial,
            meta.destination,
            "org.freedesktop.resolve1.NoSuchRR",
            "no addresses resolved for host",
        );
    }
    let reply_body = encode_resolve_hostname_reply(&entries, canonical, encode_dbus_reply_flags(false))?;
    encode_method_return(
        meta.serial,
        meta.reply_serial,
        meta.destination,
        Some("a(iiay)st"),
        reply_body,
    )
}

#[cfg(target_os = "linux")]
async fn handle_resolve_hostname(
    endian: Endian,
    body: &[u8],
    shared: Arc<SharedOwner>,
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
) -> io::Result<Vec<u8>> {
    let (ifindex, name, family, _flags) = match decode_resolve_hostname_body(endian, body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return encode_error_reply(
                serial,
                reply_serial,
                destination,
                "org.freedesktop.DBus.Error.InvalidArgs",
                &err.to_string(),
            );
        }
    };
    let query = match family {
        0 => ResolveQuery::BOTH,
        2 => ResolveQuery::IPV4,
        10 => ResolveQuery::IPV6,
        _ => {
            return encode_error_reply(
                serial,
                reply_serial,
                destination,
                "org.freedesktop.DBus.Error.InvalidArgs",
                "unsupported address family",
            );
        }
    };
    let canonical = normalize_query_domain(&name);
    if DomainName::new(canonical.clone()).is_err() {
        return encode_error_reply(
            serial,
            reply_serial,
            destination,
            "org.freedesktop.DBus.Error.InvalidArgs",
            "invalid hostname",
        );
    }

    let lookup_res = tokio::task::spawn_blocking(move || {
        let cancel = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        shared
            .submit_lookup_with_context(
                canonical.clone().into_boxed_str(),
                query,
                LookupRoute::default(),
                Some(LookupContext {
                    deadline,
                    cancellation: cancel,
                    resolver_scope: None,
                }),
            )
            .map(|ips| (ips, canonical))
    })
    .await;

    let meta = ReplyMeta {
        serial,
        reply_serial,
        destination,
    };
    match lookup_res {
        Ok(Ok((ips, canonical))) => {
            encode_hostname_reply(ifindex, family, ips, &canonical, meta)
        }
        Ok(Err(failure)) => {
            let (err_name, msg) = map_lookup_failure_to_dbus(failure);
            encode_error_reply(serial, reply_serial, destination, err_name, msg)
        }
        Err(_) => encode_error_reply(
            serial,
            reply_serial,
            destination,
            "org.freedesktop.DBus.Error.Failed",
            "hostname lookup task failed",
        ),
    }
}

#[cfg(target_os = "linux")]
fn encode_record_outcome_reply(
    ifindex: i32,
    rcode: u16,
    records: Option<&super::wire_records::RecordResponse>,
    meta: ReplyMeta<'_>,
) -> io::Result<Vec<u8>> {
    if rcode == 3 {
        return encode_error_reply(
            meta.serial,
            meta.reply_serial,
            meta.destination,
            "org.freedesktop.resolve1.DnsError.NXDOMAIN",
            "NXDOMAIN",
        );
    }
    if rcode != 0 {
        return encode_error_reply(
            meta.serial,
            meta.reply_serial,
            meta.destination,
            "org.freedesktop.resolve1.DnsError.SERVFAIL",
            "record lookup failed",
        );
    }
    let Some(records) = records else {
        return encode_error_reply(
            meta.serial,
            meta.reply_serial,
            meta.destination,
            "org.freedesktop.resolve1.NoSuchRR",
            "no records returned",
        );
    };
    let rr_ifindex = ifindex.max(0);
    let mut out = Vec::new();
    for rr in &records.sections[0] {
        let mut wire_rr = Vec::with_capacity(rr.owner.len() + 10 + rr.rdata.len());
        wire_rr.extend_from_slice(&rr.owner);
        wire_rr.extend_from_slice(&rr.kind.to_be_bytes());
        wire_rr.extend_from_slice(&rr.class.to_be_bytes());
        wire_rr.extend_from_slice(&rr.ttl.to_be_bytes());
        let rdlen = u16::try_from(rr.rdata.len()).unwrap_or(u16::MAX);
        wire_rr.extend_from_slice(&rdlen.to_be_bytes());
        let rdata_slice = rr
            .rdata
            .get(..usize::from(rdlen))
            .unwrap_or(rr.rdata.as_ref());
        wire_rr.extend_from_slice(rdata_slice);
        out.push((rr_ifindex, rr.class, rr.kind, wire_rr));
    }
    if out.is_empty() {
        return encode_error_reply(
            meta.serial,
            meta.reply_serial,
            meta.destination,
            "org.freedesktop.resolve1.NoSuchRR",
            "empty answer section",
        );
    }
    let reply_flags = encode_dbus_reply_flags(records.has_authenticated_data());
    let reply_body = encode_resolve_record_reply(&out, reply_flags)?;
    encode_method_return(
        meta.serial,
        meta.reply_serial,
        meta.destination,
        Some("a(iqqay)t"),
        reply_body,
    )
}

#[cfg(target_os = "linux")]
async fn handle_resolve_record(
    endian: Endian,
    body: &[u8],
    shared: Arc<SharedOwner>,
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
) -> io::Result<Vec<u8>> {
    let (ifindex, name, class, rtype, flags) = match decode_resolve_record_body(endian, body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return encode_error_reply(
                serial,
                reply_serial,
                destination,
                "org.freedesktop.DBus.Error.InvalidArgs",
                &err.to_string(),
            );
        }
    };
    let canonical = if name == "." {
        ".".to_owned()
    } else {
        normalize_query_domain(&name)
    };
    let mut wire_name = Vec::new();
    if canonical == "." {
        wire_name.push(0);
    } else if encode_name(&canonical, &mut wire_name).is_err() {
        return encode_error_reply(
            serial,
            reply_serial,
            destination,
            "org.freedesktop.DBus.Error.InvalidArgs",
            "invalid domain name",
        );
    }
    let question = RecordQuestion {
        name: wire_name.into_boxed_slice(),
        kind: rtype,
        class,
        recursion_desired: true,
        checking_disabled: false,
        authentic_data_requested: false,
        edns: true,
        dnssec_ok: (flags & 0x8) != 0,
        client_subnet: None,
        non_simple: !matches!(rtype, 1 | 28),
        edns_options: None,
    };
    let lookup_res = tokio::task::spawn_blocking(move || {
        let cancel = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        shared.submit_record_lookup(
            canonical.into_boxed_str(),
            question,
            None,
            deadline,
            &cancel,
            None,
        )
    })
    .await;

    let meta = ReplyMeta {
        serial,
        reply_serial,
        destination,
    };
    match lookup_res {
        Ok(Ok(outcome)) => {
            encode_record_outcome_reply(ifindex, outcome.rcode, outcome.records.as_deref(), meta)
        }
        Ok(Err(failure)) => {
            let (err_name, msg) = map_lookup_failure_to_dbus(failure);
            encode_error_reply(serial, reply_serial, destination, err_name, msg)
        }
        Err(_) => encode_error_reply(
            serial,
            reply_serial,
            destination,
            "org.freedesktop.DBus.Error.Failed",
            "record lookup task failed",
        ),
    }
}

#[cfg(target_os = "linux")]
fn map_lookup_failure_to_dbus(failure: LookupFailure) -> (&'static str, &'static str) {
    let err_name = match failure {
        LookupFailure::ResponseCode(3) => "org.freedesktop.resolve1.DnsError.NXDOMAIN",
        LookupFailure::EmptyResponse => "org.freedesktop.resolve1.NoSuchRR",
        LookupFailure::NoUpstream => "org.freedesktop.resolve1.NoNameServers",
        LookupFailure::DeadlineExceeded => "org.freedesktop.DBus.Error.Timeout",
        _ => "org.freedesktop.resolve1.DnsError.SERVFAIL",
    };
    (err_name, failure.message())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_wire(bytes: &[u8]) -> io::Result<DbusMessage> {
        let fixed = <[u8; 16]>::try_from(&bytes[..16]).expect("16-byte header");
        DbusMessage::decode_from_parts(fixed, &bytes[16..])
    }

    #[test]
    fn dbus_message_header_and_empty_struct_arrays_roundtrip() {
        // D-Bus array alignment rule: an empty `a(iiay)` still emits 8-byte alignment
        // after the 4-byte `0` length prefix before the trailing `st`.
        let empty_reply = encode_resolve_hostname_reply(&[], "corp.example", 9).unwrap();
        // Offset 0..4: len=0, 4..8: zero pad to 8, 8..25: "corp.example" (4+12+1=17),
        // 25..32: zero pad to 8, 32..40: u64=9 => 40 bytes total.
        assert_eq!(empty_reply.len(), 40);
        assert_eq!(&empty_reply[..8], &[0; 8]);
        let mut r = WireReader::new(Endian::Little, &empty_reply);
        let addrs = r
            .read_array(8, |ar| {
                ar.read_struct(|sr| Ok((sr.read_i32()?, sr.read_i32()?, sr.read_byte_array()?)))
            })
            .unwrap();
        assert_eq!(addrs, Vec::<(i32, i32, Vec<u8>)>::new());
        assert_eq!(r.read_string().unwrap(), "corp.example");
        assert_eq!(r.read_u64().unwrap(), 9);
    }

    #[test]
    fn dbus_set_link_dns_and_domains_encode_decode_roundtrip() {
        let mut w = WireWriter::new();
        w.write_i32(7);
        w.write_array(8, |aw| {
            aw.write_struct(|sw| {
                sw.write_i32(2);
                sw.write_byte_array(&[10, 20, 0, 2])
            })?;
            aw.write_struct(|sw| {
                sw.write_i32(10);
                sw.write_byte_array(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
            })
        })
        .unwrap();
        let raw = encode_method_call(
            42,
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.resolve1.Manager",
            "SetLinkDNS",
            Some("ia(iay)"),
            w.finish(),
        )
        .unwrap();
        let decoded = decode_wire(&raw).unwrap();
        assert_eq!(decoded.serial, 42);
        assert_eq!(decoded.fields.member.as_deref(), Some("SetLinkDNS"));
        let (ifindex, entries) = decode_set_link_dns_body(decoded.endian, &decoded.body).unwrap();
        assert_eq!(ifindex, 7);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], (2, vec![10, 20, 0, 2]));
        assert_eq!(entries[1].0, 10);

        let mut wd = WireWriter::new();
        wd.write_i32(7);
        wd.write_array(8, |aw| {
            aw.write_struct(|sw| {
                sw.write_string("corp.internal")?;
                sw.write_bool(true);
                Ok(())
            })
        })
        .unwrap();
        let (d_ifindex, doms) = decode_set_link_domains_body(Endian::Little, &wd.finish()).unwrap();
        assert_eq!(d_ifindex, 7);
        assert_eq!(doms, vec![("corp.internal".to_owned(), true)]);

        let mut empty_dom = WireWriter::new();
        empty_dom.write_i32(7);
        empty_dom.write_array(8, |_| Ok(())).unwrap();
        let (ed_ifindex, edoms) =
            decode_set_link_domains_body(Endian::Little, &empty_dom.finish()).unwrap();
        assert_eq!(ed_ifindex, 7);
        assert_eq!(edoms, Vec::<(String, bool)>::new());
    }

    #[test]
    fn dbus_resolve_record_and_dns_ex_and_address_parser() {
        let rr = vec![3, b'f', b'o', b'o', 0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 4, 3, b'b', b'a', b'r'];
        let encoded = encode_resolve_record_reply(&[(3, 1, 16, rr.clone())], 1).unwrap();
        let mut r = WireReader::new(Endian::Little, &encoded);
        let records = r
            .read_array(8, |ar| {
                ar.read_struct(|sr| {
                    Ok((
                        sr.read_i32()?,
                        sr.read_u16()?,
                        sr.read_u16()?,
                        sr.read_byte_array()?,
                    ))
                })
            })
            .unwrap();
        assert_eq!(records, vec![(3, 1, 16, rr)]);
        assert_eq!(r.read_u64().unwrap(), 1);

        let mut wex = WireWriter::new();
        wex.write_i32(5);
        wex.write_array(8, |aw| {
            aw.write_struct(|sw| {
                sw.write_i32(2);
                sw.write_byte_array(&[1, 1, 1, 1])?;
                sw.write_u16(853);
                sw.write_string("cloudflare-dns.com")
            })
        })
        .unwrap();
        let (ex_if, ex_entries) =
            decode_set_link_dns_ex_body(Endian::Little, &wex.finish()).unwrap();
        assert_eq!(ex_if, 5);
        assert_eq!(
            ex_entries,
            vec![(2, vec![1, 1, 1, 1], 853, "cloudflare-dns.com".to_owned())]
        );

        let parsed = parse_dbus_bus_addresses(
            "tcp:host=127.0.0.1;unix:path=/tmp/test%20bus.sock,guid=1234;unix:abstract=/tmp/dbus-abs",
        );
        assert_eq!(
            parsed,
            vec![
                DbusTransportTarget::UnixPath("/tmp/test bus.sock".to_owned()),
                DbusTransportTarget::UnixAbstract("/tmp/dbus-abs".to_owned()),
            ]
        );
    }

    #[test]
    fn dbus_flags_confirm_dnssec_authenticated_enforces_exact_provenance() {
        // Positive cases: DNSSEC-authenticated unicast DNS (direct, cached, trust anchor).
        assert!(dbus_flags_confirm_dnssec_authenticated(
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED
        ));
        assert!(dbus_flags_confirm_dnssec_authenticated(
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_FROM_NETWORK
        ));
        assert!(dbus_flags_confirm_dnssec_authenticated(
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_FROM_CACHE
        ));
        assert!(dbus_flags_confirm_dnssec_authenticated(
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_FROM_TRUST_ANCHOR
        ));

        // Negative cases: unauthenticated, bit-0-only (SD_RESOLVED_DNS without AUTHENTICATED),
        // missing SD_RESOLVED_DNS, local/synthetic/zone/LLMNR/mDNS provenance.
        assert!(!dbus_flags_confirm_dnssec_authenticated(0));
        assert!(!dbus_flags_confirm_dnssec_authenticated(SD_RESOLVED_DNS));
        assert!(!dbus_flags_confirm_dnssec_authenticated(
            SD_RESOLVED_AUTHENTICATED
        ));
        assert!(!dbus_flags_confirm_dnssec_authenticated(
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_SYNTHETIC
        ));
        assert!(!dbus_flags_confirm_dnssec_authenticated(
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_FROM_ZONE
        ));
        assert!(!dbus_flags_confirm_dnssec_authenticated(
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_MDNS_IPV4
        ));
        assert!(!dbus_flags_confirm_dnssec_authenticated(
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_MDNS_IPV6
        ));
        assert!(!dbus_flags_confirm_dnssec_authenticated(
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_LLMNR_IPV4
        ));
        assert!(!dbus_flags_confirm_dnssec_authenticated(
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_LLMNR_IPV6
        ));

        // Server-side reply flag encoder parity.
        assert_eq!(encode_dbus_reply_flags(false), SD_RESOLVED_DNS);
        assert!(!dbus_flags_confirm_dnssec_authenticated(
            encode_dbus_reply_flags(false)
        ));
        assert_eq!(
            encode_dbus_reply_flags(true),
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED
        );
        assert!(dbus_flags_confirm_dnssec_authenticated(
            encode_dbus_reply_flags(true)
        ));
    }
}

#[cfg(test)]
#[path = "../unit_tests/dbus_header_field_type_tests.rs"]
mod dbus_header_field_type_tests;
