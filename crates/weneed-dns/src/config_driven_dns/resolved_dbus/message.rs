// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! D-Bus message envelopes, serials and header variants without socket access.

use super::wire::{Endian, WireReader, WireWriter};
use std::io;

pub(super) const MSG_METHOD_CALL: u8 = 1;
pub(super) const MSG_METHOD_RETURN: u8 = 2;
pub(super) const MSG_ERROR: u8 = 3;
const DBUS_PROTOCOL_VERSION: u8 = 1;
const MAX_DBUS_BODY_BYTES: usize = 4 * 1024 * 1024;
pub(super) const HDR_PATH: u8 = 1;
pub(super) const HDR_INTERFACE: u8 = 2;
pub(super) const HDR_MEMBER: u8 = 3;
pub(super) const HDR_ERROR_NAME: u8 = 4;
pub(super) const HDR_REPLY_SERIAL: u8 = 5;
pub(super) const HDR_DESTINATION: u8 = 6;
pub(super) const HDR_SENDER: u8 = 7;
pub(super) const HDR_SIGNATURE: u8 = 8;
const HDR_UNIX_FDS: u8 = 9;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct DbusHeaderFields {
    pub(super) path: Option<String>,
    pub(super) interface: Option<String>,
    pub(super) member: Option<String>,
    pub(super) error_name: Option<String>,
    pub(super) reply_serial: Option<u32>,
    pub(super) destination: Option<String>,
    pub(super) sender: Option<String>,
    pub(super) signature: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct DbusMessage {
    pub(super) endian: Endian,
    pub(super) msg_type: u8,
    pub(super) flags: u8,
    pub(super) serial: u32,
    pub(super) fields: DbusHeaderFields,
    pub(super) body: Vec<u8>,
}

impl DbusMessage {
    fn encode(&self) -> io::Result<Vec<u8>> {
        let body_len = u32::try_from(self.body.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "D-Bus body exceeds u32"))?;
        let mut msg = WireWriter::with_capacity(64 + self.body.len());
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
        msg.pad(8);
        let mut out = msg.finish();
        out.extend_from_slice(&self.body);
        Ok(out)
    }

    #[cfg(test)]
    pub(super) fn decode_from_parts(fixed16: [u8; 16], tail: &[u8]) -> io::Result<Self> {
        FrameHeader::parse(fixed16)?.decode(tail)
    }
}

/// A decoded fixed header owns both the allocation limit and the body offset.
/// The I/O layer neither reinterprets byte order nor inspects header fields.
pub(super) struct FrameHeader {
    endian: Endian,
    msg_type: u8,
    flags: u8,
    version: u8,
    serial: u32,
    body_len: usize,
    fields_len: usize,
}
impl FrameHeader {
    pub(super) fn parse(fixed16: [u8; 16]) -> io::Result<Self> {
        let endian = Endian::from_byte(fixed16[0])?;
        let msg_type = fixed16[1];
        let flags = fixed16[2];
        let version = fixed16[3];
        let body_len = usize::try_from(
            endian.u32_from_bytes([fixed16[4], fixed16[5], fixed16[6], fixed16[7]]),
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus body len"))?;
        let serial = endian.u32_from_bytes([fixed16[8], fixed16[9], fixed16[10], fixed16[11]]);
        let fields_len = usize::try_from(endian.u32_from_bytes([
            fixed16[12],
            fixed16[13],
            fixed16[14],
            fixed16[15],
        ]))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus fields len"))?;

        Ok(Self {
            endian,
            msg_type,
            flags,
            version,
            serial,
            body_len,
            fields_len,
        })
    }

    fn body_offset(&self) -> io::Result<usize> {
        // The sixteen fixed bytes are already aligned to eight bytes.
        self.fields_len
            .checked_next_multiple_of(8)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus header total"))
    }
    fn tail_len(&self) -> io::Result<usize> {
        self.body_offset()?
            .checked_add(self.body_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus tail length"))
    }
    pub(super) fn bounded_tail_len(&self) -> io::Result<usize> {
        if self.body_len > MAX_DBUS_BODY_BYTES || self.fields_len > 65_536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus message exceeds bounded limit",
            ));
        }
        self.tail_len()
    }
    pub(super) fn decode(self, tail: &[u8]) -> io::Result<DbusMessage> {
        let Self {
            endian,
            msg_type,
            flags,
            version,
            serial,
            fields_len,
            ..
        } = self;
        if version != DBUS_PROTOCOL_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported D-Bus protocol version",
            ));
        }
        let expected_tail = self.tail_len()?;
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
        while !reader.is_empty() {
            reader.align(8)?;
            if reader.is_empty() {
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
        let body_offset = self.body_offset()?;
        let body = tail
            .get(body_offset..)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "D-Bus body offset out of bounds",
                )
            })?
            .to_vec();
        Ok(DbusMessage {
            endian,
            msg_type,
            flags,
            serial,
            fields,
            body,
        })
    }
}
pub(super) fn encode_method_call(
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

pub(super) fn encode_method_return(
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

pub(super) fn encode_error_reply(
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
