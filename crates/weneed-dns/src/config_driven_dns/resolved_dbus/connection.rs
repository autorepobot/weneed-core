// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One ordered D-Bus conversation. The stream and outgoing serial belong
//! together until the name owner takes the connection into its service loop.

use super::message::{DbusMessage, FrameHeader, MSG_ERROR, MSG_METHOD_RETURN, encode_method_call};
use std::io;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

pub(super) async fn read_dbus_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<DbusMessage> {
    let mut fixed = [0; 16];
    reader.read_exact(&mut fixed).await?;
    let header = FrameHeader::parse(fixed)?;
    let mut tail = vec![0; header.bounded_tail_len()?];
    reader.read_exact(&mut tail).await?;
    header.decode(&tail)
}

pub(super) struct CallTarget<'a> {
    pub(super) dest: &'a str,
    pub(super) path: &'a str,
    pub(super) iface: &'a str,
    pub(super) member: &'a str,
}

pub(super) struct BusConnection<S> {
    stream: S,
    next_serial: u32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> BusConnection<S> {
    pub(super) async fn hello(stream: S) -> io::Result<(Self, DbusMessage)> {
        let mut bus = Self {
            stream,
            next_serial: 1,
        };
        let reply = bus.bus_method("Hello", None, Vec::new()).await?;
        if reply.msg_type != MSG_METHOD_RETURN {
            return Err(io::Error::other("org.freedesktop.DBus.Hello failed"));
        }
        Ok((bus, reply))
    }

    pub(super) fn into_parts(self) -> (S, u32) {
        (self.stream, self.next_serial)
    }

    pub(super) async fn bus_method(
        &mut self,
        member: &str,
        signature: Option<&str>,
        body: Vec<u8>,
    ) -> io::Result<DbusMessage> {
        self.call(
            CallTarget {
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

    pub(super) async fn call(
        &mut self,
        target: CallTarget<'_>,
        signature: Option<&str>,
        body: Vec<u8>,
    ) -> io::Result<DbusMessage> {
        let serial = self.next_serial;
        let wire = encode_method_call(
            serial,
            target.dest,
            target.path,
            target.iface,
            target.member,
            signature,
            body,
        )?;
        self.next_serial = self.next_serial.wrapping_add(1);
        self.stream.write_all(&wire).await?;
        self.stream.flush().await?;
        loop {
            let msg = read_dbus_message(&mut self.stream).await?;
            if msg.fields.reply_serial == Some(serial)
                && matches!(msg.msg_type, MSG_METHOD_RETURN | MSG_ERROR)
            {
                return Ok(msg);
            }
        }
    }
}

const fn hex_nibble(n: u8) -> char {
    match n & 0x0f {
        v @ 0..=9 => (b'0' + v) as char,
        v => (b'a' + (v - 10)) as char,
    }
}

fn hex_encode_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for &b in s.as_bytes() {
        out.push(hex_nibble(b >> 4));
        out.push(hex_nibble(b));
    }
    out
}

pub(super) async fn authenticate_dbus<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    uid_str: &str,
) -> io::Result<()> {
    let uid_hex = hex_encode_ascii(uid_str);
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
