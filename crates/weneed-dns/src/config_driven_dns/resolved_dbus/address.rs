// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Parse Unix bus candidates in configuration order without touching the environment.

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum DbusTransportTarget {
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

pub(super) fn parse_dbus_bus_addresses(spec: &str) -> Vec<DbusTransportTarget> {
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
