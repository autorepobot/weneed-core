// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt::Display;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) fn err(error: impl Display) -> String {
    error.to_string()
}

pub(crate) fn redact(input: &str) -> String {
    input
        .replace(crate::WRONG_PASSWORD, "[redacted-password]")
        .replace(crate::PASSWORD, "[redacted-password]")
}

pub(crate) fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis()
}

pub(crate) fn reserve_ipv4() -> Result<(TcpListener, SocketAddr), String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(err)?;
    let address = listener.local_addr().map_err(err)?;
    Ok((listener, address))
}

pub(crate) fn socket_timeouts(socket: &TcpStream, timeout: Duration) -> Result<(), String> {
    socket.set_nonblocking(false).map_err(err)?;
    socket.set_read_timeout(Some(timeout)).map_err(err)?;
    socket.set_write_timeout(Some(timeout)).map_err(err)
}

pub(crate) fn tail_text(text: &str, maximum_bytes: usize) -> String {
    if text.len() <= maximum_bytes {
        return text.to_owned();
    }
    let mut start = text.len() - maximum_bytes;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}
