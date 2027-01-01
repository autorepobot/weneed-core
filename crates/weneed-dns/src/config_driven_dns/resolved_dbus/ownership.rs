// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The registered name is leased until the last service worker has been joined.

use super::RESOLVED_NAME;
use super::connection::BusConnection;
use super::message::{DbusMessage, MSG_METHOD_RETURN};
use super::methods::encode_request_name_body;
use super::wire::WireReader;
use std::io;
use tokio::io::{AsyncRead, AsyncWrite};

const DBUS_NAME_FLAG_DO_NOT_QUEUE: u32 = 0x4;
const DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER: u32 = 1;

static ACTIVE_RESOLVED_OWNERS: std::sync::Mutex<Vec<(String, String)>> =
    std::sync::Mutex::new(Vec::new());

pub(super) struct ActiveResolvedOwnerGuard {
    addr_spec: String,
    unique_name: String,
}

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

    pub(super) fn is_self_owned(addr_spec: &str, owner: &str) -> bool {
        let guard = ACTIVE_RESOLVED_OWNERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .any(|(spec, name)| spec == addr_spec && name == owner)
    }
}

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

pub(super) async fn request_service_name<S: AsyncRead + AsyncWrite + Unpin>(
    bus: &mut BusConnection<S>,
    addr_spec: String,
    hello_reply: &DbusMessage,
) -> io::Result<ActiveResolvedOwnerGuard> {
    let unique_name = WireReader::new(hello_reply.endian, &hello_reply.body)
        .read_string()
        .unwrap_or_default();

    let req_body = encode_request_name_body(RESOLVED_NAME, DBUS_NAME_FLAG_DO_NOT_QUEUE)?;
    let req_reply = bus.bus_method("RequestName", Some("su"), req_body).await?;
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

    Ok(ActiveResolvedOwnerGuard::register(addr_spec, unique_name))
}
