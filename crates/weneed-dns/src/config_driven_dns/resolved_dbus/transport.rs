// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Linux bus discovery, Unix socket selection and local authentication.

use super::address::{DbusTransportTarget, parse_dbus_bus_addresses};
use super::connection::{BusConnection, authenticate_dbus};
use super::message::DbusMessage;
use std::io;
use tokio::net::UnixStream;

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

pub(super) fn system_dbus_addr_spec(prefer_server_override: bool) -> String {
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

pub(super) fn targets(addr_spec: &str) -> io::Result<Vec<DbusTransportTarget>> {
    let targets = parse_dbus_bus_addresses(addr_spec);
    if targets.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no supported unix: transport in D-Bus system bus address",
        ));
    }

    Ok(targets)
}

pub(super) async fn connect(
    targets: &[DbusTransportTarget],
) -> io::Result<(BusConnection<UnixStream>, DbusMessage)> {
    let mut last_err = None;
    let mut stream = None;
    for target in targets {
        match connect_bus_target(target).await {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }
    let mut stream = stream
        .ok_or_else(|| last_err.unwrap_or_else(|| io::Error::other("D-Bus connect failed")))?;

    let uid = weneed_network_source::linux::effective_uid().to_string();
    authenticate_dbus(&mut stream, &uid).await?;
    BusConnection::hello(stream).await
}
