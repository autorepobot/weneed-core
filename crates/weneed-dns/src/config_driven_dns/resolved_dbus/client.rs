// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Single-use system resolver calls. Discovery, connect and method timeouts
//! are separate budgets. Only the `DNSEx` fallback reuses an open connection.

use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

use super::connection::{BusConnection, CallTarget};
use super::message::{DbusMessage, MSG_ERROR, MSG_METHOD_RETURN};
use super::methods::{
    ResolvedHostAddr, ResolvedRecordEntry, decode_dns, decode_dns_ex, decode_domains,
    decode_hostname_result, decode_record_result,
};
use super::ownership::ActiveResolvedOwnerGuard;
use super::wire::{WireReader, WireWriter};
use super::{MANAGER, RESOLVED_NAME, RESOLVED_PATH};

pub(super) struct ResolvedClient<S> {
    bus: BusConnection<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> ResolvedClient<S> {
    pub(super) async fn attach(mut bus: BusConnection<S>, address: &str) -> io::Result<Self> {
        let mut w = WireWriter::new();
        w.write_string(RESOLVED_NAME)?;
        let owner = bus
            .bus_method("GetNameOwner", Some("s"), w.finish())
            .await?;
        if owner.msg_type == MSG_METHOD_RETURN
            && let Ok(name) = WireReader::new(owner.endian, &owner.body).read_string()
            && ActiveResolvedOwnerGuard::is_self_owned(address, &name)
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "systemd-resolved D-Bus name is owned by active Weneed Core service",
            ));
        }
        Ok(Self { bus })
    }

    async fn resolve(
        &mut self,
        member: &str,
        signature: &str,
        body: Vec<u8>,
        timeout: Duration,
    ) -> io::Result<DbusMessage> {
        let call = self.bus.call(
            CallTarget {
                dest: RESOLVED_NAME,
                path: RESOLVED_PATH,
                iface: MANAGER,
                member,
            },
            Some(signature),
            body,
        );
        let reply = if timeout.is_zero() {
            call.await?
        } else {
            tokio::time::timeout(timeout, call).await.map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, format!("{member} D-Bus timed out"))
            })??
        };
        check_reply(reply)
    }

    pub(super) async fn record(
        mut self,
        ifindex: i32,
        name: &str,
        class: u16,
        rtype: u16,
        flags: u64,
        timeout: Duration,
    ) -> io::Result<(Vec<ResolvedRecordEntry>, u64)> {
        let mut w = WireWriter::new();
        w.write_i32(ifindex);
        w.write_string(name)?;
        w.write_u16(class);
        w.write_u16(rtype);
        w.write_u64(flags);
        let reply = self
            .resolve("ResolveRecord", "isqqt", w.finish(), timeout)
            .await?;
        decode_record_result(reply.endian, &reply.body)
    }

    pub(super) async fn hostname(
        mut self,
        ifindex: i32,
        name: &str,
        family: i32,
        flags: u64,
        timeout: Duration,
    ) -> io::Result<(Vec<ResolvedHostAddr>, String, u64)> {
        let mut w = WireWriter::new();
        w.write_i32(ifindex);
        w.write_string(name)?;
        w.write_i32(family);
        w.write_u64(flags);
        let reply = self
            .resolve("ResolveHostname", "isit", w.finish(), timeout)
            .await?;
        decode_hostname_result(reply.endian, &reply.body)
    }

    async fn property(&mut self, name: &str, timeout: Duration) -> io::Result<DbusMessage> {
        let mut w = WireWriter::new();
        w.write_string(MANAGER)?;
        w.write_string(name)?;
        let call = self.bus.call(
            CallTarget {
                dest: RESOLVED_NAME,
                path: RESOLVED_PATH,
                iface: "org.freedesktop.DBus.Properties",
                member: "Get",
            },
            Some("ss"),
            w.finish(),
        );
        // Property calls keep the original timeout even for a zero budget.
        tokio::time::timeout(timeout, call).await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("systemd-resolved {name} query timed out"),
            )
        })?
    }

    pub(super) async fn domains(
        mut self,
        timeout: Duration,
    ) -> io::Result<Vec<(i32, String, bool)>> {
        let reply = check_reply(self.property("Domains", timeout).await?)?;
        decode_domains(reply.endian, &reply.body)
    }

    pub(super) async fn dns_servers(
        mut self,
        timeout: Duration,
    ) -> io::Result<Vec<(i32, std::net::IpAddr, u16)>> {
        let reply = self.property("DNSEx", timeout).await?;
        if reply.msg_type == MSG_METHOD_RETURN
            && let Some(rows) = decode_dns_ex(reply.endian, &reply.body)?
        {
            return Ok(rows);
        }
        let reply = check_reply(self.property("DNS", timeout).await?)?;
        decode_dns(reply.endian, &reply.body)
    }
}

fn check_reply(reply: DbusMessage) -> io::Result<DbusMessage> {
    if reply.msg_type == MSG_ERROR {
        Err(dbus_error_to_io(&reply))
    } else {
        Ok(reply)
    }
}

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
async fn open_system_resolved_client(
    connect_timeout: Duration,
) -> io::Result<ResolvedClient<tokio::net::UnixStream>> {
    let addr_spec = super::transport::system_dbus_addr_spec(false);
    let targets = super::transport::targets(&addr_spec)?;
    let connect_fut = async {
        let (bus, _greeting) = super::transport::connect(&targets).await?;
        ResolvedClient::attach(bus, &addr_spec).await
    };
    if connect_timeout.is_zero() {
        connect_fut.await
    } else {
        tokio::time::timeout(connect_timeout, connect_fut)
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "systemd-resolved D-Bus connect timed out",
                )
            })?
    }
}

#[cfg(target_os = "linux")]
pub(in crate::config_driven_dns) async fn resolve_record_via_dbus(
    ifindex: i32,
    name: &str,
    class: u16,
    rtype: u16,
    flags: u64,
    connect_timeout: std::time::Duration,
    io_timeout: std::time::Duration,
) -> io::Result<(Vec<ResolvedRecordEntry>, u64)> {
    open_system_resolved_client(connect_timeout)
        .await?
        .record(ifindex, name, class, rtype, flags, io_timeout)
        .await
}

#[cfg(target_os = "linux")]
pub(in crate::config_driven_dns) async fn resolve_hostname_via_dbus(
    ifindex: i32,
    name: &str,
    family: i32,
    flags: u64,
    connect_timeout: std::time::Duration,
    io_timeout: std::time::Duration,
) -> io::Result<(Vec<ResolvedHostAddr>, String, u64)> {
    open_system_resolved_client(connect_timeout)
        .await?
        .hostname(ifindex, name, family, flags, io_timeout)
        .await
}

#[cfg(target_os = "linux")]
pub(in crate::config_driven_dns) async fn query_resolved_domains_via_dbus(
    timeout: std::time::Duration,
) -> io::Result<Vec<(i32, String, bool)>> {
    open_system_resolved_client(timeout)
        .await?
        .domains(timeout)
        .await
}

#[cfg(target_os = "linux")]
pub(in crate::config_driven_dns) async fn query_resolved_dns_servers_via_dbus(
    timeout: std::time::Duration,
) -> io::Result<Vec<(i32, std::net::IpAddr, u16)>> {
    open_system_resolved_client(timeout)
        .await?
        .dns_servers(timeout)
        .await
}
