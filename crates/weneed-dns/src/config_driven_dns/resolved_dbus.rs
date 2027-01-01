// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! D-Bus adapter for the system resolver. Only the Linux
//! transport opens sockets. The codec and conversations also run in memory.

mod address;
mod client;
mod connection;
mod lookup;
#[cfg(target_os = "linux")]
mod manager;
mod message;
mod methods;
mod ownership;
#[cfg(target_os = "linux")]
mod service;
mod service_loop;
#[cfg(target_os = "linux")]
mod transport;
mod wire;

#[cfg(target_os = "linux")]
pub(super) use client::{
    query_resolved_dns_servers_via_dbus, query_resolved_domains_via_dbus,
    resolve_hostname_via_dbus, resolve_record_via_dbus,
};
#[cfg(target_os = "linux")]
pub(super) use service::{ResolvedDbusService, start_service};

const RESOLVED_NAME: &str = "org.freedesktop.resolve1";
const RESOLVED_PATH: &str = "/org/freedesktop/resolve1";
const MANAGER: &str = "org.freedesktop.resolve1.Manager";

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

#[cfg(test)]
use message::{
    DbusMessage, HDR_DESTINATION, HDR_ERROR_NAME, HDR_INTERFACE, HDR_MEMBER, HDR_PATH,
    HDR_REPLY_SERIAL, HDR_SENDER, HDR_SIGNATURE,
};
#[cfg(test)]
use std::io;
#[cfg(test)]
use wire::Endian;

#[cfg(test)]
#[path = "../unit_tests/dbus_header_field_type_tests.rs"]
mod dbus_header_field_type_tests;
#[cfg(test)]
mod memory_tests;
#[cfg(test)]
mod service_tests;
#[cfg(test)]
mod tests;
