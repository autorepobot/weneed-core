// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Translate resolve1 lookups to DNS owner requests and encode the resulting answers.

use super::encode_dbus_reply_flags;
use super::message::{encode_error_reply, encode_method_return};
use super::methods::{
    decode_resolve_hostname_body, decode_resolve_record_body, encode_resolve_hostname_reply,
    encode_resolve_record_reply,
};
use super::wire::Endian;
use crate::config_driven_dns::{
    LookupContext, LookupFailure, LookupRoute, SharedOwner, encode_name, normalize_query_domain,
    wire_records::{RecordQuestion, RecordResponse},
};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DomainName, ResolveQuery};

#[derive(Clone, Copy)]
struct ReplyMeta<'a> {
    serial: u32,
    reply_serial: u32,
    destination: Option<&'a str>,
}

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
    let reply_body =
        encode_resolve_hostname_reply(&entries, canonical, encode_dbus_reply_flags(false))?;
    encode_method_return(
        meta.serial,
        meta.reply_serial,
        meta.destination,
        Some("a(iiay)st"),
        reply_body,
    )
}

pub(super) async fn handle_resolve_hostname(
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
        Ok(Ok((ips, canonical))) => encode_hostname_reply(ifindex, family, ips, &canonical, meta),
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

fn encode_record_outcome_reply(
    ifindex: i32,
    rcode: u16,
    records: Option<&RecordResponse>,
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

pub(super) async fn handle_resolve_record(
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
