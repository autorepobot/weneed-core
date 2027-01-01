// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Synchronous link, discovery and property requests for the local manager.

use super::MANAGER;
use super::message::{DbusMessage, encode_error_reply, encode_method_return};
use super::methods::{
    decode_set_link_default_route_body, decode_set_link_dns_body, decode_set_link_dns_ex_body,
    decode_set_link_domains_body, decode_set_link_string_body,
};
use super::wire::{WireReader, WireWriter};
use crate::config_driven_dns::resolved::ResolvedState;
use std::io;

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

pub(super) fn dispatch_sync_method(
    state: &ResolvedState,
    msg: &DbusMessage,
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
) -> io::Result<Vec<u8>> {
    let iface = msg.fields.interface.as_deref().unwrap_or("");
    let member = msg.fields.member.as_deref().unwrap_or("");

    if iface == MANAGER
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
