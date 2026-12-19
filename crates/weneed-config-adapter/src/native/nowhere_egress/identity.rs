// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hot-reload pool handoff identity for `protocol: "nowhereEgress"`.
//!
//! Captures opaque SHA-256 digests of the physical peer, any transitive
//! `dial.detour` outbound chain, and shared security environment before the
//! native compiler consumes the raw JSON tree, so unrelated route, rule, or
//! pool-limit edits preserve active Egress pools while physical peer or detour
//! changes rotate persistent tunnels cleanly.

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::json::JsonObject;
use crate::json::canonical::{canonical_json_bytes, push_str};
use crate::native::connection_policy::sha256_bytes;

#[derive(Clone, Default, Eq, PartialEq)]
pub(super) struct Identity(pub(super) [u8; 32]);

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[private connection identity]")
    }
}

#[derive(Default)]
pub(in crate::native) struct Inputs {
    environment: [u8; 32],
    listeners: HashMap<String, [u8; 32]>,
    outbound_detours: HashMap<String, [u8; 32]>,
}

fn value_digest(value: &Value) -> [u8; 32] {
    let mut buf = Zeroizing::new(Vec::new());
    canonical_json_bytes(value, &mut buf);
    sha256_bytes(&buf)
}

fn append_transitive_outbound_chain<'a>(
    tag: &'a str,
    outbounds: &HashMap<&'a str, &'a Value>,
    resolvers: &HashMap<&'a str, &'a Value>,
    visiting: &mut HashSet<&'a str>,
    buf: &mut Vec<u8>,
) {
    push_str(buf, tag);
    let Some(&entry) = outbounds.get(tag) else {
        buf.push(0);
        return;
    };
    if !visiting.insert(tag) {
        buf.push(2);
        return;
    }
    buf.push(1);
    canonical_json_bytes(entry, buf);
    if let Some(resolver_tag) = entry
        .get("dial")
        .and_then(|d| d.get("domainResolver"))
        .and_then(Value::as_str)
    {
        buf.push(3);
        push_str(buf, resolver_tag);
        if let Some(&resolver) = resolvers.get(resolver_tag) {
            buf.push(1);
            canonical_json_bytes(resolver, buf);
        } else {
            buf.push(0);
        }
    }
    if let Some(next_detour) = entry
        .get("dial")
        .and_then(|d| d.get("detour"))
        .and_then(Value::as_str)
    {
        buf.push(4);
        append_transitive_outbound_chain(next_detour, outbounds, resolvers, visiting, buf);
    }
    if let Some(dl_detour) = entry
        .get("transport")
        .and_then(|t| t.get("settings"))
        .and_then(|s| s.get("download"))
        .and_then(|dl| dl.get("dial"))
        .and_then(|d| d.get("detour"))
        .and_then(Value::as_str)
    {
        buf.push(5);
        append_transitive_outbound_chain(dl_detour, outbounds, resolvers, visiting, buf);
    }
    if entry.get("group").is_some()
        && let Some(settings) = entry.get("settings")
    {
        if let Some(members) = settings.get("members").and_then(Value::as_array) {
            for member in members.iter().filter_map(Value::as_str) {
                buf.push(6);
                append_transitive_outbound_chain(member, outbounds, resolvers, visiting, buf);
            }
        }
        if let Some(fb) = settings.get("fallbackOutbound").and_then(Value::as_str) {
            buf.push(7);
            append_transitive_outbound_chain(fb, outbounds, resolvers, visiting, buf);
        }
    }
    visiting.remove(tag);
}

impl Inputs {
    pub(in crate::native) fn collect(root: &JsonObject) -> Self {
        let entries = |key| {
            root.get_exact(key)
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice)
        };
        let inbound = entries("inbound");
        let outbound = entries("outbound");
        let endpoints = entries("endpoints");
        if !inbound
            .iter()
            .chain(outbound)
            .any(|v| v["protocol"] == "nowhereEgress")
        {
            return Self::default();
        }
        let mut shared = Zeroizing::new(Vec::new());
        for field in [
            "trust",
            "defaults",
            "connectionPolicy",
            "limits",
            "quic",
            "networkNamespaces",
            "userAgent",
        ] {
            if let Some(value) = root.get_exact("general").and_then(|v| v.get(field)) {
                push_str(&mut shared, field);
                canonical_json_bytes(value, &mut shared);
            }
        }
        if let Some(certs) = root.get_exact("certificates") {
            push_str(&mut shared, "certificates");
            canonical_json_bytes(certs, &mut shared);
        }
        let bound_inbounds: HashSet<_> = outbound
            .iter()
            .filter(|entry| entry["protocol"] == "nowhereEgress")
            .filter_map(|entry| entry["settings"]["inbound"].as_str())
            .collect();
        let listeners = inbound
            .iter()
            .filter(|v| v["protocol"] == "nowhere")
            .filter_map(|v| {
                let tag = v["tag"].as_str()?;
                bound_inbounds
                    .contains(tag)
                    .then(|| (tag.to_owned(), value_digest(v)))
            })
            .collect();

        let outbound_map: HashMap<&str, &Value> = outbound
            .iter()
            .chain(endpoints)
            .filter_map(|v| Some((v.get("tag")?.as_str()?, v)))
            .collect();
        let resolver_map: HashMap<&str, &Value> = root
            .get_exact("dns")
            .and_then(|d| d.get("resolvers"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|r| Some((r.get("tag")?.as_str()?, r)))
            .collect();
        let bound_outbounds: HashSet<_> = inbound
            .iter()
            .filter(|entry| entry["protocol"] == "nowhereEgress")
            .filter_map(|entry| entry["settings"]["outbound"].as_str())
            .collect();
        let mut outbound_detours = HashMap::new();
        for out_tag in bound_outbounds {
            let Some(&out_entry) = outbound_map.get(out_tag) else {
                continue;
            };
            let Some(detour_tag) = out_entry
                .get("dial")
                .and_then(|d| d.get("detour"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let mut chain_buf = Zeroizing::new(Vec::new());
            let mut visiting = HashSet::new();
            visiting.insert(out_tag);
            append_transitive_outbound_chain(
                detour_tag,
                &outbound_map,
                &resolver_map,
                &mut visiting,
                &mut chain_buf,
            );
            outbound_detours.insert(out_tag.to_owned(), sha256_bytes(&chain_buf));
        }

        Self {
            environment: sha256_bytes(&shared),
            listeners,
            outbound_detours,
        }
    }

    pub(super) fn egress(&self, outbound_tag: &str, outbound_digest: &[u8]) -> Identity {
        let mut bytes = Vec::with_capacity(128);
        bytes.extend_from_slice(b"nowhere-egress/inbound:");
        bytes.extend_from_slice(&self.environment);
        bytes.extend_from_slice(&sha256_bytes(outbound_digest));
        if let Some(detour_digest) = self.outbound_detours.get(outbound_tag) {
            bytes.push(1);
            bytes.extend_from_slice(detour_digest);
        } else {
            bytes.push(0);
        }
        Identity(sha256_bytes(&bytes))
    }

    pub(super) fn portal(&self, inbound_tag: &str) -> Option<Identity> {
        let listener = self.listeners.get(inbound_tag)?;
        let mut bytes = Vec::with_capacity(96);
        bytes.extend_from_slice(b"nowhere-egress/outbound:");
        bytes.extend_from_slice(&self.environment);
        bytes.extend_from_slice(listener);
        Some(Identity(sha256_bytes(&bytes)))
    }
}
