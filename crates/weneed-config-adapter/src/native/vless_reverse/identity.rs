// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Scope a reverse pool to the physical peer and the accounts it uses.
//! Capture only opaque digests before the native compiler consumes the JSON.
//! Dynamic routing and unrelated inbound users must not invalidate a tunnel.

use crate::json::JsonObject;
use crate::json::canonical::{canonical_json_bytes, fields_except, push_str};
use crate::native::connection_policy::sha256_bytes;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fmt;
use zeroize::Zeroizing;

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
    listeners: HashMap<String, Listener>,
}

struct Listener {
    channel: [u8; 32],
    accounts: Vec<[u8; 32]>,
}

fn value_digest(value: &Value) -> [u8; 32] {
    let mut buf = Zeroizing::new(Vec::new());
    canonical_json_bytes(value, &mut buf);
    sha256_bytes(&buf)
}

fn listener(entry: &Value) -> Listener {
    let mut buf = Zeroizing::new(Vec::new());
    fields_except(entry, "settings", &mut buf);
    let settings = &entry["settings"];
    fields_except(settings, "users", &mut buf);
    let accounts = settings["users"]
        .as_array()
        .into_iter()
        .flatten()
        .map(value_digest)
        .collect();
    Listener {
        channel: sha256_bytes(&buf),
        accounts,
    }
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
        if !inbound
            .iter()
            .chain(outbound)
            .any(|v| v["protocol"] == "vlessReverse")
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
        let bound: HashSet<_> = outbound
            .iter()
            .filter(|entry| entry["protocol"] == "vlessReverse")
            .filter_map(|entry| entry["settings"]["inbound"].as_str())
            .collect();
        let listeners = inbound
            .iter()
            .filter(|v| v["protocol"] == "vless")
            .filter_map(|v| {
                let tag = v["tag"].as_str()?;
                bound.contains(tag).then(|| (tag.to_owned(), listener(v)))
            })
            .collect();
        Self {
            environment: sha256_bytes(&shared),
            listeners,
        }
    }

    pub(super) fn bridge(&self, outbound: &[u8]) -> Identity {
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(&self.environment);
        bytes.extend_from_slice(&sha256_bytes(outbound));
        Identity(sha256_bytes(&bytes))
    }

    pub(super) fn portal(&self, tag: &str) -> Option<PortalIdentity<'_>> {
        let listener = self.listeners.get(tag)?;
        let mut bytes = Vec::with_capacity(96);
        bytes.extend_from_slice(&self.environment);
        bytes.extend_from_slice(&listener.channel);
        Some(PortalIdentity { listener, bytes })
    }
}

pub(super) struct PortalIdentity<'a> {
    listener: &'a Listener,
    bytes: Vec<u8>,
}

impl PortalIdentity<'_> {
    /// The compiled VLESS account array keeps the original JSON order.
    pub(super) fn account(&mut self, index: usize) -> Option<()> {
        self.bytes
            .extend_from_slice(self.listener.accounts.get(index)?);
        Some(())
    }

    pub(super) fn finish(self) -> Identity {
        Identity(sha256_bytes(&self.bytes))
    }
}
