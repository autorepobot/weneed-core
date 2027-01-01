// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The single retained business result. Conversion to a transport's wire
//! representation happens after the registry lock is released.
use crate::inbound_accounts::WireguardPeerView;
use std::borrow::Cow;
use std::mem::size_of;

pub(in crate::api_runtime) enum PeerDetails {
    Changed {
        peer: Box<StoredPeer>,
        warnings: Vec<String>,
    },
    Deleted {
        remaining: usize,
    },
    Kicked,
}

/// Multiple prefix strings otherwise retain one allocation and a fat pointer
/// per CIDR for the lifetime of every replayable result. Only the native view
/// emits normalized, printable CIDRs; line feeds cannot occur in one prefix.
pub(in crate::api_runtime) struct StoredPeer {
    template: WireguardPeerView,
    prefixes: Option<Box<str>>,
}

impl StoredPeer {
    fn new(mut template: WireguardPeerView) -> Self {
        let prefixes = (template.allowed_ips.len() > 1).then(|| {
            let values = std::mem::take(&mut template.allowed_ips);
            values.join("\n").into_boxed_str()
        });
        Self { template, prefixes }
    }

    /// Reuse the original redaction and native encoder. A large result is
    /// expanded only for the caller, after leaving the operation registry.
    pub(in crate::api_runtime) fn view(&self) -> Cow<'_, WireguardPeerView> {
        match &self.prefixes {
            None => Cow::Borrowed(&self.template),
            Some(prefixes) => {
                let mut view = self.template.clone();
                view.allowed_ips = prefixes.split('\n').map(Box::from).collect();
                Cow::Owned(view)
            }
        }
    }
}

pub(in crate::api_runtime) struct PeerResult {
    endpoint: Box<str>,
    endpoint_type: &'static str,
    details: PeerDetails,
    bytes: usize,
}

impl PeerResult {
    pub(in crate::api_runtime) fn new(
        endpoint: Box<str>,
        endpoint_type: &'static str,
        details: PeerDetails,
    ) -> Self {
        // Compute once before insertion. Evicting a large result must not
        // rescan its entire prefix list while holding the registry lock.
        let bytes = size_of::<Self>()
            .saturating_add(endpoint.len())
            .saturating_add(details.owned_bytes());
        Self {
            endpoint,
            endpoint_type,
            details,
            bytes,
        }
    }

    pub(in crate::api_runtime) fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub(in crate::api_runtime) const fn endpoint_type(&self) -> &'static str {
        self.endpoint_type
    }

    pub(in crate::api_runtime) const fn details(&self) -> &PeerDetails {
        &self.details
    }

    pub(super) const fn replay_bytes(&self) -> usize {
        self.bytes
    }
}

impl PeerDetails {
    pub(in crate::api_runtime) fn changed(view: WireguardPeerView, warnings: Vec<String>) -> Self {
        Self::Changed {
            peer: Box::new(StoredPeer::new(view)),
            warnings,
        }
    }

    fn owned_bytes(&self) -> usize {
        let Self::Changed { peer, warnings } = self else {
            return 0;
        };
        // Boxed strings own their exact bytes. Vectors and unboxed strings
        // retain their capacities, including unused slots. Static strings,
        // registry bookkeeping and transient wire encodings are not charged.
        let prefixes = peer.prefixes.as_deref().map_or(0, str::len);
        let peer = &peer.template;
        let mut bytes = size_of::<StoredPeer>()
            .saturating_add(prefixes)
            .saturating_add(peer.account_id.len())
            .saturating_add(peer.name.len())
            .saturating_add(peer.public_key_b64.len())
            .saturating_add(peer.endpoint_address.as_deref().map_or(0, str::len))
            .saturating_add(peer.control.policy.as_deref().map_or(0, str::len))
            .saturating_add(
                peer.allowed_ips
                    .capacity()
                    .saturating_mul(size_of::<Box<str>>()),
            )
            .saturating_add(warnings.capacity().saturating_mul(size_of::<String>()));
        for network in &peer.allowed_ips {
            bytes = bytes.saturating_add(network.len());
        }
        for message in warnings {
            bytes = bytes.saturating_add(message.capacity());
        }
        bytes
    }
}
