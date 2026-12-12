// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use weneed_routing_core::{InboundIdentity, InboundProtocol};
use zeroize::Zeroizing;

use crate::native::{NativeAccountControl, NativeTunUdpNatPlan, SourceList};
use crate::socks::{
    ConnectReplyMode, ProxyProtocolKind, ProxyUserStore, SocksAuthenticatedAccount,
};

/// Validated settings for one native `protocol: "http"` inbound (`L718-726`).
#[derive(Clone)]
pub struct HttpInboundPlan {
    store: Arc<ProxyUserStore>,
    auth_exemptions: Option<Arc<SourceList>>,
    allow_transparent: bool,
    connect_reply: ConnectReplyMode,
    udp_relay: bool,
    udp_nat: NativeTunUdpNatPlan,
    inbound: Arc<InboundIdentity>,
}

impl HttpInboundPlan {
    pub(crate) fn native(
        tag: &str,
        users: Vec<(Zeroizing<String>, Zeroizing<String>, NativeAccountControl)>,
        auth_exemptions: Option<SourceList>,
        allow_transparent: bool,
        connect_reply: ConnectReplyMode,
        udp_relay: bool,
        udp_nat: NativeTunUdpNatPlan,
    ) -> Self {
        let auth_required = !users.is_empty();
        let entries = users
            .into_iter()
            .map(|(u, p, c)| {
                (
                    Zeroizing::new(u.as_bytes().to_vec()),
                    Zeroizing::new(p.as_bytes().to_vec()),
                    c,
                )
            })
            .collect();
        let store = Arc::new(ProxyUserStore::new(
            ProxyProtocolKind::Http,
            crate::SocksVersions::default(),
            auth_required,
            entries,
            true,
        ));
        Self {
            store,
            auth_exemptions: auth_exemptions.map(Arc::new),
            allow_transparent,
            connect_reply,
            udp_relay,
            udp_nat,
            inbound: Arc::new(InboundIdentity::new(tag, InboundProtocol::Http)),
        }
    }

    #[must_use]
    pub const fn inbound(&self) -> &Arc<InboundIdentity> {
        &self.inbound
    }

    #[must_use]
    pub const fn user_store(&self) -> &Arc<ProxyUserStore> {
        &self.store
    }

    #[must_use]
    pub fn auth_required(&self) -> bool {
        self.store.auth_required()
    }

    #[must_use]
    pub const fn allow_transparent(&self) -> bool {
        self.allow_transparent
    }

    #[must_use]
    pub const fn connect_reply(&self) -> ConnectReplyMode {
        self.connect_reply
    }

    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    #[must_use]
    pub const fn udp_nat(&self) -> NativeTunUdpNatPlan {
        self.udp_nat
    }

    #[must_use]
    pub fn skips_auth(&self, client: Option<IpAddr>) -> bool {
        self.auth_exemptions
            .as_ref()
            .is_some_and(|list| client.is_some_and(|ip| list.contains(ip)))
    }

    #[must_use]
    pub fn authenticate_basic_at(
        &self,
        username: &str,
        password: &str,
        now_unix_ms: i64,
    ) -> Option<SocksAuthenticatedAccount> {
        self.store
            .authenticate_http_basic_at(username, password, now_unix_ms)
    }

    #[must_use]
    pub fn account_count(&self) -> usize {
        self.store.enabled_account_count()
    }

    #[must_use]
    pub fn total_user_count(&self) -> usize {
        self.store.total_user_count()
    }
}

impl fmt::Debug for HttpInboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpInboundPlan")
            .field("tag", &self.inbound.tag())
            .field("auth_required", &self.auth_required())
            .field("allow_transparent", &self.allow_transparent)
            .field("connect_reply", &self.connect_reply)
            .field("udp_relay", &self.udp_relay)
            .field("udp_nat", &self.udp_nat)
            .field("account_count", &self.total_user_count())
            .finish_non_exhaustive()
    }
}

/// Validated settings for one native `protocol: "mixed"` (HTTP/1.1 + SOCKS) inbound (`L767-776`).
#[derive(Clone)]
pub struct MixedInboundPlan {
    socks: crate::SocksInboundPlan,
    allow_transparent: bool,
}

impl MixedInboundPlan {
    pub(crate) const fn native(socks: crate::SocksInboundPlan, allow_transparent: bool) -> Self {
        Self {
            socks,
            allow_transparent,
        }
    }

    /// Underlying shared SOCKS / user store plan (stamped with [`InboundProtocol::Mixed`]).
    #[must_use]
    pub const fn socks(&self) -> &crate::SocksInboundPlan {
        &self.socks
    }

    #[must_use]
    pub const fn user_store(&self) -> &Arc<ProxyUserStore> {
        self.socks.user_store()
    }

    #[must_use]
    pub const fn inbound(&self) -> Option<&Arc<InboundIdentity>> {
        self.socks.inbound()
    }

    #[must_use]
    pub const fn allow_transparent(&self) -> bool {
        self.allow_transparent
    }

    #[must_use]
    pub const fn connect_reply(&self) -> ConnectReplyMode {
        self.socks.connect_reply()
    }

    #[must_use]
    pub const fn bind(&self) -> &crate::SocksBindPlan {
        self.socks.bind()
    }

    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.socks.udp_relay()
    }

    #[must_use]
    pub const fn udp_nat(&self) -> crate::NativeTunUdpNatPlan {
        self.socks.udp_nat()
    }

    #[must_use]
    pub fn skips_auth(&self, client: Option<IpAddr>) -> bool {
        self.socks.skips_auth(client)
    }

    #[must_use]
    pub fn auth_required(&self) -> bool {
        self.socks.user_store().auth_required()
    }

    #[must_use]
    pub fn authenticate_basic_at(
        &self,
        username: &str,
        password: &str,
        now_unix_ms: i64,
    ) -> Option<SocksAuthenticatedAccount> {
        self.socks
            .user_store()
            .authenticate_http_basic_at(username, password, now_unix_ms)
    }
}

impl fmt::Debug for MixedInboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MixedInboundPlan")
            .field("socks", &self.socks)
            .field("allow_transparent", &self.allow_transparent)
            .finish()
    }
}
