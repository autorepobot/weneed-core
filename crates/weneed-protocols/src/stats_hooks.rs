// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Narrow runtime statistics and active-connection tracking seams for `weneed-protocols`.
//!
//! Concrete stats aggregation (`StatsCollector`) remains in `weneed-runtime::stats_runtime`
//! (consumed by `weneed-api`), while protocol handlers interact through these data types and
//! the [`ProtocolStatsSink`] trait.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host, InboundProtocol, InboundUser};

/// Maximum memory budget (2 MiB) retained across all active `connectionNotes`.
pub const MAX_CONNECTION_NOTES_BYTES: usize = 2 * 1024 * 1024;

/// Formats a VLESS UUID using its SHA-256 12-hex-char redacted identity.
#[must_use]
pub fn format_vless_account_id(uuid: &[u8; 16]) -> String {
    let digest = weneed_xhttp::hooks::sha256_bytes(uuid);
    format!(
        "vless:{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
    )
}

#[must_use]
pub fn format_destination(target: &Destination) -> String {
    match target.host() {
        Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", target.port()),
        Host::Ip(IpAddr::V4(ip)) => format!("{ip}:{}", target.port()),
        Host::Domain(domain) => format!("{}:{}", domain.as_str(), target.port()),
    }
}

/// Non-secret user attribution passed from inbound/dispatcher call sites.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatsUserRef<'a> {
    Http { username: &'a str },
    Socks { username: &'a str },
    Mixed { username: &'a str },
    Vless { uuid: [u8; 16], name: Option<&'a str> },
    Vmess { uuid: [u8; 16], name: Option<&'a str> },
    Tuic { uuid: [u8; 16], name: Option<&'a str> },
    AnyTls { account_id: &'a str, name: Option<&'a str> },
    Hysteria2 { account_id: &'a str, name: Option<&'a str> },
    HysteriaRealm { account_id: &'a str, name: Option<&'a str> },
    Trojan { account_id: &'a str, name: Option<&'a str> },
    Shadowsocks { account_id: &'a str, name: Option<&'a str> },
    Wireguard { account_id: &'a str, name: Option<&'a str> },
}

impl<'a> StatsUserRef<'a> {
    /// Route attribution and counters use the same authenticated principal.
    #[must_use]
    pub fn from_inbound(user: InboundUser<'a>, protocol: Option<InboundProtocol>) -> Self {
        match user {
            InboundUser::Username(name) => stats_user_for_inbound(protocol, name),
            InboundUser::AnyTls { account_id, name } => Self::AnyTls {
                account_id,
                name: (!name.is_empty()).then_some(name),
            },
            InboundUser::Hysteria2 { account_id, name } => Self::Hysteria2 {
                account_id,
                name: (!name.is_empty()).then_some(name),
            },
            InboundUser::Trojan { account_id, name } => Self::Trojan {
                account_id,
                name: (!name.is_empty()).then_some(name),
            },
            InboundUser::Shadowsocks { account_id, name } => Self::Shadowsocks {
                account_id,
                name: (!name.is_empty()).then_some(name),
            },
            InboundUser::Wireguard { account_id, name } => Self::Wireguard {
                account_id,
                name: (!name.is_empty()).then_some(name),
            },
            InboundUser::Vless { uuid, name } => Self::Vless {
                uuid,
                name: (!name.is_empty()).then_some(name),
            },
            InboundUser::Vmess { uuid, name } => Self::Vmess {
                uuid,
                name: (!name.is_empty()).then_some(name),
            },
            InboundUser::Tuic { uuid, name } => Self::Tuic {
                uuid,
                name: (!name.is_empty()).then_some(name),
            },
        }
    }

    #[must_use]
    pub fn account_id(self) -> Box<str> {
        match self {
            Self::Http { username } => format!("http:{username}").into_boxed_str(),
            Self::Socks { username } => format!("socks:{username}").into_boxed_str(),
            Self::Mixed { username } => format!("mixed:{username}").into_boxed_str(),
            Self::Vless { uuid, .. } => format_vless_account_id(&uuid).into_boxed_str(),
            Self::Vmess { uuid, .. } => weneed_config_adapter::vmess_account_id(&uuid),
            Self::Tuic { uuid, .. } => weneed_config_adapter::tuic_account_id(&uuid),
            Self::AnyTls { account_id, .. }
            | Self::Hysteria2 { account_id, .. }
            | Self::HysteriaRealm { account_id, .. }
            | Self::Trojan { account_id, .. }
            | Self::Shadowsocks { account_id, .. }
            | Self::Wireguard { account_id, .. } => account_id.into(),
        }
    }

    #[must_use]
    pub fn account_name(self) -> Option<Box<str>> {
        match self {
            Self::Http { username } | Self::Socks { username } | Self::Mixed { username } => {
                Some(username.into())
            }
            Self::Vless { name, .. }
            | Self::Vmess { name, .. }
            | Self::Tuic { name, .. }
            | Self::AnyTls { name, .. }
            | Self::Hysteria2 { name, .. }
            | Self::HysteriaRealm { name, .. }
            | Self::Trojan { name, .. }
            | Self::Shadowsocks { name, .. }
            | Self::Wireguard { name, .. } => name.filter(|s| !s.is_empty()).map(Into::into),
        }
    }
}

#[must_use]
pub fn stats_user_for_inbound(
    protocol: Option<weneed_routing_core::InboundProtocol>,
    username: &str,
) -> StatsUserRef<'_> {
    match protocol {
        Some(weneed_routing_core::InboundProtocol::Http) => StatsUserRef::Http { username },
        Some(weneed_routing_core::InboundProtocol::Mixed) => StatsUserRef::Mixed { username },
        _ => StatsUserRef::Socks { username },
    }
}

/// Cumulative counters for an inbound or outbound tag.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScopeCounterSnapshot {
    pub connections: u64,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
}

/// Composite user identity isolated by `(inbound_tag, account_id)`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct StatsUserKey {
    pub inbound_tag: Box<str>,
    pub account_id: Box<str>,
}

impl StatsUserKey {
    #[must_use]
    pub fn new(inbound_tag: Option<&str>, account_id: &str) -> Self {
        Self {
            inbound_tag: inbound_tag.unwrap_or("").into(),
            account_id: account_id.into(),
        }
    }

    #[must_use]
    pub fn snapshot_map_key(&self) -> Box<str> {
        if self.inbound_tag.is_empty() {
            self.account_id.clone()
        } else {
            format!("{}::{}", self.inbound_tag, self.account_id).into_boxed_str()
        }
    }
}

/// Shared lock-free live byte counters for an active tracked connection.
#[derive(Clone, Debug)]
pub struct ActiveConnectionCounters {
    pub uplink_bytes: Arc<AtomicU64>,
    pub downlink_bytes: Arc<AtomicU64>,
}

impl ActiveConnectionCounters {
    pub fn add_uplink_bytes(&self, bytes: u64) {
        if bytes != 0 {
            self.uplink_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn add_downlink_bytes(&self, bytes: u64) {
        if bytes != 0 {
            self.downlink_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }
}

/// Cumulative counters and bounded online source IPs for one user identity.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UserCounterSnapshot {
    pub inbound_tag: Box<str>,
    pub account_id: Box<str>,
    pub account_name: Option<Box<str>>,
    pub connections: u64,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
    pub online_ips: Vec<IpAddr>,
}

/// Metadata supplied when registering a live active connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewConnectionMetadata {
    pub inbound_tag: Option<Box<str>>,
    pub outbound_tag: Option<Box<str>>,
    pub network: &'static str,
    pub source: Option<SocketAddr>,
    pub target: Box<str>,
    pub account_id: Option<Box<str>>,
    pub account_name: Option<Box<str>>,
    pub matched_asn: Option<Box<str>>,
}

impl NewConnectionMetadata {
    #[must_use]
    pub fn with_user(mut self, user: StatsUserRef<'_>) -> Self {
        self.account_id = Some(user.account_id());
        self.account_name = user.account_name();
        self
    }
}

/// Snapshot of an active tracked connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveConnectionSnapshot {
    pub id: u64,
    pub inbound_tag: Option<Box<str>>,
    pub outbound_tag: Option<Box<str>>,
    pub network: &'static str,
    pub source: Option<SocketAddr>,
    pub target: Box<str>,
    pub account_id: Option<Box<str>>,
    pub account_name: Option<Box<str>>,
    pub matched_asn: Option<Box<str>>,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
    pub notes: Vec<Box<str>>,
}

/// Read-only point-in-time snapshot of runtime stats state.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StatsRuntimeSnapshot {
    pub enabled: bool,
    pub inbound: BTreeMap<Box<str>, ScopeCounterSnapshot>,
    pub outbound: BTreeMap<Box<str>, ScopeCounterSnapshot>,
    pub users: BTreeMap<Box<str>, UserCounterSnapshot>,
    pub active_connections: Vec<ActiveConnectionSnapshot>,
    pub connection_notes_bytes: usize,
    pub connection_notes_dropped: u64,
}

/// Error returned when forcibly closing connections while `general.stats.connections` is disabled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StatsConnectionsDisabledError;

impl fmt::Display for StatsConnectionsDisabledError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("active connection tracking is disabled by general.stats.connections")
    }
}

impl std::error::Error for StatsConnectionsDisabledError {}

/// Backend hooks called by [`ActiveConnectionGuard`] for note attachment and unregister-on-drop.
pub trait ActiveConnectionBackend: Send + Sync {
    fn connection_notes_enabled(&self) -> bool;
    fn push_note(&self, id: u64, note: &str) -> bool;
    fn unregister_connection(
        &self,
        id: u64,
        tracked_in_active_table: bool,
        online_ip_lease: Option<(StatsUserKey, IpAddr)>,
    );
}

/// RAII handle that unregisters the tracked active connection, releases online-IP refcounts,
/// and frees note memory budget on drop.
pub struct ActiveConnectionGuard {
    backend: Arc<dyn ActiveConnectionBackend>,
    id: u64,
    tracked_in_active_table: bool,
    opened_at: Instant,
    counters: ActiveConnectionCounters,
    online_ip_lease: Option<(StatsUserKey, IpAddr)>,
}

impl ActiveConnectionGuard {
    #[must_use]
    pub fn from_backend(
        backend: Arc<dyn ActiveConnectionBackend>,
        id: u64,
        tracked_in_active_table: bool,
        opened_at: Instant,
        counters: ActiveConnectionCounters,
        online_ip_lease: Option<(StatsUserKey, IpAddr)>,
    ) -> Self {
        Self {
            backend,
            id,
            tracked_in_active_table,
            opened_at,
            counters,
            online_ip_lease,
        }
    }

    #[must_use]
    pub const fn connection_id(&self) -> u64 {
        self.id
    }

    #[must_use]
    pub fn live_counters(&self) -> ActiveConnectionCounters {
        self.counters.clone()
    }

    pub fn add_uplink_bytes(&self, bytes: u64) {
        self.counters.add_uplink_bytes(bytes);
    }

    pub fn add_downlink_bytes(&self, bytes: u64) {
        self.counters.add_downlink_bytes(bytes);
    }

    /// Formats and attaches a microsecond-timestamped lifecycle stage note (`stage:+...us detail`).
    #[allow(
        clippy::must_use_candidate,
        reason = "Side-effecting diagnostic stage note returns whether recording succeeded; callers commonly ignore the boolean"
    )]
    pub fn note_stage(&self, stage: &str, detail: &str) -> bool {
        if !self.tracked_in_active_table || !self.backend.connection_notes_enabled() {
            return false;
        }
        let us = self.opened_at.elapsed().as_micros();
        let formatted = if detail.is_empty() {
            format!("{stage}:+{us}us")
        } else {
            format!("{stage}:+{us}us {detail}")
        };
        self.push_note(&formatted)
    }

    /// Attaches a diagnostic note if `connectionNotes` is enabled and within the 2 MiB budget.
    #[allow(
        clippy::must_use_candidate,
        reason = "Side-effecting diagnostic note attachment returns whether recording succeeded; callers commonly ignore the boolean"
    )]
    pub fn push_note(&self, note: &str) -> bool {
        if !self.tracked_in_active_table
            || !self.backend.connection_notes_enabled()
            || note.is_empty()
        {
            return false;
        }
        self.backend.push_note(self.id, note)
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.backend.unregister_connection(
            self.id,
            self.tracked_in_active_table,
            self.online_ip_lease.take(),
        );
    }
}

/// Object-safe protocol-layer interface to runtime traffic and active-connection statistics.
pub trait ProtocolStatsSink: Send + Sync + fmt::Debug {
    fn is_enabled(&self) -> bool;
    fn inbound_enabled(&self) -> bool;
    fn outbound_enabled(&self) -> bool;
    fn users_enabled(&self) -> bool;
    fn track_online_ips(&self) -> bool;
    fn connections_tracking_enabled(&self) -> bool;
    fn connection_notes_enabled(&self) -> bool;
    fn needs_session_guard(&self) -> bool {
        self.connections_tracking_enabled() || self.track_online_ips()
    }

    fn record_dispatch(
        &self,
        inbound_tag: Option<&str>,
        outbound_tag: Option<&str>,
        user: Option<StatsUserRef<'_>>,
        source_ip: Option<IpAddr>,
    );

    fn record_bytes(
        &self,
        inbound_tag: Option<&str>,
        outbound_tag: Option<&str>,
        account_id: Option<&str>,
        uplink_bytes: u64,
        downlink_bytes: u64,
    );

    fn open_connection(&self, meta: NewConnectionMetadata) -> Option<ActiveConnectionGuard> {
        self.open_connection_with_cancel(meta, None)
    }

    fn open_connection_with_cancel(
        &self,
        meta: NewConnectionMetadata,
        cancel: Option<CancellationToken>,
    ) -> Option<ActiveConnectionGuard>;

    fn close_account_connections(&self, inbound_tag: &str, account_id: &str) -> usize;
}

/// Type-erased runtime stats collector passed into protocol inbound/outbound handlers.
pub type DynStatsCollector = Arc<dyn ProtocolStatsSink>;

/// Disabled no-op stats sink for standalone tests and default initialization.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopStatsSink;

impl NoopStatsSink {
    #[must_use]
    pub fn disabled() -> DynStatsCollector {
        Arc::new(Self)
    }
}

impl ProtocolStatsSink for NoopStatsSink {
    fn is_enabled(&self) -> bool {
        false
    }
    fn inbound_enabled(&self) -> bool {
        false
    }
    fn outbound_enabled(&self) -> bool {
        false
    }
    fn users_enabled(&self) -> bool {
        false
    }
    fn track_online_ips(&self) -> bool {
        false
    }
    fn connections_tracking_enabled(&self) -> bool {
        false
    }
    fn connection_notes_enabled(&self) -> bool {
        false
    }
    fn record_dispatch(
        &self,
        _inbound_tag: Option<&str>,
        _outbound_tag: Option<&str>,
        _user: Option<StatsUserRef<'_>>,
        _source_ip: Option<IpAddr>,
    ) {
    }
    fn record_bytes(
        &self,
        _inbound_tag: Option<&str>,
        _outbound_tag: Option<&str>,
        _account_id: Option<&str>,
        _uplink_bytes: u64,
        _downlink_bytes: u64,
    ) {
    }
    fn open_connection_with_cancel(
        &self,
        _meta: NewConnectionMetadata,
        _cancel: Option<CancellationToken>,
    ) -> Option<ActiveConnectionGuard> {
        None
    }
    fn close_account_connections(&self, _inbound_tag: &str, _account_id: &str) -> usize {
        0
    }
}
