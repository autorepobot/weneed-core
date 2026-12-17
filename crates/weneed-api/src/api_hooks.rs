// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Narrow runtime seams connecting `weneed-api` to orchestrator services remaining in
//! `weneed-runtime` (`outbound_group`, `route_mode`, and detour-aware UI archive dialing).
//!
//! Strictly acyclic: `weneed-api` depends only on `weneed-platform-net`, `weneed-tls-certs`,
//! `weneed-dns`, `weneed-stream-transport`, `weneed-protocols`, and frozen lower-layer crates.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite};
use weneed_config_adapter::NativeOutboundGroupKind;
use weneed_dns::config_driven_dns::ConfiguredDnsResolver;
use weneed_platform_net::platform_network::PlatformNetwork;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::DnsResolverId;

// =========================================================================
// 1. Outbound Group Management Seam (`outbound_group` <-> `api_runtime`)
// =========================================================================

/// Read-only runtime health & selection snapshot of one outbound group member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboundGroupMemberSnapshot {
    pub tag: String,
    pub healthy: bool,
    pub last_rtt_ms: Option<u64>,
    pub consecutive_failures: u32,
}

/// Read-only runtime status snapshot of one `outbound[].group`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboundGroupSnapshot {
    pub tag: String,
    pub kind: NativeOutboundGroupKind,
    pub selected: String,
    pub supports_tcp: bool,
    pub supports_udp: bool,
    pub ui_icon: Option<String>,
    pub ui_hidden: bool,
    pub members: Vec<OutboundGroupMemberSnapshot>,
}

/// Typed error returned by `selector` group manual switching.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutboundGroupSelectError {
    GroupNotFound,
    NotSelectable,
    MemberNotFound,
    GenerationInactive,
    PersistenceFailed,
}

impl fmt::Display for OutboundGroupSelectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::GroupNotFound => "outbound group tag not found",
            Self::NotSelectable => "outbound group does not support manual selection",
            Self::MemberNotFound => "member tag is not a direct member of this group",
            Self::GenerationInactive => "outbound group generation is inactive",
            Self::PersistenceFailed => "failed to persist group selection state",
        })
    }
}

impl Error for OutboundGroupSelectError {}

/// Object-safe management-plane interface to `OutboundGroupRegistry`.
pub trait ApiOutboundGroupController: Send + Sync + 'static {
    fn snapshots(&self) -> Vec<OutboundGroupSnapshot>;
    /// Selects `member_tag` as the active member of `group_tag`.
    ///
    /// # Errors
    /// Returns [`OutboundGroupSelectError`] if the group or member does not exist,
    /// the group does not support manual selection, or state persistence fails.
    fn select_member(
        &self,
        group_tag: &str,
        member_tag: &str,
    ) -> Result<bool, OutboundGroupSelectError>;
}

// =========================================================================
// 2. Route Mode Management Seam (`route_mode` <-> `api_runtime`)
// =========================================================================

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RouteModeSnapshot {
    pub configured: bool,
    pub modes: Vec<String>,
    pub default_mode: Option<String>,
    pub active_mode: Option<String>,
    pub store_mode: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteModeSelectError {
    NotConfigured,
    UnknownMode,
    GenerationInactive,
    PersistenceFailed,
}

impl fmt::Display for RouteModeSelectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConfigured => formatter.write_str("route.modes is not configured"),
            Self::UnknownMode => formatter.write_str("unknown route mode"),
            Self::GenerationInactive => formatter.write_str("route mode generation is inactive"),
            Self::PersistenceFailed => formatter.write_str("failed to persist route mode"),
        }
    }
}

impl Error for RouteModeSelectError {}

/// Object-safe management-plane interface to `RouteModeController`.
pub trait ApiRouteModeController: Send + Sync + 'static {
    fn snapshot(&self) -> RouteModeSnapshot;
    /// Switches the active route mode to `mode`, returning `(canonical_mode, changed)`.
    ///
    /// # Errors
    /// Returns [`RouteModeSelectError`] if route modes are not configured, `mode` is unknown,
    /// or state persistence fails.
    fn select(&self, mode: &str) -> Result<(String, bool), RouteModeSelectError>;
}

// =========================================================================
// 3. UI Bundle Detour URL Dialer Seam (`rule_set_fetcher` <-> `ui_bundle`)
// =========================================================================

/// Type-erased async byte stream returned by [`ApiUiStreamDialer`].
pub trait ApiAsyncStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> ApiAsyncStream for T {}

pub type BoxedApiStream = Box<dyn ApiAsyncStream>;

pub type ApiStreamDialFuture<'a> =
    Pin<Box<dyn Future<Output = Result<BoxedApiStream, String>> + Send + 'a>>;

/// Detour-capable TCP stream dialer used by `api_runtime::ui_bundle` to download UI archives.
pub trait ApiUiStreamDialer: Send + Sync + 'static {
    fn dial_url_stream<'a>(
        &'a self,
        raw_url: &'a str,
        domain_resolver: Option<DnsResolverId>,
        dns: Option<&'a ConfiguredDnsResolver>,
        platform: &'a PlatformNetwork,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> ApiStreamDialFuture<'a>;

    /// Retire downloader-specific dial owners before dropping its runtime.
    fn shutdown(&self, _deadline: Instant) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async { true })
    }
}

#[cfg(test)]
mod seam_tests {
    use std::sync::{Arc, Mutex, OnceLock};

    use super::*;
    use crate::api_runtime::{
        ApiBackendHandles, ApiClashConfigSummary, ApiControlBridge, ApiUiNetworkContext,
        RuntimeGenerationState, current_or_new_event_bus, enter_reload_prepare_scope,
    };
    use crate::event_bus::EventBus;
    use crate::stats_runtime::StatsCollector;

    struct MockGroupController {
        selected: Mutex<String>,
    }

    impl ApiOutboundGroupController for MockGroupController {
        fn snapshots(&self) -> Vec<OutboundGroupSnapshot> {
            let sel = self.selected.lock().unwrap().clone();
            vec![OutboundGroupSnapshot {
                tag: "proxy".to_owned(),
                kind: NativeOutboundGroupKind::Selector,
                selected: sel,
                supports_tcp: true,
                supports_udp: true,
                ui_icon: None,
                ui_hidden: false,
                members: vec![
                    OutboundGroupMemberSnapshot {
                        tag: "node-a".to_owned(),
                        healthy: true,
                        last_rtt_ms: Some(42),
                        consecutive_failures: 0,
                    },
                    OutboundGroupMemberSnapshot {
                        tag: "node-b".to_owned(),
                        healthy: true,
                        last_rtt_ms: Some(85),
                        consecutive_failures: 0,
                    },
                ],
            }]
        }

        fn select_member(
            &self,
            group_tag: &str,
            member_tag: &str,
        ) -> Result<bool, OutboundGroupSelectError> {
            if group_tag != "proxy" {
                return Err(OutboundGroupSelectError::GroupNotFound);
            }
            if member_tag != "node-a" && member_tag != "node-b" {
                return Err(OutboundGroupSelectError::MemberNotFound);
            }
            let mut cur = self.selected.lock().unwrap();
            let changed = *cur != member_tag;
            *cur = member_tag.to_owned();
            Ok(changed)
        }
    }

    struct MockRouteModeController {
        active: Mutex<String>,
    }

    impl ApiRouteModeController for MockRouteModeController {
        fn snapshot(&self) -> RouteModeSnapshot {
            let active = self.active.lock().unwrap().clone();
            RouteModeSnapshot {
                configured: true,
                modes: vec!["rule".to_owned(), "global".to_owned()],
                default_mode: Some("rule".to_owned()),
                active_mode: Some(active),
                store_mode: false,
            }
        }

        fn select(&self, mode: &str) -> Result<(String, bool), RouteModeSelectError> {
            let canon = match mode.to_ascii_lowercase().as_str() {
                "rule" => "rule",
                "global" => "global",
                _ => return Err(RouteModeSelectError::UnknownMode),
            };
            let mut cur = self.active.lock().unwrap();
            let changed = *cur != canon;
            *cur = canon.to_owned();
            Ok((canon.to_owned(), changed))
        }
    }

    struct FailingMockDialer;

    impl ApiUiStreamDialer for FailingMockDialer {
        fn dial_url_stream<'a>(
            &'a self,
            raw_url: &'a str,
            _domain_resolver: Option<DnsResolverId>,
            _dns: Option<&'a ConfiguredDnsResolver>,
            _platform: &'a PlatformNetwork,
            _deadline: Instant,
            _cancel: &'a CancellationToken,
        ) -> ApiStreamDialFuture<'a> {
            let msg = format!("mock dialer refused {raw_url}");
            Box::pin(async move { Err(msg) })
        }
    }

    #[test]
    fn outbound_group_select_error_display_messages() {
        assert_eq!(
            OutboundGroupSelectError::GroupNotFound.to_string(),
            "outbound group tag not found"
        );
        assert_eq!(
            OutboundGroupSelectError::NotSelectable.to_string(),
            "outbound group does not support manual selection"
        );
        assert_eq!(
            OutboundGroupSelectError::MemberNotFound.to_string(),
            "member tag is not a direct member of this group"
        );
        assert_eq!(
            OutboundGroupSelectError::PersistenceFailed.to_string(),
            "failed to persist group selection state"
        );
    }

    #[test]
    fn route_mode_select_error_display_and_snapshot_default() {
        let def = RouteModeSnapshot::default();
        assert!(!def.configured);
        assert_eq!(def.modes, Vec::<String>::new());
        assert_eq!(def.active_mode, None);
        assert_eq!(
            RouteModeSelectError::NotConfigured.to_string(),
            "route.modes is not configured"
        );
        assert_eq!(
            RouteModeSelectError::UnknownMode.to_string(),
            "unknown route mode"
        );
        assert_eq!(
            RouteModeSelectError::PersistenceFailed.to_string(),
            "failed to persist route mode"
        );
    }

    #[test]
    fn api_control_bridge_seam_delegates_groups_and_route_modes() {
        let groups = Arc::new(MockGroupController {
            selected: Mutex::new("node-a".to_owned()),
        });
        let modes = Arc::new(MockRouteModeController {
            active: Mutex::new("rule".to_owned()),
        });
        let bridge = ApiControlBridge::new(
            Arc::new(EventBus::new()),
            ApiBackendHandles {
                stats: Arc::new(StatsCollector::disabled()),
                route_mode: Some(modes),
                outbound_groups: Some(groups),
                ntp_clock: None,
                live_reload: None,
                rule_sets: Box::new([]),
                inbound_accounts: None,
                outbounds: crate::api_runtime::ApiOutboundCatalog::default(),
                clash_summary: ApiClashConfigSummary::default(),
                dns_observer: Arc::new(OnceLock::new()),
                log_runtime: None,
                ui_network: None,
                resource_budgets: None,
            },
        );
        let h = bridge.handles();
        let g = h.outbound_groups.as_ref().unwrap();
        assert_eq!(g.snapshots()[0].selected, "node-a");
        assert_eq!(g.select_member("proxy", "node-b"), Ok(true));
        assert_eq!(g.select_member("proxy", "node-b"), Ok(false));
        assert_eq!(
            g.select_member("missing", "node-a"),
            Err(OutboundGroupSelectError::GroupNotFound)
        );
        assert_eq!(g.snapshots()[0].selected, "node-b");

        let rm = h.route_mode.as_ref().unwrap();
        assert_eq!(rm.snapshot().active_mode.as_deref(), Some("rule"));
        assert_eq!(rm.select("GLOBAL"), Ok(("global".to_owned(), true)));
        assert_eq!(rm.select("bad"), Err(RouteModeSelectError::UnknownMode));
        assert_eq!(rm.snapshot().active_mode.as_deref(), Some("global"));
    }

    #[test]
    fn api_generation_state_and_reload_prepare_scope_inheritance() {
        let gen_state = Arc::new(RuntimeGenerationState::default());
        assert_eq!(gen_state.snapshot(), (1, false));
        let next_gen = gen_state.reserve_reload(None, false).expect("reserve reload").commit();
        assert_eq!(next_gen, 2);
        assert_eq!(gen_state.snapshot(), (2, false));

        let shared_bus = Arc::new(EventBus::new());
        {
            let _guard = enter_reload_prepare_scope(Some(Arc::clone(&shared_bus)), None);
            let inherited = current_or_new_event_bus();
            assert!(Arc::ptr_eq(&shared_bus, &inherited));
        }
        // Outside RAII scope, a fresh EventBus must be created.
        let fresh = current_or_new_event_bus();
        assert!(!Arc::ptr_eq(&shared_bus, &fresh));
    }

    #[test]
    fn api_ui_network_context_fallback_and_custom_dialer_seam() {
        let fallback = ApiUiNetworkContext::fallback_default();
        assert!(fallback.dialer.is_none());
        assert_eq!(&*fallback.user_agent, "curl/8.12.1");

        let dialer: Arc<dyn ApiUiStreamDialer> = Arc::new(FailingMockDialer);
        let cancel = CancellationToken::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = rt
            .block_on(dialer.dial_url_stream(
                "https://example.invalid/ui.zip",
                None,
                None,
                &fallback.platform,
                Instant::now() + std::time::Duration::from_secs(5),
                &cancel,
            ))
            .err()
            .expect("mock dialer must return deterministic error");
        assert!(err.contains("example.invalid/ui.zip"), "{err}");
    }
}
