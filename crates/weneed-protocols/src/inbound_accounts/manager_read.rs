// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::sync::Arc;

use weneed_config_adapter::{
    CoreConfigPlan, InboundProtocolPlan, NativeLogLevel, ProxyProtocolKind,
};

use weneed_platform_net::log_runtime::push_json_str;
use weneed_platform_net::ntp_clock::system_now_unix_ms;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::wireguard::WireguardEndpointRuntime;
use crate::{
    AnyTlsInboundRuntime, Hysteria2InboundRuntime, HysteriaRealmInboundRuntime,
    ShadowsocksInboundRuntime, TrojanInboundRuntime, TuicInboundRuntime, VlessInboundRuntime,
    VmessInboundRuntime,
};

use super::endpoints_diff::is_inbound_externally_reachable;
use super::types::{
    AnyTlsCredentialView, Hysteria2CredentialView, HysteriaRealmCredentialView,
    InboundAccountError, InboundAccountManager, InboundAccountRuntimes, InboundAccountServices,
    InboundSummaryView, ManagedCredentialView, ManagedInbound, ManagedUserView,
    ShadowsocksCredentialView, TrojanCredentialView, TuicCredentialView, VlessCredentialView,
    VmessCredentialView,
};

impl InboundAccountManager {
    #[must_use]
    pub fn from_config(
        config: &CoreConfigPlan,
        services: InboundAccountServices,
        runtimes: &InboundAccountRuntimes,
    ) -> Arc<Self> {
        #[cfg(feature = "experimental-vless-raw-async")]
        let mut mgr = Self::build_manager(config, services, runtimes);
        #[cfg(not(feature = "experimental-vless-raw-async"))]
        let mgr = Self::build_manager(config, services, runtimes);
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let endpoints_order: Vec<Box<str>> = config
                .wireguard_endpoints()
                .filter(|ep| runtimes.wireguard_endpoints.contains_key(&ep.tag))
                .map(|ep| ep.tag.clone())
                .collect();
            mgr.endpoints_order = endpoints_order;
            mgr.endpoints = runtimes.wireguard_endpoints.clone();
        }
        Arc::new(mgr)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Internal manager builder registers every supported inbound protocol variant in config order"
    )]
    pub(super) fn build_manager(
        config: &CoreConfigPlan,
        services: InboundAccountServices,
        runtimes: &InboundAccountRuntimes,
    ) -> Self {
        let InboundAccountServices {
            policy_enforcer,
            stats,
            event_bus,
            ntp_clock,
            log_runtime,
        } = services;
        let vless_inbounds = &runtimes.vless;
        let anytls_inbounds = &runtimes.anytls;
        let hysteria2_inbounds = &runtimes.hysteria2;
        let hysteria_realm_inbounds = &runtimes.hysteria_realm;
        let trojan_inbounds = &runtimes.trojan;
        let vmess_runtimes = &runtimes.vmess;
        let shadowsocks_inbounds = &runtimes.shadowsocks;
        let tuic_inbounds = &runtimes.tuic;
        let mut order = Vec::new();
        let mut inbounds = BTreeMap::new();
        for inbound in config.inbounds() {
            let tag = inbound.tag();
            if tag.is_empty() || inbounds.contains_key(tag) {
                continue;
            }
            let tag_box: Box<str> = tag.into();
            let externally_reachable = is_inbound_externally_reachable(inbound);
            let managed = match inbound.protocol() {
                InboundProtocolPlan::Direct(_)
                | InboundProtocolPlan::Redirect(_)
                | InboundProtocolPlan::Tproxy(_)
                | InboundProtocolPlan::SniRouter(_)
                | InboundProtocolPlan::VlessReverse(_)
                | InboundProtocolPlan::Nowhere(_)
                | InboundProtocolPlan::NowhereEgress(_) => None,
                InboundProtocolPlan::Http(plan) => Some(ManagedInbound::Proxy {
                    tag: tag_box.clone(),
                    protocol: ProxyProtocolKind::Http,
                    store: Arc::clone(plan.user_store()),
                    externally_reachable,
                }),
                InboundProtocolPlan::Socks(plan) => Some(ManagedInbound::Proxy {
                    tag: tag_box.clone(),
                    protocol: ProxyProtocolKind::Socks,
                    store: Arc::clone(plan.user_store()),
                    externally_reachable,
                }),
                InboundProtocolPlan::Mixed(plan) => Some(ManagedInbound::Proxy {
                    tag: tag_box.clone(),
                    protocol: ProxyProtocolKind::Mixed,
                    store: Arc::clone(plan.user_store()),
                    externally_reachable,
                }),
                InboundProtocolPlan::Vless(plan) => {
                    let runtime = vless_inbounds.get(tag).cloned().or_else(|| {
                        let built = VlessInboundRuntime::from_plan(plan).ok()?;
                        Some(match &ntp_clock {
                            Some(clock) => built.with_clock(Arc::clone(clock)),
                            None => built,
                        })
                    });
                    runtime.map(|rt| ManagedInbound::Vless {
                        tag: tag_box.clone(),
                        runtime: rt,
                    })
                }
                InboundProtocolPlan::AnyTls(plan) => {
                    let runtime = anytls_inbounds.get(tag).cloned().unwrap_or_else(|| {
                        let built = AnyTlsInboundRuntime::from_plan(plan);
                        match &ntp_clock {
                            Some(clock) => built.with_clock(Arc::clone(clock)),
                            None => built,
                        }
                    });
                    Some(ManagedInbound::AnyTls {
                        tag: tag_box.clone(),
                        runtime,
                    })
                }
                InboundProtocolPlan::Hysteria2(plan) => {
                    let runtime = hysteria2_inbounds.get(tag).cloned().unwrap_or_else(|| {
                        let built = Hysteria2InboundRuntime::from_plan(plan);
                        match &ntp_clock {
                            Some(clock) => built.with_clock(Arc::clone(clock)),
                            None => built,
                        }
                    });
                    Some(ManagedInbound::Hysteria2 {
                        tag: tag_box.clone(),
                        runtime,
                    })
                }
                InboundProtocolPlan::HysteriaRealm(plan) => {
                    let runtime = hysteria_realm_inbounds.get(tag).cloned().unwrap_or_else(|| {
                        let built = HysteriaRealmInboundRuntime::from_plan(plan);
                        match &ntp_clock {
                            Some(clock) => built.with_clock(Arc::clone(clock)),
                            None => built,
                        }
                    });
                    Some(ManagedInbound::HysteriaRealm {
                        tag: tag_box.clone(),
                        runtime,
                    })
                }
                InboundProtocolPlan::Trojan(plan) => {
                    let runtime = trojan_inbounds.get(tag).cloned().unwrap_or_else(|| {
                        TrojanInboundRuntime::from_plan(plan, ntp_clock.clone())
                    });
                    Some(ManagedInbound::Trojan {
                        tag: tag_box.clone(),
                        runtime,
                    })
                }
                InboundProtocolPlan::Vmess(plan) => {
                    let runtime = vmess_runtimes.get(tag).cloned().unwrap_or_else(|| {
                        let built = VmessInboundRuntime::from_plan(plan);
                        match &ntp_clock {
                            Some(clock) => built.with_clock(Arc::clone(clock)),
                            None => built,
                        }
                    });
                    Some(ManagedInbound::Vmess {
                        tag: tag_box.clone(),
                        runtime,
                    })
                }
                InboundProtocolPlan::Shadowsocks(plan) => {
                    let runtime = shadowsocks_inbounds.get(tag).cloned().unwrap_or_else(|| {
                        ShadowsocksInboundRuntime::from_plan(plan, ntp_clock.clone())
                    });
                    Some(ManagedInbound::Shadowsocks {
                        tag: tag_box.clone(),
                        runtime,
                    })
                }
                InboundProtocolPlan::Tuic(plan) => {
                    let runtime = tuic_inbounds.get(tag).cloned().unwrap_or_else(|| {
                        let built = TuicInboundRuntime::from_plan(plan);
                        match &ntp_clock {
                            Some(clock) => built.with_clock(Arc::clone(clock)),
                            None => built,
                        }
                    });
                    Some(ManagedInbound::Tuic {
                        tag: tag_box.clone(),
                        runtime,
                    })
                }
            };
            if let Some(entry) = managed {
                order.push(tag_box.clone());
                inbounds.insert(tag_box, entry);
            }
        }
        Self {
            order,
            inbounds,
            #[cfg(feature = "experimental-vless-raw-async")]
            endpoints_order: Vec::new(),
            #[cfg(feature = "experimental-vless-raw-async")]
            endpoints: BTreeMap::new(),
            connection_policy: config.connection_policy().clone(),
            policy_enforcer,
            stats,
            event_bus,
            ntp_clock,
            log_runtime,
        }
    }

    pub(super) fn now_ms(&self) -> i64 {
        self.ntp_clock
            .as_ref()
            .map_or_else(system_now_unix_ms, |c| c.now_unix_ms())
    }

    pub(super) fn validate_policy_name(&self, policy: Option<&str>) -> Result<(), InboundAccountError> {
        if let Some(name) = policy
            && (name.is_empty() || self.connection_policy.profile(name).is_none())
        {
            return Err(InboundAccountError::Validation(format!(
                "unknown connectionPolicy profile '{name}'"
            )));
        }
        Ok(())
    }

    pub(super) fn get_inbound(&self, tag: &str) -> Result<&ManagedInbound, InboundAccountError> {
        self.inbounds
            .get(tag)
            .ok_or_else(|| InboundAccountError::InboundNotFound(tag.into()))
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) fn get_endpoint(&self, tag: &str) -> Result<&Arc<WireguardEndpointRuntime>, InboundAccountError> {
        self.endpoints
            .get(tag)
            .ok_or_else(|| InboundAccountError::EndpointNotFound(tag.into()))
    }

    pub(super) fn emit_open_proxy_warning(&self, tag: &str, protocol: &str) -> String {
        let msg = format!(
            "high severity: inbound '{tag}' ({protocol}) switched to anonymous open proxy mode on externally reachable listener"
        );
        if let Some(log) = &self.log_runtime {
            log.emit_runtime(NativeLogLevel::Warn, "api.inbounds", &msg);
        }
        let mut ev = String::with_capacity(64 + msg.len());
        ev.push_str("{\"inbound\":");
        push_json_str(&mut ev, tag);
        ev.push_str(",\"protocol\":");
        push_json_str(&mut ev, protocol);
        ev.push_str(",\"severity\":\"high\",\"message\":");
        push_json_str(&mut ev, &msg);
        ev.push('}');
        let _ = self.event_bus.publish("warning", ev);
        msg
    }

    pub(super) fn publish_user_mutation(
        &self,
        action: &str,
        inbound_tag: &str,
        protocol: &str,
        account_id: Option<&str>,
    ) {
        let mut s = String::with_capacity(96);
        s.push_str("{\"action\":");
        push_json_str(&mut s, action);
        s.push_str(",\"inbound\":");
        push_json_str(&mut s, inbound_tag);
        s.push_str(",\"protocol\":");
        push_json_str(&mut s, protocol);
        if let Some(id) = account_id {
            s.push_str(",\"accountId\":");
            push_json_str(&mut s, id);
        }
        s.push('}');
        let _ = self.event_bus.publish("userMutation", s);
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) fn publish_endpoint_mutation(
        &self,
        action: &str,
        endpoint_tag: &str,
        endpoint_type: &str,
        account_id: Option<&str>,
    ) {
        let mut s = String::with_capacity(96);
        s.push_str("{\"action\":");
        push_json_str(&mut s, action);
        s.push_str(",\"endpoint\":");
        push_json_str(&mut s, endpoint_tag);
        s.push_str(",\"type\":");
        push_json_str(&mut s, endpoint_type);
        if let Some(id) = account_id {
            s.push_str(",\"accountId\":");
            push_json_str(&mut s, id);
        }
        s.push('}');
        let _ = self.event_bus.publish("userMutation", s);
    }

    #[must_use]
    pub fn kick_account_sessions(&self, inbound_tag: &str, account_id: &str) -> usize {
        let policy_kicked = self
            .policy_enforcer
            .as_ref()
            .map_or(0, |pe| pe.kick_account(inbound_tag, account_id));
        let stats_closed = self
            .stats
            .close_account_connections(inbound_tag, account_id);
        let inbound_kicked = match self.inbounds.get(inbound_tag) {
            Some(ManagedInbound::AnyTls { runtime, .. }) => runtime.kick_account(account_id),
            Some(ManagedInbound::Hysteria2 { runtime, .. }) => runtime.kick_account(account_id),
            Some(ManagedInbound::HysteriaRealm { runtime, .. }) => {
                runtime.kick_account(account_id)
            }
            Some(ManagedInbound::Trojan { runtime, .. }) => runtime.kick_account(account_id),
            Some(ManagedInbound::Vmess { runtime, .. }) => runtime.kick_account(account_id),
            Some(ManagedInbound::Shadowsocks { runtime, .. }) => runtime.kick_account(account_id),
            Some(ManagedInbound::Tuic { runtime, .. }) => runtime.kick_account(account_id),
            _ => 0,
        };
        #[cfg(feature = "experimental-vless-raw-async")]
        let endpoint_kicked = self
            .endpoints
            .get(inbound_tag)
            .map_or(0, |ep| ep.kick_live_peer(account_id));
        #[cfg(not(feature = "experimental-vless-raw-async"))]
        let endpoint_kicked = 0;
        stats_closed
            .max(policy_kicked)
            .max(inbound_kicked)
            .max(endpoint_kicked)
    }

    #[must_use]
    #[allow(
        clippy::too_many_lines,
        reason = "Dispatches uniform InboundSummaryView projection across all 9 supported inbound protocol variants"
    )]
    pub fn list_inbounds(&self) -> Vec<InboundSummaryView> {
        let mut out = Vec::with_capacity(self.order.len());
        for tag in &self.order {
            let Some(entry) = self.inbounds.get(tag) else {
                continue;
            };
            match entry {
                ManagedInbound::Proxy {
                    tag,
                    protocol,
                    store,
                    externally_reachable,
                } => {
                    out.push(InboundSummaryView {
                        tag: tag.clone(),
                        protocol: protocol.as_str(),
                        auth_required: store.auth_required(),
                        user_count: store.total_user_count(),
                        enabled_user_count: store.enabled_account_count(),
                        externally_reachable: *externally_reachable,
                    });
                }
                ManagedInbound::Vless { tag, runtime } => {
                    out.push(InboundSummaryView {
                        tag: tag.clone(),
                        protocol: "vless",
                        auth_required: true,
                        user_count: runtime.total_user_count(),
                        enabled_user_count: runtime.enabled_user_count(),
                        externally_reachable: false,
                    });
                }
                ManagedInbound::AnyTls { tag, runtime } => {
                    out.push(InboundSummaryView {
                        tag: tag.clone(),
                        protocol: "anytls",
                        auth_required: true,
                        user_count: runtime.total_user_count(),
                        enabled_user_count: runtime.enabled_user_count(),
                        externally_reachable: false,
                    });
                }
                ManagedInbound::Hysteria2 { tag, runtime } => {
                    out.push(InboundSummaryView {
                        tag: tag.clone(),
                        protocol: "hysteria2",
                        auth_required: true,
                        user_count: runtime.total_user_count(),
                        enabled_user_count: runtime.enabled_user_count(),
                        externally_reachable: false,
                    });
                }
                ManagedInbound::HysteriaRealm { tag, runtime } => {
                    out.push(InboundSummaryView {
                        tag: tag.clone(),
                        protocol: "hysteriaRealm",
                        auth_required: true,
                        user_count: runtime.total_user_count(),
                        enabled_user_count: runtime.enabled_user_count(),
                        externally_reachable: false,
                    });
                }
                ManagedInbound::Trojan { tag, runtime } => {
                    out.push(InboundSummaryView {
                        tag: tag.clone(),
                        protocol: "trojan",
                        auth_required: true,
                        user_count: runtime.total_user_count(),
                        enabled_user_count: runtime.enabled_user_count(),
                        externally_reachable: false,
                    });
                }
                ManagedInbound::Vmess { tag, runtime } => {
                    out.push(InboundSummaryView {
                        tag: tag.clone(),
                        protocol: "vmess",
                        auth_required: true,
                        user_count: runtime.total_user_count(),
                        enabled_user_count: runtime.enabled_user_count(),
                        externally_reachable: false,
                    });
                }
                ManagedInbound::Shadowsocks { tag, runtime } => {
                    out.push(InboundSummaryView {
                        tag: tag.clone(),
                        protocol: "shadowsocks",
                        auth_required: true,
                        user_count: runtime.total_user_count(),
                        enabled_user_count: runtime.enabled_user_count(),
                        externally_reachable: false,
                    });
                }
                ManagedInbound::Tuic { tag, runtime } => {
                    out.push(InboundSummaryView {
                        tag: tag.clone(),
                        protocol: "tuic",
                        auth_required: true,
                        user_count: runtime.total_user_count(),
                        enabled_user_count: runtime.enabled_user_count(),
                        externally_reachable: false,
                    });
                }
            }
        }
        out
    }

    /// Lists all live users for one inbound without exposing secrets.
    ///
    /// # Errors
    /// Returns [`InboundAccountError::InboundNotFound`] if the tag does not exist.
    pub fn list_users(&self, tag: &str) -> Result<(&'static str, Vec<ManagedUserView>), InboundAccountError> {
        match self.get_inbound(tag)? {
            ManagedInbound::Proxy {
                protocol, store, ..
            } => {
                let pstr = protocol.as_str();
                let users = store
                    .list_users()
                    .into_iter()
                    .map(|user| ManagedUserView::Proxy {
                        protocol: pstr,
                        user,
                    })
                    .collect();
                Ok((pstr, users))
            }
            ManagedInbound::Vless { runtime, .. } => {
                let users = runtime
                    .list_users()
                    .into_iter()
                    .map(|user| ManagedUserView::Vless { user })
                    .collect();
                Ok(("vless", users))
            }
            ManagedInbound::AnyTls { runtime, .. } => {
                let users = runtime
                    .list_users()
                    .into_iter()
                    .map(|user| ManagedUserView::AnyTls { user })
                    .collect();
                Ok(("anytls", users))
            }
            ManagedInbound::Hysteria2 { runtime, .. } => {
                let users = runtime
                    .list_users()
                    .into_iter()
                    .map(|user| ManagedUserView::Hysteria2 { user })
                    .collect();
                Ok(("hysteria2", users))
            }
            ManagedInbound::HysteriaRealm { runtime, .. } => {
                let users = runtime
                    .list_users()
                    .into_iter()
                    .map(|user| ManagedUserView::HysteriaRealm { user })
                    .collect();
                Ok(("hysteriaRealm", users))
            }
            ManagedInbound::Trojan { runtime, .. } => {
                let users = runtime
                    .list_users()
                    .into_iter()
                    .map(|user| ManagedUserView::Trojan { user })
                    .collect();
                Ok(("trojan", users))
            }
            ManagedInbound::Vmess { runtime, .. } => {
                let users = runtime
                    .list_users()
                    .into_iter()
                    .map(|user| ManagedUserView::Vmess { user })
                    .collect();
                Ok(("vmess", users))
            }
            ManagedInbound::Shadowsocks { runtime, .. } => {
                let users = runtime
                    .list_users()
                    .into_iter()
                    .map(|user| ManagedUserView::Shadowsocks { user })
                    .collect();
                Ok(("shadowsocks", users))
            }
            ManagedInbound::Tuic { runtime, .. } => {
                let users = runtime
                    .list_users()
                    .into_iter()
                    .map(|user| ManagedUserView::Tuic { user })
                    .collect();
                Ok(("tuic", users))
            }
        }
    }

    /// Looks up one user without exposing credentials.
    ///
    /// # Errors
    /// Returns [`InboundAccountError::InboundNotFound`] or [`InboundAccountError::UserNotFound`].
    pub fn get_user(&self, tag: &str, id: &str) -> Result<ManagedUserView, InboundAccountError> {
        match self.get_inbound(tag)? {
            ManagedInbound::Proxy {
                protocol, store, ..
            } => store
                .get_user(id)
                .map(|user| ManagedUserView::Proxy {
                    protocol: protocol.as_str(),
                    user,
                })
                .ok_or(InboundAccountError::UserNotFound),
            ManagedInbound::Vless { runtime, .. } => runtime
                .get_user(id)
                .map(|user| ManagedUserView::Vless { user })
                .ok_or(InboundAccountError::UserNotFound),
            ManagedInbound::AnyTls { runtime, .. } => runtime
                .get_user(id)
                .map(|user| ManagedUserView::AnyTls { user })
                .ok_or(InboundAccountError::UserNotFound),
            ManagedInbound::Hysteria2 { runtime, .. } => runtime
                .get_user(id)
                .map(|user| ManagedUserView::Hysteria2 { user })
                .ok_or(InboundAccountError::UserNotFound),
            ManagedInbound::HysteriaRealm { runtime, .. } => runtime
                .get_user(id)
                .map(|user| ManagedUserView::HysteriaRealm { user })
                .ok_or(InboundAccountError::UserNotFound),
            ManagedInbound::Trojan { runtime, .. } => runtime
                .get_user(id)
                .map(|user| ManagedUserView::Trojan { user })
                .ok_or(InboundAccountError::UserNotFound),
            ManagedInbound::Vmess { runtime, .. } => runtime
                .get_user(id)
                .map(|user| ManagedUserView::Vmess { user })
                .ok_or(InboundAccountError::UserNotFound),
            ManagedInbound::Shadowsocks { runtime, .. } => runtime
                .get_user(id)
                .map(|user| ManagedUserView::Shadowsocks { user })
                .ok_or(InboundAccountError::UserNotFound),
            ManagedInbound::Tuic { runtime, .. } => runtime
                .lookup_user(id)
                .map(|user| ManagedUserView::Tuic { user })
                .ok_or(InboundAccountError::UserNotFound),
        }
    }

    /// Retrieves full VLESS/AnyTLS/Hysteria2/HysteriaRealm/Trojan/VMess credential for a writable admin caller and emits an audit event.
    ///
    /// # Errors
    /// Returns `NotFound` or `Unsupported` when invoked on proxy inbounds.
    #[allow(
        clippy::too_many_lines,
        reason = "Dispatches audited credential projection uniformly across all 8 credential-bearing inbound protocol variants"
    )]
    pub fn get_credential(
        &self,
        tag: &str,
        id: &str,
    ) -> Result<ManagedCredentialView, InboundAccountError> {
        match self.get_inbound(tag)? {
            ManagedInbound::Proxy { .. } => Err(InboundAccountError::Unsupported(
                    "credential endpoint is only supported for VLESS, AnyTLS, Hysteria2, HysteriaRealm, Trojan, and VMess inbounds",
            )),
            ManagedInbound::Vless { tag, runtime } => {
                let (view, uuid) = runtime
                    .get_user_credential(id)
                    .ok_or(InboundAccountError::UserNotFound)?;
                let mut audit = String::with_capacity(96);
                audit.push_str("{\"action\":\"credentialAccess\",\"inbound\":");
                push_json_str(&mut audit, tag);
                audit.push_str(",\"accountId\":");
                push_json_str(&mut audit, &view.account_id);
                audit.push('}');
                let _ = self.event_bus.publish("credentialAccess", audit);
                Ok(ManagedCredentialView::Vless(VlessCredentialView {
                    tag: tag.clone(),
                    account_id: view.account_id,
                    name: view.name,
                    uuid,
                    flow: view.flow,
                }))
            }
            ManagedInbound::AnyTls { tag, runtime } => {
                let (view, password) = runtime
                    .get_user_credential(id)
                    .ok_or(InboundAccountError::UserNotFound)?;
                let mut audit = String::with_capacity(96);
                audit.push_str("{\"action\":\"credentialAccess\",\"inbound\":");
                push_json_str(&mut audit, tag);
                audit.push_str(",\"accountId\":");
                push_json_str(&mut audit, &view.account_id);
                audit.push('}');
                let _ = self.event_bus.publish("credentialAccess", audit);
                Ok(ManagedCredentialView::AnyTls(AnyTlsCredentialView {
                    tag: tag.clone(),
                    account_id: view.account_id,
                    name: view.name,
                    password,
                }))
            }
            ManagedInbound::Hysteria2 { tag, runtime } => {
                let (view, password) = runtime
                    .get_user_credential(id)
                    .ok_or(InboundAccountError::UserNotFound)?;
                let mut audit = String::with_capacity(96);
                audit.push_str("{\"action\":\"credentialAccess\",\"inbound\":");
                push_json_str(&mut audit, tag);
                audit.push_str(",\"accountId\":");
                push_json_str(&mut audit, &view.account_id);
                audit.push('}');
                let _ = self.event_bus.publish("credentialAccess", audit);
                Ok(ManagedCredentialView::Hysteria2(Hysteria2CredentialView {
                    tag: tag.clone(),
                    account_id: view.account_id,
                    name: view.name,
                    password,
                }))
            }
            ManagedInbound::HysteriaRealm { tag, runtime } => {
                let (view, token) = runtime
                    .get_user_credential(id)
                    .ok_or(InboundAccountError::UserNotFound)?;
                let mut audit = String::with_capacity(96);
                audit.push_str("{\"action\":\"credentialAccess\",\"inbound\":");
                push_json_str(&mut audit, tag);
                audit.push_str(",\"accountId\":");
                push_json_str(&mut audit, &view.account_id);
                audit.push('}');
                let _ = self.event_bus.publish("credentialAccess", audit);
                Ok(ManagedCredentialView::HysteriaRealm(
                    HysteriaRealmCredentialView {
                        tag: tag.clone(),
                        account_id: view.account_id,
                        name: view.name,
                        token,
                        max_realms: view.max_realms,
                    },
                ))
            }
            ManagedInbound::Trojan { tag, runtime } => {
                let (view, password) = runtime
                    .get_user_credential(id)
                    .ok_or(InboundAccountError::UserNotFound)?;
                let mut audit = String::with_capacity(96);
                audit.push_str("{\"action\":\"credentialAccess\",\"inbound\":");
                push_json_str(&mut audit, tag);
                audit.push_str(",\"accountId\":");
                push_json_str(&mut audit, &view.account_id);
                audit.push('}');
                let _ = self.event_bus.publish("credentialAccess", audit);
                Ok(ManagedCredentialView::Trojan(TrojanCredentialView {
                    tag: tag.clone(),
                    account_id: view.account_id,
                    name: view.name,
                    password: zeroize::Zeroizing::new(password.as_str().into()),
                }))
            }
            ManagedInbound::Vmess { tag, runtime } => {
                let (view, uuid) = runtime
                    .get_user_credential(id)
                    .ok_or(InboundAccountError::UserNotFound)?;
                let mut audit = String::with_capacity(96);
                audit.push_str("{\"action\":\"credentialAccess\",\"inbound\":");
                push_json_str(&mut audit, tag);
                audit.push_str(",\"accountId\":");
                push_json_str(&mut audit, &view.account_id);
                audit.push('}');
                let _ = self.event_bus.publish("credentialAccess", audit);
                Ok(ManagedCredentialView::Vmess(VmessCredentialView {
                    tag: tag.clone(),
                    account_id: view.account_id,
                    name: view.name,
                    uuid,
                }))
            }
            ManagedInbound::Shadowsocks { tag, runtime } => {
                if !runtime.supports_live_user_api() {
                    return Err(InboundAccountError::Unsupported(
                        "Shadowsocks credential endpoint requires multi-user mode",
                    ));
                }
                let (view, password) = runtime
                    .get_user_credential(id)
                    .ok_or(InboundAccountError::UserNotFound)?;
                let mut audit = String::with_capacity(96);
                audit.push_str("{\"action\":\"credentialAccess\",\"inbound\":");
                push_json_str(&mut audit, tag);
                audit.push_str(",\"accountId\":");
                push_json_str(&mut audit, &view.account_id);
                audit.push('}');
                let _ = self.event_bus.publish("credentialAccess", audit);
                Ok(ManagedCredentialView::Shadowsocks(
                    ShadowsocksCredentialView {
                        tag: tag.clone(),
                        account_id: view.account_id,
                        name: view.name,
                        password,
                    },
                ))
            }
            ManagedInbound::Tuic { tag, runtime } => {
                let (view, uuid, password) = runtime
                    .lookup_user_with_secret(id)
                    .ok_or(InboundAccountError::UserNotFound)?;
                let mut audit = String::with_capacity(96);
                audit.push_str("{\"action\":\"credentialAccess\",\"inbound\":");
                push_json_str(&mut audit, tag);
                audit.push_str(",\"accountId\":");
                push_json_str(&mut audit, &view.account_id);
                audit.push('}');
                let _ = self.event_bus.publish("credentialAccess", audit);
                Ok(ManagedCredentialView::Tuic(TuicCredentialView {
                    tag: tag.clone(),
                    account_id: view.account_id,
                    name: view.name,
                    uuid,
                    password,
                }))
            }
        }
    }

    /// Retrieves full VLESS UUID credential for a writable admin caller and emits an audit event.
    ///
    /// # Errors
    /// Returns `NotFound` or `Unsupported` when invoked on non-VLESS inbounds.
    pub fn get_vless_credential(
        &self,
        tag: &str,
        id: &str,
    ) -> Result<VlessCredentialView, InboundAccountError> {
        match self.get_credential(tag, id)? {
            ManagedCredentialView::Vless(view) => Ok(view),
            ManagedCredentialView::AnyTls(_)
            | ManagedCredentialView::Hysteria2(_)
            | ManagedCredentialView::HysteriaRealm(_)
            | ManagedCredentialView::Trojan(_)
            | ManagedCredentialView::Vmess(_)
            | ManagedCredentialView::Shadowsocks(_)
            | ManagedCredentialView::Tuic(_) => Err(InboundAccountError::Unsupported(
                "credential endpoint is only supported for VLESS inbounds",
            )),
        }
    }

}
