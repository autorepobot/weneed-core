// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Each admitted flow owns one policy record and its transport permits.
use super::WireguardEndpointRuntime;
use crate::AdmittedPolicySession;
use crate::connection_policy::{PendingEvictions, PolicyRejectReason};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use weneed_config_adapter::NativeAccountControl;
#[cfg(feature = "udp-relay")]
use weneed_platform_net::connection_budget::ConnectionPermit;
use weneed_platform_net::connection_budget::StreamPermit;
use weneed_platform_net::connection_budget::icmp::{Exhausted, IcmpBudget, IcmpPermit, PeerScope};
use weneed_reality_server_flight::CancellationToken;

#[derive(Clone, Copy)]
pub(super) enum FlowKind {
    Tcp,
    #[cfg(feature = "udp-relay")]
    Udp,
    Icmp,
}

pub(super) enum FlowCapacity {
    Tcp {
        _stream: Option<StreamPermit>,
    },
    #[cfg(feature = "udp-relay")]
    Udp {
        _core: Option<ConnectionPermit>,
        _endpoint: Option<ConnectionPermit>,
    },
    Icmp {
        permit: Option<IcmpPermit>,
    },
}

pub(super) struct AdmittedPeer {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
    pub policy: AdmittedPolicySession,
    pub capacity: FlowCapacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AdmissionFailure {
    UnknownPeer,
    Cancelled,
    Policy(PolicyRejectReason),
    StreamBudget,
    #[cfg(feature = "udp-relay")]
    CoreDatagramBudget,
    #[cfg(feature = "udp-relay")]
    EndpointDatagramBudget,
    Echo(Exhausted),
}

impl AdmissionFailure {
    fn capacity_message(self) -> Option<&'static str> {
        match self {
            Self::Echo(Exhausted::Instance) => Some("WireGuard echo rejected at Core capacity"),
            Self::Echo(Exhausted::Endpoint) => Some("WireGuard echo rejected at endpoint capacity"),
            Self::Echo(Exhausted::Peer) => Some("WireGuard echo rejected at peer capacity"),
            Self::StreamBudget => Some("WireGuard flow rejected because stream capacity exhausted"),
            #[cfg(feature = "udp-relay")]
            Self::CoreDatagramBudget => {
                Some("WireGuard flow rejected because Core UDP session capacity exhausted")
            }
            #[cfg(feature = "udp-relay")]
            Self::EndpointDatagramBudget => {
                Some("WireGuard flow rejected because endpoint UDP session capacity exhausted")
            }
            Self::Policy(PolicyRejectReason::MaxUserConnectionsExceeded) => {
                Some("WireGuard flow rejected because account session capacity exhausted")
            }
            Self::Policy(PolicyRejectReason::IpLimitExceeded) => {
                Some("WireGuard flow rejected because account IP capacity exhausted")
            }
            Self::UnknownPeer
            | Self::Cancelled
            | Self::Policy(PolicyRejectReason::AccountDisabledOrExpired) => None,
        }
    }
}

impl WireguardEndpointRuntime {
    /// Installs a synthetic flow under the normal admission and lifetime rules.
    #[cfg(feature = "test-support")]
    pub fn admitted_flow_for_test(
        &self,
        peer_id: u32,
        source: IpAddr,
        cancel: CancellationToken,
    ) -> Option<impl Send + 'static + use<>> {
        self.admit_inbound_peer(peer_id, source, cancel, FlowKind::Tcp)
            .ok()
    }

    pub(super) fn echo_budget(&self) -> &std::sync::Arc<IcmpBudget> {
        self.resource_budgets.as_ref().map_or_else(
            || self.standalone_echoes.get_or_init(std::sync::Arc::default),
            |core| core.icmp_budget(),
        )
    }

    pub(super) fn reserve_flow(&self, kind: FlowKind) -> Result<FlowCapacity, AdmissionFailure> {
        match kind {
            FlowKind::Tcp => Ok(FlowCapacity::Tcp {
                _stream: self
                    .streams
                    .reserve()
                    .map_err(|_| AdmissionFailure::StreamBudget)?,
            }),
            #[cfg(feature = "udp-relay")]
            FlowKind::Udp => {
                let core = self
                    .resource_budgets
                    .as_ref()
                    .map(|budget| {
                        budget
                            .reserve_udp_session()
                            .ok_or(AdmissionFailure::CoreDatagramBudget)
                    })
                    .transpose()?;
                let endpoint = self
                    .udp_sessions
                    .as_ref()
                    .map(|budget| {
                        budget
                            .reserve()
                            .ok_or(AdmissionFailure::EndpointDatagramBudget)
                    })
                    .transpose()?;
                Ok(FlowCapacity::Udp {
                    _core: core,
                    _endpoint: endpoint,
                })
            }
            // Only echo admission needs the authenticated account policy first.
            FlowKind::Icmp => Ok(FlowCapacity::Icmp { permit: None }),
        }
    }

    pub(super) fn admit_inbound_peer(
        &self,
        peer_id: u32,
        src_ip: IpAddr,
        flow_cancel: CancellationToken,
        kind: FlowKind,
    ) -> Result<AdmittedPeer, AdmissionFailure> {
        PendingEvictions::defer(|pending| {
            self.register_flow(peer_id, src_ip, flow_cancel, kind, pending)
        })
        .inspect_err(|failure| {
            if let Some(message) = failure.capacity_message() {
                // Bound logging under sustained pressure without hiding the typed failure.
                let prior = self.capacity_rejections.fetch_add(1, Ordering::Relaxed);
                if prior.wrapping_add(1).is_power_of_two() {
                    weneed_platform_net::log_runtime::emit_global_runtime_warn(
                        "wireguard",
                        message,
                    );
                }
            }
        })
    }

    fn register_flow(
        &self,
        peer_id: u32,
        src_ip: IpAddr,
        flow_cancel: CancellationToken,
        kind: FlowKind,
        pending: &mut PendingEvictions,
    ) -> Result<AdmittedPeer, AdmissionFailure> {
        if flow_cancel.is_cancelled() {
            return Err(AdmissionFailure::Cancelled);
        }
        // Keep this binding in place. On rollback Rust must release the peer
        // guard before returning any TCP or UDP permits that could wake waiters.
        let mut capacity = self.reserve_flow(kind)?;
        // Initial startup and successful adds publish the device ID. Never
        // repair an old flow by consulting a replacement account with the same key.
        let peers = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let account_id = peers
            .by_peer_id
            .get(&peer_id)
            .ok_or(AdmissionFailure::UnknownPeer)?;
        let peer = peers
            .by_account
            .get(account_id)
            .filter(|entry| entry.peer_id == Some(peer_id))
            .ok_or(AdmissionFailure::UnknownPeer)?;
        if !peer.plan.control.is_active_at(self.ntp_clock.now_unix_ms()) {
            return Err(AdmissionFailure::Policy(
                PolicyRejectReason::AccountDisabledOrExpired,
            ));
        }
        // The echo ledger never calls back or wakes a waiter. Reserve the whole
        // tuple before policy admission can evict any established session.
        if let FlowCapacity::Icmp { permit } = &mut capacity {
            let policy = peer.plan.control.policy.as_deref();
            let peer_limit = self
                .policy_enforcer
                .inbound_values(self.plan.policy.as_deref(), policy)
                .max_icmp_echo_tasks;
            *permit = Some(
                self.echo_budget()
                    .reserve(Some(PeerScope {
                        endpoint: &self.plan.tag,
                        account: account_id,
                        policy,
                        endpoint_limit: self.plan.settings.max_icmp_echo_tasks,
                        peer_limit,
                    }))
                    .map_err(AdmissionFailure::Echo)?,
            );
        }
        // Admission and revocation take the peer table before the policy table.
        // The policy lease already owns a slot for this exact cancellation token.
        let policy = self
            .policy_enforcer
            .admit_peer_flow(
                &self.plan.tag,
                self.plan.policy.as_deref(),
                (account_id, &peer.plan.control),
                src_ip,
                flow_cancel,
                pending,
            )
            .map_err(AdmissionFailure::Policy)?;
        Ok(AdmittedPeer {
            account_id: account_id.clone(),
            name: peer.plan.name.clone(),
            control: peer.plan.control.clone(),
            policy,
            capacity,
        })
    }
}
