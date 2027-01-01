// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Keep ownership of the old generation until all candidate services have
//! started. Rollback drops the leases without publishing any new authority.

use crate::api_runtime::{ApiHandoffGuard, ReloadReservation, enter_api_handoff};
use crate::config_driven_dns::{fake_ip, state_store};
use crate::inbound_accounts::InboundAccountManager;
use crate::{CoreControl, CoreInstance, netns_runtime, system_proxy};
use weneed_protocols::reverse;

use super::CoreReloadOptions;

pub(super) struct Preparation {
    reverse: reverse::ReverseReloadHandoffGuard,
    netns: netns_runtime::LinuxNetnsHandoffGuard,
}

impl Preparation {
    pub(super) fn enter(previous: &CoreControl) -> Self {
        Self {
            reverse: reverse::enter_reverse_reload_handoff(
                previous.reverse_handoff_handle().as_ref(),
            ),
            netns: netns_runtime::enter_linux_netns_handoff(
                previous.linux_netns_handoff_handle().as_ref(),
            ),
        }
    }

    pub(super) fn begin(
        self,
        previous: &CoreControl,
        grace_secs: u64,
        updates: Option<crate::rule_set_manager::PausedUpdates>,
    ) -> Handoff {
        self.reverse.configure_candidate(grace_secs);
        let listeners = previous.api_handoff_handle();
        Handoff {
            preparation: self,
            state: state_store::enter_handoff(previous.state_store()),
            _fake_ip: fake_ip::enter_handoff(previous.fake_ip_registry()),
            api: enter_api_handoff(listeners.as_ref()),
            updates,
            proxy: system_proxy::enter_system_proxy_handoff(
                previous.system_proxy_handoff_handle().as_ref(),
            ),
        }
    }
}

pub(super) struct Handoff {
    preparation: Preparation,
    state: state_store::StateStoreHandoffGuard,
    _fake_ip: fake_ip::FakeIpHandoffGuard,
    api: ApiHandoffGuard,
    updates: Option<crate::rule_set_manager::PausedUpdates>,
    proxy: system_proxy::SystemProxyHandoffGuard,
}

impl Handoff {
    pub(super) fn stop_old(&mut self) {
        self.proxy.mark_old_stopped();
        self.preparation.netns.mark_old_stopped();
    }

    pub(super) fn release_api_for_rebind(
        &self, timeout: std::time::Duration,
    ) -> (crate::api_runtime::ApiHandoffSet, bool) {
        self.api.release_for_rebind(timeout)
    }

    pub(super) fn discard_candidate(&mut self) {
        self.api.discard();
        self.state.discard_candidate();
    }

    pub(super) fn promote_state(&mut self) -> std::io::Result<()> {
        self.state.commit()
    }

    pub(super) fn commit(
        mut self,
        previous: &CoreControl,
        next: &CoreInstance,
        reservation: ReloadReservation,
        reload: Option<CoreReloadOptions>,
    ) -> crate::api_runtime::ApiHandoffSet {
        let current = next.control();
        self.preparation.reverse.mark_adopted();
        self.proxy
            .mark_adopted(current.system_proxy_handoff_handle().as_ref());
        self.proxy.mark_old_stopped();
        self.preparation
            .netns
            .set_candidate(current.linux_netns_handoff_handle());
        self.preparation.netns.mark_adopted();
        if let Some(updates) = self.updates {
            updates.retire();
        }
        let before = previous.api_bridge();
        let old_accounts = before.as_ref().and_then(|b| b.handles().inbound_accounts);
        let handles = current.api_bridge().map(|b| b.handles());
        let new_accounts = handles.as_ref().and_then(|h| h.inbound_accounts.clone());
        let (retiring_api, published) = self.api.commit_with(|| {
            if let (Some(handles), Some(bridge)) = (handles, before) {
                bridge.update_handles(handles);
            }
            previous
                .resource_budgets()
                .apply_limits(&current.configured_limits());

            // Recovery releases the reservation without advancing the generation.
            if let Some(options) = reload {
                // The active history survives failed preparation and recovery.
                // Change it only after promotion, before notifying subscribers.
                current
                    .event_bus()
                    .set_history_capacity(current.configured_limits().management_event_limit());
                let discarded = reservation.had_mutations() && options.discard_runtime_mutations;
                Some((reservation.commit(), discarded, options))
            } else {
                drop(reservation);
                None
            }
        });
        if let Some((generation, discarded, options)) = published {
            let warning = (options.is_signal_reload && discarded).then(|| {
                let message = InboundAccountManager::format_signal_reload_diff_warning(
                    old_accounts.as_deref(),
                    new_accounts.as_deref(),
                );
                current.emit_runtime_warning(&message);
                message
            });
            previous.event_bus().publish_reload(
                generation,
                discarded,
                options.is_signal_reload,
                warning.as_deref(),
            );
        }
        retiring_api
    }
}
