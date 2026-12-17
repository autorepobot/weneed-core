// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;

use weneed_config_adapter::NativeStatePlan;
use weneed_dns::config_driven_dns::{ConfiguredNetworkStartup, state_store};

use crate::{ConfiguredNetworkSpawnError, OutboundGroupRegistry, RouteModeController};

/// Acquire the generation's profile on the handoff thread before starting
/// any DNS, certificate, or rule download worker.
pub(crate) fn restore_selections(
    dns: Option<&ConfiguredNetworkStartup>,
    state: Option<&NativeStatePlan>,
    groups: Option<&OutboundGroupRegistry>,
    mode: Option<&RouteModeController>,
) -> Result<Option<Arc<state_store::StateStore>>, ConfiguredNetworkSpawnError> {
    let store = match (dns.and_then(ConfiguredNetworkStartup::state_store), state) {
        (Some(store), _) => Arc::clone(store),
        (None, Some(plan)) => state_store::open_or_reuse(plan)?,
        (None, None) => return Ok(None),
    };
    if let Some(groups) = groups {
        groups.attach_state_store(Arc::clone(&store));
    }
    if let Some(mode) = mode {
        mode.attach_state_store(Arc::clone(&store));
    }
    Ok(Some(store))
}
