// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One entry per native business operation. Protocol aliases, HEAD and PUT
//! synonyms do not create additional capabilities. Product names are not RPC paths.
use super::{Answer, BuildCatalog, Operation};
use crate::api_runtime::{ApiBackendHandles, ApiEndpointState, outbounds::Origin};
use weneed_config_adapter::{NativeApiProtocol, NativeOutboundGroupKind};

#[cfg(test)]
mod coverage;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::api_runtime) struct Availability {
    pub(in crate::api_runtime) reload: Answer,
    stats: Answer,
    connections: Answer,
    accounts: Answer,
    selector: Answer,
    modes: Answer,
    rule_refresh: Answer,
}

impl Availability {
    // Inspect configuration metadata only at binding time. A query does not
    // scan objects, call a controller or copy any names or addresses.
    pub(in crate::api_runtime) fn from_handles(handles: &ApiBackendHandles, reload: bool) -> Self {
        Self {
            reload: reload.into(),
            stats: handles.stats.is_enabled().into(),
            connections: handles.stats.connections_tracking_enabled().into(),
            accounts: handles.inbound_accounts.is_some().into(),
            selector: (handles.outbound_groups.is_some()
                && handles.outbounds.entries().iter().any(|node| {
                    matches!(
                        node.origin,
                        Origin::Group(NativeOutboundGroupKind::Selector)
                    )
                }))
            .into(),
            modes: handles
                .route_mode
                .as_ref()
                .is_some_and(|mode| mode.snapshot().configured)
                .into(),
            rule_refresh: handles
                .rule_sets
                .iter()
                .any(|entry| entry.control.is_some())
                .into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Channels {
    Http,
    Grpc,
    Both,
    Neither,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::api_runtime) struct Entry {
    channels: Channels,
    metrics: bool,
    panel: bool,
    read_only: bool,
}

impl Entry {
    pub(in crate::api_runtime) fn of(state: &ApiEndpointState) -> Self {
        let exposes = |kind| state.protocols.contains(&kind);
        Self {
            channels: match (
                exposes(NativeApiProtocol::WeneedHttp),
                exposes(NativeApiProtocol::Grpc),
            ) {
                (true, true) => Channels::Both,
                (true, false) => Channels::Http,
                (false, true) => Channels::Grpc,
                (false, false) => Channels::Neither,
            },
            metrics: exposes(NativeApiProtocol::Prometheus),
            panel: state.ui.is_some(),
            read_only: state.read_only,
        }
    }

    pub(in crate::api_runtime) const fn native(self) -> bool {
        !matches!(self.channels, Channels::Neither)
    }
}

#[derive(Clone, Copy)]
enum Access {
    Read,
    Write,
    Restricted,
}

#[derive(Clone, Copy)]
enum Service {
    Native,
    Http,
    Grpc,
    Metrics,
    Panel,
}

#[derive(Clone, Copy)]
enum Needs {
    Always,
    Reload,
    Stats,
    Connections,
    Accounts,
    Wireguard,
    Selector,
    Modes,
    Refresh,
}

struct Binding(&'static str, Service, Access, Needs);

impl Binding {
    fn project(
        &self,
        entry: Entry,
        instance: Availability,
        build: &BuildCatalog,
    ) -> Option<Operation> {
        let Self(name, service, access, need) = *self;
        let enabled = match service {
            Service::Native => entry.native(),
            Service::Http => matches!(entry.channels, Channels::Http | Channels::Both),
            Service::Grpc => matches!(entry.channels, Channels::Grpc | Channels::Both),
            Service::Metrics => entry.metrics,
            Service::Panel => entry.panel,
        };
        // The privileged credential read is not part of a read-only view.
        if matches!(access, Access::Restricted) && (entry.read_only || !enabled) {
            return None;
        }
        let supported = match need {
            Needs::Wireguard => build.wireguard,
            _ => Answer::Yes,
        };
        if supported == Answer::No {
            return Some(Operation::absent(name));
        }
        let ready = match need {
            Needs::Always => Answer::Yes,
            Needs::Reload => instance.reload,
            Needs::Stats => instance.stats,
            Needs::Connections => instance.connections,
            Needs::Accounts | Needs::Wireguard => instance.accounts,
            Needs::Selector => instance.selector,
            Needs::Modes => instance.modes,
            Needs::Refresh => instance.rule_refresh,
        };
        Some(Operation {
            name,
            supported,
            available: supported.both(ready).both(enabled.into()),
            permitted: (matches!(access, Access::Read) || !entry.read_only).into(),
        })
    }
}

const LIVE: &[Binding] = {
    use Access::{Read, Restricted, Write};
    use Needs::{
        Accounts, Always, Connections, Modes, Refresh, Reload, Selector, Stats, Wireguard,
    };
    use Service::{Grpc, Http, Metrics, Native, Panel};
    &[
        Binding("reload", Native, Write, Reload),
        Binding("getVersion", Native, Read, Always),
        Binding("getCapabilities", Native, Read, Always),
        Binding("getStatus", Native, Read, Always),
        Binding("getOperation", Native, Read, Always),
        Binding("listOperations", Native, Read, Always),
        Binding("getStats", Native, Read, Stats),
        Binding("queryStats", Grpc, Read, Stats),
        // QueryStats(reset=true) has its own authorization check.
        Binding("resetStats", Grpc, Write, Stats),
        Binding("listConnections", Native, Read, Connections),
        Binding("closeConnection", Native, Write, Connections),
        Binding("closeAllConnections", Native, Write, Connections),
        Binding("getGroups", Native, Read, Always),
        Binding("selectGroup", Native, Write, Selector),
        Binding("getMode", Native, Read, Always),
        Binding("setMode", Native, Write, Modes),
        Binding("listRuleSets", Native, Read, Always),
        Binding("refreshRuleSet", Native, Write, Refresh),
        Binding("listOutbounds", Native, Read, Always),
        Binding("getOutbound", Native, Read, Always),
        Binding("streamEvents", Native, Read, Always),
        Binding("issueWsTicket", Http, Read, Always),
        Binding("listInbounds", Http, Read, Accounts),
        Binding("setInboundAuthMode", Http, Write, Accounts),
        Binding("listInboundUsers", Http, Read, Accounts),
        Binding("getInboundUser", Http, Read, Accounts),
        Binding("getInboundUserCredential", Http, Restricted, Accounts),
        Binding("createInboundUser", Http, Write, Accounts),
        Binding("patchInboundUser", Http, Write, Accounts),
        Binding("deleteInboundUser", Http, Write, Accounts),
        Binding("kickInboundUser", Http, Write, Accounts),
        Binding("listEndpoints", Http, Read, Wireguard),
        Binding("listEndpointPeers", Http, Read, Wireguard),
        Binding("getEndpointPeer", Http, Read, Wireguard),
        Binding("createEndpointPeer", Native, Write, Wireguard),
        Binding("patchEndpointPeer", Native, Write, Wireguard),
        Binding("deleteEndpointPeer", Native, Write, Wireguard),
        Binding("kickEndpointPeer", Native, Write, Wireguard),
        Binding("exportMetrics", Metrics, Read, Always),
        Binding("servePanel", Panel, Read, Always),
    ]
};

// Defined operations are explicitly unavailable until the corresponding
// dispatch and actual host support are installed. These names grant no rights.
const PLANNED: &[&str] = &[
    "saveConfig",
    "createInbound",
    "createOutbound",
    "createGroup",
    "createEndpoint",
    "validateConfig",
    "applyConfigBatch",
    "getRunningConfig",
    "getStartupConfig",
    "getConfigSchema",
    "listDrainingGenerations",
    "terminateDrainingGeneration",
    "getDrainReceipt",
    "getInbound",
    "patchInbound",
    "replaceInbound",
    "deleteInbound",
    "renameInbound",
    "getInboundStatus",
    "startInbound",
    "stopInbound",
    "patchOutbound",
    "replaceOutbound",
    "deleteOutbound",
    "renameOutbound",
    "getOutboundStatus",
    "getGroup",
    "patchGroup",
    "replaceGroup",
    "deleteGroup",
    "renameGroup",
    "getGroupStatus",
    "getEndpoint",
    "patchEndpoint",
    "replaceEndpoint",
    "deleteEndpoint",
    "renameEndpoint",
    "getEndpointStatus",
    "batchGetObjectStatus",
    "migrateObject",
    "exportInbounds",
    "exportOutbounds",
    "exportEndpoints",
    "exportInboundUsers",
    "exportEndpointPeers",
    "listRouteRules",
    "getRouteRule",
    "createRouteRule",
    "replaceRouteRule",
    "deleteRouteRule",
    "moveRouteRule",
    "replaceRouteRules",
    "listDnsRules",
    "getDnsRule",
    "createDnsRule",
    "replaceDnsRule",
    "deleteDnsRule",
    "moveDnsRule",
    "replaceDnsRules",
    "getTrafficTotals",
    "listOnlineUsers",
    "listOnlineIps",
    "batchGetConnections",
    "exportConnections",
    "closeConnections",
    "streamLogs",
    "getOverview",
    "getPanelStatus",
    "refreshPanel",
    "getMetricsStatus",
];

pub(super) fn catalog(
    entry: Entry,
    instance: Availability,
    build: &BuildCatalog,
) -> impl Iterator<Item = Operation> {
    LIVE.iter()
        .filter_map(move |item| item.project(entry, instance, build))
        .chain(PLANNED.iter().copied().map(Operation::absent))
}
