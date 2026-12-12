// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure WS plan adaptation; physical address, HTTP Host and TLS identity stay separate.

use std::time::Duration;

use weneed_config_adapter::WsPlan;

use crate::ws_transport::WsOptions;

pub fn options(plan: &WsPlan, default_host: &str) -> WsOptions {
    let heartbeat = (plan.heartbeat_period() != 0)
        .then(|| Duration::from_secs(u64::from(plan.heartbeat_period())));
    if plan.is_native() {
        let host = plan
            .host()
            .map(str::to_owned)
            .or_else(|| plan.hosts().first().cloned())
            .unwrap_or_else(|| default_host.to_owned());
        return WsOptions {
            path: plan.path().to_owned(),
            host,
            headers: plan.ordered_headers().to_vec(),
            early_data: Vec::new(),
            max_early_data: plan.max_early_data() as usize,
            heartbeat,
            heartbeat_timeout: None,
            close_timeout: Duration::from_secs(5),
            hosts: plan.hosts().to_vec(),
            request_headers: plan.request_headers().to_vec(),
            response_headers: plan.response_headers().to_vec(),
            literal_subprotocols: plan.literal_subprotocols().to_vec(),
            early_data_header: plan.early_data_header().map(str::to_owned),
            heartbeat_empty_frame: plan.heartbeat_empty_frame(),
            strict_native_wire_budget: true,
            trusted_proxies: None,
        };
    }
    WsOptions {
        path: plan.path().to_owned(),
        host: plan.host().unwrap_or(default_host).to_owned(),
        headers: plan
            .headers()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        early_data: Vec::new(),
        max_early_data: plan.max_early_data() as usize,
        heartbeat,
        // Xray's heartbeatPeriod schedules Ping; it defines no Pong timeout.
        heartbeat_timeout: None,
        close_timeout: Duration::from_secs(5),
        ..WsOptions::default()
    }
}
