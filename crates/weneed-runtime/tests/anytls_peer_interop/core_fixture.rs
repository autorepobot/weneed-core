// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::util::err;
use serde_json::{Value, json};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};

pub(crate) struct CoreOwner {
    core: CoreInstance,
    pub(crate) address: SocketAddr,
}

impl CoreOwner {
    pub(crate) fn start(
        socks_reservation: TcpListener,
        peer_port: u16,
        password: &str,
        ca: &Path,
    ) -> Result<Self, String> {
        let socks_address = socks_reservation.local_addr().map_err(err)?;
        let config = client_config(socks_address, peer_port, password, ca);
        let plan = parse_native_config_json(&config.to_string()).map_err(err)?;
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        // Deliberately leave the builder at its default Sync policy. AnyTLS
        // capability selection must choose the shared RAW executor itself.
        let prepared =
            ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, core_policy()?)
                .prepare()
                .map_err(err)?;
        drop(socks_reservation);
        let core = prepared.start().map_err(err)?;
        let address = core
            .listener_addrs()
            .first()
            .copied()
            .ok_or_else(|| "AnyTLS Core published no SOCKS listener".to_owned())?;
        if address != socks_address {
            return Err(format!(
                "AnyTLS Core listener mismatch: configured {socks_address}, published {address}"
            ));
        }
        Ok(Self { core, address })
    }

    pub(crate) fn shutdown(self) -> Result<(), String> {
        let report = self.core.shutdown().map_err(err)?;
        if !report.cleanup_failures().is_empty() {
            return Err(format!(
                "Core reported {} cleanup failures",
                report.cleanup_failures().len()
            ));
        }
        let raw = report
            .native_raw_socks()
            .ok_or_else(|| "AnyTLS shutdown has no native RAW report".to_owned())?;
        if !raw.resource_cleanup_clean
            || raw.snapshot.raw_io != 0
            || raw.snapshot.worker_threads != 0
        {
            return Err(format!(
                "RAW cleanup is not clean: resource_cleanup_clean={}, raw_io={}, worker_threads={}",
                raw.resource_cleanup_clean, raw.snapshot.raw_io, raw.snapshot.worker_threads
            ));
        }
        Ok(())
    }
}

pub(crate) fn assert_listener_rebind(address: SocketAddr) -> Result<(), String> {
    let listener = TcpListener::bind(address).map_err(|error| {
        format!("cannot rebind Core SOCKS listener {address} after shutdown: {error}")
    })?;
    let rebound = listener.local_addr().map_err(err)?;
    drop(listener);
    if rebound != address {
        return Err(format!("rebound listener mismatch: {rebound} != {address}"));
    }
    Ok(())
}

fn client_config(socks: SocketAddr, peer_port: u16, password: &str, ca: &Path) -> Value {
    json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks",
            "listen": {"address": "127.0.0.1", "port": socks.port()},
            "protocol": "socks",
            "settings": {"versions": ["5"], "udpRelay": false},
        }],
        "outbound": [{
            "tag": "anytls",
            "protocol": "anytls",
            "server": {"address": "127.0.0.1", "port": peer_port},
            "settings": {
                "password": password,
                "sessionPool": {
                    "enabled": true,
                    "checkIntervalSecs": 1,
                    "idleTimeoutSecs": 1,
                    "minIdleSessions": 0,
                },
            },
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "anytls.test",
                    "trust": {"caCertFiles": [ca.to_string_lossy()]},
                    "minVersion": "1.3",
                    "maxVersion": "1.3",
                },
            },
        }],
        "route": {"final": "anytls"},
    })
}

fn core_policy() -> Result<CoreHostPolicy, String> {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).map_err(err)?;
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).map_err(err)?;
    let listener =
        SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(15), session).map_err(err)?;
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(20)).map_err(err)
}
