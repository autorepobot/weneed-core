// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A small public-Core API example. A supplied configuration is required;
//! building or listing the example never starts a listener.
use std::io::{self, Read};
use std::sync::Arc;
use std::time::Duration;

use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkPurpose, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let config_path = match args.as_slice() {
        [flag] if flag == "--version" || flag == "-V" => {
            println!(
                "Weneed Core {} (WebSocket example)",
                env!("CARGO_PKG_VERSION")
            );
            return Ok(());
        }
        [path] if path != "--help" && path != "-h" => path,
        _ => {
            println!(
                "Weneed Core WebSocket example\nUsage: weneed-ws-core <core-config.json>\nPress Enter to stop."
            );
            return Ok(());
        }
    };
    let mut source = String::new();
    std::fs::File::open(config_path)?
        .take(1024 * 1024 + 1)
        .read_to_string(&mut source)?;
    if source.len() > 1024 * 1024 {
        return Err("example configuration exceeds 1 MiB".into());
    }
    let plan = parse_native_config_json(&source)?;
    let poll = Duration::from_millis(20);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(10), poll)?,
        Duration::from_secs(30),
        poll,
    )?;
    let listener = SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(8), session)?;
    let policy = CoreHostPolicy::new(16, listener, poll, poll, Duration::from_secs(15))?;
    let coverage = PlatformNetworkCoverage::none()
        .with(PlatformNetworkPurpose::VlessRawTcp)
        .with(PlatformNetworkPurpose::FreedomTcp);
    let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage);
    let prepared =
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy).prepare()?;
    let core = prepared.start()?;
    println!(
        "Weneed Core WebSocket example running on {:?}; press Enter to stop",
        core.listener_addrs()
    );
    let mut stop = String::new();
    io::stdin().read_line(&mut stop)?;
    let report = core.shutdown()?;
    println!("Weneed Core stopped: {:?}", report.terminal_state());
    Ok(())
}
