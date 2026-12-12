// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Finite, loopback-only WS resource apparatus. No implicit workload.
#![recursion_limit = "512"]

#[path = "ws_qualification/common.rs"]
mod common;
#[path = "ws_qualification/core.rs"]
mod core;
#[path = "ws_qualification/generator.rs"]
mod generator;
#[path = "ws_qualification/profiles.rs"]
mod profiles;
#[path = "ws_qualification/protocol.rs"]
mod protocol;
#[path = "runner_compat/mod.rs"]
mod runner_compat;
#[path = "ws_qualification/target.rs"]
mod target;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let (standard, args) = runner_compat::extract(&args, &["--config"], false)?;
    if standard.list {
        runner_compat::print_listing(&["ws_qualification"], &standard);
        return Ok(());
    }
    if args.is_empty() {
        return Ok(());
    }
    if args.len() != 2 || args[0] != "--config" {
        return Err("expected explicit --config <role.json>".into());
    }
    let config = common::Config::read(std::path::Path::new(&args[1]))?;
    let events = common::Events::new(&config);
    events.emit("HELLO", serde_json::json!({"pid":std::process::id(),"ttl_secs":config.ttl_secs,"profile":config.profile,"instance":config.instance}));
    let result = match config.role.as_str() {
        "materials" => profiles::materials(&config, &events),
        "server" | "client" => core::run(&config, &events),
        "target" => target::run(&config, &events),
        "generator" => generator::run(&config, &events),
        _ => unreachable!("validated role"),
    };
    if let Err(error) = &result {
        events.emit("ERROR", serde_json::json!({"detail":error.to_string()}));
    }
    result?;
    events.emit("EXITED", serde_json::json!({"clean":true}));
    Ok(())
}
