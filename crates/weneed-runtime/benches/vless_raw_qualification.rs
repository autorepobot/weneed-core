// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Independent raw Core, generator and target roles. Workloads require explicit
//! JSON configuration; ordinary cargo all-target invocation starts no network.
#![recursion_limit = "512"]
#[path = "vless_raw_qualification/client.rs"]
mod client;
#[path = "vless_raw_qualification/common.rs"]
mod common;
#[path = "vless_raw_qualification/persistent_generator.rs"]
mod persistent_generator;
#[path = "vless_raw_qualification/persistent_protocol.rs"]
mod persistent_protocol;
#[path = "vless_raw_qualification/persistent_target.rs"]
mod persistent_target;
#[path = "runner_compat/mod.rs"]
mod runner_compat;
#[path = "vless_raw_qualification/tls_observation.rs"]
mod tls_observation;
#[path = "vless_raw_qualification/traffic.rs"]
mod traffic;
use common::{Config, EventSink};
use std::io::{self, BufRead};
use std::sync::mpsc;
use std::thread;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let (standard, args) = runner_compat::extract(&args, &["--config"], false)?;
    if standard.list {
        runner_compat::print_listing(&["vless_raw_qualification"], &standard);
        return Ok(());
    }
    if args.is_empty() {
        return Ok(());
    }
    if args.len() != 2 || args[0] != "--config" {
        return Err("expected --config <role.json>".into());
    }
    let config = Config::read(std::path::Path::new(&args[1]))?;
    let sink = EventSink::new(config.role.clone());
    sink.emit(
        "HELLO",
        serde_json::json!({"pid":std::process::id(),"role":config.role,"instance":config.instance}),
    );
    let (commands, receiver) = mpsc::channel();
    let events = sink.clone();
    let abort = weneed_reality_server_flight::CancellationToken::new();
    let worker_abort = abort.clone();
    // One fixed fixture owner, already present at the baseline observation before Core startup.
    // Product threads and this apparatus thread remain separately declared.
    let owner = thread::Builder::new()
        .name(format!("raw-{}-fixture", config.role))
        .spawn(move || {
            let result = match config.role.as_str() {
                "client" => client::run(&config, &events, &receiver, &worker_abort),
                "generator" => traffic::generator(&config, &events, &receiver, &worker_abort),
                "target" => traffic::target(&config, &events, &receiver, &worker_abort),
                _ => unreachable!("validated role"),
            };
            if let Err(error) = &result {
                events.emit("ERROR", serde_json::json!({"detail":error.to_string()}));
            }
            result
        })?;
    let mut input_error = None;
    let mut exit_sent = false;
    for line in io::stdin().lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                input_error = Some(error);
                break;
            }
        };
        let command = match serde_json::from_str::<serde_json::Value>(&line) {
            Ok(value) => value,
            Err(error) => {
                input_error = Some(io::Error::other(error));
                break;
            }
        };
        let exiting = command.get("command").and_then(serde_json::Value::as_str) == Some("EXIT");
        if command.get("command").and_then(serde_json::Value::as_str) == Some("ABORT") {
            abort.cancel();
        }
        if commands.send(command).is_err() {
            break;
        }
        if exiting {
            exit_sent = true;
            break;
        }
    }
    if !exit_sent {
        abort.cancel();
    }
    drop(commands);
    owner
        .join()
        .map_err(|_| io::Error::other("raw apparatus owner panicked"))??;
    if let Some(error) = input_error {
        return Err(error.into());
    }
    sink.emit("EXITED", serde_json::json!({"clean":true}));
    Ok(())
}
