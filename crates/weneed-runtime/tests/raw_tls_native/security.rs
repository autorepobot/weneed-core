// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual Core certificate failures, zero credential submission and same-server recovery.
use super::{fixture::*, runtime_api::*};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::thread;

fn config_at_free_port(server: std::net::SocketAddr, material: &Material) -> Result<Value, String> {
    let (reservation, address) = listener()?;
    let config = client_config(address, server, material);
    drop(reservation);
    Ok(config)
}

fn run_positive(client: &CoreOwner, target: TcpListener) -> Result<Value, String> {
    let address = target.local_addr().map_err(err)?;
    let owner = thread::spawn(move || -> Result<(), String> {
        let mut socket = accept(&target)?;
        let mut received = vec![0; UP.len()];
        socket.read_exact(&mut received).map_err(err)?;
        if received != UP {
            return Err("security recovery target bytes differ".to_owned());
        }
        socket.write_all(DOWN).map_err(err)?;
        socket.shutdown(Shutdown::Write).map_err(err)?;
        let mut tail = Vec::new();
        socket.read_to_end(&mut tail).map_err(err)?;
        if !tail.is_empty() {
            return Err("security recovery target got extra bytes".to_owned());
        }
        Ok(())
    });
    let drive = (|| {
        let mut app = socks(client.address, address, false, &[])?;
        app.write_all(UP).map_err(err)?;
        app.shutdown(Shutdown::Write).map_err(err)?;
        let mut reply = Vec::new();
        app.read_to_end(&mut reply).map_err(err)?;
        if reply != DOWN {
            return Err("security recovery downlink differs".to_owned());
        }
        Ok::<(), String>(())
    })();
    let joined = owner
        .join()
        .map_err(|_| "security target panicked".to_owned())?;
    joined?;
    drive?;
    drop(TcpListener::bind(address).map_err(err)?);
    wait_client_sessions(client, 1)?;
    let records = client.control.drain_native_raw_socks_sessions();
    validate_client_records(&records, 1)?;
    Ok(
        json!({"target_exact":true,"target_eof":true,"target_joined":true,"target_rebound":true,
        "client_io":format!("{:?}",records[0].report.io),
        "tls_version":records[0].report.io.negotiated_tls_version,
        "alpn":records[0].report.io.negotiated_alpn_escaped}),
    )
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep negative authentication, same-owner recovery, and cleanup evidence in one registered case"
)]
pub(super) fn run() -> Result<(), String> {
    let selected = std::env::var("WENEED_RAW_TLS_SECURITY").map_err(err)?;
    if ![
        "unknown-ca",
        "wrong-name",
        "wrong-ip",
        "expired",
        "future",
        "ip-valid",
        "alpn-match",
        "alpn-mismatch",
    ]
    .contains(&selected.as_str())
    {
        return Err("unknown security case".to_owned());
    }
    let directory = case_directory()?;
    let material = if matches!(selected.as_str(), "expired" | "future") {
        Material::generate_variant(&directory, &selected)?
    } else {
        Material::generate(&directory)?
    };
    let (reservation, address) = listener()?;
    let mut server_plan = server_config(address, &material);
    if selected.starts_with("alpn-") {
        server_plan["inbound"][0]["security"]["settings"]["alpn"] = json!(["raw-test/1"]);
    }
    drop(reservation);
    let mut server = CoreOwner::start(&server_plan, true)?;
    let (target, target_address) = listener()?;
    let mut client_plan = config_at_free_port(server.address, &material)?;
    let tls = &mut client_plan["outbound"][0]["security"]["settings"];
    match selected.as_str() {
        "unknown-ca" => {
            let other_dir = directory.join("unrelated");
            std::fs::create_dir(&other_dir).map_err(err)?;
            let other = Material::generate(&other_dir)?;
            tls["trust"] = json!({"caCertFiles": [other.root]});
        }
        "wrong-name" => tls["serverName"] = json!("wrong.example.test"),
        "wrong-ip" => {
            tls.as_object_mut().ok_or("tls settings missing")?.remove("serverName");
            tls["disableSni"] = json!(true);
            tls["verifyServerNames"] = json!(["127.0.0.2"]);
        }
        "ip-valid" => {
            tls.as_object_mut().ok_or("tls settings missing")?.remove("serverName");
            tls["disableSni"] = json!(true);
            tls["verifyServerNames"] = json!(["127.0.0.1"]);
        }
        "alpn-match" => tls["alpn"] = json!(["raw-test/1"]),
        "alpn-mismatch" => tls["alpn"] = json!(["raw-test/2"]),
        _ => {}
    }
    save(&directory.join("client-public-config.json"), &client_plan)?;
    let mut client = CoreOwner::start(&client_plan, false)?;
    let positive = matches!(selected.as_str(), "ip-valid" | "alpn-match");
    let mut recovery = None;
    let mut rejected = None;
    if positive {
        let evidence = run_positive(&client, target)?;
        if selected == "alpn-match" && evidence["alpn"] != "raw-test/1" {
            return Err("ALPN selection was not the agreed label".to_owned());
        }
        recovery = Some(evidence);
        client.shutdown()?;
    } else {
        let attempted = socks(
            client.address,
            target_address,
            false,
            b"must-not-leak-before-trust",
        );
        if attempted.is_ok() {
            return Err("untrusted TLS produced SOCKS success".to_owned());
        }
        wait_client_sessions(&client, 1)?;
        let records = client.control.drain_native_raw_socks_sessions();
        if records.len() != 1 {
            return Err(format!(
                "expected one failed session, got {}",
                records.len()
            ));
        }
        let io = &records[0].report.io;
        let failure = io.first_failure.ok_or("missing TLS failure metadata")?;
        if io.request_header_accepted_bytes != 0
            || io.request_submitted_at.is_some()
            || io.payload_write_accepted_bytes != 0
            || io.tls_handshake_completed_at.is_some()
            || failure.phase != VlessRawPhase::Authentication
        {
            return Err(format!(
                "failed authentication leaked or reached wrong phase: {io:?}"
            ));
        }
        if selected != "alpn-mismatch" && failure.kind != VlessRawFailureKind::TlsCertificate {
            return Err(format!("certificate rejection misclassified: {failure:?}"));
        }
        target.set_nonblocking(true).map_err(err)?;
        match target.accept() {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            _ => return Err("failed TLS reached business target".to_owned()),
        }
        rejected = Some(
            json!({"zero_vless":true,"zero_payload":true,"zero_target_accept":true,"failure":format!("{failure:?}"),"io":format!("{io:?}")}),
        );
        client.shutdown()?;
        if matches!(
            selected.as_str(),
            "unknown-ca" | "wrong-name" | "wrong-ip" | "alpn-mismatch"
        ) {
            let mut healthy = config_at_free_port(server.address, &material)?;
            if selected == "alpn-mismatch" {
                healthy["outbound"][0]["security"]["settings"]["alpn"] =
                    json!(["raw-test/1"]);
            }
            let mut healthy = CoreOwner::start(&healthy, false)?;
            recovery = Some(run_positive(&healthy, target)?);
            healthy.shutdown()?;
        } else {
            // An expired static certificate cannot become valid at the same instant.
            // Same-service recovery is proved separately without a permissive verifier.
            drop(target);
            drop(TcpListener::bind(target_address).map_err(err)?);
        }
    }
    let report = server.shutdown()?;
    let Some(VlessServerCoreReport::Tls(tls)) = report.native_vless_server() else {
        return Err("missing Core TLS server report".to_owned());
    };
    if !positive && tls.tls_handshake_failures() == 0 {
        return Err("server missed failed handshake".to_owned());
    }
    if recovery.is_some() && tls.tls13_handshakes() != 1 {
        return Err("healthy TLS1.3 handshake count differs".to_owned());
    }
    save(
        &directory.join("result.json"),
        &json!({"status":"pass","case":selected,"rejected":rejected,"healthy":recovery,
        "same_server_recovery":!positive&&recovery.is_some(),"server_report":format!("{tls:?}"),"server_joined":true,"source":std::env::var("WENEED_RAW_TLS_SOURCE").ok()}),
    )
}
