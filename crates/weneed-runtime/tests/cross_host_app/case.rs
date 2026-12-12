// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Three exact application rounds followed by an independently proved terminal.

use super::wire::{AppSocket, ReceiptGate};
use super::{
    CASE_BOUND, Config, IO, ROUND_LENGTHS, Shared, State, err, event, phase, sha256, snapshot, update,
};
use serde_json::json;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const DELAY: Duration = Duration::from_millis(1200);

fn pattern(config: &Config, round: usize, reply: bool) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..ROUND_LENGTHS[round % ROUND_LENGTHS.len()])
        .map(|n| {
            let byte = n.wrapping_mul(37).wrapping_add(round * 19).to_le_bytes()[0]
                ^ config.nonce[n % config.nonce.len()];
            if reply { byte ^ 0xa7 } else { byte }
        })
        .collect();
    bytes[..32].copy_from_slice(&config.nonce);
    bytes[32] = round.to_le_bytes()[0];
    bytes[33] = u8::from(reply);
    let binding = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, config.case_id.as_bytes());
    bytes[34..66].copy_from_slice(binding.as_ref());
    bytes
}

fn check_bound(shared: &Shared) -> Result<(), String> {
    if shared.lock().unwrap().started.elapsed() >= CASE_BOUND {
        return Err("application exceeded240s case bound".into());
    }
    Ok(())
}

fn io_error(shared: &Shared, error: &io::Error) -> String {
    let mut state = shared.lock().unwrap();
    let phase = state.facts["phase"].clone();
    state.facts["last_io_error"] = json!({"phase":phase,"kind":format!("{:?}",error.kind()),
        "os_error":error.raw_os_error(),"detail":error.to_string()});
    error.to_string()
}

fn socket_identity(socket: &TcpStream, shared: &Shared) -> Result<(), String> {
    update(shared, "frontend_local_addr", json!(socket.local_addr().map_err(err)?));
    update(shared, "frontend_peer_addr", json!(socket.peer_addr().map_err(err)?));
    shared.lock().unwrap().socket = Some(socket.try_clone().map_err(err)?);
    Ok(())
}

fn accept(listener: &TcpListener, stop: &AtomicBool) -> Result<TcpStream, String> {
    let deadline = Instant::now() + IO;
    loop {
        if stop.load(Ordering::Acquire) {
            return Err("application accept cancelled by owner".into());
        }
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).map_err(err)?;
                return Ok(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(err(error)),
        }
        if Instant::now() >= deadline {
            return Err("application accept deadline".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn socks(address: SocketAddr, target: SocketAddr, shared: &Shared) -> Result<TcpStream, String> {
    phase(shared, "socks-connect");
    let mut socket = TcpStream::connect_timeout(&address, IO).map_err(|e| io_error(shared, &e))?;
    socket_identity(&socket, shared)?;
    phase(shared, "socks-greeting");
    socket.set_read_timeout(Some(IO)).map_err(err)?;
    socket.set_write_timeout(Some(IO)).map_err(err)?;
    socket.write_all(&[5, 1, 0]).map_err(|e| io_error(shared, &e))?;
    let mut greeting = [0; 2];
    socket.read_exact(&mut greeting).map_err(|e| io_error(shared, &e))?;
    if greeting != [5, 0] {
        return Err(format!("SOCKS greeting mismatch: {greeting:?}"));
    }
    let SocketAddr::V4(target) = target else {
        return Err("SOCKS target must be IPv4".into());
    };
    let mut request = vec![5, 1, 0, 1];
    phase(shared, "socks-target-connect");
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    socket.write_all(&request).map_err(err)?;
    let mut reply = [0; 4];
    socket.read_exact(&mut reply).map_err(|e| io_error(shared, &e))?;
    update(shared, "socks_reply", json!(reply));
    if reply[..3] != [5, 0, 0] {
        return Err(format!("SOCKS connect failed: {reply:?}"));
    }
    let remaining = match reply[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut length = [0];
            socket.read_exact(&mut length).map_err(err)?;
            usize::from(length[0]) + 2
        }
        other => return Err(format!("unknown SOCKS bound address {other}")),
    };
    let mut bound = vec![0; remaining];
    socket.read_exact(&mut bound).map_err(err)?;
    Ok(socket)
}

fn write_exact(
    socket: &mut AppSocket,
    bytes: &[u8],
    shared: &Shared,
    stage: &str,
) -> Result<(), String> {
    check_bound(shared)?;
    phase(shared, stage);
    socket.write_all(bytes).map_err(|e| io_error(shared, &e))?;
    socket.flush().map_err(|e| io_error(shared, &e))
}

fn read_exact(
    socket: &mut AppSocket,
    expected: &[u8],
    shared: &Shared,
    stage: &str,
) -> Result<(), String> {
    check_bound(shared)?;
    phase(shared, stage);
    let mut actual = vec![0; expected.len()];
    socket.read_exact(&mut actual).map_err(|e| io_error(shared, &e))?;
    if actual != expected {
        return Err(format!("{stage} exact plaintext mismatch"));
    }
    Ok(())
}

fn read_eof(socket: &mut AppSocket, shared: &Shared, stage: &str) -> Result<(), String> {
    check_bound(shared)?;
    phase(shared, stage);
    let mut probe = [0];
    let count = socket.read(&mut probe).map_err(|e| io_error(shared, &e))?;
    if count != 0 {
        return Err(format!("{stage} unexpected byte after exact payload"));
    }
    if socket.version().is_some() {
        let elapsed = shared.lock().unwrap().started.elapsed().as_millis();
        update(shared, "tls_close_notify_received", json!(true));
        update(shared, "tls_close_notify_received_at_ms", json!(elapsed));
        phase(shared, &format!("{stage}-raw-fin"));
        socket.raw_eof().map_err(|e| io_error(shared, &e))?;
    }
    let elapsed = shared.lock().unwrap().started.elapsed().as_millis();
    update(shared, "raw_read_eof", json!(true));
    update(shared, "raw_read_eof_at_ms", json!(elapsed));
    update(shared, "read_eof", json!(true));
    update(shared, "read_eof_at_ms", json!(elapsed));
    update(
        shared,
        "read_eof_semantics",
        json!(if socket.version().is_some() {
            "verified_inner_close_notify_and_tcp_read_zero"
        } else {
            "tcp_read_zero"
        }),
    );
    Ok(())
}

fn write_eof(socket: &mut AppSocket, shared: &Shared) -> Result<(), String> {
    phase(shared, "write-eof");
    socket.shutdown_write().map_err(err)?;
    update(shared, "write_eof", json!(true));
    update(
        shared,
        "write_eof_semantics",
        json!(if socket.version().is_some() {
            "close_notify_flushed_then_tcp_write_shutdown"
        } else {
            "tcp_write_shutdown"
        }),
    );
    Ok(())
}

fn delay_after_eof(shared: &Shared) -> Result<(), String> {
    if shared.lock().unwrap().facts["raw_read_eof"] != true {
        return Err("reverse delay requires a real observed EOF".into());
    }
    phase(shared, "delay-after-real-eof");
    let started = Instant::now();
    thread::sleep(DELAY);
    let elapsed = started.elapsed().as_millis();
    if elapsed < 1200 {
        return Err("reverse delay shorter than1200ms".into());
    }
    update(shared, "delay_after_eof_ms", json!(elapsed));
    let reverse_started = shared.lock().unwrap().started.elapsed().as_millis();
    update(shared, "reverse_started_at_ms", json!(reverse_started));
    Ok(())
}

fn rounds(
    socket: &mut AppSocket,
    config: &Config,
    shared: &Shared,
    sequence: usize,
) -> Result<(), String> {
    let target = config.role == "app-target";
    for round in 0..ROUND_LENGTHS.len() {
        let up = pattern(config, round, false);
        let down = pattern(config, round, true);
        if target {
            read_exact(socket, &up, shared, &format!("target-read-round-{round}"))?;
            write_exact(
                socket,
                &down,
                shared,
                &format!("target-write-round-{round}"),
            )?;
        } else {
            write_exact(
                socket,
                &up,
                shared,
                &format!("generator-write-round-{round}"),
            )?;
            read_exact(
                socket,
                &down,
                shared,
                &format!("generator-read-round-{round}"),
            )?;
        }
        let receipt = json!({"round":round,"bytes":up.len(),"upload_sha256":sha256(&up),"download_sha256":sha256(&down),"exact":true});
        shared.lock().unwrap().facts["rounds"]
            .as_array_mut()
            .unwrap()
            .push(receipt);
    }
    let expected = match config.inner.as_str() {
        "tls13" => Some(0x0304),
        "tls12" => Some(0x0303),
        _ => None,
    };
    if socket.version() != expected {
        return Err(format!(
            "negotiated TLS version {:?} differs from {expected:?}",
            socket.version()
        ));
    }
    update(shared, "negotiated_tls_version", json!(socket.version()));
    update(shared, "progress", json!(true));
    phase(shared, "exact-rounds-complete");
    event(&config.role, "PROGRESS", sequence, snapshot(shared))
}

fn reverse_receipt(config: &Config, shared: &Shared, sent: bool, bytes: &[u8]) -> Result<(), String> {
    let key = if sent { "reverse_sent" } else { "reverse_received" };
    update(shared, key, json!(true));
    update(shared, &format!("{key}_sha256"), json!(sha256(bytes)));
    let elapsed = shared.lock().unwrap().started.elapsed().as_millis();
    update(shared, &format!("{key}_at_ms"), json!(elapsed));
    let sequence = shared.lock().unwrap().facts["start_sequence"].as_u64().unwrap_or(0);
    event(&config.role, if sent { "REVERSE_SENT" } else { "REVERSE_RECEIVED" },
        usize::try_from(sequence).map_err(err)?, snapshot(shared))
}

fn terminal(socket: &mut AppSocket, config: &Config, shared: &Shared) -> Result<(), String> {
    let target = config.role == "app-target";
    match (config.scenario.as_str(), target) {
        ("baseline", _) => {
            write_eof(socket, shared)?;
            read_eof(socket, shared, "baseline-read-eof")?;
        }
        ("upload-eof", true) => {
            read_eof(socket, shared, "target-upload-eof")?;
            delay_after_eof(shared)?;
            let bytes = pattern(config, 3, true);
            write_exact(socket, &bytes, shared, "target-delayed-download")?;
            reverse_receipt(config, shared, true, &bytes)?;
            write_eof(socket, shared)?;
        }
        ("upload-eof", false) => {
            write_eof(socket, shared)?;
            read_exact(
                socket,
                &pattern(config, 3, true),
                shared,
                "generator-delayed-download",
            )?;
            reverse_receipt(config, shared, false, &pattern(config, 3, true))?;
            read_eof(socket, shared, "generator-download-eof")?;
        }
        ("download-eof", true) => {
            write_eof(socket, shared)?;
            read_exact(socket, &pattern(config, 3, false), shared, "target-delayed-upload")?;
            reverse_receipt(config, shared, false, &pattern(config, 3, false))?;
            read_eof(socket, shared, "target-upload-eof")?;
        }
        ("download-eof", false) => {
            read_eof(socket, shared, "generator-download-eof")?;
            delay_after_eof(shared)?;
            write_exact(
                socket,
                &pattern(config, 3, false),
                shared,
                "generator-delayed-upload",
            )?;
            reverse_receipt(config, shared, true, &pattern(config, 3, false))?;
            write_eof(socket, shared)?;
        }
        ("cancel", _) => return observe_cancel(socket, shared),
        _ => return Err("unregistered terminal scenario".into()),
    }
    update(shared, "terminal", json!("directions-closed"));
    Ok(())
}

fn observe_cancel(socket: &mut AppSocket, shared: &Shared) -> Result<(), String> {
    phase(shared, "await-real-core-cancel-or-disconnect");
    let mut probe = [0];
    let terminal = match socket.read(&mut probe) {
        Ok(0) => json!({"kind":"read-zero","normalized_as_clean_eof":false}),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::NotConnected
            ) =>
        {
            json!({"kind":"io-error","io_kind":format!("{:?}",error.kind()),"detail":error.to_string(),"normalized_as_clean_eof":false})
        }
        Err(error) => return Err(format!("cancel terminal not observed: {error}")),
        Ok(_) => return Err("unexpected application bytes while awaiting cancel".into()),
    };
    update(shared, "terminal", terminal);
    update(shared, "cancel_observed", json!(true));
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "One worker receives explicit app ownership and the optional local self-check receipt channel"
)]
pub(super) fn worker(
    config: &Config,
    listener: Option<TcpListener>,
    shared: &Shared,
    stop: &AtomicBool,
    sequence: usize,
    gate: Option<Arc<ReceiptGate>>,
    local_ack: Option<Arc<ReceiptGate>>,
    direct_self_check: bool,
) {
    update(shared, "start_sequence", json!(sequence));
    let result = (|| {
        phase(shared, "connect-or-accept");
        let socket = if let Some(listener) = listener {
            accept(&listener, stop)?
        } else if direct_self_check {
            TcpStream::connect_timeout(&config.target, IO).map_err(err)?
        } else {
            socks(config.socks.ok_or("SOCKS address required")?, config.target, shared)?
        };
        socket_identity(&socket, shared)?;
        phase(shared, "inner-socket-handshake");
        let mut socket = AppSocket::new(
            socket,
            config,
            Arc::clone(shared),
            sequence,
            gate,
            local_ack,
        )?;
        rounds(&mut socket, config, shared, sequence)?;
        terminal(&mut socket, config, shared)
    })();
    {
        let mut state = shared.lock().unwrap();
        state.socket.take();
        state.facts["worker_done"] = json!(true);
        state.facts["ok"] = json!(result.is_ok());
        if let Err(error) = result {
            let phase_label = state.facts["phase"].clone();
            state.facts["error"] = json!({"stage":phase_label,"detail":error});
        } else {
            state.facts["phase"] = json!("complete");
        }
    }
    let _ = event(&config.role, "CASE_COMPLETE", sequence, snapshot(shared));
}

pub(super) fn self_check() -> Result<(), String> {
    let directory =
        std::env::temp_dir().join(format!("cross-host-app-check-{}", std::process::id()));
    std::fs::create_dir(&directory).map_err(err)?;
    let result = self_check_material(&directory).and_then(|()| {
        for (inner, flight) in [
            ("none", "receipt"),
            ("tls12", "receipt"),
            ("tls13", "receipt"),
            ("tls13", "whole-flight"),
        ] {
            for scenario in ["baseline", "upload-eof", "download-eof"] {
                check_case(&directory, inner, flight, scenario)?;
            }
        }
        Ok(())
    });
    let cleanup = std::fs::remove_dir_all(&directory).map_err(err);
    result.and(cleanup)
}

fn self_check_material(directory: &std::path::Path) -> Result<(), String> {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).map_err(err)?;
    for file in ["leaf.der", "root.der"] {
        std::fs::write(directory.join(file), certificate.cert.der()).map_err(err)?;
    }
    std::fs::write(
        directory.join("key.der"),
        certificate.signing_key.serialize_der(),
    )
    .map_err(err)
}

fn check_case(
    directory: &std::path::Path,
    inner: &str,
    flight: &str,
    scenario: &str,
) -> Result<(), String> {
    let listener = super::listener("127.0.0.1:0".parse().map_err(err)?)?;
    let target = listener.local_addr().map_err(err)?;
    let mut target_config = Config {
        role: "app-target".into(),
        case_id: format!("local-{inner}-{flight}-{scenario}"),
        task_id: "local-helper-check".into(),
        nonce: [0x5a; 32],
        scenario: scenario.into(),
        inner: inner.into(),
        first_flight: flight.into(),
        target,
        socks: None,
        material: directory.into(),
        output: directory.into(),
    };
    let target_state = Arc::new(Mutex::new(State::new(&target_config)));
    let gate = (inner == "tls13" && flight == "receipt").then(|| Arc::new(ReceiptGate::default()));
    let target_gate = gate.clone();
    let state = Arc::clone(&target_state);
    let config = target_config.clone();
    let target_worker = thread::spawn(move || {
        worker(
            &config,
            Some(listener),
            &state,
            &AtomicBool::new(false),
            1,
            target_gate,
            None,
            true,
        );
    });
    target_config.role = "app-generator".into();
    let generator_state = Arc::new(Mutex::new(State::new(&target_config)));
    worker(
        &target_config,
        None,
        &generator_state,
        &AtomicBool::new(false),
        1,
        None,
        gate,
        true,
    );
    target_worker
        .join()
        .map_err(|_| "self-check target panic".to_owned())?;
    for state in [&target_state, &generator_state] {
        let facts = snapshot(state);
        if facts["ok"] != true {
            return Err(format!(
                "self-check {} failed: {}",
                target_config.case_id, facts["error"]
            ));
        }
        if facts["raw_read_eof"] != true || facts["write_eof"] != true {
            return Err("self-check did not prove both real TCP directions closed".into());
        }
        if facts["reverse_sent"] == true {
            let eof = facts["raw_read_eof_at_ms"].as_u64().ok_or("missing raw EOF timestamp")?;
            let reverse = facts["reverse_started_at_ms"].as_u64().ok_or("missing reverse timestamp")?;
            if reverse.checked_sub(eof).is_none_or(|delta| delta < 1200) {
                return Err("self-check reverse start precedes raw EOF+1200ms".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config(nonce: &str, case_id: &str) -> Config {
        Config::parse(&json!({"role":"app-target","task_id":"helper-check","case_id":case_id,
            "nonce":nonce,"scenario":"baseline","inner":"none","first_flight":"receipt",
            "target":"127.0.0.1:12345","output":"unused"})).unwrap()
    }
    #[test]
    fn cross_host_app_payload_binds_fresh_nonce_case_direction_and_round() {
        let original = config(&"5a".repeat(32),"case-1");
        let other_nonce = config(&"5b".repeat(32),"case-1");
        let other_case = config(&"5a".repeat(32),"case-2");
        let bytes = pattern(&original,0,false);
        assert_eq!(bytes.len(),ROUND_LENGTHS[0]);
        assert_eq!(&bytes[..32],&original.nonce);
        assert_ne!(bytes,pattern(&other_nonce,0,false));
        assert_ne!(bytes,pattern(&other_case,0,false));
        assert_ne!(bytes,pattern(&original,0,true));
        assert_ne!(bytes,pattern(&original,3,false));
    }
    #[test]
    fn cross_host_app_nonce_requires_full_nonzero_hex_material() {
        assert!(super::super::nonce(&"5a".repeat(32)).is_ok());
        assert!(super::super::nonce(&"00".repeat(32)).is_err());
        assert!(super::super::nonce(&"gg".repeat(32)).is_err());
        assert!(super::super::nonce("5a").is_err());
    }
}
