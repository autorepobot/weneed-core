#![cfg(all(windows, feature = "transport-xhttp"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Xray peer Core/Reality/H2 interoperability; one exact ignored case per run.
//! Compare default and explicit Tokio selection against the same Xray server.
use weneed_runtime as runtime_api;
#[path = "h2_native_go_interop/fixture.rs"]
mod fixture;
use fixture::Peer;

#[test]
#[ignore = "requires Xray peer via XRAY_BIN; real local Reality/H2 network"]
fn default_stream_one_xray() {
    fixture::run(Peer::Xray, "stream-one").expect("Default Xray stream-one fixture failed");
}
#[test]
#[ignore = "requires Xray peer via XRAY_BIN; real local Reality/H2 network"]
fn default_stream_up_xray() {
    fixture::run(Peer::Xray, "stream-up").expect("Default Xray stream-up fixture failed");
}

#[test]
#[ignore = "requires Xray peer via XRAY_BIN; real local Native Core/Reality/H2 network"]
fn native_packet_up_xray() {
    fixture::run_native(Peer::Xray, "packet-up")
        .expect("Native Xray packet-up fixture failed");
}
#[test]
#[ignore = "requires Xray peer via XRAY_BIN; real local Native Core/Reality/H2 network"]
fn native_stream_one_xray() {
    fixture::run_native(Peer::Xray, "stream-one")
        .expect("Native Xray stream-one fixture failed");
}
#[test]
#[ignore = "requires Xray peer via XRAY_BIN; real local Native Core/Reality/H2 network"]
fn native_stream_up_xray() {
    fixture::run_native(Peer::Xray, "stream-up")
        .expect("Native Xray stream-up fixture failed");
}

#[test]
#[ignore = "requires XRAY_BIN and a fresh WENEED_H2_GO_FALLBACK_DIR for the real peer"]
fn xray_h2_explicit_to_default_same_ports() {
    for mode in ["packet-up", "stream-up", "stream-one"] {
        fixture::fallback::run(Peer::Xray, mode).expect("XHTTP/H2 same-port restart failed");
    }
}
