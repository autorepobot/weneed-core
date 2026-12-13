#![cfg(all(windows, feature = "transport-xhttp"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Check the shared Core against a real Xray peer, including same-port restarts.
use weneed_runtime as runtime_api;
#[path = "h2_native_go_interop/fixture.rs"]
mod fixture;
use fixture::Peer;

#[test]
#[ignore = "requires Xray peer via XRAY_BIN; real local Native Core/Reality/H2 network"]
fn native_packet_up_xray() {
    fixture::client_lifecycle::run(Peer::Xray, "packet-up")
        .expect("Native Xray packet-up fixture failed");
}
#[test]
#[ignore = "requires Xray peer via XRAY_BIN; real local Native Core/Reality/H2 network"]
fn native_stream_one_xray() {
    fixture::client_lifecycle::run(Peer::Xray, "stream-one")
        .expect("Native Xray stream-one fixture failed");
}
#[test]
#[ignore = "requires Xray peer via XRAY_BIN; real local Native Core/Reality/H2 network"]
fn native_stream_up_xray() {
    fixture::client_lifecycle::run(Peer::Xray, "stream-up")
        .expect("Native Xray stream-up fixture failed");
}

#[test]
#[ignore = "requires XRAY_BIN and WENEED_H2_GO_RESTART_REPEAT and a fresh WENEED_H2_GO_RESTART_DIR for the real peer"]
fn xray_h2_restarts_both_listeners_on_the_same_ports() {
    for mode in ["packet-up", "stream-up", "stream-one"] {
        fixture::client_lifecycle::restart(Peer::Xray, mode).expect("XHTTP/H2 same-port restart failed");
    }
}
