#![cfg(all(windows, feature = "experimental-vless-raw-async"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![recursion_limit = "256"]
//! Registered local ordinary TLS1.3 qualification; each ignored run selects one case.
use weneed_runtime as runtime_api;
#[path = "raw_tls_native/edges.rs"]
mod edges;
#[path = "raw_tls_native/network.rs"]
mod network;
#[path = "raw_tls_native/traffic_edges.rs"]
mod traffic_edges;

#[test]
#[ignore = "registered genuine outer TCP reset and full-Core bidirectional large-data Pending qualification"]
fn registered_tls_traffic_edges() {
    traffic_edges::run().unwrap();
}

#[test]
#[ignore = "registered TLS Core DNS, platform, binding, cancellation and shared deadline cases"]
fn registered_tls_network() {
    network::run().unwrap();
}
#[allow(
    dead_code,
    reason = "Reuse fixed executable identity and held process ownership only"
)]
#[path = "h2_native_go_interop/fixture.rs"]
mod fixed;
#[path = "raw_tls_native/fixture.rs"]
mod fixture;

#[test]
#[ignore = "registered TLS version, no-plaintext, configuration and Core boundary cases"]
fn registered_tls_edges() {
    edges::run().unwrap();
}
#[path = "raw_tls_native/resources.rs"]
mod resources;
#[path = "raw_tls_native/security.rs"]
mod security;

#[test]
#[ignore = "registered IPv4-loopback TLS matrix; root serial runner supplies case directory and selection"]
fn registered_tls_interop() {
    fixture::run_interop().unwrap();
}

#[test]
#[ignore = "registered double-Core TLS direction EOF with 1200ms delayed reverse data"]
fn registered_tls_halfclose() {
    fixture::run_halfclose().unwrap();
}

#[test]
#[ignore = "registered strict TLS certificate and ALPN negative controls"]
fn registered_tls_security() {
    security::run().unwrap();
}

#[test]
#[ignore = "registered separate-process TLS resource role; controlled by JSON stdin"]
fn registered_tls_resource_role() {
    resources::run().unwrap();
}
