// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise ownership transfer before a TUN can publish a packet queue.
use super::{EmptyPacketIo, Ordering, TunTcpConfig, prepare_direct};
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

const BOUND: Duration = Duration::from_secs(30);

#[tokio::test]
async fn an_empty_device_set_retires_the_prepared_authority() {
    let prepared = prepare_direct();
    let authority = prepared.network_authority();
    let started = tokio::time::timeout(BOUND, prepared.start_multi_tun(Vec::new()))
        .await
        .expect("validate zero devices");
    let error = started.err().expect("no packet devices");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(
        authority.snapshot().stopped,
        "there is no device guard to retire this authority"
    );
}

#[test]
fn dropping_an_unpolled_empty_start_retires_the_authority() {
    let prepared = prepare_direct();
    let authority = prepared.network_authority();
    let pending = prepared.start_multi_tun(Vec::new());
    assert!(!authority.snapshot().stopped);
    drop(pending);
    assert!(authority.snapshot().stopped);
}

#[tokio::test]
async fn an_already_stopped_authority_cannot_publish_a_ready_host() {
    let prepared = prepare_direct();
    let authority = prepared.network_authority();
    let closed = Arc::new(AtomicUsize::new(0));
    let starting = prepared.start(EmptyPacketIo(Arc::clone(&closed)), TunTcpConfig::default());
    authority.stop();
    let result = tokio::time::timeout(BOUND, starting)
        .await
        .expect("start attempt");
    match result {
        Err(err) => assert_eq!(err.kind(), io::ErrorKind::Interrupted, "{err}"),
        Ok(core) => {
            let cleanup = tokio::time::timeout(BOUND, core.stop())
                .await
                .expect("return resources");
            panic!("published a stopped host, cleanup result: {cleanup:?}");
        }
    }
    assert_eq!(closed.load(Ordering::Acquire), 1);
    assert!(authority.snapshot().stopped);
}

#[test]
fn packet_publication_checks_the_authority_even_without_a_device_stop() {
    let authority = prepare_direct().network_authority();
    let gate = crate::tun_core::CoreStop::new(authority.clone());
    authority.stop();
    assert_eq!(
        gate.activate_packets()
            .expect_err("the authority stopped first")
            .kind(),
        io::ErrorKind::Interrupted,
    );
}

#[test]
fn local_activation_does_not_require_current_egress_knowledge() {
    let prepared = prepare_direct();
    let authority = prepared.network_authority();
    authority.set_selection_knowledge_required(true);
    authority
        .note_source_error(crate::NetworkSourceError::Unknown)
        .expect("temporarily suspend path selection");
    assert!(matches!(
        authority.begin_candidate(),
        Err(crate::NetworkAdmissionError::Source(
            crate::NetworkSourceError::Unknown
        ))
    ));
    let gate = crate::tun_core::CoreStop::new(authority);
    gate.activate_packets()
        .expect("a local device can await network recovery");
    assert_eq!(
        gate.activate_packets()
            .expect_err("cannot publish twice")
            .kind(),
        io::ErrorKind::AlreadyExists,
    );
    gate.request();
}
