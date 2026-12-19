// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `vlessReverse` (Xray `Mux.Cool` + `xray.app.reverse.Control`) wire codecs,
//! 4-state worker pool lifecycle ledger, layered drain deadlines,
//! Vision `RawBypassCapability::Unavailable` stream framing, Portal/Bridge
//! async runtime, and `CoreReloadHost` unchanged-pool handoff.

mod ledger;
mod wire;

pub use wire::{
    BRIDGE_CONTROL_INACTIVITY_TIMEOUT, BRIDGE_POST_CONTROL_GRACE_MAX, CONTROL_HEARTBEAT_INTERVAL,
    CONTROL_SESSION_ID, ControlMessage, ControlState, MAX_MUX_META_LEN, MAX_MUX_TCP_CHUNK,
    MAX_MUX_UDP_PAYLOAD, MAX_SUBSTREAMS_PER_WORKER, MUX_OPT_DATA, MUX_OPT_ERROR, MuxAddr,
    MuxEndpoint, MuxFrame, MuxNet, MuxSourcePair, MuxStatus, MuxTarget, ReverseWireError,
    decode_control_message, decode_mux_frame, encode_control_message, encode_mux_frame,
    encode_tcp_data_chunks,
};
pub use ledger::{
    DrainTransition, DrainTrigger, WorkerLedgerEntry, WorkerPoolLedger, WorkerState,
    bridge_pool_digest, effective_drain_timeout, map_bridge_inbound_identity,
    portal_pool_digest,
};

#[cfg(feature = "experimental-vless-raw-async")]
mod async_engine;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use async_engine::PortalSession;
#[cfg(feature = "experimental-vless-raw-async")]
pub use async_engine::{
    ActiveReversePools, BridgeDispatchTargets, BridgePool, BridgeStartup, PortalOutboundEndpoint,
    PortalPool, PortalRegistry, ReverseIoRuntime, ReverseReloadHandoffGuard,
    ReverseReloadHandoffHandle, ReverseShutdown, ReverseStreamReader, ReverseStreamWriter,
    ReverseTransaction, ReverseUdpReader, ReverseUdpWriter, ReverseUploadReady,
    current_reverse_handoff, enter_reverse_reload_handoff, prepare_vless_reverse_pools,
    stage_vless_reverse,
};

#[cfg(test)]
mod identity_tests;

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use super::*;

    fn assert_mux_wire_and_control_invariants() {
        // 1. MuxTarget + MuxFrame New (with paired Source/Local), Keep, End, KeepAlive across IPv4/IPv6/Domain
        let targets = [
            MuxTarget {
                net: MuxNet::Tcp,
                port: 8443,
                addr: MuxAddr::Ipv4([192, 0, 2, 10]),
            },
            MuxTarget {
                net: MuxNet::Udp,
                port: 5353,
                addr: MuxAddr::Ipv6([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
                ]),
            },
            MuxTarget {
                net: MuxNet::Tcp,
                port: 443,
                addr: MuxAddr::Domain("reverse.example.org".to_owned()),
            },
        ];
        for (idx, tgt) in targets.iter().enumerate() {
            let sid = u16::try_from(idx + 2).unwrap();
            let src = match tgt.addr {
                MuxAddr::Ipv6(_) => "2001:db8::1:50000".parse::<SocketAddr>().ok(),
                _ => "198.51.100.7:50000".parse::<SocketAddr>().ok(),
            };
            let loc = match tgt.addr {
                MuxAddr::Ipv6(_) => "2001:db8::2:8443".parse::<SocketAddr>().ok(),
                _ => "127.0.0.1:8443".parse::<SocketAddr>().ok(),
            };
            let endpoints = MuxSourcePair::paired(src, loc, tgt.net);
            let frame = MuxFrame {
                session_id: sid,
                status: MuxStatus::New,
                opt: MUX_OPT_DATA,
                target: Some(tgt.clone()),
                endpoints: endpoints.clone(),
                payload: Some(b"hello-mux".to_vec()),
            };
            let wire = encode_mux_frame(&frame).unwrap();
            let (decoded, consumed) = decode_mux_frame(&wire).unwrap();
            assert_eq!(consumed, wire.len());
            assert_eq!(decoded, frame);
        }

        // Unpaired endpoints in New metadata must be rejected.
        let bad_unpaired_meta: [u8; 16] = [
            0x00, 0x05, // sid
            0x01, // New
            0x00, // opt
            0x01, // TCP
            0x00, 0x50, // port 80
            0x01, 127, 0, 0, 1, // IPv4
            0x01, 0x12, 0x34, 0x01, // source present, local truncated -> Unpaired/EOF
        ];
        let mut bad_wire = Vec::new();
        bad_wire.extend_from_slice(&(u16::try_from(bad_unpaired_meta.len()).unwrap()).to_be_bytes());
        bad_wire.extend_from_slice(&bad_unpaired_meta);
        assert!(decode_mux_frame(&bad_wire).is_err());

        // TCP > 8192 chunking splits strictly at MAX_MUX_TCP_CHUNK boundaries.
        let big = vec![0x5Au8; 20_000];
        let chunked_wire = encode_tcp_data_chunks(7, &big).unwrap();
        let mut off = 0usize;
        let mut reassembled = Vec::new();
        let mut chunk_sizes = Vec::new();
        while off < chunked_wire.len() {
            let (f, n) = decode_mux_frame(&chunked_wire[off..]).unwrap();
            off += n;
            assert_eq!(f.session_id, 7);
            assert_eq!(f.status, MuxStatus::Keep);
            let p = f.payload.unwrap();
            assert!(p.len() <= MAX_MUX_TCP_CHUNK);
            chunk_sizes.push(p.len());
            reassembled.extend_from_slice(&p);
        }
        assert_eq!(chunk_sizes, vec![8192, 8192, 3616]);
        assert_eq!(reassembled, big);

        // 2. xray.app.reverse.Control Protobuf + mandatory field 99 ([0x9a, 0x06], 1..=64 bytes).
        for state in [ControlState::Active, ControlState::Drain] {
            let ctrl = encode_control_message(state).unwrap();
            assert!(ctrl.windows(2).any(|w| w == [0x9a, 0x06]), "missing field 99 tag");
            let dec = decode_control_message(&ctrl).unwrap();
            assert_eq!(dec.state, state);
            assert!((1..=64).contains(&dec.random.len()));
        }
        // Without field 99, decoded random is empty -> callers enforce presence.
        assert_eq!(decode_control_message(&[0x08, 0x00]).unwrap().random, [] as [u8; 0]);
    }

    fn assert_worker_ledger_invariants() {
        // 3. 4-state WorkerPoolLedger: Connecting -> Active -> DrainPending -> Draining + eviction.
        let mut ledger = WorkerPoolLedger::new(2, 2);
        let w1 = ledger.register_connecting();
        assert_eq!(ledger.state_of(w1), Some(WorkerState::Connecting));
        assert!(ledger.select_active().is_none());
        assert!(ledger.mark_active(w1));
        assert_eq!(ledger.state_of(w1), Some(WorkerState::Active));

        for i in 0..MAX_SUBSTREAMS_PER_WORKER {
            let (picked, hit_limit) = ledger.select_active().unwrap();
            assert_eq!(picked, w1);
            assert_eq!(hit_limit, i + 1 == MAX_SUBSTREAMS_PER_WORKER);
            ledger.substream_ended(w1);
        }
        assert_eq!(ledger.state_of(w1), Some(WorkerState::DrainPending));

        let w2 = ledger.register_active();
        let w3 = ledger.register_active();
        let w4 = ledger.register_active();
        let t1 = ledger.begin_drain(w1);
        assert!(t1.transitioned && t1.evicted_oldest.is_empty());
        assert_eq!(ledger.state_of(w1), Some(WorkerState::Draining));
        let t2 = ledger.begin_drain(w2);
        assert_eq!(t2.evicted_oldest, [] as [u64; 0]);
        // max_draining_workers == 2 -> draining w3 + w4 must evict oldest (w1, w2).
        let t3 = ledger.begin_drain(w3);
        assert_eq!(t3.evicted_oldest, vec![w1]);
        let t4 = ledger.begin_drain(w4);
        assert_eq!(t4.evicted_oldest, vec![w2]);

        // 4. Layered drain deadlines.
        assert_eq!(
            effective_drain_timeout(30, DrainTrigger::Runtime),
            Duration::from_secs(30)
        );
        assert_eq!(
            effective_drain_timeout(30, DrainTrigger::Reload { reload_drain_secs: 5 }),
            Duration::from_secs(5)
        );
        assert_eq!(
            effective_drain_timeout(10, DrainTrigger::Reload { reload_drain_secs: 25 }),
            Duration::from_secs(10)
        );
        assert_eq!(
            effective_drain_timeout(30, DrainTrigger::Shutdown { shutdown_drain_secs: 4 }),
            Duration::from_secs(4)
        );

        // 5. `maxDrainingWorkers == 0` means unlimited draining workers (never evict).
        let mut unlimited_drain = WorkerPoolLedger::new(2, 0);
        let u1 = unlimited_drain.register_active();
        let u2 = unlimited_drain.register_active();
        let u3 = unlimited_drain.register_active();
        let d1 = unlimited_drain.begin_drain(u1);
        let d2 = unlimited_drain.begin_drain(u2);
        let d3 = unlimited_drain.begin_drain(u3);
        assert_eq!(d1.evicted_oldest, [] as [u64; 0]);
        assert_eq!(d2.evicted_oldest, [] as [u64; 0]);
        assert_eq!(d3.evicted_oldest, [] as [u64; 0]);
        assert_eq!(unlimited_drain.draining_ids(), vec![u1, u2, u3]);

        // 6. Portal `maxWorkers` enforcement rejects new arrivals without evicting existing active workers.
        let mut capped_portal = WorkerPoolLedger::new(2, 1);
        let p1 = capped_portal.try_register_active(2).unwrap();
        let p2 = capped_portal.try_register_active(2).unwrap();
        assert_eq!(capped_portal.try_register_active(2), None);
        assert_eq!(capped_portal.state_of(p1), Some(WorkerState::Active));
        assert_eq!(capped_portal.state_of(p2), Some(WorkerState::Active));
        // Even `0` means unlimited for `try_register_active`.
        assert!(capped_portal.try_register_active(0).is_some());

        // 7. Bridge scale-up handles `max_workers == 0` (unlimited), respects `max_draining_workers`,
        // and bumps `deficit()` beyond `min_workers` up to `max_workers`.
        let mut scale_ledger = WorkerPoolLedger::new(1, 2);
        let s1 = scale_ledger.register_connecting();
        assert_eq!(scale_ledger.deficit(), 0);
        assert!(scale_ledger.mark_active(s1));
        assert!(scale_ledger.record_incoming_substream(s1));
        assert!(scale_ledger.record_incoming_substream(s1));
        // Load = 2, scale_up_streams = 2, max_workers = 0 (unlimited) -> scale up once.
        assert!(scale_ledger.request_scale_up(0, 2));
        assert_eq!(scale_ledger.deficit(), 1);
        let s2 = scale_ledger.register_connecting();
        assert_eq!(scale_ledger.deficit(), 0);
        // While a connecting worker is in flight, no second scale-up triggers.
        assert!(!scale_ledger.request_scale_up(0, 2));
        assert!(scale_ledger.mark_active(s2));
        // With `max_workers = 2`, active = 2 is at ceiling.
        assert!(!scale_ledger.should_scale_up(2, 1));
        // When `draining == max_draining_workers`, backpressure prevents scaling.
        let s3 = scale_ledger.register_active();
        let _ = scale_ledger.begin_drain(s3);
        let _ = scale_ledger.begin_drain(s2);
        assert!(!scale_ledger.should_scale_up(0, 1));
    }

    #[test]
    fn pure_mux_control_and_ledger_invariants() {
        assert_mux_wire_and_control_invariants();
        assert_worker_ledger_invariants();
    }
}
