// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "crypto")]

use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use weneed_nowhere_wire::{
    FlowId, NextPacketId, NowhereAddress, QuicFrameError, QuicUdpFrame,
    REASSEMBLY_MAX_PARTIAL_PACKETS, REASSEMBLY_TTL, ReassemblyOutcome, ReassemblyPool,
    UOT_MAX_BODY_LEN, UdpByteBudget, UotDecoder, UotError, decode_addressed_udp_body,
    encode_addressed_udp_body, encode_uot_datagram, split_quic_udp_datagram,
};

#[test]
fn uot_streaming_zero_frames_bad_address_recovery_and_eof_truncation() {
    let addr_v4 = NowhereAddress::ipv4(Ipv4Addr::new(192, 0, 2, 10), 5353).expect("v4");
    let addr_dom = NowhereAddress::domain("dns.example", 53).expect("domain");
    let max_payload = vec![0x7eu8; UOT_MAX_BODY_LEN - addr_v4.encoded_len()];

    // Oversized datagram (65,536 B body) is rejected without polluting buffer.
    let mut wire = BytesMut::new();
    assert_eq!(
        encode_uot_datagram(&addr_v4, &vec![0u8; max_payload.len() + 1], &mut wire),
        Err(UotError::OversizedDatagram { body_len: 65_536 })
    );
    assert!(wire.is_empty());

    // Build stream:
    // 1) valid 0-byte UDP payload
    // 2) zero-length UoT frame (0x0000 -> discarded)
    // 3) complete frame with invalid address (type 0x99 -> discarded)
    // 4) complete frame with zero-port IPv4 address (-> discarded)
    // 5) valid 65,535-byte max UoT frame
    encode_uot_datagram(&addr_dom, &[], &mut wire).expect("empty payload valid");
    wire.put_slice(&0u16.to_be_bytes());
    wire.put_slice(&3u16.to_be_bytes());
    wire.put_slice(&[0x99, 0xaa, 0xbb]);
    wire.put_slice(&7u16.to_be_bytes());
    wire.put_slice(&[0x01, 127, 0, 0, 1, 0x00, 0x00]);
    encode_uot_datagram(&addr_v4, &max_payload, &mut wire).expect("max frame valid");

    let mut decoder = UotDecoder::new();
    let mut delivered = Vec::new();
    for chunk in wire.chunks(7) {
        decoder.push_bytes(chunk);
        while let Some(dgram) = decoder.decode_next() {
            delivered.push(dgram);
        }
    }
    assert_eq!(decoder.decode_eof(), Ok(None));
    assert_eq!(decoder.dropped_zero_frames(), 1);
    assert_eq!(decoder.dropped_invalid_address_frames(), 2);
    assert_eq!(delivered.len(), 2);
    assert_eq!(delivered[0].address, addr_dom);
    assert!(delivered[0].payload.is_empty());
    assert_eq!(delivered[1].address, addr_v4);
    assert_eq!(delivered[1].payload.len(), max_payload.len());

    // EOF inside 2-byte length header -> explicit TruncatedFrame error.
    let mut trunc_hdr = UotDecoder::new();
    trunc_hdr.push_bytes(&[0x00]);
    assert_eq!(
        trunc_hdr.decode_eof(),
        Err(UotError::TruncatedFrame {
            buffered_bytes: 1,
            expected_body_len: None,
        })
    );

    // EOF inside declared body -> explicit TruncatedFrame error.
    let mut trunc_body = UotDecoder::new();
    trunc_body.push_bytes(&[0x00, 0x14, 0x01, 127, 0, 0, 1]);
    assert_eq!(
        trunc_body.decode_eof(),
        Err(UotError::TruncatedFrame {
            buffered_bytes: 5,
            expected_body_len: Some(20),
        })
    );
}

#[test]
fn quic_udp_frames_validation_and_32769_byte_datagram_splitting() {
    let flow = FlowId::new(42).expect("valid flow");
    let pid_gen = NextPacketId::new();
    let addr = NowhereAddress::domain("echo.example", 9000).expect("domain");
    let large_payload: Vec<u8> = (0..32_769usize)
        .map(|i| u8::try_from((i * 13 + 1) & 0xff).expect("u8"))
        .collect();
    let body = encode_addressed_udp_body(&addr, &large_payload).expect("addressed body");

    // Fits as single DATA when limit >= 4 + body.len().
    let single = split_quic_udp_datagram(flow, body.clone(), 4 + body.len(), || pid_gen.next_id())
        .expect("single DATA");
    assert_eq!(single.len(), 1);
    let encoded_single = single[0].encode_to_bytes().expect("encode DATA");
    assert_eq!(QuicUdpFrame::decode(&encoded_single), Ok(single[0].clone()));

    // Splits into FRAGMENTs when MTU limit is 1200 B.
    let fragments =
        split_quic_udp_datagram(flow, body.clone(), 1200, || pid_gen.next_id()).expect("fragments");
    assert!(fragments.len() >= 2 && fragments.len() <= 255);
    for frame in &fragments {
        assert!(frame.encoded_len() <= 1200);
        let wire = frame.encode_to_bytes().expect("encode fragment");
        assert_eq!(QuicUdpFrame::decode(&wire), Ok(frame.clone()));
    }

    // Rejects limit <= 12 and > 255 fragments.
    assert!(matches!(
        split_quic_udp_datagram(flow, body.clone(), 12, || pid_gen.next_id()),
        Err(QuicFrameError::DatagramLimitTooSmall { .. })
    ));
    assert!(matches!(
        split_quic_udp_datagram(flow, body, 50, || pid_gen.next_id()),
        Err(QuicFrameError::TooManyFragments { .. })
    ));

    // CLOSE frame round-trip and rejection of trailing bytes / invalid type 3 / zero FlowId.
    let close = QuicUdpFrame::Close { flow_id: flow };
    let close_wire = close.encode_to_bytes().expect("encode close");
    assert_eq!(close_wire.len(), 4);
    assert_eq!(QuicUdpFrame::decode(&close_wire), Ok(close));
    assert_eq!(
        QuicUdpFrame::decode(&Bytes::from_static(&[0x80, 0x00, 0x00, 0x01, 0xff])),
        Err(QuicFrameError::TrailingBytesInClose(1))
    );
    assert_eq!(
        QuicUdpFrame::decode(&Bytes::from_static(&[0xc0, 0x00, 0x00, 0x01])),
        Err(QuicFrameError::InvalidFrameType(3))
    );
    assert_eq!(
        QuicUdpFrame::decode(&Bytes::from_static(&[0x00, 0x00, 0x00, 0x00, 0x01])),
        Err(QuicFrameError::InvalidFlowId(0))
    );
}

#[test]
fn reassembly_out_of_order_duplicates_conflicts_quota_ttl_and_flow_purge() {
    let budget = UdpByteBudget::new(1024);
    let mut pool = ReassemblyPool::new(budget.clone());
    let t0 = Instant::now();

    let flow_a = FlowId::new(1).expect("flow 1");
    let flow_b = FlowId::new(2).expect("flow 2");
    let pid_1 = NonZeroU32::new(101).expect("pid 101");

    let addr = NowhereAddress::ipv4(Ipv4Addr::new(10, 0, 0, 1), 8080).expect("addr");
    let payload = b"hello fragmented nowhere world!";
    let full_body = encode_addressed_udp_body(&addr, payload).expect("body");
    let total_len = u16::try_from(full_body.len()).expect("u16");
    let s0 = full_body.slice(0..5); // splits right inside the 7-byte IPv4 address!
    let s1 = full_body.slice(5..18);
    let s2 = full_body.slice(18..);

    // Out-of-order arrival: slice 2 -> duplicate slice 2 -> slice 0 -> slice 1.
    assert!(matches!(
        pool.insert_fragment(flow_a, pid_1, 2, 3, total_len, s2.clone(), t0),
        ReassemblyOutcome::Pending
    ));
    assert_eq!(budget.used(), full_body.len());
    assert!(matches!(
        pool.insert_fragment(flow_a, pid_1, 2, 3, total_len, s2, t0),
        ReassemblyOutcome::DuplicateIgnored
    ));
    assert_eq!(budget.used(), full_body.len());
    assert!(matches!(
        pool.insert_fragment(flow_a, pid_1, 0, 3, total_len, s0, t0),
        ReassemblyOutcome::Pending
    ));

    let completed = match pool.insert_fragment(flow_a, pid_1, 1, 3, total_len, s1, t0) {
        ReassemblyOutcome::Complete(done) => done,
        other => panic!("expected Complete, got {other:?}"),
    };
    assert_eq!(pool.active_assemblies(), 0);
    // Lease stays held until ReassembledDatagram is consumed/dropped!
    assert_eq!(budget.used(), full_body.len());
    let (rec_addr, rec_payload) = completed.decode_addressed().expect("decode addressed");
    assert_eq!(rec_addr, addr);
    assert_eq!(&rec_payload[..], payload);
    let (rec_addr2, _) = decode_addressed_udp_body(&completed.body).expect("helper decode");
    assert_eq!(rec_addr2, addr);
    drop(completed);
    assert_eq!(budget.used(), 0);

    // Conflicting slice content at same index discards partial assembly and frees quota.
    let pid_2 = NonZeroU32::new(102).expect("pid 102");
    assert!(matches!(
        pool.insert_fragment(
            flow_a,
            pid_2,
            0,
            2,
            10,
            Bytes::from_static(b"12345"),
            t0
        ),
        ReassemblyOutcome::Pending
    ));
    assert_eq!(budget.used(), 10);
    assert!(matches!(
        pool.insert_fragment(
            flow_a,
            pid_2,
            0,
            2,
            10,
            Bytes::from_static(b"99999"),
            t0
        ),
        ReassemblyOutcome::ConflictDiscarded
    ));
    assert_eq!(budget.used(), 0);
    assert_eq!(pool.active_assemblies(), 0);

    // Conflicting sum > total_len discards partial assembly and frees quota.
    let pid_3 = NonZeroU32::new(103).expect("pid 103");
    assert!(matches!(
        pool.insert_fragment(
            flow_a,
            pid_3,
            0,
            2,
            10,
            Bytes::from_static(b"123456"),
            t0
        ),
        ReassemblyOutcome::Pending
    ));
    assert!(matches!(
        pool.insert_fragment(
            flow_a,
            pid_3,
            1,
            2,
            10,
            Bytes::from_static(b"12345"),
            t0
        ),
        ReassemblyOutcome::ConflictDiscarded
    ));
    assert_eq!(budget.used(), 0);

    // Shared connection byte quota between queued DATA lease and ReassemblyPool.
    let queued_data_lease = budget.try_reserve(900).expect("reserve 900B for DATA");
    let pid_4 = NonZeroU32::new(104).expect("pid 104");
    assert!(matches!(
        pool.insert_fragment(
            flow_a,
            pid_4,
            0,
            2,
            200,
            Bytes::from_static(&[1; 100]),
            t0
        ),
        ReassemblyOutcome::QuotaDropped
    ));
    drop(queued_data_lease);
    assert_eq!(budget.used(), 0);

    // Per-FlowId purge frees only flow_a while preserving flow_b.
    assert!(matches!(
        pool.insert_fragment(flow_a, pid_4, 0, 2, 200, Bytes::from_static(&[1; 100]), t0),
        ReassemblyOutcome::Pending
    ));
    let pid_5 = NonZeroU32::new(105).expect("pid 105");
    assert!(matches!(
        pool.insert_fragment(flow_b, pid_5, 0, 2, 150, Bytes::from_static(&[2; 75]), t0),
        ReassemblyOutcome::Pending
    ));
    assert_eq!(budget.used(), 350);
    assert_eq!(pool.purge_flow(flow_a), 1);
    assert_eq!(budget.used(), 150);
    assert_eq!(pool.active_assemblies(), 1);

    // 10s monotonic Instant TTL evicts flow_b at t0 + 10s without any sleep.
    assert_eq!(pool.evict_expired(t0 + Duration::from_millis(9999)), 0);
    assert_eq!(pool.evict_expired(t0 + REASSEMBLY_TTL), 1);
    assert_eq!(budget.used(), 0);

    // 64 max partial packets cap enforced.
    let big_budget = UdpByteBudget::new(1_048_576);
    let mut cap_pool = ReassemblyPool::new(big_budget);
    let max_partial_u32 =
        u32::try_from(REASSEMBLY_MAX_PARTIAL_PACKETS).expect("partial cap fits u32");
    for raw_pid in 1..=max_partial_u32 {
        let pid = NonZeroU32::new(raw_pid).expect("nonzero");
        assert!(matches!(
            cap_pool.insert_fragment(flow_a, pid, 0, 2, 20, Bytes::from_static(&[0xaa; 10]), t0),
            ReassemblyOutcome::Pending
        ));
    }
    let overflow_pid = NonZeroU32::new(999).expect("nonzero");
    assert!(matches!(
        cap_pool.insert_fragment(
            flow_a,
            overflow_pid,
            0,
            2,
            20,
            Bytes::from_static(&[0xaa; 10]),
            t0
        ),
        ReassemblyOutcome::CapacityDropped
    ));
}
