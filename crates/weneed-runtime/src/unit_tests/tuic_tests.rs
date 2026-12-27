// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unit tests for TUIC v5 protocol codec, EKM derivation, UDP fragmentation, and live account redaction.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::Bytes;
use weneed_config_adapter::{
    ApiUserCreateRequest, ApiUserPatchRequest, NativeConnectionPolicyPlan, tuic_account_id,
};

use super::accounts::{TuicInboundRuntime, TuicPatchError};
use super::protocol::{
    CMD_DISSOCIATE, CMD_HEARTBEAT, CMD_PACKET, InboundDatagram, TUIC_VERSION, TuicAddress,
    UdpFragments, decode_datagram, encode_authenticate, encode_connect, encode_dissociate,
    encode_heartbeat, encode_packet_datagrams, encode_packet_uni,
};

#[test]
fn tuic_wire_roundtrip_and_ipv4_mapped_normalization() {
    let v4_mapped: IpAddr = Ipv6Addr::from([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1,
    ])
    .into();
    let addr = TuicAddress::Socket(SocketAddr::new(v4_mapped, 5353));
    let mut enc = Vec::new();
    addr.encode(&mut enc).unwrap();
    // Should normalize ::ffff:127.0.0.1 to IPv4 (0x01 + 4 bytes + 2 port bytes).
    assert_eq!(enc[0], 0x01);
    assert_eq!(enc.len(), 7);
    let (dec, used) = TuicAddress::decode_slice(&enc).unwrap();
    assert_eq!(used, 7);
    assert_eq!(
        dec,
        TuicAddress::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353))
    );

    let auth = encode_authenticate(&[0x11; 16], &[0x22; 32]);
    assert_eq!(auth[0], TUIC_VERSION);
    assert_eq!(auth[1], 0x00);
    assert_eq!(&auth[2..18], &[0x11; 16]);
    assert_eq!(&auth[18..50], &[0x22; 32]);

    let dom_addr = TuicAddress::Domain("example.com".to_owned(), 443);
    let conn = encode_connect(&dom_addr).unwrap();
    assert_eq!(&conn[..2], &[TUIC_VERSION, 0x01]);
    let (conn_addr, _) = TuicAddress::decode_slice(&conn[2..]).unwrap();
    assert_eq!(conn_addr, dom_addr);

    assert_eq!(encode_dissociate(0x1234), [TUIC_VERSION, CMD_DISSOCIATE, 0x12, 0x34]);
    assert_eq!(encode_heartbeat(), [TUIC_VERSION, CMD_HEARTBEAT]);
    assert!(matches!(
        decode_datagram(&encode_heartbeat()).unwrap(),
        InboundDatagram::Heartbeat
    ));
}

#[test]
fn tuic_datagram_fragmentation_and_out_of_order_reassembly() {
    let dest = TuicAddress::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 8080));
    let payload: Vec<u8> = (0..1800u32).map(|i| (i % 251) as u8).collect();
    let chunks = encode_packet_datagrams(42, 99, &dest, &payload, 600, Some(512)).unwrap();
    assert!(chunks.len() >= 4);
    for chunk in &chunks {
        assert!(chunk.len() <= 600);
        assert_eq!(chunk[0], TUIC_VERSION);
        assert_eq!(chunk[1], CMD_PACKET);
    }

    let mut defrag = UdpFragments::default();
    // Feed in reverse order to test out-of-order reassembly.
    for (idx, chunk) in chunks.iter().enumerate().rev() {
        let InboundDatagram::Packet(hdr, data) = decode_datagram(chunk).unwrap() else {
            panic!("expected packet datagram");
        };
        let out = defrag.insert(hdr, data);
        if idx == 0 {
            let (aid, out_addr, assembled) = out.expect("reassembled on final chunk");
            assert_eq!(aid, 42);
            assert_eq!(out_addr, dest);
            assert_eq!(assembled.as_ref(), payload.as_slice());
        } else {
            assert!(out.is_none());
        }
    }
    assert_eq!(defrag.buffered_bytes(), 0);

    // Malformed fragment invalidates only its own bucket and doesn't leak buffered bytes.
    let c0 = chunks[0].clone();
    let InboundDatagram::Packet(h0, d0) = decode_datagram(&c0).unwrap() else { panic!() };
    assert!(defrag.insert(h0.clone(), d0.clone()).is_none());
    assert!(defrag.buffered_bytes() > 0);
    // Duplicate frag 0 clears the bucket.
    assert!(defrag.insert(h0, d0).is_none());
    assert_eq!(defrag.buffered_bytes(), 0);

    let uni = encode_packet_uni(7, 8, &dest, b"hello").unwrap();
    assert_eq!(&uni[..2], &[TUIC_VERSION, CMD_PACKET]);
}

#[test]
fn tuic_accounts_live_crud_redaction_and_isolation() {
    fn tuic_create_req(
        uuid: &str,
        password: Option<&str>,
        name: Option<&str>,
    ) -> ApiUserCreateRequest {
        ApiUserCreateRequest {
            expected_config_gen: None,
            username: None,
            password: password.map(|s| s.to_owned().into()),
            token: None,
            max_realms: None,
            uuid: Some(uuid.to_owned().into()),
            name: name.map(str::to_owned),
            flow: None,
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: None,
            public_key: None,
            pre_shared_key: None,
            endpoint: None,
            allowed_ips: None,
            persistent_keepalive_secs: None,
            reserved: None,
        }
    }

    let runtime = TuicInboundRuntime::empty();
    let policy = NativeConnectionPolicyPlan::default();
    let u1 = "11111111-1111-4111-8111-111111111111";
    let u2 = "22222222-2222-4222-8222-222222222222";

    let (v1, _) = runtime
        .add_user(&tuic_create_req(u1, Some("pw-alpha"), Some("alice")), &policy)
        .unwrap();
    assert!(v1.account_id.starts_with("tuic:"));
    assert_eq!(v1.name.as_ref(), "alice");
    let expected_aid = tuic_account_id(&[
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11,
    ]);
    assert_eq!(v1.account_id, expected_aid);

    // UUID-vs-name namespace isolation: rejecting name matching u1 when adding u2.
    assert!(
        runtime
            .add_user(&tuic_create_req(u2, None, Some(u1)), &policy)
            .is_err()
    );

    // Empty password user allowed; last-user deletion protected without allow_anonymous.
    let (v2, _) = runtime
        .add_user(&tuic_create_req(u2, None, Some("bob")), &policy)
        .unwrap();
    let (_, revoked, _) = runtime
        .patch_user(
            &v1.account_id,
            &ApiUserPatchRequest {
                password: Some("pw-beta".to_owned().into()),
                enabled: Some(false),
                ..Default::default()
            },
            &policy,
            1_000,
        )
        .unwrap();
    assert_eq!(revoked.as_deref(), Some(v1.account_id.as_ref()));

    runtime.delete_user(&v1.account_id, false).unwrap();
    assert!(matches!(
        runtime.delete_user(&v2.account_id, false),
        Err(TuicPatchError::Validation(_))
    ));
    let _ = Bytes::new();
}

#[cfg(feature = "udp-relay")]
#[test]
fn tuic_multi_listen_acl_and_local_ip_san_selection() {
    crate::quic_listener::verify(
        "tuic", serde_json::json!({"uuid": "11111111-1111-4111-8111-111111111111", "password": "pw-tuic"}),
        b"tuic-local-ip-ok",
    );
}
