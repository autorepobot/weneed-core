// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use weneed_config_adapter::{InboundHandlerPlan, parse_native_config_json};
use weneed_socks_wire::MAX_HANDSHAKE_BUFFER_BYTES;

use super::*;

struct OwnedInbound(weneed_config_adapter::CoreConfigPlan);

impl std::ops::Deref for OwnedInbound {
    type Target = InboundHandlerPlan;

    fn deref(&self) -> &Self::Target {
        &self.0.inbounds()[0]
    }
}

fn no_auth_inbound() -> OwnedInbound {
    OwnedInbound(
        parse_native_config_json(
            r#"{
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{
                    "tag":"socks-in",
                    "protocol":"socks",
                    "listen":{"address":"127.0.0.1","port":1080},
                    "settings":{"versions":["5"],"udpRelay":false}
                }],
                "outbound":[{"tag":"direct","protocol":"direct"}],
                "route":{"final":"direct"}
            }"#,
        )
        .unwrap(),
    )
}

fn password_inbound() -> OwnedInbound {
    OwnedInbound(
        parse_native_config_json(
            r#"{
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{
                    "tag":"socks-in",
                    "protocol":"socks",
                    "listen":{"address":"127.0.0.1","port":1080},
                    "settings":{
                        "versions":["5"],
                        "udpRelay":false,
                        "users":[{"username":"user","password":"secret"}]
                    }
                }],
                "outbound":[{"tag":"direct","protocol":"direct"}],
                "route":{"final":"direct"}
            }"#,
        )
        .unwrap(),
    )
}

#[test]
fn no_auth_pipeline_waits_for_response_commit_and_preserves_payload_once() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let mut bytes = vec![5, 1, 0, 5, 1, 0, 3, 3, b'a', b'b', b'c', 0, 80];
    bytes.extend_from_slice(b"first payload");

    let mut handshake = SocksHandshake::new();
    handshake.feed(&bytes).unwrap();
    assert_eq!(
        handshake.advance(plan).unwrap(),
        SocksHandshakeStep::Send(SocksHandshakeResponse::Method([5, 0]))
    );
    assert_eq!(
        handshake.feed(b"must not be accepted"),
        Err(SocksHandshakeError::InputWhileResponsePending)
    );
    assert_eq!(
        handshake.advance(plan),
        Err(SocksHandshakeError::ResponsePending)
    );

    handshake.response_written().unwrap();
    let SocksHandshakeStep::Ready(pending) = handshake.advance(plan).unwrap() else {
        panic!("CONNECT must become ready after the method response is committed");
    };
    assert_eq!(
        pending.host(),
        &SocksConnectHost::Domain(b"abc".to_vec().into_boxed_slice())
    );
    assert_eq!(pending.port(), 80);
    assert_eq!(pending.initial_payload(), b"first payload");
    assert_eq!(handshake.buffered_bytes(), 0);
    assert_eq!(
        handshake.advance(plan),
        Err(SocksHandshakeError::AlreadyComplete)
    );
}

#[test]
fn password_pipeline_redacts_credentials_and_rejects_without_fallback() {
    let inbound = password_inbound();
    let plan = inbound.socks().unwrap();
    let mut bytes = vec![5, 1, 2, 1, 4];
    bytes.extend_from_slice(b"user");
    bytes.push(6);
    bytes.extend_from_slice(b"secret");
    bytes.extend_from_slice(&[5, 1, 0, 1, 192, 0, 2, 1, 0x01, 0xbb]);

    let mut handshake = SocksHandshake::new();
    handshake.feed(&bytes).unwrap();
    assert_eq!(
        handshake.advance(plan).unwrap(),
        SocksHandshakeStep::Send(SocksHandshakeResponse::Method([5, 2]))
    );
    handshake.response_written().unwrap();
    assert_eq!(
        handshake.advance(plan).unwrap(),
        SocksHandshakeStep::Send(SocksHandshakeResponse::Password([1, 0]))
    );
    let debug = format!("{handshake:?}");
    assert!(!debug.contains("user"));
    assert!(!debug.contains("secret"));
    handshake.response_written().unwrap();

    let SocksHandshakeStep::Ready(pending) = handshake.advance(plan).unwrap() else {
        panic!("authenticated CONNECT expected");
    };
    assert_eq!(
        pending.host(),
        &SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(pending.port(), 443);

    let mut rejected = SocksHandshake::new();
    let mut invalid = vec![5, 1, 2, 1, 4];
    invalid.extend_from_slice(b"user");
    invalid.push(5);
    invalid.extend_from_slice(b"wrong");
    invalid.extend_from_slice(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80]);
    rejected.feed(&invalid).unwrap();
    assert!(matches!(
        rejected.advance(plan),
        Ok(SocksHandshakeStep::Send(SocksHandshakeResponse::Method(_)))
    ));
    rejected.response_written().unwrap();
    assert_eq!(
        rejected.advance(plan).unwrap(),
        SocksHandshakeStep::Send(SocksHandshakeResponse::Password([1, 1]))
    );
    rejected.response_written().unwrap();
    assert_eq!(
        rejected.advance(plan).unwrap(),
        SocksHandshakeStep::Rejected(SocksHandshakeRejection::InvalidCredentials)
    );
    assert_eq!(
        rejected.advance(plan),
        Err(SocksHandshakeError::AlreadyComplete)
    );
}

#[test]
fn configured_method_must_be_offered_and_is_never_downgraded() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let mut handshake = SocksHandshake::new();
    handshake.feed(&[5, 1, 2]).unwrap();
    assert_eq!(
        handshake.advance(plan).unwrap(),
        SocksHandshakeStep::Send(SocksHandshakeResponse::Method([5, 0xff]))
    );
    handshake.response_written().unwrap();
    assert_eq!(
        handshake.advance(plan).unwrap(),
        SocksHandshakeStep::Rejected(SocksHandshakeRejection::NoAcceptableMethod)
    );
}

#[test]
fn connect_rejections_are_typed_for_the_session_reply_owner() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let cases: [(&[u8], SocksWireError, SocksReplyCode); 3] = [
        (
            &[5, 2, 0, 1],
            SocksWireError::UnsupportedCommand { command: 2 },
            SocksReplyCode::CommandNotSupported,
        ),
        (
            &[5, 1, 0, 9],
            SocksWireError::UnsupportedAddressType { address_type: 9 },
            SocksReplyCode::AddressTypeNotSupported,
        ),
        (
            &[5, 1, 1],
            SocksWireError::InvalidReserved { actual: 1 },
            SocksReplyCode::GeneralFailure,
        ),
    ];

    for (request, wire, reply) in cases {
        let mut handshake = SocksHandshake::new();
        let mut input = vec![5, 1, 0];
        input.extend_from_slice(request);
        handshake.feed(&input).unwrap();
        assert_eq!(
            handshake.advance(plan).unwrap(),
            SocksHandshakeStep::Send(SocksHandshakeResponse::Method([5, 0]))
        );
        handshake.response_written().unwrap();
        assert_eq!(
            handshake.advance(plan),
            Err(SocksHandshakeError::ConnectRejected { wire, reply })
        );
        assert_eq!(handshake.buffered_bytes(), 0);
        assert_eq!(
            handshake.advance(plan),
            Err(SocksHandshakeError::AlreadyComplete)
        );
    }
}

#[test]
fn byte_fragmentation_and_final_pipelined_read_are_lossless() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let request = [5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 53];
    let payload = b"dns request";
    let mut wire = request.to_vec();
    wire.extend_from_slice(payload);
    let mut cursor = 0;
    let mut response_count = 0;
    let mut handshake = SocksHandshake::new();

    loop {
        match handshake.advance(plan).unwrap() {
            SocksHandshakeStep::NeedInput { minimum } => {
                assert!(minimum > handshake.buffered_bytes());
                if cursor == request.len() - 1 {
                    handshake.feed(&wire[cursor..]).unwrap();
                    cursor = wire.len();
                } else {
                    handshake.feed(&wire[cursor..=cursor]).unwrap();
                    cursor += 1;
                }
            }
            SocksHandshakeStep::Send(response) => {
                assert_eq!(response, SocksHandshakeResponse::Method([5, 0]));
                response_count += 1;
                handshake.response_written().unwrap();
            }
            SocksHandshakeStep::Ready(pending) => {
                assert_eq!(cursor, wire.len());
                assert_eq!(pending.initial_payload(), payload);
                assert_eq!(response_count, 1);
                break;
            }
            SocksHandshakeStep::Rejected(reason) => panic!("unexpected rejection: {reason:?}"),
        }
    }
}

#[test]
fn storage_limit_and_transition_misuse_fail_closed() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let mut handshake = SocksHandshake::new();
    assert_eq!(
        handshake.response_written(),
        Err(SocksHandshakeError::ResponseAcknowledgementOutOfOrder)
    );
    assert_eq!(
        handshake.feed(&vec![0; MAX_HANDSHAKE_BUFFER_BYTES + 1]),
        Err(SocksHandshakeError::BufferLimitExceeded {
            attempted: MAX_HANDSHAKE_BUFFER_BYTES + 1,
            limit: MAX_HANDSHAKE_BUFFER_BYTES,
        })
    );
    assert_eq!(handshake.buffered_bytes(), 0);
    assert_eq!(
        handshake.advance(plan),
        Ok(SocksHandshakeStep::NeedInput { minimum: 1 })
    );
}

#[test]
fn executor_policy_rejects_zero_or_refresh_prone_budgets() {
    assert_eq!(
        SocksHandshakePolicy::new(Duration::ZERO, Duration::from_millis(1)),
        Err(SocksHandshakePolicyError::ZeroTimeout)
    );
    assert_eq!(
        SocksHandshakePolicy::new(Duration::from_secs(1), Duration::ZERO),
        Err(SocksHandshakePolicyError::ZeroPollInterval)
    );
    assert_eq!(
        SocksHandshakePolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
        Err(SocksHandshakePolicyError::PollIntervalExceedsTimeout)
    );
    let policy =
        SocksHandshakePolicy::new(Duration::from_secs(2), Duration::from_millis(10)).unwrap();
    assert_eq!(policy.timeout(), Duration::from_secs(2));
    assert_eq!(policy.poll_interval(), Duration::from_millis(10));
}
