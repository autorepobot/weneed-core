// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

use weneed_config_adapter::{CoreConfigPlan, OutboundProtocolPlan, parse_native_config_json};
use weneed_vless_encryption::{X25519_KEY_LEN, x25519_public_key};
use weneed_vless_session::{Account, OutboundSession, RequestMetadata, RouteToken};
use weneed_vless_wire::{
    Address, Command, Destination, HeaderAddons, decode_request, decode_response,
    encode_response,
};

use super::*;
use crate::VisionStream;

#[cfg(windows)]
const TEST_CERT_FILE: &str = "C:/test/cert.pem";
#[cfg(not(windows))]
const TEST_CERT_FILE: &str = "/test/cert.pem";
#[cfg(windows)]
const TEST_KEY_FILE: &str = "C:/test/key.pem";
#[cfg(not(windows))]
const TEST_KEY_FILE: &str = "/test/key.pem";

const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const UUID_BYTES: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
    0xff,
];

struct ScriptedStream {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl ScriptedStream {
    fn new(input: Vec<u8>) -> Self {
        Self {
            input: Cursor::new(input),
            output: Vec::new(),
        }
    }
}

impl Read for ScriptedStream {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        self.input.read(output)
    }
}

impl Write for ScriptedStream {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        self.output.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn parse_native_vless_inbound(settings: &serde_json::Value) -> CoreConfigPlan {
    parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "in-vless",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24430},
                "settings": settings,
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{"certFile": TEST_CERT_FILE, "keyFile": TEST_KEY_FILE}]
                    }
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .unwrap()
}

fn parse_native_vless_outbound(settings: &serde_json::Value) -> CoreConfigPlan {
    parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 24431},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "out-vless",
                "protocol": "vless",
                "server": {"address": "edge.example", "port": 443},
                "settings": settings,
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "edge.example"}
                }
            }],
            "route": {"final": "out-vless"}
        })
        .to_string(),
    )
    .unwrap()
}

fn inbound_vless(core: &CoreConfigPlan) -> &weneed_config_adapter::VlessInboundPlan {
    core.inbounds()[0].vless().unwrap()
}

fn outbound_vless(core: &CoreConfigPlan) -> &weneed_config_adapter::VlessOutboundPlan {
    let OutboundProtocolPlan::Vless(vless) = core.outbounds()[0].protocol() else {
        panic!("expected vless outbound");
    };
    vless
}

fn inbound_runtime() -> PlainVlessInboundRuntime {
    let core = parse_native_vless_inbound(&serde_json::json!({
        "users": [{"uuid": UUID, "name": "private@example.com"}]
    }));
    PlainVlessInboundRuntime::from_plan(inbound_vless(&core)).unwrap()
}

fn outbound_runtime() -> PlainVlessOutboundRuntime {
    let core = parse_native_vless_outbound(&serde_json::json!({"uuid": UUID}));
    PlainVlessOutboundRuntime::from_plan(outbound_vless(&core)).unwrap()
}

fn vision_inbound_runtime() -> VlessInboundRuntime {
    let core = parse_native_vless_inbound(&serde_json::json!({
        "users": [{"uuid": UUID, "flow": "vision"}],
        "routeIdFromUuid": true
    }));
    VlessInboundRuntime::from_plan(inbound_vless(&core)).unwrap()
}

fn vision_outbound_runtime(flow: &str) -> VlessOutboundRuntime {
    let core = parse_native_vless_outbound(&serde_json::json!({
        "uuid": UUID,
        "flow": flow
    }));
    VlessOutboundRuntime::from_plan(outbound_vless(&core)).unwrap()
}

fn destination() -> Destination {
    Destination {
        port: 443,
        address: Address::Domain("example.com".to_owned()),
    }
}

#[test]
fn plain_request_and_response_keep_explicit_accept_boundary() {
    let request_stream = ScriptedStream::new(Vec::new());
    let pending = outbound_runtime()
        .send_request(request_stream, destination())
        .unwrap();
    let request_stream = pending.stream;

    let accepted = inbound_runtime()
        .accept(ScriptedStream::new(request_stream.get_ref().output.clone()))
        .unwrap();
    assert_eq!(accepted.request().destination(), Some(&destination()));
    assert_eq!(
        accepted.authenticated().account().name(),
        Some("private@example.com")
    );
    let established = accepted.send_response().unwrap();
    assert_eq!(
        decode_response(&mut &established.stream.get_ref().output[..]).unwrap(),
        HeaderAddons::default()
    );

    let mut response = Vec::new();
    encode_response(&mut response, &HeaderAddons::default()).unwrap();
    let established = outbound_runtime()
        .send_request(ScriptedStream::new(response), destination())
        .unwrap()
        .read_response()
        .unwrap();
    let decoded = decode_request(&mut &established.stream.get_ref().output[..]).unwrap();
    assert_eq!(decoded.command, Command::Tcp);
    assert_eq!(decoded.destination, Some(destination()));
}

#[test]
fn vision_flow_selects_exact_received_id_and_keeps_empty_response() {
    let account = Arc::new(Account::new(
        UUID_BYTES,
        String::new(),
        0,
        VISION_FLOW.to_owned(),
    ));
    let request = RequestMetadata::new(
        Command::Tcp,
        Some(destination()),
        HeaderAddons {
            flow: VISION_FLOW.to_owned(),
            seed: vec![1, 2, 3],
        },
    );
    let route = RouteToken::from_bytes([0x12, 0x34]);
    let mut wire = Vec::new();
    OutboundSession::new(account, request)
        .with_route_token(route)
        .send_request(&mut wire)
        .unwrap();

    let accepted = vision_inbound_runtime()
        .accept(ScriptedStream::new(wire))
        .unwrap();
    let mut expected_id = UUID_BYTES;
    expected_id[6..8].copy_from_slice(&route.bytes());
    assert_eq!(
        accepted.body_mode(),
        VlessBodyMode::Vision {
            user_id: expected_id
        }
    );
    let established = accepted.send_response().unwrap();
    assert_eq!(established.body_mode(), accepted_vision(expected_id));
    assert_eq!(
        decode_response(&mut &established.stream.get_ref().output[..]).unwrap(),
        HeaderAddons::default()
    );
}

#[test]
fn outbound_vision_encodes_tcp_vision_header_addons() {
    let pending = vision_outbound_runtime("vision")
        .send_request(ScriptedStream::new(Vec::new()), destination())
        .unwrap();
    assert_eq!(
        pending.body_mode(),
        VlessBodyMode::Vision {
            user_id: UUID_BYTES
        }
    );
    let decoded = decode_request(&mut &pending.stream.get_ref().output[..]).unwrap();
    assert_eq!(decoded.addons.flow, VISION_FLOW);
    assert_eq!(decoded.addons.seed, [] as [u8; 0]);
}

#[test]
fn vision_body_mode_debug_redacts_user_id() {
    let rendered = format!(
        "{:?}",
        VlessBodyMode::Vision {
            user_id: UUID_BYTES
        }
    );
    assert_eq!(rendered, "Vision { user_id: \"[redacted]\" }");
    assert!(!rendered.contains("00112233"));
}

#[test]
fn runtime_builds_validated_encryption_without_connection_io() {
    const X25519_ZERO: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let mlkem_seed = "A".repeat(86);
    let inbound = parse_native_vless_inbound(&serde_json::json!({
        "users": [],
        "decryption": {
            "scheme": "mlkem768x25519plus",
            "mode": "random",
            "ticketSecs": {"min": 1800, "max": 3000},
            "padding": [{"probability": 100, "minBytes": 111, "maxBytes": 1111, "delayAfter": {"probability": 75, "minMs": 0, "maxMs": 111}}],
            "privateKeys": [mlkem_seed, X25519_ZERO]
        }
    }));
    assert!(PlainVlessInboundRuntime::from_plan(inbound_vless(&inbound)).is_ok());

    let mlkem_public = "A".repeat(1_579);
    let outbound = parse_native_vless_outbound(&serde_json::json!({
        "uuid": UUID,
        "encryption": {
            "scheme": "mlkem768x25519plus",
            "mode": "random",
            "rtt": "1rtt",
            "padding": [{"probability": 100, "minBytes": 111, "maxBytes": 1111, "delayAfter": {"probability": 75, "minMs": 0, "maxMs": 111}}],
            "publicKeys": [X25519_ZERO, mlkem_public]
        }
    }));
    assert!(PlainVlessOutboundRuntime::from_plan(outbound_vless(&outbound)).is_ok());
}

#[test]
fn inbound_registry_rejects_masked_uuid_collisions() {
    let masked_collision = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "in-vless",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24430},
                "settings": {
                    "routeIdFromUuid": true,
                    "users": [
                        {"uuid": "00112233-4455-0000-8899-aabbccddeeff"},
                        {"uuid": "00112233-4455-ffff-8899-aabbccddeeff"}
                    ]
                },
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{"certFile": TEST_CERT_FILE, "keyFile": TEST_KEY_FILE}]
                    }
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string(),
    );
    assert!(masked_collision.is_err());

    let registry = AccountRegistry::new();
    registry
        .add(Account::new(
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ],
            String::new(),
            0,
            String::new(),
        ))
        .unwrap();
    assert!(matches!(
        registry.add(Account::new(
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0xff, 0xff, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ],
            String::new(),
            0,
            String::new(),
        )),
        Err(weneed_vless_session::RegistryError::DuplicateUserId)
    ));
}

#[test]
fn outbound_rejects_unimplemented_response_addons() {
    let mut response = Vec::new();
    encode_response(
        &mut response,
        &HeaderAddons {
            flow: weneed_vless_wire::VISION_FLOW.to_owned(),
            seed: Vec::new(),
        },
    )
    .unwrap();
    assert!(matches!(
        outbound_runtime()
            .send_request(ScriptedStream::new(response), destination())
            .unwrap()
            .read_response(),
        Err(VlessRuntimeError::UnexpectedResponseAddons)
    ));
}

#[test]
fn inbound_rejects_non_tcp_and_mismatched_flow_without_responding() {
    let account = Arc::new(Account::new(UUID_BYTES, String::new(), 0, String::new()));
    let request = RequestMetadata::new(Command::Mux, None, HeaderAddons::default());
    let mut wire = Vec::new();
    OutboundSession::new(Arc::clone(&account), request)
        .send_request(&mut wire)
        .unwrap();
    assert!(matches!(
        inbound_runtime().accept(ScriptedStream::new(wire)),
        Err(VlessRuntimeError::UnsupportedCommand(Command::Mux))
    ));

    let request = RequestMetadata::new(
        Command::Tcp,
        Some(destination()),
        HeaderAddons {
            flow: weneed_vless_wire::VISION_FLOW.to_owned(),
            seed: Vec::new(),
        },
    );
    let mut wire = Vec::new();
    OutboundSession::new(account, request)
        .send_request(&mut wire)
        .unwrap();
    assert!(matches!(
        inbound_runtime().accept(ScriptedStream::new(wire)),
        Err(VlessRuntimeError::FlowMismatch)
    ));

    let plain_request =
        RequestMetadata::new(Command::Tcp, Some(destination()), HeaderAddons::default());
    let mut wire = Vec::new();
    OutboundSession::new(
        Arc::new(Account::new(
            UUID_BYTES,
            String::new(),
            0,
            VISION_FLOW.to_owned(),
        )),
        plain_request,
    )
    .send_request(&mut wire)
    .unwrap();
    assert!(matches!(
        vision_inbound_runtime().accept(ScriptedStream::new(wire)),
        Err(VlessRuntimeError::FlowMismatch)
    ));
}

fn accepted_vision(user_id: [u8; 16]) -> VlessBodyMode {
    VlessBodyMode::Vision { user_id }
}

fn base64url_no_pad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        encoded.push(char::from(ALPHABET[((value >> 18) & 63) as usize]));
        encoded.push(char::from(ALPHABET[((value >> 12) & 63) as usize]));
        if chunk.len() > 1 {
            encoded.push(char::from(ALPHABET[((value >> 6) & 63) as usize]));
        }
        if chunk.len() > 2 {
            encoded.push(char::from(ALPHABET[(value & 63) as usize]));
        }
    }
    encoded
}

fn encrypted_runtimes(
    xor_mode: &str,
    round_trip: &str,
    vision: bool,
) -> (VlessInboundRuntime, VlessOutboundRuntime) {
    let secret = [0x41_u8; X25519_KEY_LEN];
    let public = x25519_public_key(&secret).unwrap();
    let secret = base64url_no_pad(&secret);
    let public = base64url_no_pad(&public);
    let mut user = serde_json::json!({"uuid": UUID});
    let mut out_settings = serde_json::json!({
        "uuid": UUID,
        "encryption": {
            "scheme": "mlkem768x25519plus",
            "mode": xor_mode,
            "rtt": round_trip,
            "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
            "publicKeys": [public]
        }
    });
    if vision {
        user["flow"] = serde_json::json!("vision");
        out_settings["flow"] = serde_json::json!("vision");
    }
    let inbound = parse_native_vless_inbound(&serde_json::json!({
        "users": [user],
        "decryption": {
            "scheme": "mlkem768x25519plus",
            "mode": xor_mode,
            "ticketSecs": {"min": 60, "max": 60},
            "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
            "privateKeys": [secret]
        }
    }));
    let outbound = parse_native_vless_outbound(&out_settings);
    (
        VlessInboundRuntime::from_plan(inbound_vless(&inbound)).unwrap(),
        VlessOutboundRuntime::from_plan(outbound_vless(&outbound)).unwrap(),
    )
}

fn run_encrypted_tcp_sessions(xor_mode: &str, round_trip: &str, sessions: usize) {
    let (inbound, outbound) = encrypted_runtimes(xor_mode, round_trip, false);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        for index in 0..sessions {
            let (socket, _) = listener.accept().unwrap();
            socket.set_nodelay(true).unwrap();
            let accepted = inbound.accept(socket).unwrap();
            assert_eq!(accepted.body_mode(), VlessBodyMode::Plain);
            assert_eq!(accepted.request().destination(), Some(&destination()));
            let mut established = accepted.send_response().unwrap();
            let expected = format!("client-body-{index}").into_bytes();
            let mut actual = vec![0_u8; expected.len()];
            established.read_exact(&mut actual).unwrap();
            assert_eq!(actual, expected);
            established
                .write_all(format!("server-body-{index}").as_bytes())
                .unwrap();
            established.flush().unwrap();
        }
    });

    for index in 0..sessions {
        let socket = TcpStream::connect(address).unwrap();
        socket.set_nodelay(true).unwrap();
        let mut established = outbound
            .send_request(socket, destination())
            .unwrap()
            .read_response()
            .unwrap();
        assert!(established.stream.is_encrypted());
        established
            .write_all(format!("client-body-{index}").as_bytes())
            .unwrap();
        established.flush().unwrap();
        let expected = format!("server-body-{index}").into_bytes();
        let mut actual = vec![0_u8; expected.len()];
        established.read_exact(&mut actual).unwrap();
        assert_eq!(actual, expected);
        if round_trip == "0rtt" && index == 0 {
            assert!(
                outbound
                    .encryption
                    .as_ref()
                    .is_some_and(ClientEncryptionRuntime::has_cached_ticket)
            );
        }
    }
    server.join().unwrap();
}

#[test]
fn encryption_runtime_one_rtt_covers_all_xor_modes() {
    for xor_mode in ["native", "xorpub", "random"] {
        run_encrypted_tcp_sessions(xor_mode, "1rtt", 1);
    }
}

#[test]
fn encryption_runtime_reuses_ticket_for_second_zero_rtt_session() {
    run_encrypted_tcp_sessions("random", "0rtt", 2);
}

#[test]
fn encryption_runtime_layers_vision_outside_authenticated_records() {
    let (inbound, outbound) = encrypted_runtimes("random", "1rtt", true);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let accepted = inbound.accept(socket).unwrap();
        let VlessBodyMode::Vision { user_id } = accepted.body_mode() else {
            panic!("encrypted Vision request selected plain body mode");
        };
        let established = accepted.send_response().unwrap();
        let mut vision = VisionStream::server(established, user_id);
        let mut request = [0_u8; 13];
        vision.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"vision-client");
        vision.write_all(b"vision-server").unwrap();
        vision.flush().unwrap();
    });

    let socket = TcpStream::connect(address).unwrap();
    let established = outbound
        .send_request(socket, destination())
        .unwrap()
        .read_response()
        .unwrap();
    let VlessBodyMode::Vision { user_id } = established.body_mode() else {
        panic!("encrypted Vision response selected plain body mode");
    };
    let mut vision = VisionStream::client(established, user_id);
    vision.write_all(b"vision-client").unwrap();
    vision.flush().unwrap();
    let mut response = [0_u8; 13];
    vision.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"vision-server");
    server.join().unwrap();
}

struct FixedEntropy(u32);

impl weneed_vision_core::PaddingEntropy for FixedEntropy {
    type Error = std::convert::Infallible;
    fn below(&mut self, upper_exclusive: u32) -> Result<u32, Self::Error> {
        Ok(self.0.min(upper_exclusive - 1))
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end test verifies closed intervals, config parsing, masked UUID lookup, and live user patching together"
)]
fn vision_padding_params_preserve_closed_intervals_and_runtime_lookup() {
    let plan = weneed_config_adapter::VisionPaddingPlan {
        long_threshold_bytes: 500,
        long_min_bytes: 900,
        long_max_bytes: 900,
        short_max_bytes: 16,
    };
    let params = vision_padding_params(plan);
    assert_eq!(params.long_threshold(), 500);
    assert_eq!(params.long_base(), 900);
    assert_eq!(params.long_range(), 1);
    assert_eq!(params.short_range(), 17);

    // Verify closed-interval endpoints using deterministic entropy.
    assert_eq!(
        params
            .padding_length(100, weneed_vision_core::PaddingKind::Long, &mut FixedEntropy(0))
            .unwrap(),
        800
    );
    assert_eq!(
        params
            .padding_length(
                100,
                weneed_vision_core::PaddingKind::Short,
                &mut FixedEntropy(u32::MAX),
            )
            .unwrap(),
        16
    );

    // Verify native inbound/outbound plans wire custom visionPadding into runtime lookup,
    // routeIdFromUuid masked UUID lookup, and live add_user/patch_user inheritance.
    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "vless-in",
                "protocol": "vless",
                "listen": {{"address": "127.0.0.1", "port": 19510}},
                "security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                "settings": {{
                    "flow": "vision",
                    "routeIdFromUuid": true,
                    "visionPadding": {{"longThresholdBytes": 600, "longMinBytes": 950, "longMaxBytes": 1150, "shortMaxBytes": 48}},
                    "users": [
                        {{"uuid": "{UUID}", "visionPadding": {{"longMaxBytes": 1250, "shortMaxBytes": 32}}}}
                    ]
                }}
            }}],
            "outbound": [{{
                "tag": "vless-out",
                "protocol": "vless",
                "server": {{"address": "127.0.0.1", "port": 19510}},
                "security": {{"type": "tls", "settings": {{"serverName": "vp.test", "trust": {{"systemRoots": true}}}}}},
                "settings": {{
                    "uuid": "{UUID}",
                    "flow": "vision",
                    "visionPadding": {{"longThresholdBytes": 400, "longMinBytes": 800, "longMaxBytes": 800, "shortMaxBytes": 12}}
                }}
            }}],
            "route": {{"final": "vless-out"}}
        }}"#,
        cert_j = serde_json::to_string(cert_pem).unwrap(),
        key_j = serde_json::to_string(key_pem).unwrap(),
    );
    let parsed = weneed_config_adapter::parse_native_config_json(&cfg).unwrap();
    let in_plan = parsed.inbounds()[0].vless().unwrap();
    let in_rt = VlessInboundRuntime::from_plan(in_plan).unwrap();
    assert_eq!(
        in_rt.user_vision_padding(&UUID_BYTES),
        weneed_config_adapter::VisionPaddingPlan {
            long_threshold_bytes: 600,
            long_min_bytes: 950,
            long_max_bytes: 1250,
            short_max_bytes: 32,
        }
    );
    // routeIdFromUuid masked lookup (bytes [6..8] overwritten with route ID 0x1234).
    let mut routed_id = UUID_BYTES;
    routed_id[6..8].copy_from_slice(&0x1234u16.to_be_bytes());
    assert_eq!(
        in_rt.user_vision_padding(&routed_id),
        in_rt.user_vision_padding(&UUID_BYTES)
    );
    // Live-added vision user inherits inbound default_vision_padding.
    let create_req = weneed_config_adapter::parse_api_user_create_request(
        br#"{"uuid":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","name":"live-vis","flow":"vision"}"#,
    )
    .unwrap();
    let (added_view, _) = in_rt
        .add_user(&create_req, parsed.connection_policy())
        .unwrap();
    let live_id = [
        0xaa, 0xaa, 0xaa, 0xaa, 0xbb, 0xbb, 0x4c, 0xcc, 0x8d, 0xdd, 0xee, 0xee, 0xee, 0xee, 0xee,
        0xee,
    ];
    assert_eq!(
        in_rt.user_vision_padding(&live_id),
        in_plan.default_vision_padding()
    );
    // Patching live user flow to "" resets its visionPadding to default.
    let patch_req = weneed_config_adapter::parse_api_user_patch_request(br#"{"flow":""}"#).unwrap();
    let _ = in_rt
        .patch_user(&added_view.account_id, &patch_req, parsed.connection_policy(), 0)
        .unwrap();
    assert_eq!(
        in_rt.user_vision_padding(&live_id),
        weneed_config_adapter::VisionPaddingPlan::default()
    );

    let weneed_config_adapter::OutboundProtocolPlan::Vless(out_plan) =
        parsed.outbounds()[0].protocol()
    else {
        panic!("expected vless outbound");
    };
    let out_rt = VlessOutboundRuntime::from_plan(out_plan).unwrap();
    assert_eq!(
        out_rt.vision_padding(),
        weneed_config_adapter::VisionPaddingPlan {
            long_threshold_bytes: 400,
            long_min_bytes: 800,
            long_max_bytes: 800,
            short_max_bytes: 12,
        }
    );
    let out_params = out_rt.vision_padding_params();
    assert_eq!(out_params.long_threshold(), 400);
    assert_eq!(out_params.long_base(), 800);
    assert_eq!(out_params.long_range(), 1);
    assert_eq!(out_params.short_range(), 13);
}
