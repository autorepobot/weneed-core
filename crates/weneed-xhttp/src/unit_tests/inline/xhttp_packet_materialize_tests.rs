// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;

use weneed_config_adapter::{XhttpPlan, parse_native_config_json};

use super::*;
use crate::xhttp_packet_request::{
    PacketHeader, PacketHttpEndpoint, PacketHttpScheme, PacketRequestRandom,
    PacketRequestRandomError, PacketRequestTemplate, PacketUpSelection,
    ResolvedPacketFetchHeaders, XhttpStreamRequestKind, XhttpStreamRequestTemplate,
};

struct FakeRandom {
    samples: VecDeque<i32>,
}

impl FakeRandom {
    fn new(samples: impl IntoIterator<Item = i32>) -> Self {
        Self {
            samples: samples.into_iter().collect(),
        }
    }
}

impl PacketRequestRandom for FakeRandom {
    fn sample_inclusive(
        &mut self,
        from: i32,
        _to: i32,
    ) -> Result<i32, PacketRequestRandomError> {
        Ok(self.samples.pop_front().unwrap_or(from))
    }

    fn tokenish_padding(
        &mut self,
        _target_huffman_bytes: usize,
    ) -> Result<String, PacketRequestRandomError> {
        Err(PacketRequestRandomError::Unavailable)
    }
}

fn native_xhttp(settings: &str) -> XhttpPlan {
    let json = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "local",
                "protocol": "socks",
                "listen": {{"address": "127.0.0.1", "port": 1080}},
                "settings": {{"versions": ["5"], "udpRelay": false}}
            }}],
            "outbound": [{{
                "tag": "proxy",
                "protocol": "vless",
                "server": {{"address": "example.com", "port": 443}},
                "settings": {{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}},
                "transport": {{"type": "xhttp", "settings": {settings}}},
                "security": {{"type": "none"}}
            }}],
            "route": {{"final": "proxy"}}
        }}"#
    );
    let plan = parse_native_config_json(&json).unwrap();
    plan.outbounds()[0].stream().unwrap().xhttp().unwrap().clone()
}

fn materialize_case(
    source: &str,
    authority: &str,
    headers: &[(&str, &[u8])],
    session: &str,
    sequence: u64,
    payload: &[u8],
    samples: impl IntoIterator<Item = i32>,
) -> PacketRequestParts {
    let resolved = ResolvedPacketFetchHeaders::new(
        headers
            .iter()
            .map(|(name, value)| PacketHeader::new(*name, value.to_vec()).unwrap())
            .collect(),
    )
    .unwrap();
    let template = PacketRequestTemplate::from_xhttp(
        &native_xhttp(source),
        PacketUpSelection::Explicit,
        PacketHttpEndpoint::new(PacketHttpScheme::Https, authority).unwrap(),
        resolved,
    )
    .unwrap();
    let layout = template
        .freeze_native_layout(
            session,
            sequence,
            payload.len(),
            &mut FakeRandom::new(samples),
        )
        .unwrap();
    let (_, parts) = layout
        .fit(payload, |_, parts| Ok(Some(parts.clone())))
        .unwrap();
    parts
}

fn materialize_stream_case(
    source: &str,
    kind: XhttpStreamRequestKind,
    session: &str,
    samples: impl IntoIterator<Item = i32>,
) -> PacketRequestParts {
    let resolved = ResolvedPacketFetchHeaders::new(vec![
        PacketHeader::new("X-Base", b"one".to_vec()).unwrap(),
    ])
    .unwrap();
    let template = XhttpStreamRequestTemplate::from_xhttp(
        &native_xhttp(source),
        kind,
        PacketHttpEndpoint::new(PacketHttpScheme::Https, "example.com:8443").unwrap(),
        resolved,
    )
    .unwrap();
    let plan = template
        .freeze(session, &mut FakeRandom::new(samples))
        .unwrap();
    materialize_stream_request(&plan).unwrap()
}

fn header_values<'a>(parts: &'a PacketRequestParts, name: &str) -> &'a [Vec<u8>] {
    parts
        .headers()
        .iter()
        .find(|field| field.name().eq_ignore_ascii_case(name))
        .map_or(&[], PacketMaterializedHeader::values)
}

fn fixture_line(name: &str, parts: &PacketRequestParts) -> String {
    let body = parts.body().map_or(&[][..], |body| body.as_ref());
    let headers = parts
        .headers()
        .iter()
        .map(|field| {
            let values = field
                .values()
                .iter()
                .map(|value| hex(value))
                .collect::<Vec<_>>()
                .join(",");
            format!("{}={values}", field.name())
        })
        .collect::<Vec<_>>()
        .join(";");
    format!(
        "{name}|method={}|url={}|target={}|content_length={}|body={}|headers={headers}",
        parts.method(),
        parts.absolute_uri(),
        parts.request_target(),
        parts.content_length(),
        hex(body),
    )
}

fn hex(input: &[u8]) -> String {
    let mut output = String::with_capacity(input.len() * 2);
    for byte in input {
        output.push(char::from(UPPER_HEX[usize::from(byte >> 4)]).to_ascii_lowercase());
        output.push(char::from(UPPER_HEX[usize::from(byte & 0x0f)]).to_ascii_lowercase());
    }
    output
}

#[test]
fn matches_golden_packet_request_vectors() {
    let body = materialize_case(
        r#"{
            "mode":"packet-up",
            "path":"/api space/%?z=last&bad=%ZZ&semi=x;y&dup=old&dup=again",
            "placement":{
                "session":{"in":"header"},
                "seq":{"in":"query"}
            },
            "padding":{"bytes":3}
        }"#,
        "example.com:8443",
        &[("X-Base", b"one"), ("Cookie", b"base=1")],
        "session\tvalue",
        7,
        &[0, 1, 2, 0xfe, 0xff],
        [3],
    );
    let header = materialize_case(
        r#"{
            "mode":"packet-up",
            "path":"/head?raw=%2f",
            "headers":{},
            "placement":{
                "uplinkData":{"in":"header","key":"x-DATA","chunkBytes":64},
                "session":{"in":"cookie"},
                "seq":{"in":"path"}
            },
            "padding":{
                "obfsMode":true,
                "placement":"header",
                "header":"x-PADDING",
                "method":"repeat-x",
                "bytes":3
            }
        }"#,
        "example.com",
        &[("Cookie", b"base=1"), ("X-Data-0", b"replace-me")],
        "session, with space",
        8,
        b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-extra",
        [64, 64, 3],
    );
    let cookie = materialize_case(
        r#"{
            "mode":"packet-up",
            "path":"/cookie?b=2&a=1&a=old",
            "placement":{
                "uplinkData":{"in":"cookie","key":"payload","chunkBytes":64},
                "session":{"in":"query"},
                "seq":{"in":"header"}
            },
            "padding":{
                "obfsMode":true,
                "placement":"cookie",
                "key":"pad",
                "method":"repeat-x",
                "bytes":4
            }
        }"#,
        "example.com",
        &[("Cookie", b"base=1")],
        "session + value",
        9,
        b"cookie-payload-0123456789abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        [64, 64, 4],
    );

    let actual = [
        fixture_line("body", &body),
        fixture_line("header", &header),
        fixture_line("cookie", &cookie),
    ]
    .join("\n");
    assert_eq!(
        actual,
        include_str!("../../../fixtures/golden-packet-request.txt").trim_end()
    );
}

#[test]
fn an_empty_header_payload_has_no_body_or_data_fields() {
    let parts = materialize_case(
        r#"{
            "mode":"packet-up",
            "placement":{"uplinkData":{"in":"header"}},
            "padding":{"bytes":1}
        }"#,
        "example.com",
        &[],
        "session",
        0,
        b"",
        [1],
    );

    assert!(parts.body().is_none());
    assert_eq!(parts.content_length(), 0);
    assert!(
        parts
            .headers()
            .iter()
            .all(|field| !field.name().starts_with("X-Data-"))
    );
}

#[test]
fn excessive_query_parameters_are_discarded_like_go_url_query() {
    let mut raw_query = (0..=MAX_QUERY_PARAMETERS)
        .map(|index| format!("k{index}=v"))
        .collect::<Vec<_>>()
        .join("&");

    set_query_value(&mut raw_query, b"x_seq", b"1").unwrap();

    assert_eq!(raw_query, "x_seq=1");
}

#[test]
fn raw_url_base64_matches_rfc_4648_without_padding() {
    assert_eq!(raw_url_base64(b"").unwrap(), "");
    assert_eq!(raw_url_base64(b"f").unwrap(), "Zg");
    assert_eq!(raw_url_base64(b"fo").unwrap(), "Zm8");
    assert_eq!(raw_url_base64(b"foo").unwrap(), "Zm9v");
    assert_eq!(raw_url_base64(&[0xfb, 0xff]).unwrap(), "-_8");
}

#[test]
fn stream_one_materialization_has_no_session_and_keeps_streaming_body_open() {
    let parts = materialize_stream_case(
        r#"{
            "mode":"stream-one",
            "path":"/api space?z=last",
            "uplinkHttpMethod":"put",
            "padding":{
                "obfsMode":true,
                "placement":"query",
                "key":"pad",
                "method":"repeat-x",
                "bytes":3
            }
        }"#,
        XhttpStreamRequestKind::StreamOneUpload,
        "",
        [3],
    );

    assert_eq!(parts.method(), "PUT");
    assert_eq!(
        parts.absolute_uri(),
        "https://example.com:8443/api%20space/?pad=XXX&z=last"
    );
    assert_eq!(parts.request_target(), "/api%20space/?pad=XXX&z=last");
    assert!(parts.body().is_none());
    assert_eq!(parts.content_length(), 0);
    assert_eq!(header_values(&parts, "X-Base"), [b"one".to_vec()]);
    assert_eq!(
        header_values(&parts, "Content-Type"),
        [b"application/grpc".to_vec()]
    );
}

#[test]
fn stream_up_halves_share_one_session_but_only_upload_is_grpc() {
    let source = r#"{
        "mode":"stream-up",
        "path":"/split",
        "placement":{"session":{"in":"path"}},
        "padding":{
            "obfsMode":true,
            "placement":"header",
            "header":"X-Pad",
            "method":"repeat-x",
            "bytes":2
        }
    }"#;
    let upload = materialize_stream_case(
        source,
        XhttpStreamRequestKind::StreamUpUpload,
        "session-id",
        [2],
    );
    let down = materialize_stream_case(
        source,
        XhttpStreamRequestKind::StreamDown,
        "session-id",
        [2],
    );

    assert_eq!(upload.method(), "POST");
    assert_eq!(down.method(), "GET");
    assert_eq!(upload.request_target(), "/split/session-id");
    assert_eq!(down.request_target(), "/split/session-id");
    assert_eq!(header_values(&upload, "X-Pad"), [b"XX".to_vec()]);
    assert_eq!(header_values(&down, "X-Pad"), [b"XX".to_vec()]);
    assert_eq!(
        header_values(&upload, "Content-Type"),
        [b"application/grpc".to_vec()]
    );
    assert_eq!(header_values(&down, "Content-Type"), [] as [&[u8]; 0]);
}

#[test]
fn packet_down_materialization_is_get_with_session_metadata_only() {
    let parts = materialize_stream_case(
        r#"{
            "mode":"packet-up",
            "path":"/packet?base=1",
            "placement":{"session":{"in":"header","key":"X-Session"}},
            "padding":{
                "obfsMode":true,
                "placement":"cookie",
                "key":"pad",
                "method":"repeat-x",
                "bytes":1
            }
        }"#,
        XhttpStreamRequestKind::PacketDown,
        "packet-session",
        [1],
    );

    assert_eq!(parts.method(), "GET");
    assert_eq!(parts.request_target(), "/packet/?base=1");
    assert_eq!(
        header_values(&parts, "X-Session"),
        [b"packet-session".to_vec()]
    );
    assert_eq!(header_values(&parts, "Cookie"), [b"pad=X".to_vec()]);
    assert_eq!(header_values(&parts, "Content-Type"), [] as [&[u8]; 0]);
}
