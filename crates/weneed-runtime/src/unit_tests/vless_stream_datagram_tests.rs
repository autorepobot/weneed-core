// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The upload terminal must release the stream without invalidating outstanding replies.

use serde_json::json;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;
use weneed_vless_wire::{Address, Command, Destination, HeaderAddons, RequestHeader};
use weneed_vmess_wire::{PACKET_ADDR_MAGIC_DOMAIN, decode_packet_addr, encode_packet_addr};

use crate::loopback::{BOUND, core_policy};
use crate::{ConfiguredCoreInstanceBuilder, CoreInstance, PlatformNetwork};

fn start(destination: Destination) -> (CoreInstance, TcpStream) {
    let port = crate::test_ports::free_v4_tcp_port();
    let config = json!({
        "general":{"schema":{"major":1,"minor":0},"connectionPolicy":{
            "udpIdleTimeoutSecs":300,"downlinkOnlySecs":10
        }},
        "inbound":[{"tag":"vless","protocol":"vless",
            "listen":{"address":"127.0.0.1","port":port},
            "settings":{"decryption":"none","users":[{"uuid":"11111111-1111-1111-1111-111111111111"}]},
            "transport":{"type":"httpupgrade","settings":{"host":"test.invalid","path":"/probe"}}}],
        "outbound":[{"protocol":"direct","tag":"local"}],
        "route":{"final":"local"}
    });
    let plan = parse_native_config_json(&config.to_string()).expect("config");
    let core = ConfiguredCoreInstanceBuilder::new(
        plan,
        FirstAddress,
        PlatformNetwork::default(),
        core_policy()
            .with_session_record_capacity(4)
            .expect("summaries"),
    )
    .prepare()
    .expect("prepare")
    .start()
    .expect("start");
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect to inbound");
    stream.set_read_timeout(Some(BOUND)).expect("read timeout");
    stream
        .set_write_timeout(Some(BOUND))
        .expect("write timeout");
    let mut request = b"GET /probe HTTP/1.1\r\nHost: test.invalid\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".to_vec();
    weneed_vless_wire::encode_request(
        &mut request,
        &RequestHeader {
            user_id: [0x11; 16],
            command: Command::Udp,
            destination: Some(destination),
            addons: HeaderAddons::default(),
        },
    )
    .expect("header");
    stream.write_all(&request).expect("request with upgrade");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).expect("HTTP response");
        head.push(byte[0]);
        assert!(head.len() < 4096, "unexpected upgrade header");
    }
    assert!(head.starts_with(b"HTTP/1.1 101 "), "{head:?}");
    weneed_vless_wire::decode_response(&mut stream).expect("VLESS response");
    (core, stream)
}

fn target() -> UdpSocket {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("datagram target");
    socket.set_read_timeout(Some(BOUND)).expect("read timeout");
    socket
}

fn finish(core: CoreInstance, mut stream: TcpStream) {
    let mut remaining = [0];
    assert_eq!(stream.read(&mut remaining).expect("bounded carrier EOF"), 0);
    let deadline = Instant::now() + BOUND;
    let control = core.control();
    loop {
        let state = control
            .native_raw_socks_snapshot()
            .expect("active counters");
        if state.active == 0 && state.reports_completed == 1 && state.tasks_joined == 1 {
            assert_eq!(state.session_errors, 0, "{state:?}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "session did not finish: {state:?}"
        );
        std::thread::park_timeout(Duration::from_millis(15));
    }
    let session = control
        .take_native_raw_socks_session()
        .expect("session summary");
    assert_eq!(
        session.report.result,
        Ok(crate::AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    let outcome = core.shutdown().expect("clean shutdown");
    assert!(outcome.is_clean(), "{outcome:?}");
}

#[test]
fn native_upload_eof_keeps_a_late_reply_then_releases_the_association() {
    let destination = target();
    let (core, mut stream) = start(Destination {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: destination.local_addr().expect("port").port(),
    });
    weneed_vless_wire::encode_datagram(&mut stream, b"late").expect("request");
    stream.shutdown(Shutdown::Write).expect("upload EOF");
    let mut bytes = [0; 32];
    let (len, peer) = destination.recv_from(&mut bytes).expect("forwarding");
    assert_eq!(&bytes[..len], b"late");
    assert_eq!(destination.send_to(b"reply", peer).expect("response"), 5);
    assert_eq!(
        weneed_vless_wire::decode_datagram(&mut stream).expect("reply"),
        b"reply"
    );
    finish(core, stream);
}

#[test]
fn addressed_datagrams_keep_source_and_frame_position_across_a_reply() {
    let sockets = [target(), target()];
    let (core, mut stream) = start(Destination {
        address: Address::Domain(PACKET_ADDR_MAGIC_DOMAIN.to_owned()),
        port: 0,
    });
    let mut frames = Vec::new();
    for (index, socket) in sockets.iter().enumerate() {
        let body = encode_packet_addr(
            socket.local_addr().expect("local"),
            &[u8::try_from(index).expect("tag")],
        );
        let mut frame = Vec::new();
        weneed_vless_wire::encode_datagram(&mut frame, &body).expect("frame");
        frames.push(frame);
    }
    let mut bytes = [0; 32];
    stream.write_all(&frames[0]).expect("first target");
    stream
        .write_all(&frames[1][..1])
        .expect("second length prefix");
    for (index, socket) in sockets.iter().enumerate() {
        if index == 1 {
            stream.write_all(&frames[1][1..]).expect("second suffix");
        }
        let (len, peer) = socket.recv_from(&mut bytes).expect("target");
        let tag = u8::try_from(index).expect("tag");
        assert_eq!(&bytes[..len], &[tag]);
        assert_eq!(socket.send_to(&[tag, 42], peer).expect("send"), 2);
        let frame = weneed_vless_wire::decode_datagram(&mut stream).expect("response");
        let (address, payload) = decode_packet_addr(&frame).expect("address");
        assert_eq!(address, socket.local_addr().expect("local"));
        assert_eq!(payload, &[tag, 42]);
    }
    stream.shutdown(Shutdown::Write).expect("upload EOF");
    finish(core, stream);
}
