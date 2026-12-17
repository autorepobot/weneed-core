// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! An authenticated upload end leaves enough time for the outstanding UDP
//! response. The stream must then retire without waiting the full NAT timeout.

use serde_json::json;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, TcpStream, UdpSocket};
use std::time::{Duration, Instant};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;
use weneed_vmess_wire::{Address, ClientSession, Command, Destination, Security};

use super::{TEST_UUID, TEST_UUID_BYTES, free_v4_port};
use crate::loopback::{BOUND, core_policy};
use crate::{ConfiguredCoreInstanceBuilder, PlatformNetwork};

#[test]
fn upload_terminal_preserves_reply_and_bounds_downlink_inactivity() {
    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind target");
    target
        .set_read_timeout(Some(BOUND))
        .expect("target timeout");
    let port = free_v4_port();
    let config = json!({
        "general":{"schema":{"major":1,"minor":0},"connectionPolicy":{
            "udpIdleTimeoutSecs":300,"downlinkOnlySecs":10
        }},
        "inbound":[{"tag":"vm","protocol":"vmess","listen":{"address":"127.0.0.1","port":port},
            "settings":{"users":[{"uuid":TEST_UUID}]}}],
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
    let destination = Destination {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: target.local_addr().expect("target address").port(),
    };
    let (mut wire, mut encoder, mut response) = ClientSession::new(
        TEST_UUID_BYTES,
        Security::Aes128Gcm,
        Command::Udp,
        &destination,
    )
    .expect("client")
    .into_parts();
    wire.extend_from_slice(&encoder.encode_packet(b"question").expect("request"));
    wire.extend_from_slice(&encoder.finish().expect("upload end"));
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect VMess");
    stream
        .set_read_timeout(Some(BOUND))
        .expect("downlink deadline");
    stream
        .set_write_timeout(Some(BOUND))
        .expect("upload deadline");
    stream
        .write_all(&wire)
        .expect("send datagram with terminal");
    stream
        .shutdown(Shutdown::Write)
        .expect("finish upload before target replies");
    let mut request = [0u8; 64];
    let (n, peer) = target
        .recv_from(&mut request)
        .expect("one authenticated datagram");
    assert_eq!(&request[..n], b"question");
    assert_eq!(
        target
            .send_to(b"delayed answer", peer)
            .expect("late response"),
        14
    );
    drop(target);
    let mut bytes = Vec::new();
    stream
        .take(4096)
        .read_to_end(&mut bytes)
        .expect("bounded terminal and carrier EOF");
    assert!(bytes.len() < 4096, "unexpected response stream");
    let (_, header) = response
        .decode_header(&bytes)
        .expect("authenticate header")
        .expect("complete header");
    let packets = response
        .decode_body(&bytes[header..])
        .expect("authenticate body");
    assert_eq!(packets, [b"delayed answer".to_vec()]);
    assert!(response.is_terminated());
    response.finish_body().expect("valid terminal");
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
