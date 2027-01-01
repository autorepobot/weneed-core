// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The stream already identifies its peer. A zero length is a datagram,
//! independent of EOF or the source lock of a native UDP association.

use super::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, LOOPBACK_TIMEOUT, PlatformNetwork,
    PlatformNetworkCoverage, free_v4_port, load_core_config_json_at, read_http_head, test_policy,
};
use serde_json::json;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use weneed_platform_net::test_support::UdpEchoServer;

#[derive(Clone, Copy, Debug)]
enum Format {
    Legacy,
    Addressed,
    Connected,
}

fn open_socks(socket: &mut TcpStream, name: &str) -> io::Result<()> {
    socket.write_all(&[5, 1, 0])?;
    let mut selection = [0; 2];
    socket.read_exact(&mut selection)?;
    assert_eq!(selection, [5, 0]);
    let mut request = vec![5, 1, 0, 3, u8::try_from(name.len()).expect("magic domain")];
    request.extend_from_slice(name.as_bytes());
    request.extend_from_slice(&[0, 0]);
    socket.write_all(&request)?;
    let mut response = [0; 10];
    socket.read_exact(&mut response)?;
    assert_eq!(&response[..4], &[5, 0, 0, 1]);
    Ok(())
}

fn transfer(port: u16, listener: &str, format: Format) -> io::Result<()> {
    let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    socket.set_read_timeout(Some(LOOPBACK_TIMEOUT))?;
    socket.set_write_timeout(Some(LOOPBACK_TIMEOUT))?;
    let name = match format {
        Format::Legacy => "sp.udp-over-tcp.arpa",
        Format::Addressed | Format::Connected => "sp.v2.udp-over-tcp.arpa",
    };
    if listener == "socks" {
        open_socks(&mut socket, name)?;
    } else {
        write!(
            socket,
            "CONNECT {name}:0 HTTP/1.1\r\nHost: {name}:0\r\n\r\n"
        )?;
        let (status, _, _) = read_http_head(&mut socket)?;
        assert_eq!(status, 200, "UoT CONNECT");
    }
    let echo = UdpEchoServer::start();
    let mut address = vec![0, 127, 0, 0, 1];
    address.extend_from_slice(&echo.port.to_be_bytes());
    match format {
        Format::Legacy => {}
        Format::Addressed => socket.write_all(&[0, 1, 0, 0, 0, 0, 0, 0])?,
        Format::Connected => {
            let mut setup = vec![1, 1];
            setup.extend_from_slice(&address[1..]);
            socket.write_all(&setup)?;
            address.clear();
        }
    }
    // The first two packets are empty, and the second empty pair follows a
    // nonempty marker. Never send another packet until the current one returns.
    let packets: [&[u8]; 6] = [b"", b"", b"before", b"", b"", b"after"];
    for (index, data) in packets.into_iter().enumerate() {
        let mut frame = address.clone();
        frame.extend_from_slice(
            &u16::try_from(data.len())
                .expect("small payload")
                .to_be_bytes(),
        );
        frame.extend_from_slice(data);
        socket.write_all(&frame)?;
        let mut received = vec![0; frame.len()];
        socket.read_exact(&mut received).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "{listener} {format:?} length={} target_hits={} expected={} error={error}",
                    data.len(),
                    echo.hits.load(Ordering::Acquire),
                    index + 1
                ),
            )
        })?;
        assert_eq!(received, frame, "{listener} {format:?} frame {index}");
        assert_eq!(echo.hits.load(Ordering::Acquire), index + 1);
    }
    socket.shutdown(std::net::Shutdown::Write)?;
    let mut extra = [0; 1];
    assert_eq!(
        socket.read(&mut extra)?,
        0,
        "{listener} {format:?} expected clean EOF"
    );
    assert_eq!(echo.hits.load(Ordering::Acquire), packets.len());
    Ok(())
}

fn verify(listener: &str, format: Format) -> io::Result<()> {
    let port = free_v4_port();
    let config = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"local","protocol":listener,
                    "listen":{"address":"127.0.0.1","port":port},"settings":{"udpRelay":true}}],
        "outbound":[{"tag":"echo","protocol":"direct"}],
        "route":{"final":"echo"}
    });
    let plan = load_core_config_json_at(&config.to_string(), &std::env::temp_dir())
        .expect("parse the loopback-only UDP relay");
    let network = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let instance = ConfiguredCoreInstanceBuilder::new(
        plan,
        weneed_routing_core::FirstAddress,
        network,
        test_policy(),
    )
    .prepare()
    .expect("prepare relay")
    .start()
    .expect("publish relay");
    let result = transfer(port, listener, format);
    let report = instance.shutdown().expect("join relay");
    assert!(
        report.is_clean(),
        "cleanup: {:?}",
        report.cleanup_failures()
    );
    result
}

#[test]
fn socks_v1_empty_packet() -> io::Result<()> {
    verify("socks", Format::Legacy)
}

#[test]
fn socks_v2_addressed_empty_packet() -> io::Result<()> {
    verify("socks", Format::Addressed)
}

#[test]
fn socks_v2_connected_empty_packet() -> io::Result<()> {
    verify("socks", Format::Connected)
}

#[test]
fn http_v1_empty_packet() -> io::Result<()> {
    verify("http", Format::Legacy)
}

#[test]
fn http_v2_addressed_empty_packet() -> io::Result<()> {
    verify("http", Format::Addressed)
}

#[test]
fn http_v2_connected_empty_packet() -> io::Result<()> {
    verify("http", Format::Connected)
}
