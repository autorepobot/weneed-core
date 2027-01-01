// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! In-memory conversations only. The peer owns its bytes, not a system bus.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, duplex};

use super::client::ResolvedClient;
use super::connection::{BusConnection, authenticate_dbus, read_dbus_message};
use super::message::{DbusMessage, encode_error_reply, encode_method_return};
use super::ownership::request_service_name;
use super::wire::{Endian, WireReader, WireWriter};

const BOUND: Duration = Duration::from_secs(15);
const TARGET: &str = "org.freedesktop.resolve1";

mod query_tests;

async fn within<T>(operation: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(BOUND, operation)
        .await
        .expect("local fixture exceeded its completion bound")
}

async fn call(peer: &mut DuplexStream, serial: u32, member: &str) -> io::Result<DbusMessage> {
    let msg = read_dbus_message(peer).await?;
    assert_eq!(msg.msg_type, 1);
    assert_eq!(msg.serial, serial);
    assert_eq!(msg.fields.member.as_deref(), Some(member));
    assert_eq!(msg.endian, Endian::Little);
    Ok(msg)
}

fn string_body(value: &str) -> io::Result<Vec<u8>> {
    let mut body = WireWriter::new();
    body.write_string(value)?;
    Ok(body.finish())
}

async fn reply(peer: &mut DuplexStream, serial: u32, sig: &str, body: Vec<u8>) -> io::Result<()> {
    let bytes = encode_method_return(800 + serial, serial, None, Some(sig), body)?;
    peer.write_all(&bytes).await
}

async fn greet(peer: &mut DuplexStream, unique: &str) -> io::Result<()> {
    let hello = call(peer, 1, "Hello").await?;
    assert_eq!(
        hello.fields.destination.as_deref(),
        Some("org.freedesktop.DBus")
    );
    assert!(hello.fields.signature.is_none() && hello.body.is_empty());
    reply(peer, 1, "s", string_body(unique)?).await
}

async fn identify(peer: &mut DuplexStream, owner: &str) -> io::Result<()> {
    greet(peer, ":1.131").await?;
    let msg = call(peer, 2, "GetNameOwner").await?;
    assert_eq!(msg.body, string_body(TARGET)?);
    reply(peer, 2, "s", string_body(owner)?).await
}

async fn connect(stream: DuplexStream, address: &str) -> io::Result<ResolvedClient<DuplexStream>> {
    let (bus, _) = BusConnection::hello(stream).await?;
    ResolvedClient::attach(bus, address).await
}

async fn property(peer: &mut DuplexStream, serial: u32, name: &str) -> io::Result<()> {
    let msg = call(peer, serial, "Get").await?;
    assert_eq!(msg.fields.destination.as_deref(), Some(TARGET));
    assert_eq!(
        msg.fields.path.as_deref(),
        Some("/org/freedesktop/resolve1")
    );
    assert_eq!(
        msg.fields.interface.as_deref(),
        Some("org.freedesktop.DBus.Properties")
    );
    assert_eq!(msg.fields.signature.as_deref(), Some("ss"));
    let mut r = WireReader::new(msg.endian, &msg.body);
    assert_eq!(r.read_string()?, "org.freedesktop.resolve1.Manager");
    assert_eq!(r.read_string()?, name);
    Ok(())
}

#[tokio::test]
async fn external_challenge_and_greeting_are_separate_phases() -> io::Result<()> {
    within(async {
        let (mut stream, peer) = duplex(128);
        let client = authenticate_dbus(&mut stream, "1002");
        let server = async {
            let mut reader = BufReader::new(peer);
            let mut buf = String::new();
            reader.read_line(&mut buf).await?;
            assert_eq!(buf, "\0AUTH EXTERNAL 31303032\r\n");
            reader.get_mut().write_all(b"DATA\r\n").await?;
            buf.clear();
            reader.read_line(&mut buf).await?;
            assert_eq!(buf, "DATA\r\n");
            reader.get_mut().write_all(b"OK local\r\n").await?;
            buf.clear();
            reader.read_line(&mut buf).await?;
            assert_eq!(buf, "BEGIN\r\n");
            Ok(())
        };
        tokio::try_join!(client, server)?;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn name_ownership_is_scoped_to_the_bus_and_released_on_drop() -> io::Result<()> {
    within(async {
        let address = "unix:abstract=memory-owner";
        let (stream, mut peer) = duplex(128);
        let owner = async {
            let (mut bus, greeting) = BusConnection::hello(stream).await?;
            let guard = request_service_name(&mut bus, address.to_owned(), &greeting).await?;
            let (_stream, next) = bus.into_parts();
            assert_eq!(next, 3);
            Ok(guard)
        };
        let server = async {
            greet(&mut peer, ":1.89").await?;
            let request = call(&mut peer, 2, "RequestName").await?;
            let mut r = WireReader::new(request.endian, &request.body);
            assert_eq!(r.read_string()?, TARGET);
            assert_eq!(r.read_u32()?, 4);
            reply(&mut peer, 2, "u", 1_u32.to_le_bytes().to_vec()).await
        };
        let (guard, ()) = tokio::try_join!(owner, server)?;
        let open = |spec| async move {
            let (stream, mut peer) = duplex(128);
            let (result, peer_result) =
                tokio::join!(connect(stream, spec), identify(&mut peer, ":1.89"));
            peer_result?;
            result
        };
        assert!(matches!(open(address).await, Err(err) if err.kind() == io::ErrorKind::AddrInUse));
        open("unix:abstract=other-owner").await?;
        drop(guard);
        open(address).await?;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn dns_ex_falls_back_only_on_method_error_or_different_signature() -> io::Result<()> {
    within(async {
        for method_error in [true, false] {
            let (stream, mut peer) = duplex(128);
            let client = async { connect(stream, "dns").await?.dns_servers(BOUND).await };
            let server = async {
                identify(&mut peer, ":1.38").await?;
                property(&mut peer, 3, "DNSEx").await?;
                if method_error {
                    let error = encode_error_reply(41, 3, None, "org.test.Missing", "DNSEx")?;
                    peer.write_all(&error).await?;
                } else {
                    let mut other = WireWriter::new();
                    other.write_signature("a(iiay)")?;
                    reply(&mut peer, 3, "v", other.finish()).await?;
                }
                property(&mut peer, 4, "DNS").await?;
                let mut w = WireWriter::new();
                w.write_signature("a(iiay)")?;
                w.write_array(8, |list| {
                    list.write_struct(|r| {
                        r.write_i32(-7);
                        r.write_i32(2);
                        r.write_byte_array(&[192, 0, 2, 90])
                    })
                })?;
                reply(&mut peer, 4, "v", w.finish()).await
            };
            let (rows, ()) = tokio::try_join!(client, server)?;
            assert_eq!(
                rows,
                vec![(-7, std::net::IpAddr::from([192, 0, 2, 90]), 53)]
            );
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn dns_ex_filters_address_shapes_and_keeps_ports_and_order() -> io::Result<()> {
    within(async {
        let (stream, mut peer) = duplex(96);
        let client = async { connect(stream, "extended").await?.dns_servers(BOUND).await };
        let server = async {
            identify(&mut peer, ":1.18").await?;
            property(&mut peer, 3, "DNSEx").await?;
            let mut w = WireWriter::new();
            w.write_signature("a(iiayqs)")?;
            w.write_array(8, |a| {
                for (family, port) in [(2, 0), (10, 1024), (2, 853)] {
                    a.write_struct(|s| {
                        s.write_i32(42);
                        s.write_i32(family);
                        s.write_byte_array(&[192, 0, 2, 2])?;
                        s.write_u16(port);
                        s.write_string("resolver.example")
                    })?;
                }
                Ok(())
            })?;
            reply(&mut peer, 3, "v", w.finish()).await
        };
        let (rows, ()) = tokio::try_join!(client, server)?;
        let ip = std::net::IpAddr::from([192, 0, 2, 2]);
        assert_eq!(rows, vec![(42, ip, 53), (42, ip, 853)]);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn incomplete_dns_ex_body_keeps_the_original_read_error() -> io::Result<()> {
    within(async {
        let (stream, mut peer) = duplex(96);
        let client = async { connect(stream, "partial").await?.dns_servers(BOUND).await };
        let server = async {
            identify(&mut peer, ":1.123").await?;
            property(&mut peer, 3, "DNSEx").await?;
            let mut w = WireWriter::new();
            w.write_signature("a(iiayqs)")?;
            reply(&mut peer, 3, "v", w.finish()).await?;
            let mut next = [0; 1];
            assert_eq!(
                peer.read(&mut next).await?,
                0,
                "unexpected fallback request"
            );
            Ok::<_, io::Error>(())
        };
        let (answer, peer_result) = tokio::join!(client, server);
        peer_result?;
        assert_eq!(
            answer.expect_err("incomplete array").kind(),
            io::ErrorKind::UnexpectedEof
        );
        Ok(())
    })
    .await
}
