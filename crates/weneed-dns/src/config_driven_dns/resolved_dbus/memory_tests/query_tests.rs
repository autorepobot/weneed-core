// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::config_driven_dns::resolved_dbus::methods::{
    decode_resolve_hostname_body, decode_resolve_record_body, decode_set_link_default_route_body,
    decode_set_link_string_body, encode_resolve_hostname_reply, encode_resolve_record_reply,
};

#[tokio::test]
async fn record_reply_ignores_unrelated_serial_and_keeps_wire_payload() -> io::Result<()> {
    within(async {
        let (stream, mut peer) = duplex(64);
        let record = [0, 0, 16, 0, 1, 0, 0, 0, 10, 0, 3, 2, b'o', b'k'];
        let flags = 0x8000_0102_0203_0405;
        let client = async {
            connect(stream, "record")
                .await?
                .record(-4, ".", 1, 16, flags, Duration::ZERO)
                .await
        };
        let server = async {
            identify(&mut peer, ":1.78").await?;
            let request = call(&mut peer, 3, "ResolveRecord").await?;
            assert_eq!(request.fields.signature.as_deref(), Some("isqqt"));
            assert_eq!(
                decode_resolve_record_body(request.endian, &request.body)?,
                (-4, ".".into(), 1, 16, flags)
            );
            reply(&mut peer, 9, "s", string_body("unrelated")?).await?;
            let body = encode_resolve_record_reply(&[(8, 1, 16, record.to_vec())], flags)?;
            reply(&mut peer, 3, "a(iqqay)t", body).await
        };
        let (answer, ()) = tokio::try_join!(client, server)?;
        assert_eq!(answer, (vec![(8, 1, 16, record.to_vec())], flags));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn hostname_keeps_query_arguments_canonical_name_flags_and_error_text() -> io::Result<()> {
    within(async {
        for success in [true, false] {
            let (stream, mut peer) = duplex(64);
            let client = async {
                connect(stream, "host")
                    .await?
                    .hostname(7, "node.example", 2, 512, Duration::ZERO)
                    .await
            };
            let server = async {
                identify(&mut peer, ":1.45").await?;
                let request = call(&mut peer, 3, "ResolveHostname").await?;
                assert_eq!(request.fields.signature.as_deref(), Some("isit"));
                assert_eq!(
                    decode_resolve_hostname_body(request.endian, &request.body)?,
                    (7, "node.example".into(), 2, 512)
                );
                if success {
                    let body = encode_resolve_hostname_reply(
                        &[(7, 2, vec![192, 0, 2, 82])],
                        "real.example",
                        513,
                    )?;
                    reply(&mut peer, 3, "a(iiay)st", body).await
                } else {
                    let error =
                        encode_error_reply(502, 3, None, "org.test.Timeout", "not available")?;
                    peer.write_all(&error).await
                }
            };
            let (answer, peer_result) = tokio::join!(client, server);
            peer_result?;
            if success {
                assert_eq!(
                    answer?,
                    (
                        vec![(7, 2, vec![192, 0, 2, 82])],
                        "real.example".into(),
                        513
                    )
                );
            } else {
                let error = answer.expect_err("service error is visible to the caller");
                assert_eq!(error.kind(), io::ErrorKind::Other);
                assert_eq!(error.to_string(), "org.test.Timeout: not available");
            }
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn domains_keeps_route_only_and_zero_property_timeout() -> io::Result<()> {
    within(async {
        let (stream, mut peer) = duplex(128);
        let client = async { connect(stream, "domains").await?.domains(BOUND).await };
        let server = async {
            identify(&mut peer, ":1.9").await?;
            property(&mut peer, 3, "Domains").await?;
            let mut w = WireWriter::new();
            w.write_signature("a(isb)")?;
            w.write_array(8, |a| {
                a.write_struct(|s| {
                    s.write_i32(6);
                    s.write_string("corp.example")?;
                    s.write_bool(true);
                    Ok(())
                })
            })?;
            reply(&mut peer, 3, "v", w.finish()).await
        };
        let (rows, ()) = tokio::try_join!(client, server)?;
        assert_eq!(rows, vec![(6, "corp.example".into(), true)]);
        let (stream, mut peer) = duplex(4096);
        let (session, ()) =
            tokio::try_join!(connect(stream, "quiet"), identify(&mut peer, ":1.5"))?;
        let failure = session
            .domains(Duration::ZERO)
            .await
            .expect_err("zero budget with no response");
        assert_eq!(failure.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            failure.to_string(),
            "systemd-resolved Domains query timed out"
        );
        Ok(())
    })
    .await
}

#[test]
fn independent_endian_vectors_preserve_signed_interfaces_and_aligned_fields() -> io::Result<()> {
    for endian in [Endian::Little, Endian::Big] {
        let signed = match endian {
            Endian::Little => (-42_i32).to_le_bytes(),
            Endian::Big => (-42_i32).to_be_bytes(),
        };
        let cardinal = match endian {
            Endian::Little => 1_u32.to_le_bytes(),
            Endian::Big => 1_u32.to_be_bytes(),
        };
        let mut payload = signed.to_vec();
        payload.extend(cardinal);
        assert_eq!(
            decode_set_link_default_route_body(endian, &payload)?,
            (-42, true)
        );
        payload.extend([b'x', 0]);
        assert_eq!(
            decode_set_link_string_body(endian, &payload)?,
            (-42, "x".into())
        );
        match endian {
            Endian::Little => {
                payload.extend(0x1234_u16.to_le_bytes());
                payload.extend(0xabcd_u16.to_le_bytes());
                payload.extend([0, 0]);
                payload.extend(0x8000_0000_0000_0102_u64.to_le_bytes());
            }
            Endian::Big => {
                payload.extend(0x1234_u16.to_be_bytes());
                payload.extend(0xabcd_u16.to_be_bytes());
                payload.extend([0, 0]);
                payload.extend(0x8000_0000_0000_0102_u64.to_be_bytes());
            }
        }
        assert_eq!(
            decode_resolve_record_body(endian, &payload)?,
            (-42, "x".into(), 0x1234, 0xabcd, 0x8000_0000_0000_0102)
        );
    }
    Ok(())
}

#[tokio::test]
async fn framing_keeps_endian_and_declared_body_boundaries() -> io::Result<()> {
    let data = [
        b'B', 2, 0, 1, 0, 0, 0, 4, 0, 0, 0, 90, 0, 0, 0, 8, 5, 1, b'u', 0, 0, 0, 1, 2, 0x12, 0x34,
        0x56, 0x78, 0xaa,
    ];
    let mut input = &data[..];
    let decoded = read_dbus_message(&mut input).await?;
    assert_eq!(decoded.fields.reply_serial, Some(258));
    assert_eq!(decoded.serial, 90);
    assert_eq!(decoded.body, [0x12, 0x34, 0x56, 0x78]);
    assert_eq!(input, &[0xaa]);
    let mut incomplete = &data[..27];
    let err = read_dbus_message(&mut incomplete)
        .await
        .expect_err("incomplete body");
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    Ok(())
}
