// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::future::{Future, poll_fn};
use std::sync::Arc;
use std::task::Poll;

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac::{self, HMAC_SHA256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_vmess_wire::{
    Address, ClientSession, Command, Destination, Security, SessionMaterial,
};

use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite, NativeStreamingWrite};
use crate::vless_raw_io::{OwnedRawIo, RawIo, split_vmess};
use crate::vless_raw_state::{RawCounters, RawSessionFacts};

#[cfg(feature = "transport-ws")]
#[path = "vmess_ws_close_tests.rs"]
mod websocket;

#[cfg(feature = "transport-xhttp")]
#[path = "vmess_http_end.rs"]
mod http_end;

const RESPONSE_PLAINTEXT: &[u8] = b"vmess-response-body";

fn material() -> SessionMaterial {
    SessionMaterial {
        request_key: [0x11; 16],
        request_iv: [0x22; 16],
        response_header: 0x33,
        timestamp: 1_700_000_000,
        auth_id_random: [0x44; 4],
        connection_nonce: [0x55; 8],
        instruction_padding_length: 5,
        instruction_padding: [0x66; 15],
    }
}

fn session(security: Security) -> ClientSession {
    ClientSession::from_material(
        [0x77; 16],
        security,
        Command::Tcp,
        &Destination::new(Address::Domain("target.test".to_owned()), 1234),
        material(),
    )
    .unwrap()
}

fn response_material(request: &[u8; 16]) -> [u8; 16] {
    let digest = digest(&SHA256, request);
    let mut output = [0; 16];
    output.copy_from_slice(&digest.as_ref()[..16]);
    output
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let tag = hmac::sign(&hmac::Key::new(HMAC_SHA256, key), data);
    let mut output = [0; 32];
    output.copy_from_slice(tag.as_ref());
    output
}

fn xor_pad(key: &[u8], pad: u8) -> Vec<u8> {
    let mut normalized = [0_u8; 64];
    if key.len() > 64 {
        normalized[..32].copy_from_slice(digest(&SHA256, key).as_ref());
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    normalized.iter().map(|byte| byte ^ pad).collect()
}

fn chain_hash(keys: &[&[u8]], data: &[u8]) -> [u8; 32] {
    if keys.len() == 1 {
        return hmac_sha256(keys[0], data);
    }
    let (current, parents) = keys.split_last().unwrap();
    let mut inner_input = xor_pad(current, 0x36);
    inner_input.extend_from_slice(data);
    let inner = chain_hash(parents, &inner_input);
    let mut outer_input = xor_pad(current, 0x5c);
    outer_input.extend_from_slice(&inner);
    chain_hash(parents, &outer_input)
}

fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut keys = vec![&b"VMess AEAD KDF"[..]];
    keys.extend_from_slice(path);
    chain_hash(&keys, key)
}

fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let mut output = [0; 16];
    output.copy_from_slice(&kdf(key, path)[..16]);
    output
}

fn kdf12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let mut output = [0; 12];
    output.copy_from_slice(&kdf(key, path)[..12]);
    output
}

fn seal_header(key: &[u8; 16], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).unwrap());
    let mut output = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*nonce),
        Aad::from(&[]),
        &mut output,
    )
    .unwrap();
    output
}

fn response_wire(security: Security) -> Vec<u8> {
    let material = material();
    let response_key = response_material(&material.request_key);
    let response_iv = response_material(&material.request_iv);
    let length_key = kdf16(&response_key, &[b"AEAD Resp Header Len Key"]);
    let length_nonce = kdf12(&response_iv, &[b"AEAD Resp Header Len IV"]);
    let mut wire = seal_header(&length_key, &length_nonce, &4_u16.to_be_bytes());
    let header_key = kdf16(&response_key, &[b"AEAD Resp Header Key"]);
    let header_nonce = kdf12(&response_iv, &[b"AEAD Resp Header IV"]);
    wire.extend_from_slice(&seal_header(
        &header_key,
        &header_nonce,
        &[material.response_header, 0, 0, 0],
    ));

    // Reuse the public client body encoder with response-direction key/IV.
    // Its header is irrelevant; this avoids any external fixture process.
    let mut response_material = material;
    response_material.request_key = response_key;
    response_material.request_iv = response_iv;
    let (_header, mut encoder, _response) = ClientSession::from_material(
        [0x88; 16],
        security,
        Command::Tcp,
        &Destination::new(Address::Domain("target.test".to_owned()), 1234),
        response_material,
    )
    .unwrap()
    .into_parts();
    wire.extend_from_slice(&encoder.encode_stream(RESPONSE_PLAINTEXT).unwrap());
    wire.extend_from_slice(&encoder.finish().unwrap());
    wire
}

#[test]
fn response_header_and_body_in_one_read_preserve_the_consumed_boundary() {
    for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305] {
        let wire = response_wire(security);
        let (_header, _upload, response) = session(security).into_parts();
        let mut reader = VmessRawReader::new(response);
        reader.push_header(&wire);
        let consumed = reader.decode_header().unwrap().unwrap();
        assert_eq!(consumed, 18 + 4 + 16);
        let mut output = [0; 64];
        let count = reader.read(&mut output).unwrap();
        assert_eq!(&output[..count], RESPONSE_PLAINTEXT);
        assert_eq!(reader.read(&mut output), Some(0));
    }
}

#[test]
fn response_header_and_body_survive_single_byte_fragmentation() {
    for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305] {
        let wire = response_wire(security);
        let (_header, _upload, response) = session(security).into_parts();
        let mut reader = VmessRawReader::new(response);
        let mut authenticated = false;
        for byte in wire {
            if authenticated {
                reader.decode_body(&[byte]).unwrap();
            } else {
                reader.push_header(&[byte]);
                authenticated = reader.decode_header().unwrap().is_some();
            }
        }
        assert!(authenticated);
        let mut output = [0; 64];
        let count = reader.read(&mut output).unwrap();
        assert_eq!(&output[..count], RESPONSE_PLAINTEXT);
        assert_eq!(reader.read(&mut output), Some(0));
    }
}

#[test]
fn bulk_upload_accepts_only_a_bounded_batch_of_complete_vmess_frames() {
    let (_, upload, _) = session(Security::Aes128Gcm).into_parts();
    let mut writer = VmessRawWriter::new(upload);
    let input = [0x73; 16 * 1024];
    let taken = writer.encode(&input).expect("encode first batch");
    assert!(taken > 0 && taken < input.len());
    assert!(writer.front().len() <= 16 * 1024);
    assert_eq!(taken, 2 * weneed_vmess_wire::MAX_STREAM_PLAINTEXT);
}

#[test]
fn exhausted_upload_preserves_the_typed_cause_without_accepting_more_bytes() {
    use crate::vless_raw_state::{VlessRawFailure, VlessRawFailureKind, VlessRawPhase};

    let (_, upload, _) = session(Security::Aes128Gcm).into_parts();
    let mut writer = VmessRawWriter::new(upload);
    for _ in 0..=u16::MAX {
        assert_eq!(writer.encode(b"x").expect("available frame"), 1);
        writer.consume(writer.front().len());
    }
    for (phase, result) in [
        (VlessRawPhase::Write, writer.encode(b"x").map(|_| ())),
        (VlessRawPhase::Shutdown, writer.finish()),
    ] {
        let error = result.expect_err("exhausted writer");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(matches!(
            error.get_ref().and_then(|source| source.downcast_ref::<VmessError>()),
            Some(VmessError::NonceExhausted)
        ));
        assert_eq!(writer.front(), &[] as &[u8]);
        assert_eq!(
            VlessRawFailure::io(phase, &error).kind,
            VlessRawFailureKind::VmessNonceExhausted
        );
        let nested = io::Error::other(error);
        let failure = VlessRawFailure::tls(phase, &nested);
        assert_eq!(failure.phase, phase);
        assert_eq!(failure.kind, VlessRawFailureKind::VmessNonceExhausted);
    }
    let generic = io::Error::new(io::ErrorKind::InvalidData, "NonceExhausted");
    assert_eq!(
        VlessRawFailure::io(VlessRawPhase::Write, &generic).kind,
        VlessRawFailureKind::Io(io::ErrorKind::InvalidData)
    );
}

#[test]
fn termination_and_partial_drain_never_regenerate_or_replay_frames() {
    let (_header, upload, _response) = session(Security::Aes128Gcm).into_parts();
    let mut writer = VmessRawWriter::new(upload);
    assert_eq!(
        writer.encode(b"first-application-fragment").unwrap(),
        b"first-application-fragment".len()
    );
    writer.finish().unwrap();
    let expected = writer.front().to_vec();
    writer.finish().unwrap();
    assert_eq!(writer.front(), expected);

    // Simulate cancellation after a short socket write. Resuming finish
    // must retain this exact suffix rather than encoding another terminal.
    writer.consume(11);
    writer.finish().unwrap();
    assert_eq!(writer.front(), &expected[11..]);
    assert!(writer.encode(b"must-not-replay").is_err());
    writer.consume(writer.front().len());
    writer.finish().unwrap();
    assert_eq!(writer.front(), [] as [u8; 0]);
}

#[tokio::test]
async fn shared_raw_reader_exposes_same_read_body_without_an_extra_fill() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let (_header, upload, response) = session(Security::Aes128Gcm).into_parts();
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let owned = OwnedRawIo::new(RawIo::Plain(socket), Arc::clone(&facts), &counters).unwrap();
    let (mut reader, writer) = split_vmess(
        owned,
        upload,
        response,
        Arc::clone(&facts),
        Arc::clone(&counters),
    );
    peer.write_all(&response_wire(Security::Aes128Gcm))
        .await
        .unwrap();
    let mut output = [0; 64];
    let count = reader.read(&mut output).await.unwrap();
    assert_eq!(&output[..count], RESPONSE_PLAINTEXT);
    assert_eq!(reader.read(&mut output).await.unwrap(), 0);
    assert_eq!(facts.snapshot().response_header_bytes, 38);
    drop(writer);
    drop(reader);
    drop(peer);
    assert_eq!(counters.io.values().0, 0);
}

#[tokio::test]
async fn dropped_shutdown_resumes_without_replaying_payload_or_terminal() {
    const PAYLOAD: &[u8] = b"one-application-frame";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let peer_task = tokio::spawn(async move {
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        wire
    });
    let (shutdown_send, shutdown_ready) = tokio::sync::oneshot::channel();
    let (_header, upload, response) = session(Security::Aes128Gcm).into_parts();
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let owned = OwnedRawIo::new(
        RawIo::ShutdownGate {
            socket,
            ready: Some(shutdown_ready),
        },
        Arc::clone(&facts),
        &counters,
    )
    .unwrap();
    let (reader, mut writer) = split_vmess(
        owned,
        upload,
        response,
        Arc::clone(&facts),
        Arc::clone(&counters),
    );
    writer.write(PAYLOAD).await.unwrap();

    let (_header, mut expected, _response) = session(Security::Aes128Gcm).into_parts();
    let expected_length =
        expected.encode_stream(PAYLOAD).unwrap().len() + expected.finish().unwrap().len();
    let mut waiting = Box::pin(writer.finish_upload());
    poll_fn(|context| {
        assert!(waiting.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(counters.shutdowns.values().0, 1);
    drop(waiting);
    assert_eq!(counters.shutdowns.values().0, 0);

    let mut resumed = Box::pin(writer.finish_upload());
    poll_fn(|context| {
        assert!(resumed.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(counters.shutdowns.values().0, 1);
    shutdown_send.send(()).unwrap();
    let completed = resumed.await.unwrap();
    assert_eq!(writer.finish_upload().await.unwrap(), completed);
    writer.close_session().await.unwrap();
    drop(reader);
    drop(writer);
    let wire = peer_task.await.unwrap();
    assert_eq!(wire.len(), expected_length);
    assert_eq!(counters.shutdowns.values().0, 0);
    assert_eq!(counters.io.values().0, 0);
}

#[tokio::test]
async fn maintainer_truncated_body_length_is_not_clean_eof() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let (_header, upload, response) = session(Security::Aes128Gcm).into_parts();
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let owned = OwnedRawIo::new(RawIo::Plain(socket), Arc::clone(&facts), &counters).unwrap();
    let (mut reader, writer) = split_vmess(
        owned,
        upload,
        response,
        Arc::clone(&facts),
        Arc::clone(&counters),
    );
    let wire = response_wire(Security::Aes128Gcm);
    // The authenticated response header is38 bytes, followed by exactly
    // one byte of the mandatory two-byte masked body-frame length.
    peer.write_all(&wire[..39]).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut output = [0u8; 64];
    let result =
        tokio::time::timeout(std::time::Duration::from_secs(2), reader.read(&mut output))
            .await
            .unwrap();
    println!(
        "MAINTAINER authenticated_header_bytes={}; truncated_body_read={result:?}",
        facts.snapshot().response_header_bytes
    );
    drop(writer);
    drop(reader);
    drop(peer);
    assert!(
        matches!(result, Err(ref error) if error.kind()==io::ErrorKind::UnexpectedEof),
        "A partial VMess frame must report truncation instead of successful EOF"
    );
}
