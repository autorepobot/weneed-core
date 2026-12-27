// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{RESPONSE_PLAINTEXT, response_wire, session};
use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite, NativeStreamingWrite};
use crate::vless_raw_io::{OwnedRawIo, RawIo, VlessRawUploadEnd, split_vmess};
use crate::vless_raw_state::{RawCounters, RawSessionFacts};
use crate::xhttp_h1_outbound::retirement_tests::connected;
use std::future::poll_fn;
use std::io;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_vmess_wire::Security;

const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n";
const END: &[u8] = b"0\r\n\r\n";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tail {
    Complete,
    Extra,
    Missing,
    Cancel,
    Restart,
}

async fn finish(split: bool, tail: Tail) {
    let (mut stream, mut post, mut get) = connected(split).await;
    let (header, upload, response) = session(Security::Aes128Gcm).into_parts();
    stream.write_all(&header).await.expect("request header");
    stream.flush().await.expect("request flush");
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let carrier = OwnedRawIo::new(RawIo::XhttpH1(Box::new(stream)), facts.clone(), &counters)
        .expect("H1 owner");
    let (mut reader, mut writer) = split_vmess(carrier, upload, response, facts.clone(), counters);
    post.write_all(HEAD).await.expect("POST response");
    if let Some(down) = &mut get {
        down.write_all(HEAD).await.expect("GET response");
    }
    let wire = response_wire(Security::Aes128Gcm);
    let download = get.as_mut().unwrap_or(&mut post);
    download
        .write_all(format!("{:X}\r\n", wire.len()).as_bytes())
        .await
        .expect("chunk length");
    download.write_all(&wire).await.expect("VMess body");
    download.write_all(b"\r\n").await.expect("chunk end");
    let mut buf = [0; 64];
    let n = reader.read(&mut buf).await.expect("verified VMess payload");
    assert_eq!(&buf[..n], RESPONSE_PLAINTEXT);
    assert_eq!(reader.read(&mut buf).await.expect("protocol EOF"), 0);
    // The application can still send data before its own protocol terminal.
    assert_eq!(writer.write(b"late").await.expect("late upload"), 4);
    let ended = writer.finish_upload().await.expect("protocol terminal");
    assert!(matches!(
        ended,
        VlessRawUploadEnd::XhttpRequestBodyFinished { .. }
    ));
    let submitted = facts
        .snapshot()
        .write_shutdown_at
        .expect("HTTP upload submitted");
    let mut close = Box::pin(writer.close_session());
    poll_fn(|cx| {
        assert!(
            close.as_mut().poll(cx).is_pending(),
            "carrier dropped before HTTP completion"
        );
        Poll::Ready(())
    })
    .await;
    if tail == Tail::Cancel {
        drop(close);
        writer.skip_graceful_close();
        assert!(facts.cancellation.is_cancelled());
        writer.close_session().await.expect("cancelled close");
        assert!(facts.snapshot().first_failure.is_none());
        return;
    }
    if tail == Tail::Restart {
        drop(close);
        tokio::time::advance(Duration::from_secs(8)).await;
        close = Box::pin(writer.close_session());
    }
    if tail == Tail::Extra {
        download
            .write_all(b"1\r\nx\r\n")
            .await
            .expect("invalid payload after terminal");
    }
    if tail != Tail::Missing {
        download.write_all(END).await.expect("HTTP end");
        if split {
            post.write_all(END).await.expect("POST end");
        }
    }
    let result = tokio::time::timeout(Duration::from_secs(30), close)
        .await
        .expect("bounded HTTP retirement");
    match tail {
        Tail::Extra => assert_eq!(
            result.expect_err("unexpected bytes").kind(),
            io::ErrorKind::InvalidData
        ),
        Tail::Missing | Tail::Restart => assert_eq!(
            result.expect_err("missing H1 terminal").kind(),
            io::ErrorKind::TimedOut
        ),
        Tail::Cancel => assert!(facts.cancellation.is_cancelled()),
        Tail::Complete => {
            result.expect("HTTP retirement");
            assert_eq!(facts.snapshot().write_shutdown_at, Some(submitted));
            let mut bytes = Vec::new();
            tokio::time::timeout(Duration::from_secs(30), post.read_to_end(&mut bytes))
                .await
                .expect("POST transport still open")
                .expect("POST bytes");
            assert!(bytes.ends_with(b"\r\n0\r\n\r\n"));
            if let Some(mut get) = get {
                assert_eq!(get.read(&mut [0]).await.expect("GET transport"), 0);
            }
        }
    }
}

fn exercise(tails: &[Tail]) {
    for split in [false, true] {
        for &tail in tails {
            // Advancing or exhausting a close deadline must not offset the
            // next connection's virtual clock from its real upload start.
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .expect("isolated HTTP clock")
                .block_on(finish(split, tail));
        }
    }
}

#[test]
fn framed_eof_is_independent_of_the_last_http_chunk() {
    exercise(&[Tail::Complete]);
}

#[test]
fn missing_http_end_after_a_framed_terminal_has_a_bound() {
    exercise(&[Tail::Missing]);
}

#[test]
fn extra_http_payload_after_a_framed_terminal_is_not_application_data() {
    exercise(&[Tail::Extra]);
}

#[test]
fn cancellation_and_restart_preserve_the_original_http_close_authority() {
    exercise(&[Tail::Cancel, Tail::Restart]);
}
