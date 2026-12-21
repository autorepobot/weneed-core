// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn direct_budget_server_changes_only_after_a_successful_barrier() {
    for limit in [16_375, 15_991, 4096] {
        let (client_crypto, server_crypto, mut captured) = one_rtt_pair(XorMode::Native);
        let buffers = EncryptionServerBufferState::new();
        let (_reader, codec) = test_reader(ScriptedRead::default(), server_crypto, &buffers);
        let mut writer = test_writer(Sink::default(), codec, &buffers);
        writer.carrier_chunk = Some(limit);
        let control = EncryptionDirectControl::default();
        writer.install_direct_control(control.clone());
        assert_eq!(writer.preferred_write_chunk(), limit - 21);
        writer.write_all(b"framed").await.expect("old layer");
        control.request_write();
        writer.io.flush_error = Some(io::ErrorKind::ConnectionReset);
        let body = crate::vless_raw_vision_tests::tls13_app_record(&vec![13; 16_401]);
        assert_eq!(
            writer
                .write(&body)
                .await
                .expect_err("blocked transition")
                .kind(),
            io::ErrorKind::ConnectionReset
        );
        assert!(!control.snapshot().write_committed);
        assert_eq!(writer.preferred_write_chunk(), limit - 21);
        writer.io.flush_error = None;
        let accepted = writer.write(&body).await.expect("first direct prefix");
        assert_eq!(accepted, limit);
        assert!(control.snapshot().write_committed);
        assert_eq!(writer.preferred_write_chunk(), limit);
        writer.write_all(&body[accepted..]).await.expect("suffix");
        writer.flush().await.expect("flush");
        assert_eq!(
            control.snapshot().raw_write_accepted_bytes,
            body.len() as u64
        );
        captured.extend_from_slice(&writer.io.written);
        let mut client =
            EncryptedVlessStream::new(Cursor::new(captured), client_crypto).expect("client");
        let mut header = [0; 6];
        client.read_exact(&mut header).expect("framed prefix");
        assert_eq!(&header, b"framed");
        client.enter_direct_read().expect("reader transition");
        let mut seen = Vec::new();
        client.read_to_end(&mut seen).expect("no trailing bytes");
        assert_eq!(seen, body);
    }
}
