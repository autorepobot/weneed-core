// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::vless_encryption_server_async::async_direct_tests::one_rtt_pair;
use crate::vless_raw_vision_tests::{
    tls13_app_record, tls13_client_hello_record, tls13_server_hello_record,
};
use weneed_vision_core::{TlsClassifierLimits, vision_tls_classifiers};
use weneed_vless_encryption::XorMode;

fn take_output(writer: &mut RawWriter) -> Vec<u8> {
    let mut output = Vec::new();
    while !writer.body.front().is_empty() {
        let bytes = writer.body.front();
        let len = bytes.len();
        output.extend_from_slice(bytes);
        writer.body.consume(len).expect("facade transfer");
    }
    output
}

#[tokio::test]
async fn direct_budget_reality_bypass_removes_the_obsolete_outer_hint() {
    let (_reader, mut writer, _peer, _, _) = pair().await;
    let control = RealityDirectControl::default();
    writer.direct = Some(control.clone());
    writer.outer_max_plaintext = Some(16_000);
    control.request_write();
    assert_eq!(writer.preferred_write_chunk(), Some(16_000));
    assert_eq!(writer.effective_max_plaintext(), Some(16_000));
    control.commit_write();
    assert_eq!(writer.preferred_write_chunk(), None);
    assert_eq!(writer.effective_max_plaintext(), None);
}

#[cfg(feature = "transport-grpc")]
#[tokio::test]
async fn direct_budget_acquires_an_outer_hint_published_after_commit() {
    let (_reader, mut writer, _peer) = activated().await;
    let hint = Arc::new(std::sync::OnceLock::new());
    writer.carrier_preferred_write_chunk = WriteChunk::Deferred(Arc::clone(&hint));
    assert_eq!(writer.preferred_write_chunk(), None);
    hint.set(8_000).expect("publish once");
    assert_eq!(writer.preferred_write_chunk(), Some(8_000));
    let record = tls13_app_record(&vec![0x53; 16_401]);
    let count = writer.stage_payload(&record).await.expect("deferred hint");
    assert_eq!(count, 8_000);
    assert_eq!(take_output(&mut writer), &record[..count]);
}

async fn activated() -> (RawReader, RawWriter, TcpStream) {
    let (reader, mut writer, peer, _, _) = pair().await;
    let (crypto, _, _) = one_rtt_pair(XorMode::Native);
    let codec =
        EncryptedVlessStream::new(BodyFacadeWrite::new(), crypto).expect("encrypted writer");
    let (_, mut client, mut server) = vision_tls_classifiers(TlsClassifierLimits::default());
    client.observe(&tls13_client_hello_record());
    server.observe(&tls13_server_hello_record());
    writer.body = RawBodyWriter::VisionEncrypted(Box::new(VisionClientWriteHalf::new(
        codec, [7; 16], client,
    )));
    let control = EncryptionDirectControl::default();
    writer.body.install_encryption_observation(control.clone());
    writer.encryption_direct = Some(control.clone());
    writer.carrier_preferred_write_chunk = WriteChunk::Fixed(Some(15_991));
    assert_eq!(writer.preferred_write_chunk(), None);
    let boundary = tls13_app_record(b"last framed write");
    assert_eq!(
        writer.stage_payload(&boundary).await.expect("last frame"),
        boundary.len()
    );
    assert!(
        control.snapshot().write_committed,
        "Vision did not commit Direct"
    );
    assert!(
        !take_output(&mut writer).is_empty(),
        "missing framed transition"
    );
    (reader, writer, peer)
}

#[tokio::test]
async fn direct_budget_client_preserves_the_retained_carrier_after_vision() {
    let (_reader, mut writer, _peer) = activated().await;
    let input = tls13_app_record(&vec![0x43; 16_401]);
    assert_eq!(writer.preferred_write_chunk(), Some(15_991));
    let accepted = writer.stage_payload(&input).await.expect("direct prefix");
    assert_eq!(accepted, 15_991);
    writer.carrier_preferred_write_chunk = WriteChunk::Fixed(Some(16_375));
    assert_eq!(writer.preferred_write_chunk(), Some(16_375));
    let n = writer
        .stage_payload(&input[accepted..])
        .await
        .expect("direct suffix");
    assert_eq!(accepted + n, input.len());
    assert_eq!(take_output(&mut writer), input);
    assert_eq!(
        writer
            .facts
            .snapshot()
            .encryption_direct_write_accepted_bytes,
        input.len() as u64
    );
}

#[tokio::test]
async fn direct_budget_client_does_not_inherit_an_absent_envelope() {
    let (_reader, mut writer, _peer) = activated().await;
    writer.carrier_preferred_write_chunk = WriteChunk::Fixed(None);
    assert_eq!(writer.preferred_write_chunk(), None);
    let record = tls13_app_record(&vec![0x52; 16_401]);
    assert_eq!(
        writer.stage_payload(&record).await.expect("intact record"),
        record.len()
    );
    assert_eq!(take_output(&mut writer), record);
}
