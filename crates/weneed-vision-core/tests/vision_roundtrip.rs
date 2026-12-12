// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_vision_core::{
    EncoderEffect, PaddingEntropy, PaddingParameters, RawBypassCapability, TlsClassifierLimits,
    VisionReadEffect, VisionReader, VisionReaderError, VisionWriteProgress, VisionWriteStart,
    VisionWriter, VisionWriterLimits, vision_tls_classifiers,
};

const USER_ID: [u8; 16] = *b"0123456789abcdef";

#[derive(Debug)]
struct ZeroEntropy;

impl PaddingEntropy for ZeroEntropy {
    type Error = &'static str;

    fn below(&mut self, _upper_exclusive: u32) -> Result<u32, Self::Error> {
        Ok(0)
    }
}

fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).unwrap().to_be_bytes();
    let mut message = vec![kind, length[1], length[2], length[3]];
    message.extend_from_slice(body);
    message
}

fn tls_record(content_type: u8, version: [u8; 2], payload: &[u8]) -> Vec<u8> {
    let length = u16::try_from(payload.len()).unwrap();
    let mut record = vec![content_type, version[0], version[1]];
    record.extend_from_slice(&length.to_be_bytes());
    record.extend_from_slice(payload);
    record
}

fn client_hello() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&0x1301_u16.to_be_bytes());
    body.extend_from_slice(&[1, 0]);
    tls_record(22, [3, 1], &handshake(1, &body))
}

fn server_hello() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x22; 32]);
    body.push(0);
    body.extend_from_slice(&0x1301_u16.to_be_bytes());
    body.push(0);
    let extensions = [0, 43, 0, 2, 3, 4];
    body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&extensions);
    tls_record(22, [3, 3], &handshake(2, &body))
}

fn application_record(payload: &[u8]) -> Vec<u8> {
    tls_record(23, [3, 3], payload)
}

fn write_batch(writer: &mut VisionWriter, plaintext: &[u8]) -> (Vec<u8>, EncoderEffect) {
    let start = writer.start_batch(&[plaintext], &mut ZeroEntropy).unwrap();
    let VisionWriteStart::Frame(mut frame) = start else {
        panic!("expected framed Vision batch");
    };
    let mut wire = Vec::new();
    loop {
        let operation = frame.operation();
        wire.extend_from_slice(frame.bytes());
        match writer.complete_frame::<&'static str>(operation).unwrap() {
            VisionWriteProgress::NextFrame(next) => frame = next,
            VisionWriteProgress::BatchComplete(effect) => return (wire, effect),
        }
    }
}

fn read_one_byte_at_a_time(
    reader: &mut VisionReader,
    wire: &[u8],
) -> (Vec<u8>, Option<VisionReadEffect>) {
    let mut plaintext = Vec::new();
    let mut effect = None;
    for byte in wire {
        let output = reader.push(std::slice::from_ref(byte)).unwrap();
        plaintext.extend_from_slice(&output.content);
        if let Some(next_effect) = output.effect {
            assert!(
                effect.is_none(),
                "one batch emitted multiple terminal effects"
            );
            effect = Some(next_effect);
        }
    }
    (plaintext, effect)
}

#[test]
fn bidirectional_tls13_roundtrip_reaches_direct_only_after_delivery_barriers() {
    let (client_classification, client_outbound, client_inbound) =
        vision_tls_classifiers(TlsClassifierLimits::default());
    let (server_classification, server_inbound, server_outbound) =
        vision_tls_classifiers(TlsClassifierLimits::default());
    let mut client_uplink_writer = VisionWriter::uplink(
        USER_ID,
        client_outbound,
        PaddingParameters::default(),
        VisionWriterLimits::default(),
        RawBypassCapability::BufferedCopy,
    );
    let mut server_uplink_reader =
        VisionReader::uplink(USER_ID, server_inbound, RawBypassCapability::BufferedCopy);
    let mut server_downlink_writer = VisionWriter::downlink(
        USER_ID,
        server_outbound,
        PaddingParameters::default(),
        VisionWriterLimits::default(),
        RawBypassCapability::BufferedCopy,
    );
    let mut client_downlink_reader =
        VisionReader::downlink(USER_ID, client_inbound, RawBypassCapability::BufferedCopy);

    let client_hello = client_hello();
    let (wire, effect) = write_batch(&mut client_uplink_writer, &client_hello);
    assert_eq!(effect, EncoderEffect::ContinueFraming);
    let (decoded, read_effect) = read_one_byte_at_a_time(&mut server_uplink_reader, &wire);
    assert_eq!(decoded, client_hello);
    assert_eq!(read_effect, None);
    assert!(!client_classification.direct_copy_eligible());
    assert!(!server_classification.direct_copy_eligible());

    let server_hello = server_hello();
    let (wire, effect) = write_batch(&mut server_downlink_writer, &server_hello);
    assert_eq!(effect, EncoderEffect::ContinueFraming);
    let (decoded, read_effect) = read_one_byte_at_a_time(&mut client_downlink_reader, &wire);
    assert_eq!(decoded, server_hello);
    assert_eq!(read_effect, None);
    assert!(client_classification.direct_copy_eligible());
    assert!(server_classification.direct_copy_eligible());

    let uplink_application = application_record(b"uplink application data");
    let (wire, effect) = write_batch(&mut client_uplink_writer, &uplink_application);
    assert_eq!(effect, EncoderEffect::SwitchToRawAfterWrite);
    let (decoded, read_effect) = read_one_byte_at_a_time(&mut server_uplink_reader, &wire);
    assert_eq!(decoded, uplink_application);
    let Some(VisionReadEffect::SwitchToRawAfterDelivery {
        delivery: uplink_delivery,
        capability: RawBypassCapability::BufferedCopy,
    }) = read_effect
    else {
        panic!("expected uplink Direct delivery barrier");
    };
    assert_eq!(
        server_uplink_reader.push(b"premature raw"),
        Err(VisionReaderError::DeliveryBarrierPending(uplink_delivery))
    );

    let downlink_application = application_record(b"downlink application data");
    let (wire, effect) = write_batch(&mut server_downlink_writer, &downlink_application);
    assert_eq!(effect, EncoderEffect::SwitchToRawAfterWrite);
    let (decoded, read_effect) = read_one_byte_at_a_time(&mut client_downlink_reader, &wire);
    assert_eq!(decoded, downlink_application);
    let Some(VisionReadEffect::SwitchToRawAfterDelivery {
        delivery: downlink_delivery,
        capability: RawBypassCapability::BufferedCopy,
    }) = read_effect
    else {
        panic!("expected downlink Direct delivery barrier");
    };

    assert_eq!(
        server_uplink_reader
            .confirm_direct_delivery(uplink_delivery)
            .unwrap(),
        RawBypassCapability::BufferedCopy
    );
    assert_eq!(
        client_downlink_reader
            .confirm_direct_delivery(downlink_delivery)
            .unwrap(),
        RawBypassCapability::BufferedCopy
    );
    assert_eq!(
        server_uplink_reader.push(b"uplink raw").unwrap().content,
        b"uplink raw"
    );
    assert_eq!(
        client_downlink_reader
            .push(b"downlink raw")
            .unwrap()
            .content,
        b"downlink raw"
    );
}
