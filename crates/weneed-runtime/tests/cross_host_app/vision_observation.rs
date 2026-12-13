// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Metadata serialization and actual decoder/read-half boundary controls.
//! Synthetic TLS records in these local controls are not TLS qualification;
//! the integration cases match the separately recorded real rustls target flight.

use serde_json::{Value, json};
use weneed_runtime::{VisionObservationDirection, VisionObservationEvent, VisionObservationSnapshot};

pub(crate) fn snapshot_value(snapshot: VisionObservationSnapshot) -> Value {
    let records: Vec<_> = snapshot.records.into_iter().map(|record| {
        let mut value = match &record.event {
            VisionObservationEvent::DecodeInput { decode_call, bytes } => {
                json!({"kind":"decode_input","decode_call":decode_call,"bytes":bytes})
            }
            VisionObservationEvent::DecodeReturn { decode_call, succeeded, content_bytes } => {
                json!({"kind":"decode_return","decode_call":decode_call,"succeeded":succeeded,"content_bytes":content_bytes})
            }
            VisionObservationEvent::FrameStarted {
                frame, command, content_length, content_offset, header_decode_call,
            } => json!({"kind":"frame_started","frame":frame,"command":format!("{command:?}"),
                "content_length":content_length,"content_offset":content_offset,"header_decode_call":header_decode_call}),
            VisionObservationEvent::ContentFragment { frame, decode_call, content_offset, bytes } => {
                json!({"kind":"content_fragment","frame":frame,"decode_call":decode_call,"content_offset":content_offset,"bytes":bytes})
            }
            VisionObservationEvent::FrameComplete {
                frame, command, content_length, content_offset, content_sha256,
                header_decode_call, completed_decode_call, content_fragments,
            } => json!({"kind":"frame_complete","frame":frame,"command":format!("{command:?}"),
                "content_length":content_length,"content_offset":content_offset,"content_sha256":hex(content_sha256),
                "header_decode_call":header_decode_call,"completed_decode_call":completed_decode_call,
                "content_fragments":content_fragments}),
            VisionObservationEvent::ReadDelivery { read_call, content_offset, bytes, sha256 } => {
                json!({"kind":"read_delivery","read_call":read_call,"content_offset":content_offset,"bytes":bytes,"sha256":hex(sha256)})
            }
        };
        value["session_id"] = json!(record.session_id);
        value["direction"] = json!(match record.direction {
            VisionObservationDirection::Uplink => "uplink",
            VisionObservationDirection::Downlink => "downlink",
        });
        value
    }).collect();
    json!({"schema":1,"enabled":true,"record_limit":snapshot.record_limit,"records":records,
        "pending_records":snapshot.pending_records,"overflow":snapshot.overflow,"lost":snapshot.lost,
        "input_layer":"VisionFrameDecoder::push; after inner Encryption decode when present",
        "delivery_layer":"VisionClientReadHalf::read to Native body reader",
        "raw_after_framing_not_collected":true})
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(char::from(DIGITS[usize::from(byte >> 4)]));
        result.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io::{self, Cursor, Read};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use weneed_runtime::{VisionDirectIo, VisionObservation, vision_client_halves};
    use weneed_vision_core::{FrameEncoder, RawBypassCapability, VisionCommand};

    const USER_ID: [u8; 16] = [0x3a; 16];

    struct Segments {
        chunks: VecDeque<Cursor<Vec<u8>>>,
        actual_reads: Arc<AtomicUsize>,
    }

    impl Read for Segments {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            while let Some(chunk) = self.chunks.front_mut() {
                let count = chunk.read(output)?;
                if count > 0 {
                    self.actual_reads.fetch_add(1, Ordering::Relaxed);
                    return Ok(count);
                }
                self.chunks.pop_front();
            }
            Ok(0)
        }
    }

    impl VisionDirectIo for Segments {
        fn direct_capability(&self) -> RawBypassCapability {
            RawBypassCapability::BufferedCopy
        }
        fn enter_direct_read(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn enter_direct_write(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn synthetic_tls_records() -> Vec<u8> {
        vec![
            22, 3, 3, 0, 6, 2, 0, 0, 2, 3, 3, 20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 5, 17, 18, 19, 20, 21,
        ]
    }

    fn frame(
        encoder: &mut FrameEncoder,
        content: &[u8],
        padding: usize,
        command: VisionCommand,
    ) -> Vec<u8> {
        let frame = encoder.prepare(content, padding, command).unwrap();
        encoder.complete_write(frame.operation()).unwrap();
        frame.into_bytes()
    }

    fn decode(
        chunks: Vec<Vec<u8>>,
        delivery_size: usize,
        enabled: bool,
    ) -> (
        Vec<u8>,
        VisionObservationSnapshot,
        usize,
        Option<io::ErrorKind>,
    ) {
        let observation = VisionObservation::new();
        let actual_reads = Arc::new(AtomicUsize::new(0));
        let input = Segments {
            chunks: chunks.into_iter().map(Cursor::new).collect(),
            actual_reads: Arc::clone(&actual_reads),
        };
        let (mut reader, _writer, _classification) =
            vision_client_halves(input, Vec::new(), USER_ID);
        if enabled {
            assert!(
                reader.enable_observation(
                    observation.session(7, VisionObservationDirection::Downlink)
                )
            );
        }
        let mut delivered = Vec::new();
        let mut buffer = vec![0; delivery_size];
        let error = loop {
            match reader.read(&mut buffer) {
                Ok(0) => break None,
                Ok(count) => delivered.extend_from_slice(&buffer[..count]),
                Err(error) => break Some(error.kind()),
            }
        };
        (
            delivered,
            observation.snapshot(),
            actual_reads.load(Ordering::Relaxed),
            error,
        )
    }

    fn hash(bytes: &[u8]) -> [u8; 32] {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
        let mut result = [0; 32];
        result.copy_from_slice(digest.as_ref());
        result
    }

    /// A read returning the whole flight is insufficient: require an actual
    /// complete frame and actual contiguous delivery of its content interval.
    fn whole_content(snapshot: &VisionObservationSnapshot, expected: &[u8]) -> bool {
        if snapshot.lost != 0
            || snapshot.pending_records != 0
            || snapshot.records.iter().any(|row| {
                matches!(
                    row.event,
                    VisionObservationEvent::DecodeReturn {
                        succeeded: false,
                        ..
                    }
                )
            })
        {
            return false;
        }
        snapshot.records.iter().any(|row| {
            let VisionObservationEvent::FrameComplete {
                content_length,
                content_offset,
                content_sha256,
                ..
            } = &row.event
            else {
                return false;
            };
            if *content_length != expected.len() || *content_sha256 != hash(expected) {
                return false;
            }
            let mut covered_until = *content_offset;
            for delivery in &snapshot.records {
                if delivery.session_id != row.session_id || delivery.direction != row.direction {
                    continue;
                }
                if let VisionObservationEvent::ReadDelivery {
                    content_offset,
                    bytes,
                    ..
                } = delivery.event
                    && content_offset <= covered_until
                    && content_offset + bytes as u64 > covered_until
                {
                    covered_until = content_offset + bytes as u64;
                }
            }
            covered_until >= content_offset + *content_length as u64
        })
    }

    #[test]
    fn single_vision_content_across_underlying_reads_is_whole() {
        let flight = synthetic_tls_records();
        let wire = frame(
            &mut FrameEncoder::new(USER_ID),
            &flight,
            7,
            VisionCommand::Continue,
        );
        let split = 16 + 5 + 3;
        let second = wire.len() - 2;
        let (content, snapshot, reads, error) = decode(
            vec![
                wire[..split].to_vec(),
                wire[split..second].to_vec(),
                wire[second..].to_vec(),
            ],
            5,
            true,
        );
        assert_eq!(error, None);
        assert_eq!(content, flight);
        assert_eq!(reads, 3);
        assert!(whole_content(&snapshot, &flight));
        let complete: Vec<_> = snapshot
            .records
            .iter()
            .filter_map(|record| {
                if let VisionObservationEvent::FrameComplete {
                    frame,
                    content_fragments,
                    completed_decode_call,
                    ..
                } = record.event
                {
                    Some((frame, content_fragments, completed_decode_call))
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(complete, [(1, 2, 3)]);
        let json = snapshot_value(snapshot);
        assert_eq!(json["lost"], 0);
        assert_eq!(json["pending_records"], 0);
        assert_eq!(
            json["records"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|record| record["kind"] == "frame_complete")
                .count(),
            1
        );
    }

    #[test]
    fn two_vision_contents_in_one_underlying_read_are_not_whole() {
        let flight = synthetic_tls_records();
        let mut encoder = FrameEncoder::new(USER_ID);
        let mut wire = frame(&mut encoder, &flight[..11], 3, VisionCommand::Continue);
        wire.extend(frame(
            &mut encoder,
            &flight[11..],
            4,
            VisionCommand::Continue,
        ));
        let (content, snapshot, reads, error) = decode(vec![wire], 1024, true);
        assert_eq!(error, None);
        assert_eq!(content, flight);
        assert_eq!(reads, 1);
        assert!(!whole_content(&snapshot, &flight));
        let complete: Vec<_> = snapshot
            .records
            .iter()
            .filter_map(|record| {
                if let VisionObservationEvent::FrameComplete {
                    frame,
                    content_length,
                    completed_decode_call,
                    ..
                } = record.event
                {
                    Some((frame, content_length, completed_decode_call))
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(complete, [(1, 11, 1), (2, flight.len() - 11, 1)]);
        assert_eq!(
            snapshot
                .records
                .iter()
                .filter(|record| matches!(
                    record.event,
                    VisionObservationEvent::ReadDelivery { .. }
                ))
                .count(),
            1
        );
    }

    #[test]
    fn frame_hash_excludes_padding_and_direct_preread_tail() {
        let flight = synthetic_tls_records();
        let mut wire = frame(
            &mut FrameEncoder::new(USER_ID),
            &flight,
            13,
            VisionCommand::Direct,
        );
        let tail = [90, 91, 92, 93];
        wire.extend(tail);
        let (content, snapshot, reads, error) = decode(vec![wire, vec![94, 95]], 1024, true);
        assert_eq!(error, None);
        assert_eq!(content, [flight.as_slice(), &tail, &[94, 95]].concat());
        assert_eq!(reads, 2);
        assert!(whole_content(&snapshot, &flight));
        assert_eq!(
            snapshot
                .records
                .iter()
                .filter(|row| matches!(row.event, VisionObservationEvent::DecodeInput { .. }))
                .count(),
            1
        );
        let delivery: Vec<_> = snapshot
            .records
            .iter()
            .filter_map(|row| {
                if let VisionObservationEvent::ReadDelivery { bytes, .. } = row.event {
                    Some(bytes)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(delivery, [flight.len() + tail.len()]);
    }

    #[test]
    fn truncated_content_or_padding_never_publishes_a_complete_frame() {
        let flight = synthetic_tls_records();
        let wire = frame(
            &mut FrameEncoder::new(USER_ID),
            &flight,
            7,
            VisionCommand::Continue,
        );
        for missing in [2, 10] {
            let (_, snapshot, _, error) =
                decode(vec![wire[..wire.len() - missing].to_vec()], 1024, true);
            assert!(error.is_some());
            assert!(!whole_content(&snapshot, &flight));
            assert!(
                !snapshot
                    .records
                    .iter()
                    .any(|row| matches!(row.event, VisionObservationEvent::FrameComplete { .. }))
            );
        }
    }

    #[test]
    fn rejected_decode_output_does_not_prove_consumption() {
        let flight = synthetic_tls_records();
        let mut wire = frame(
            &mut FrameEncoder::new(USER_ID),
            &flight,
            0,
            VisionCommand::Continue,
        );
        wire.extend([0xff, 0, 0, 0, 0]);
        let (content, snapshot, _, error) = decode(vec![wire], 1024, true);
        assert!(error.is_some());
        assert_eq!(content, [] as [u8; 0]);
        assert!(!whole_content(&snapshot, &flight));
        assert!(snapshot.records.iter().any(|row| matches!(
            row.event,
            VisionObservationEvent::DecodeReturn {
                succeeded: false,
                ..
            }
        )));
        assert!(
            !snapshot
                .records
                .iter()
                .any(|row| matches!(row.event, VisionObservationEvent::ReadDelivery { .. }))
        );
    }

    #[test]
    fn observation_capacity_is_fixed_and_does_not_change_decoding() {
        let payload = vec![0x51; 256];
        let wire = frame(
            &mut FrameEncoder::new(USER_ID),
            &payload,
            0,
            VisionCommand::Continue,
        );
        let chunks = wire.chunks(1).map(<[u8]>::to_vec).collect();
        let (content, snapshot, _, error) = decode(chunks, 1, true);
        assert_eq!(error, None);
        assert_eq!(content, payload);
        assert_eq!(snapshot.records.len(), 128);
        assert!(snapshot.overflow > 0);
        assert_eq!(snapshot.lost, snapshot.overflow);
        assert_eq!(snapshot.pending_records, 0);
    }

    #[test]
    fn observation_is_opt_in_and_owned_by_each_collector() {
        let flight = synthetic_tls_records();
        let wire = frame(
            &mut FrameEncoder::new(USER_ID),
            &flight,
            0,
            VisionCommand::Continue,
        );
        let (content, disabled, _, error) = decode(vec![wire.clone()], 1024, false);
        assert_eq!(error, None);
        assert_eq!(content, flight);
        assert!(disabled.records.is_empty(), "disabled observation must not record rows: {disabled:?}");
        let (_, first, _, _) = decode(vec![wire.clone()], 1024, true);
        let (_, second, _, _) = decode(vec![wire], 1024, true);
        assert!(whole_content(&first, &flight));
        assert_eq!(first, second);
        assert_eq!(VisionObservation::new().snapshot().records.len(), 0);
    }
}
