// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::atomic::AtomicUsize;

use weneed_vision_core::{FrameEncoder, VisionCommand};

use super::*;

const USER_ID: [u8; 16] = *b"0123456789abcdef";

fn frame(command: VisionCommand, content: &[u8]) -> Vec<u8> {
    let mut encoder = FrameEncoder::new(USER_ID);
    let prepared = encoder.prepare(content, 0, command).unwrap();
    let operation = prepared.operation();
    let wire = prepared.into_bytes();
    encoder.complete_write(operation).unwrap();
    wire
}

struct BarrierReader {
    framed: io::Cursor<Vec<u8>>,
    direct: io::Cursor<Vec<u8>>,
    delivered: Arc<AtomicUsize>,
    expected_at_switch: usize,
    switches: usize,
}

impl Read for BarrierReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.switches == 0 {
            let read = self.framed.read(output)?;
            assert_ne!(read, 0, "the next carrier read must follow Direct handoff");
            Ok(read)
        } else {
            self.direct.read(output)
        }
    }
}

impl VisionDirectIo for BarrierReader {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::BufferedCopy
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        assert_eq!(
            self.delivered.load(Ordering::SeqCst),
            self.expected_at_switch
        );
        assert_eq!(self.switches, 0);
        self.switches += 1;
        Ok(())
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        panic!("read owner must not receive a write transition");
    }
}

struct PartialTarget {
    bytes: Vec<u8>,
    delivered: Arc<AtomicUsize>,
}

impl Write for PartialTarget {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let written = input.len().min(3);
        self.bytes.extend_from_slice(&input[..written]);
        self.delivered.fetch_add(written, Ordering::SeqCst);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn uplink_handoff_follows_delivery_of_framed_and_prefetched_bytes() {
    for framed_content in [b"framed".as_slice(), b"".as_slice()] {
        let delivered = Arc::new(AtomicUsize::new(0));
        let mut wire = frame(VisionCommand::Direct, framed_content);
        let prefetched = if framed_content.is_empty() {
            b"".as_slice()
        } else {
            b"-prefetched".as_slice()
        };
        wire.extend_from_slice(prefetched);
        let mut reader = BarrierReader {
            framed: io::Cursor::new(wire),
            direct: io::Cursor::new(b"-later".to_vec()),
            delivered: Arc::clone(&delivered),
            expected_at_switch: framed_content.len() + prefetched.len(),
            switches: 0,
        };
        let mut target = PartialTarget {
            bytes: Vec::new(),
            delivered,
        };
        let (uplink, _) =
            vision_direction_transforms_with_capability(USER_ID, reader.direct_capability());
        copy_uplink_vision(&mut reader, &mut target, uplink).unwrap();
        assert_eq!(reader.switches, 1);
        assert_eq!(
            target.bytes,
            [framed_content, prefetched, b"-later"].concat()
        );
    }
}

#[test]
fn logical_xhttp_without_encryption_does_not_accept_direct() {
    let delivered = Arc::new(AtomicUsize::new(0));
    let mut reader = BarrierReader {
        framed: io::Cursor::new(frame(VisionCommand::Direct, b"framed")),
        direct: io::Cursor::new(Vec::new()),
        delivered: Arc::clone(&delivered),
        expected_at_switch: 6,
        switches: 0,
    };
    let mut target = PartialTarget {
        bytes: Vec::new(),
        delivered,
    };
    let (uplink, _) =
        vision_direction_transforms_with_capability(USER_ID, RawBypassCapability::Unavailable);
    assert!(matches!(
        copy_uplink_vision(&mut reader, &mut target, uplink),
        Err(XhttpVlessDirectionError::Vision(_))
    ));
    assert_eq!(reader.switches, 0);
}

#[cfg(feature = "experimental-vless-raw-async")]
mod downlink {
    use super::*;
    use crate::vless_raw_vision_tests::{
        tls13_app_record, tls13_client_hello_record, tls13_server_hello_record,
    };
    use std::collections::VecDeque;
    use weneed_vision_core::{DecoderEffect, VisionFrameDecoder};

    struct TargetChunks(VecDeque<io::Cursor<Vec<u8>>>);

    impl Read for TargetChunks {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            while let Some(chunk) = self.0.front_mut() {
                let read = chunk.read(output)?;
                if read != 0 {
                    return Ok(read);
                }
                self.0.pop_front();
            }
            Ok(0)
        }
    }

    #[derive(Default)]
    struct BarrierWriter {
        framed: Vec<u8>,
        direct: Vec<u8>,
        switches: usize,
        flush_at: Option<usize>,
    }

    impl Write for BarrierWriter {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            let written = input.len().min(3);
            if self.switches == 0 {
                self.framed.extend_from_slice(&input[..written]);
            } else {
                self.direct.extend_from_slice(&input[..written]);
            }
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flush_at = Some(self.framed.len());
            Ok(())
        }
    }

    impl VisionDirectIo for BarrierWriter {
        fn direct_capability(&self) -> RawBypassCapability {
            RawBypassCapability::BufferedCopy
        }

        fn enter_direct_read(&mut self) -> io::Result<()> {
            panic!("write owner must not receive a read transition");
        }

        fn enter_direct_write(&mut self) -> io::Result<()> {
            assert_eq!(self.switches, 0);
            assert_eq!(self.flush_at, Some(self.framed.len()));
            let decoded = VisionFrameDecoder::new(USER_ID).push(&self.framed).unwrap();
            assert_eq!(
                decoded.effect,
                Some(DecoderEffect::SwitchToRawAfterDelivery)
            );
            self.switches += 1;
            Ok(())
        }
    }

    #[test]
    fn downlink_handoff_commits_and_flushes_before_any_direct_payload() {
        let (mut uplink, downlink) = vision_direction_transforms_with_capability(
            USER_ID,
            RawBypassCapability::BufferedCopy,
        );
        uplink
            .push(&frame(
                VisionCommand::Continue,
                &tls13_client_hello_record(),
            ))
            .unwrap();
        uplink.consume(uplink.output().len()).unwrap();
        let server_hello = tls13_server_hello_record();
        let first_application = tls13_app_record(b"framed application");
        let direct = tls13_app_record(b"direct application");
        let mut target = TargetChunks(
            [
                server_hello.clone(),
                first_application.clone(),
                direct.clone(),
            ]
            .into_iter()
            .map(io::Cursor::new)
            .collect(),
        );
        let mut writer = BarrierWriter::default();
        let control = LegacySessionControl::new();
        copy_legacy_downlink_vision(&mut target, &mut writer, downlink, &control).unwrap();
        assert_eq!(writer.switches, 1);
        assert_eq!(writer.direct, direct);
        let decoded = VisionFrameDecoder::new(USER_ID)
            .push(&writer.framed)
            .unwrap();
        assert_eq!(decoded.content, [server_hello, first_application].concat());
    }
}
