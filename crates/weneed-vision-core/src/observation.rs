// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit per-owner metadata collection at actual decoder boundaries.
//! No payload is retained and no data-plane operation waits for a snapshot.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use aws_lc_rs::digest::{Context, SHA256, digest};

use crate::VisionCommand;

pub const VISION_OBSERVATION_RECORD_LIMIT: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VisionObservationDirection {
    Uplink,
    Downlink,
}

/// Offsets refer to decoded application content, excluding all Vision framing.
/// A complete frame is published only after its padding has also been consumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VisionObservationEvent {
    DecodeInput {
        decode_call: u64,
        bytes: usize,
    },
    DecodeReturn {
        decode_call: u64,
        succeeded: bool,
        content_bytes: usize,
    },
    FrameStarted {
        frame: u64,
        command: VisionCommand,
        content_length: usize,
        content_offset: u64,
        header_decode_call: u64,
    },
    ContentFragment {
        frame: u64,
        decode_call: u64,
        content_offset: u64,
        bytes: usize,
    },
    FrameComplete {
        frame: u64,
        command: VisionCommand,
        content_length: usize,
        content_offset: u64,
        content_sha256: [u8; 32],
        header_decode_call: u64,
        completed_decode_call: u64,
        content_fragments: u64,
    },
    ReadDelivery {
        read_call: u64,
        content_offset: u64,
        bytes: usize,
        sha256: [u8; 32],
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VisionObservationRecord {
    pub session_id: usize,
    pub direction: VisionObservationDirection,
    pub event: VisionObservationEvent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VisionObservationSnapshot {
    pub record_limit: usize,
    pub records: Vec<VisionObservationRecord>,
    /// Reserved slots whose publication was still in progress at this snapshot.
    pub pending_records: usize,
    pub overflow: usize,
    /// All lost records, including overflow and an unexpected publication failure.
    pub lost: usize,
}

struct ObservationState {
    slots: [OnceLock<VisionObservationRecord>; VISION_OBSERVATION_RECORD_LIMIT],
    reserved: AtomicUsize,
    overflow: AtomicUsize,
    publication_failures: AtomicUsize,
}

/// A fixed-capacity collector explicitly created by one experiment owner.
/// It never owns a transport, protocol session, runtime, or global registry.
#[derive(Clone)]
pub struct VisionObservation(Arc<ObservationState>);

impl Default for VisionObservation {
    fn default() -> Self {
        Self::new()
    }
}

impl VisionObservation {
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(ObservationState {
            slots: std::array::from_fn(|_| OnceLock::new()),
            reserved: AtomicUsize::new(0),
            overflow: AtomicUsize::new(0),
            publication_failures: AtomicUsize::new(0),
        }))
    }

    #[must_use]
    pub fn session(
        &self,
        session_id: usize,
        direction: VisionObservationDirection,
    ) -> VisionObservationSession {
        VisionObservationSession {
            owner: self.clone(),
            session_id,
            direction,
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> VisionObservationSnapshot {
        let reserved = self.0.reserved.load(Ordering::Acquire);
        let records: Vec<_> = self
            .0
            .slots
            .iter()
            .take(reserved)
            .filter_map(|slot| slot.get().copied())
            .collect();
        let overflow = self.0.overflow.load(Ordering::Acquire);
        VisionObservationSnapshot {
            record_limit: VISION_OBSERVATION_RECORD_LIMIT,
            pending_records: reserved.saturating_sub(records.len()),
            records,
            overflow,
            lost: overflow.saturating_add(self.0.publication_failures.load(Ordering::Acquire)),
        }
    }

    fn record(&self, record: VisionObservationRecord) {
        let slot = self
            .0
            .reserved
            .try_update(Ordering::AcqRel, Ordering::Acquire, |next| {
                (next < VISION_OBSERVATION_RECORD_LIMIT).then_some(next + 1)
            });
        let Ok(slot) = slot else {
            self.0.overflow.fetch_add(1, Ordering::Relaxed);
            return;
        };
        // Each index has exactly one producer. A snapshot only calls get(),
        // so set() has no competing initializer and never waits for control IO.
        if self
            .0
            .slots
            .get(slot)
            .is_none_or(|cell| cell.set(record).is_err())
        {
            self.0.publication_failures.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Clone)]
pub struct VisionObservationSession {
    owner: VisionObservation,
    session_id: usize,
    direction: VisionObservationDirection,
}

impl VisionObservationSession {
    fn record(&self, event: VisionObservationEvent) {
        self.owner.record(VisionObservationRecord {
            session_id: self.session_id,
            direction: self.direction,
            event,
        });
    }
}

struct ObservedFrame {
    frame: u64,
    command: VisionCommand,
    content_length: usize,
    content_offset: u64,
    header_decode_call: u64,
    content_fragments: u64,
    hash: Context,
}

pub(crate) struct DecoderObservation {
    session: VisionObservationSession,
    decode_call: u64,
    decode_return_pending: bool,
    next_frame: u64,
    content_offset: u64,
    current: Option<ObservedFrame>,
    framing_ended: bool,
    read_call: u64,
    delivered: u64,
}

impl DecoderObservation {
    pub(crate) fn new(session: VisionObservationSession) -> Self {
        Self {
            session,
            decode_call: 0,
            decode_return_pending: false,
            next_frame: 1,
            content_offset: 0,
            current: None,
            framing_ended: false,
            read_call: 0,
            delivered: 0,
        }
    }

    pub(crate) fn input(&mut self, bytes: usize) {
        if !self.framing_ended {
            self.decode_call += 1;
            self.decode_return_pending = true;
            self.session.record(VisionObservationEvent::DecodeInput {
                decode_call: self.decode_call,
                bytes,
            });
        }
    }

    pub(crate) fn returned(&mut self, content_bytes: Option<usize>) {
        if self.decode_return_pending {
            self.decode_return_pending = false;
            self.session.record(VisionObservationEvent::DecodeReturn {
                decode_call: self.decode_call,
                succeeded: content_bytes.is_some(),
                content_bytes: content_bytes.unwrap_or(0),
            });
        }
    }

    pub(crate) fn begin_frame(&mut self, command: VisionCommand, content_length: usize) {
        self.session.record(VisionObservationEvent::FrameStarted {
            frame: self.next_frame,
            command,
            content_length,
            content_offset: self.content_offset,
            header_decode_call: self.decode_call,
        });
        self.current = Some(ObservedFrame {
            frame: self.next_frame,
            command,
            content_length,
            content_offset: self.content_offset,
            header_decode_call: self.decode_call,
            content_fragments: 0,
            hash: Context::new(&SHA256),
        });
        self.next_frame += 1;
    }

    pub(crate) fn content(&mut self, content: &[u8]) {
        if content.is_empty() {
            return;
        }
        if let Some(frame) = &mut self.current {
            frame.hash.update(content);
            frame.content_fragments += 1;
            self.session
                .record(VisionObservationEvent::ContentFragment {
                    frame: frame.frame,
                    decode_call: self.decode_call,
                    content_offset: self.content_offset,
                    bytes: content.len(),
                });
            self.content_offset += content.len() as u64;
        }
    }

    pub(crate) fn complete_frame(&mut self) {
        if let Some(frame) = self.current.take() {
            self.framing_ended = frame.command != VisionCommand::Continue;
            self.session.record(VisionObservationEvent::FrameComplete {
                frame: frame.frame,
                command: frame.command,
                content_length: frame.content_length,
                content_offset: frame.content_offset,
                content_sha256: hash_bytes(frame.hash.finish().as_ref()),
                header_decode_call: frame.header_decode_call,
                completed_decode_call: self.decode_call,
                content_fragments: frame.content_fragments,
            });
        }
    }

    pub(crate) fn legacy(&mut self) {
        self.framing_ended = true;
    }

    pub(crate) fn delivery(&mut self, content: &[u8]) {
        if self.framing_ended && self.delivered >= self.content_offset {
            return;
        }
        self.read_call += 1;
        self.session.record(VisionObservationEvent::ReadDelivery {
            read_call: self.read_call,
            content_offset: self.delivered,
            bytes: content.len(),
            sha256: hash_bytes(digest(&SHA256, content).as_ref()),
        });
        self.delivered += content.len() as u64;
    }
}

fn hash_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hash = [0; 32];
    hash.copy_from_slice(bytes);
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FrameEncoder, VisionFrameDecoder};

    #[test]
    fn concurrent_decoders_publish_unique_bounded_slots_without_snapshot_loss() {
        let observation = VisionObservation::new();
        let workers: Vec<_> = (1..=16)
            .map(|id| {
                let session = observation.session(id, VisionObservationDirection::Downlink);
                std::thread::spawn(move || {
                    let mut decoder = VisionFrameDecoder::new([0x31; 16]);
                    assert!(decoder.enable_observation(session));
                    let mut encoder = FrameEncoder::new([0x31; 16]);
                    let frame = encoder
                        .prepare(&id.to_le_bytes(), 3, VisionCommand::Continue)
                        .unwrap();
                    assert_eq!(
                        decoder.push(frame.bytes()).unwrap().content,
                        id.to_le_bytes()
                    );
                })
            })
            .collect();
        while workers.iter().any(|worker| !worker.is_finished()) {
            let snapshot = observation.snapshot();
            assert_eq!(snapshot.lost, 0);
            assert!(snapshot.records.len() + snapshot.pending_records <= 128);
            std::thread::yield_now();
        }
        for worker in workers {
            worker.join().unwrap();
        }
        let snapshot = observation.snapshot();
        assert_eq!(snapshot.records.len(), 16 * 5);
        assert_eq!(snapshot.pending_records, 0);
        assert_eq!(snapshot.lost, 0);
        for id in 1..=16 {
            assert_eq!(
                snapshot
                    .records
                    .iter()
                    .filter(|row| row.session_id == id)
                    .count(),
                5
            );
        }
    }
}
