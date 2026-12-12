// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

use crate::{
    ClientHelloClassifier, DecoderEffect, DecoderError, DecoderOutput, RawBypassCapability,
    ServerHelloClassifier, USER_ID_LEN, VisionFrameDecoder,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct VisionDeliveryId(u64);

impl VisionDeliveryId {
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VisionReadEffect {
    LegacyPassThrough,
    FramingEnded,
    SwitchToRawAfterDelivery {
        delivery: VisionDeliveryId,
        capability: RawBypassCapability,
    },
}

#[derive(Default, Eq, PartialEq)]
pub struct VisionReadOutput {
    pub content: Vec<u8>,
    pub effect: Option<VisionReadEffect>,
}

impl fmt::Debug for VisionReadOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VisionReadOutput")
            .field("content_len", &self.content.len())
            .field("effect", &self.effect)
            .finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VisionReaderError {
    Decoder(DecoderError),
    UnsupportedDirect,
    DeliveryBarrierPending(VisionDeliveryId),
    StaleDelivery {
        expected: VisionDeliveryId,
        actual: VisionDeliveryId,
    },
    NoDeliveryPending(VisionDeliveryId),
    DeliveryIdExhausted,
    Finished,
    Poisoned,
}

impl fmt::Display for VisionReaderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decoder(error) => write!(formatter, "{error}"),
            Self::UnsupportedDirect => {
                formatter.write_str("Vision Direct requires an explicit raw-bypass capability")
            }
            Self::DeliveryBarrierPending(delivery) => write!(
                formatter,
                "Vision delivery barrier {} is still pending",
                delivery.get()
            ),
            Self::StaleDelivery { expected, actual } => write!(
                formatter,
                "stale Vision delivery {}, expected {}",
                actual.get(),
                expected.get()
            ),
            Self::NoDeliveryPending(delivery) => write!(
                formatter,
                "Vision delivery {} completed without a pending barrier",
                delivery.get()
            ),
            Self::DeliveryIdExhausted => formatter.write_str("Vision delivery ID exhausted"),
            Self::Finished => formatter.write_str("Vision input stream is already finished"),
            Self::Poisoned => formatter.write_str("Vision reader is poisoned"),
        }
    }
}

impl std::error::Error for VisionReaderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decoder(error) => Some(error),
            _ => None,
        }
    }
}

enum DirectionClassifier {
    Uplink(ClientHelloClassifier),
    Downlink(ServerHelloClassifier),
}

impl fmt::Debug for DirectionClassifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Uplink(classifier) => formatter.debug_tuple("Uplink").field(classifier).finish(),
            Self::Downlink(classifier) => {
                formatter.debug_tuple("Downlink").field(classifier).finish()
            }
        }
    }
}

impl DirectionClassifier {
    fn observe(&mut self, input: &[u8]) {
        match self {
            Self::Uplink(classifier) => {
                classifier.observe(input);
            }
            Self::Downlink(classifier) => {
                classifier.observe(input);
            }
        }
    }

    fn finish_stream(&mut self) {
        match self {
            Self::Uplink(classifier) => {
                classifier.finish_stream();
            }
            Self::Downlink(classifier) => {
                classifier.finish_stream();
            }
        }
    }
}

pub struct VisionReader {
    decoder: VisionFrameDecoder,
    classifier: DirectionClassifier,
    raw_capability: RawBypassCapability,
    pending_delivery: Option<VisionDeliveryId>,
    next_delivery: u64,
    finished: bool,
    poisoned: bool,
}

impl fmt::Debug for VisionReader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VisionReader")
            .field("decoder", &self.decoder)
            .field("classifier", &self.classifier)
            .field("raw_capability", &self.raw_capability)
            .field("pending_delivery", &self.pending_delivery)
            .field("next_delivery", &self.next_delivery)
            .field("finished", &self.finished)
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

impl VisionReader {
    /// Enable an explicit bounded experiment before the first decoder input.
    #[cfg(feature = "experimental-observation")]
    #[must_use]
    pub fn enable_observation(&mut self, session: crate::VisionObservationSession) -> bool {
        self.decoder.enable_observation(session)
    }

    /// Record bytes actually copied by the adapter to its caller. This does
    /// not acknowledge the separate Direct-delivery barrier.
    #[cfg(feature = "experimental-observation")]
    pub fn observe_read_delivery(&mut self, content: &[u8]) {
        self.decoder.observe_read_delivery(content);
    }

    #[must_use]
    pub fn uplink(
        user_id: [u8; USER_ID_LEN],
        classifier: ClientHelloClassifier,
        raw_capability: RawBypassCapability,
    ) -> Self {
        Self::new(
            user_id,
            DirectionClassifier::Uplink(classifier),
            raw_capability,
        )
    }

    #[must_use]
    pub fn downlink(
        user_id: [u8; USER_ID_LEN],
        classifier: ServerHelloClassifier,
        raw_capability: RawBypassCapability,
    ) -> Self {
        Self::new(
            user_id,
            DirectionClassifier::Downlink(classifier),
            raw_capability,
        )
    }

    #[must_use]
    pub fn with_strict_marker_check(mut self, strict: bool) -> Self {
        self.decoder = self.decoder.with_strict_marker_check(strict);
        self
    }

    fn new(
        user_id: [u8; USER_ID_LEN],
        classifier: DirectionClassifier,
        raw_capability: RawBypassCapability,
    ) -> Self {
        Self {
            decoder: VisionFrameDecoder::new(user_id),
            classifier,
            raw_capability,
            pending_delivery: None,
            next_delivery: 1,
            finished: false,
            poisoned: false,
        }
    }

    /// Consumes one transport fragment without assuming its relationship to a
    /// Vision or TLS record boundary.
    ///
    /// # Errors
    ///
    /// Returns a terminal error for malformed framing, unsupported Direct,
    /// exhausted delivery IDs, or a previously poisoned/finished reader. New
    /// input is rejected while a Direct delivery barrier is pending.
    pub fn push(&mut self, input: &[u8]) -> Result<VisionReadOutput, VisionReaderError> {
        self.ensure_readable()?;
        let decoded = match self.decoder.push(input) {
            Ok(decoded) => decoded,
            Err(error) => return self.decoder_failed(error),
        };
        self.process(decoded)
    }

    /// Marks transport EOF and finalizes direction-local TLS observation.
    ///
    /// # Errors
    ///
    /// Returns a terminal error for truncated framing or a reader that is
    /// poisoned, already finished, or waiting on a Direct delivery barrier.
    pub fn finish(&mut self) -> Result<VisionReadOutput, VisionReaderError> {
        self.ensure_readable()?;
        let decoded = match self.decoder.finish() {
            Ok(decoded) => decoded,
            Err(error) => return self.decoder_failed(error),
        };
        let output = self.process(decoded)?;
        self.classifier.finish_stream();
        self.finished = true;
        Ok(output)
    }

    /// Confirms that every byte returned with a Direct effect, including
    /// transport pre-read bytes, has been delivered before raw bypass starts.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale/missing delivery token or a poisoned
    /// reader. A stale token leaves the current barrier pending.
    pub fn confirm_direct_delivery(
        &mut self,
        delivery: VisionDeliveryId,
    ) -> Result<RawBypassCapability, VisionReaderError> {
        if self.poisoned {
            return Err(VisionReaderError::Poisoned);
        }
        let Some(expected) = self.pending_delivery else {
            return Err(VisionReaderError::NoDeliveryPending(delivery));
        };
        if delivery != expected {
            return Err(VisionReaderError::StaleDelivery {
                expected,
                actual: delivery,
            });
        }
        if let Err(error) = self.decoder.confirm_direct_barrier() {
            return self.decoder_failed(error);
        }
        self.pending_delivery = None;
        Ok(self.raw_capability)
    }

    fn ensure_readable(&self) -> Result<(), VisionReaderError> {
        if self.poisoned {
            return Err(VisionReaderError::Poisoned);
        }
        if self.finished {
            return Err(VisionReaderError::Finished);
        }
        if let Some(delivery) = self.pending_delivery {
            return Err(VisionReaderError::DeliveryBarrierPending(delivery));
        }
        Ok(())
    }

    fn process(&mut self, decoded: DecoderOutput) -> Result<VisionReadOutput, VisionReaderError> {
        let effect = match decoded.effect {
            None => None,
            Some(DecoderEffect::LegacyPassThrough) => Some(VisionReadEffect::LegacyPassThrough),
            Some(DecoderEffect::FramingEnded) => Some(VisionReadEffect::FramingEnded),
            Some(DecoderEffect::SwitchToRawAfterDelivery) => {
                if !self.raw_capability.permits_raw_bypass() {
                    self.poisoned = true;
                    return Err(VisionReaderError::UnsupportedDirect);
                }
                let delivery = VisionDeliveryId(self.next_delivery);
                let Some(next_delivery) = self.next_delivery.checked_add(1) else {
                    self.poisoned = true;
                    return Err(VisionReaderError::DeliveryIdExhausted);
                };
                self.next_delivery = next_delivery;
                self.pending_delivery = Some(delivery);
                Some(VisionReadEffect::SwitchToRawAfterDelivery {
                    delivery,
                    capability: self.raw_capability,
                })
            }
        };
        self.classifier.observe(&decoded.content);
        Ok(VisionReadOutput {
            content: decoded.content,
            effect,
        })
    }

    fn decoder_failed<T>(&mut self, error: DecoderError) -> Result<T, VisionReaderError> {
        self.poisoned = true;
        Err(VisionReaderError::Decoder(error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ClientHelloState, EncoderEffect, FrameEncoder, ServerHelloState, TlsClassifierLimits,
        VisionCommand, vision_tls_classifiers,
    };

    const USER_ID: [u8; USER_ID_LEN] = *b"0123456789abcdef";

    fn framed(command: VisionCommand, content: &[u8]) -> Vec<u8> {
        let mut encoder = FrameEncoder::new(USER_ID);
        let frame = encoder.prepare(content, 0, command).unwrap();
        let operation = frame.operation();
        let wire = frame.into_bytes();
        let effect = encoder.complete_write(operation).unwrap();
        let expected = match command {
            VisionCommand::Continue => EncoderEffect::ContinueFraming,
            VisionCommand::End => EncoderEffect::FramingEnded,
            VisionCommand::Direct => EncoderEffect::SwitchToRawAfterWrite,
        };
        assert_eq!(effect, expected);
        wire
    }

    fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(body.len()).unwrap().to_be_bytes();
        let mut message = vec![kind, length[1], length[2], length[3]];
        message.extend_from_slice(body);
        message
    }

    fn record(version: [u8; 2], payload: &[u8]) -> Vec<u8> {
        let length = u16::try_from(payload.len()).unwrap();
        let mut wire = vec![22, version[0], version[1]];
        wire.extend_from_slice(&length.to_be_bytes());
        wire.extend_from_slice(payload);
        wire
    }

    fn tls13_client_hello() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.extend_from_slice(&[1, 0]);
        let extensions = [0, 43, 0, 5, 4, 3, 4, 3, 3];
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&extensions);
        record([3, 1], &handshake(1, &body))
    }

    fn tls13_server_hello(cipher: u16) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x22; 32]);
        body.push(0);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0);
        let extensions = [0, 43, 0, 2, 3, 4];
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&extensions);
        record([3, 3], &handshake(2, &body))
    }

    #[test]
    fn uplink_decode_and_classification_ignore_transport_fragmentation() {
        let hello = tls13_client_hello();
        let wire = framed(VisionCommand::End, &hello);
        for chunk_size in 1..=wire.len() {
            let (summary, client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
            let mut reader =
                VisionReader::uplink(USER_ID, client, RawBypassCapability::Unavailable);
            let mut decoded = Vec::new();
            let mut effects = Vec::new();
            for chunk in wire.chunks(chunk_size) {
                let output = reader.push(chunk).unwrap();
                decoded.extend_from_slice(&output.content);
                effects.extend(output.effect);
            }
            assert_eq!(decoded, hello);
            assert_eq!(effects, [VisionReadEffect::FramingEnded]);
            assert_eq!(summary.client_hello(), ClientHelloState::Observed);
            assert_eq!(reader.finish().unwrap(), VisionReadOutput::default());
            assert_eq!(reader.push(b"late"), Err(VisionReaderError::Finished));
        }
    }

    #[test]
    fn direct_waits_for_exact_delivery_token_before_raw_input() {
        let hello = tls13_server_hello(0x1301);
        let mut wire = framed(VisionCommand::Direct, &hello);
        wire.extend_from_slice(b"pre-read raw bytes");
        let (summary, _, server) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut reader = VisionReader::downlink(USER_ID, server, RawBypassCapability::BufferedCopy);

        let output = reader.push(&wire).unwrap();
        assert_eq!(
            output.content,
            [hello.as_slice(), b"pre-read raw bytes"].concat()
        );
        let Some(VisionReadEffect::SwitchToRawAfterDelivery {
            delivery,
            capability,
        }) = output.effect
        else {
            panic!("expected Direct delivery barrier");
        };
        assert_eq!(capability, RawBypassCapability::BufferedCopy);
        assert!(matches!(
            reader.push(b"too early"),
            Err(VisionReaderError::DeliveryBarrierPending(id)) if id == delivery
        ));

        let stale = VisionDeliveryId(delivery.get() + 1);
        assert_eq!(
            reader.confirm_direct_delivery(stale),
            Err(VisionReaderError::StaleDelivery {
                expected: delivery,
                actual: stale,
            })
        );
        assert_eq!(
            reader.confirm_direct_delivery(delivery).unwrap(),
            RawBypassCapability::BufferedCopy
        );
        assert_eq!(
            reader.push(b"later raw bytes").unwrap(),
            VisionReadOutput {
                content: b"later raw bytes".to_vec(),
                effect: None,
            }
        );
        assert_eq!(
            summary.server_hello(),
            ServerHelloState::Tls13 {
                cipher_suite: 0x1301,
                direct: true,
            }
        );
    }

    #[test]
    fn unsupported_direct_is_terminal_before_content_delivery() {
        let (_, _, server) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut reader = VisionReader::downlink(USER_ID, server, RawBypassCapability::Unavailable);
        let wire = framed(VisionCommand::Direct, b"payload");
        assert_eq!(
            reader.push(&wire),
            Err(VisionReaderError::UnsupportedDirect)
        );
        assert_eq!(reader.push(b"more"), Err(VisionReaderError::Poisoned));
    }

    #[test]
    fn direction_readers_share_only_the_classification_summary() {
        let client_hello = tls13_client_hello();
        let server_hello = tls13_server_hello(0x1301);
        let client_wire = framed(VisionCommand::End, &client_hello);
        let server_wire = framed(VisionCommand::End, &server_hello);
        let (summary, client, server) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut uplink = VisionReader::uplink(USER_ID, client, RawBypassCapability::Unavailable);
        let mut downlink =
            VisionReader::downlink(USER_ID, server, RawBypassCapability::Unavailable);

        for index in 0..client_wire.len().max(server_wire.len()) {
            if let Some(byte) = client_wire.get(index) {
                uplink.push(std::slice::from_ref(byte)).unwrap();
            }
            if let Some(byte) = server_wire.get(index) {
                downlink.push(std::slice::from_ref(byte)).unwrap();
            }
        }
        assert!(summary.direct_copy_eligible());
        assert_eq!(uplink.finish().unwrap(), VisionReadOutput::default());
        assert_eq!(downlink.finish().unwrap(), VisionReadOutput::default());
    }

    #[test]
    fn incomplete_framing_poisoning_is_sticky() {
        let (_, client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut reader = VisionReader::uplink(USER_ID, client, RawBypassCapability::Unavailable);
        let mut wire = framed(VisionCommand::Continue, b"payload");
        wire.extend_from_slice(&[VisionCommand::End as u8, 0]);
        assert_eq!(reader.push(&wire).unwrap().content, b"payload");
        assert_eq!(
            reader.finish(),
            Err(VisionReaderError::Decoder(DecoderError::TruncatedHeader))
        );
        assert_eq!(reader.finish(), Err(VisionReaderError::Poisoned));
    }

    #[test]
    fn reader_debug_redacts_credentials_and_delivered_plaintext() {
        let payload = b"reader-private-payload";
        let payload_debug = format!("{payload:?}");
        let credential_debug = format!("{USER_ID:?}");
        let (_, client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut reader = VisionReader::uplink(USER_ID, client, RawBypassCapability::Unavailable);
        let output = reader
            .push(&framed(VisionCommand::Continue, payload))
            .unwrap();

        let reader_debug = format!("{reader:?}");
        assert!(reader_debug.contains("[redacted]"));
        assert!(!reader_debug.contains(&credential_debug));
        assert!(!reader_debug.contains(&payload_debug));
        assert!(!format!("{output:?}").contains(&payload_debug));
    }
}
