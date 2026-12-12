// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_reality_server_flight::{TargetFlightShape, TlsRecordContentType};
use weneed_reality_server::rustls_server_handshake_shape;
use rustls::server::ServerHandshakeFlightShape;

use crate::RuntimeError;

const TLS13_INNER_CONTENT_TYPE_LEN: usize = 1;
const TLS13_AEAD_TAG_LEN: usize = 16;
const TLS13_UNPADDED_OVERHEAD: usize = TLS13_INNER_CONTENT_TYPE_LEN + TLS13_AEAD_TAG_LEN;

#[derive(Debug)]
pub(crate) struct TargetHandshakeCapacity {
    shape: ServerHandshakeFlightShape,
    record_count: usize,
    plaintext_capacity: usize,
}

impl TargetHandshakeCapacity {
    pub(crate) fn from_shape(target: &TargetFlightShape) -> Result<Self, RuntimeError> {
        if !matches!(target.server_hello().cipher_suite(), 0x1301..=0x1303) {
            return Err(RuntimeError::InvalidTargetShape(
                "unsupported TLS 1.3 cipher-suite overhead",
            ));
        }
        let shape = rustls_server_handshake_shape(target)?;
        let mut record_count = 0usize;
        let mut plaintext_capacity = 0usize;
        for record in target.records() {
            if record.content_type() != TlsRecordContentType::ApplicationData {
                continue;
            }
            let capacity = record
                .payload_len()
                .checked_sub(TLS13_UNPADDED_OVERHEAD)
                .ok_or(RuntimeError::InvalidTargetShape(
                    "encrypted target record is shorter than TLS 1.3 overhead",
                ))?;
            if capacity == 0 {
                return Err(RuntimeError::InvalidTargetShape(
                    "encrypted target record has no plaintext capacity",
                ));
            }
            record_count = record_count
                .checked_add(1)
                .ok_or(RuntimeError::InvalidTargetShape(
                    "target record count overflow",
                ))?;
            plaintext_capacity = plaintext_capacity.checked_add(capacity).ok_or(
                RuntimeError::InvalidTargetShape("target plaintext capacity overflow"),
            )?;
        }
        Ok(Self {
            shape,
            record_count,
            plaintext_capacity,
        })
    }

    pub(crate) fn fit_for(&self, required_plaintext: usize) -> HandshakeFit {
        if self.record_count > required_plaintext {
            HandshakeFit::Impossible
        } else if self.plaintext_capacity >= required_plaintext {
            HandshakeFit::Ready
        } else {
            HandshakeFit::NeedMore
        }
    }

    pub(crate) fn into_shape(self) -> ServerHandshakeFlightShape {
        self.shape
    }

    pub(crate) fn plaintext_capacity(&self) -> usize {
        self.plaintext_capacity
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandshakeFit {
    NeedMore,
    Ready,
    Impossible,
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use weneed_reality_server_flight::{
        CancellationToken, FlightLifetime, FlightLimits, UndecidedTargetFlight,
    };

    use super::*;

    fn record(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(5 + payload.len());
        output.push(content_type);
        output.extend_from_slice(&[3, 3]);
        output.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        output.extend_from_slice(payload);
        output
    }

    fn server_hello() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[3, 3]);
        body.extend_from_slice(&[0x42; 32]);
        body.push(0);
        body.extend_from_slice(&[0x13, 0x01, 0]);
        let extensions = [
            0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x05, 0x00, 0x1d, 0x00, 0x01,
            0x01,
        ];
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut handshake = vec![2, 0, 0, u8::try_from(body.len()).unwrap()];
        handshake.extend_from_slice(&body);
        record(22, &handshake)
    }

    fn target_shape(encrypted_payload_lengths: &[usize]) -> TargetFlightShape {
        let start = Instant::now();
        let mut wire = server_hello();
        for &length in encrypted_payload_lengths {
            wire.extend_from_slice(&record(23, &vec![0x55; length]));
        }
        let limits = FlightLimits::new(128 * 1024, 32, 16 * 1024, 4096).unwrap();
        let mut flight = UndecidedTargetFlight::new(
            limits,
            FlightLifetime::new(start + Duration::from_secs(1), CancellationToken::new()),
        );
        flight.ingest_at(start, &wire).unwrap();
        flight.authenticate_at(start).unwrap().into_shape()
    }

    #[test]
    fn target_capacity_accounts_for_per_record_tls13_overhead() {
        let capacity = TargetHandshakeCapacity::from_shape(&target_shape(&[117, 217])).unwrap();
        assert_eq!(capacity.plaintext_capacity(), 300);
        assert_eq!(capacity.fit_for(301), HandshakeFit::NeedMore);
        assert_eq!(capacity.fit_for(300), HandshakeFit::Ready);
        assert_eq!(capacity.fit_for(1), HandshakeFit::Impossible);
    }

    #[test]
    fn encrypted_record_must_have_positive_plaintext_capacity() {
        let error = TargetHandshakeCapacity::from_shape(&target_shape(&[17])).unwrap_err();
        assert!(matches!(
            error,
            RuntimeError::TargetShape(_)
                | RuntimeError::InvalidTargetShape(
                    "encrypted target record has no plaintext capacity"
                )
        ));
    }
}
