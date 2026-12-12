// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

use weneed_reality_server_flight::{TargetFlightShape, TlsRecordContentType};
use rustls::server::ServerHandshakeFlightShape;

/// A rejected target-flight shape.
#[derive(Debug)]
pub enum ShapeAdapterError {
    /// The observed records do not form a TLS 1.3 initial server flight.
    InvalidPattern(&'static str),
    /// Rustls rejected a target-derived encrypted-record shape.
    Rustls(rustls::Error),
}

impl fmt::Display for ShapeAdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPattern(reason) => write!(f, "invalid target-flight shape: {reason}"),
            Self::Rustls(error) => write!(f, "Rustls rejected target-flight shape: {error}"),
        }
    }
}

impl std::error::Error for ShapeAdapterError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPattern(_) => None,
            Self::Rustls(error) => Some(error),
        }
    }
}

/// Converts a complete, caller-bounded target observation into the narrow
/// Rustls encrypted-handshake-flight shape.
///
/// The caller, not this function and not the incremental parser, decides when
/// target observation is complete. This adapter validates only the immutable
/// record pattern: one or more plaintext `ServerHello` handshake records, an
/// optional compatibility CCS, then one or more encrypted
/// `application_data` records. Only the encrypted record lengths cross the
/// Rustls hook boundary.
///
/// # Errors
///
/// Returns [`ShapeAdapterError::InvalidPattern`] for a shape that cannot be an
/// initial TLS 1.3 server flight, or [`ShapeAdapterError::Rustls`] when the
/// encrypted lengths cannot safely contain a Rustls handshake flight.
pub fn rustls_server_handshake_shape(
    target: &TargetFlightShape,
) -> Result<ServerHandshakeFlightShape, ShapeAdapterError> {
    let mut saw_handshake = false;
    let mut saw_ccs = false;
    let mut saw_encrypted = false;
    let mut encrypted_lengths = Vec::new();

    for record in target.records() {
        match record.content_type() {
            TlsRecordContentType::Handshake if !saw_ccs && !saw_encrypted => {
                saw_handshake = true;
            }
            TlsRecordContentType::ChangeCipherSpec
                if saw_handshake && !saw_ccs && !saw_encrypted =>
            {
                saw_ccs = true;
            }
            TlsRecordContentType::ApplicationData if saw_handshake => {
                saw_encrypted = true;
                encrypted_lengths.push(record.encoded_len());
            }
            TlsRecordContentType::Handshake => {
                return Err(ShapeAdapterError::InvalidPattern(
                    "plaintext handshake record appears after CCS or encrypted records",
                ));
            }
            TlsRecordContentType::ChangeCipherSpec => {
                return Err(ShapeAdapterError::InvalidPattern(
                    "CCS is duplicated or appears outside the plaintext prefix",
                ));
            }
            TlsRecordContentType::ApplicationData => {
                return Err(ShapeAdapterError::InvalidPattern(
                    "encrypted record appears before a complete ServerHello prefix",
                ));
            }
            TlsRecordContentType::Alert => {
                return Err(ShapeAdapterError::InvalidPattern(
                    "alert record appears in the observed initial flight",
                ));
            }
        }
    }

    if !saw_handshake {
        return Err(ShapeAdapterError::InvalidPattern(
            "flight has no plaintext ServerHello record",
        ));
    }
    if !saw_encrypted {
        return Err(ShapeAdapterError::InvalidPattern(
            "flight has no encrypted handshake records",
        ));
    }

    ServerHandshakeFlightShape::new(encrypted_lengths).map_err(ShapeAdapterError::Rustls)
}
