// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;

use crate::FlightError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TlsRecordContentType {
    ChangeCipherSpec = 20,
    Alert = 21,
    Handshake = 22,
    ApplicationData = 23,
}

impl TryFrom<u8> for TlsRecordContentType {
    type Error = FlightError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            20 => Ok(Self::ChangeCipherSpec),
            21 => Ok(Self::Alert),
            22 => Ok(Self::Handshake),
            23 => Ok(Self::ApplicationData),
            _ => Err(FlightError::InvalidRecordType(value)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetRecordShape {
    content_type: TlsRecordContentType,
    payload_len: u16,
}

impl TargetRecordShape {
    pub(crate) fn new(content_type: TlsRecordContentType, payload_len: u16) -> Self {
        Self {
            content_type,
            payload_len,
        }
    }

    #[must_use]
    pub fn content_type(self) -> TlsRecordContentType {
        self.content_type
    }

    #[must_use]
    pub fn payload_len(self) -> usize {
        usize::from(self.payload_len)
    }

    #[must_use]
    pub fn encoded_len(self) -> usize {
        crate::TLS_RECORD_HEADER_LEN + self.payload_len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHelloShape {
    cipher_suite: u16,
    session_id_len: u8,
    supported_version: u16,
    key_share_group: u16,
    extension_types: Arc<[u16]>,
}

impl ServerHelloShape {
    pub(crate) fn new(
        cipher_suite: u16,
        session_id_len: u8,
        supported_version: u16,
        key_share_group: u16,
        extension_types: Arc<[u16]>,
    ) -> Self {
        Self {
            cipher_suite,
            session_id_len,
            supported_version,
            key_share_group,
            extension_types,
        }
    }

    #[must_use]
    pub fn cipher_suite(&self) -> u16 {
        self.cipher_suite
    }

    #[must_use]
    pub fn session_id_len(&self) -> usize {
        usize::from(self.session_id_len)
    }

    #[must_use]
    pub fn supported_version(&self) -> u16 {
        self.supported_version
    }

    #[must_use]
    pub fn key_share_group(&self) -> u16 {
        self.key_share_group
    }

    #[must_use]
    pub fn extension_types(&self) -> &[u16] {
        &self.extension_types
    }
}

/// Immutable metadata published only after a complete record boundary and a
/// validated TLS 1.3 `ServerHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetFlightShape {
    records: Arc<[TargetRecordShape]>,
    server_hello: ServerHelloShape,
}

impl TargetFlightShape {
    pub(crate) fn new(records: Arc<[TargetRecordShape]>, server_hello: ServerHelloShape) -> Self {
        Self {
            records,
            server_hello,
        }
    }

    #[must_use]
    pub fn records(&self) -> &[TargetRecordShape] {
        &self.records
    }

    #[must_use]
    pub fn server_hello(&self) -> &ServerHelloShape {
        &self.server_hello
    }
}
