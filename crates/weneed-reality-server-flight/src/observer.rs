// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;

use crate::server_hello::ServerHelloDeframer;
use crate::{
    FlightError, TLS_MAX_PLAINTEXT_PAYLOAD, TLS_RECORD_HEADER_LEN, TLS13_MAX_CIPHERTEXT_PAYLOAD,
    TargetFlightShape, TargetRecordShape, TlsRecordContentType,
};

const TLS12_LEGACY_RECORD_VERSION: u16 = 0x0303;

pub(crate) struct TargetRecordObserver {
    header: [u8; TLS_RECORD_HEADER_LEN],
    header_len: usize,
    body: Vec<u8>,
    active_record: Option<(TlsRecordContentType, u16)>,
    records: Vec<TargetRecordShape>,
    max_records: usize,
    server_hello: ServerHelloDeframer,
}

impl TargetRecordObserver {
    pub(crate) fn new(max_records: usize, max_server_hello_bytes: usize) -> Self {
        Self {
            header: [0; TLS_RECORD_HEADER_LEN],
            header_len: 0,
            body: Vec::new(),
            active_record: None,
            records: Vec::new(),
            max_records,
            server_hello: ServerHelloDeframer::new(max_server_hello_bytes),
        }
    }

    pub(crate) fn push(&mut self, mut input: &[u8]) -> Result<usize, FlightError> {
        let records_before = self.records.len();
        while !input.is_empty() {
            if self.header_len < TLS_RECORD_HEADER_LEN {
                let take = (TLS_RECORD_HEADER_LEN - self.header_len).min(input.len());
                let Some((chunk, rest)) = input.split_at_checked(take) else {
                    break;
                };
                if let Some(dest) = self.header.get_mut(self.header_len..self.header_len + take) {
                    dest.copy_from_slice(chunk);
                }
                self.header_len += take;
                input = rest;
                if self.header_len < TLS_RECORD_HEADER_LEN {
                    continue;
                }
                self.begin_record()?;
            }

            let Some((content_type, payload_len)) = self.active_record else {
                return Err(FlightError::IncompleteRecordAtDecision);
            };
            let expected_body_len = usize::from(payload_len);
            let take = expected_body_len
                .saturating_sub(self.body.len())
                .min(input.len());
            let Some((chunk, rest)) = input.split_at_checked(take) else {
                break;
            };
            self.body.extend_from_slice(chunk);
            input = rest;
            if self.body.len() == expected_body_len {
                self.finish_record(content_type, payload_len)?;
            }
        }
        Ok(self.records.len() - records_before)
    }

    pub(crate) fn finish_eof(&self) -> Result<(), FlightError> {
        if self.header_len > 0 && self.header_len < TLS_RECORD_HEADER_LEN {
            return Err(FlightError::TruncatedRecordHeader {
                received: self.header_len,
            });
        }
        if let Some((_, payload_len)) = self.active_record {
            let expected_body_len = usize::from(payload_len);
            if self.header_len == TLS_RECORD_HEADER_LEN && self.body.len() < expected_body_len {
                return Err(FlightError::TruncatedRecordBody {
                    expected: expected_body_len,
                    received: self.body.len(),
                });
            }
        }
        self.server_hello.finish_eof()
    }

    pub(crate) fn is_record_boundary(&self) -> bool {
        self.header_len == 0
    }

    pub(crate) fn has_server_hello(&self) -> bool {
        self.server_hello.is_complete()
    }

    pub(crate) fn record_count(&self) -> usize {
        self.records.len()
    }

    pub(crate) fn next_record_read_limit(&self) -> usize {
        if self.header_len < TLS_RECORD_HEADER_LEN {
            TLS_RECORD_HEADER_LEN - self.header_len
        } else {
            let expected_body_len = self
                .active_record
                .map_or(0, |(_, payload_len)| usize::from(payload_len));
            debug_assert!(self.body.len() < expected_body_len);
            expected_body_len.saturating_sub(self.body.len())
        }
    }

    pub(crate) fn shape_snapshot(&self) -> Result<TargetFlightShape, FlightError> {
        if !self.is_record_boundary() {
            return Err(FlightError::IncompleteRecordAtDecision);
        }
        let server_hello = self
            .server_hello
            .shape()
            .cloned()
            .ok_or(FlightError::MissingServerHello)?;
        Ok(TargetFlightShape::new(
            Arc::from(self.records.clone()),
            server_hello,
        ))
    }

    pub(crate) fn into_shape(self) -> Result<TargetFlightShape, FlightError> {
        if !self.is_record_boundary() {
            return Err(FlightError::IncompleteRecordAtDecision);
        }
        let server_hello = self.server_hello.into_shape()?;
        Ok(TargetFlightShape::new(
            Arc::from(self.records),
            server_hello,
        ))
    }

    fn begin_record(&mut self) -> Result<(), FlightError> {
        let [raw_content_type, ver_hi, ver_lo, len_hi, len_lo] = self.header;
        let content_type = TlsRecordContentType::try_from(raw_content_type)?;
        let version = u16::from_be_bytes([ver_hi, ver_lo]);
        if version != TLS12_LEGACY_RECORD_VERSION {
            return Err(FlightError::InvalidRecordVersion(version));
        }
        let payload_len = u16::from_be_bytes([len_hi, len_lo]);
        let body_len = usize::from(payload_len);
        if body_len == 0 {
            return Err(FlightError::EmptyRecord);
        }
        let limit = match content_type {
            TlsRecordContentType::ApplicationData => TLS13_MAX_CIPHERTEXT_PAYLOAD,
            _ => TLS_MAX_PLAINTEXT_PAYLOAD,
        };
        if body_len > limit {
            return Err(FlightError::RecordTooLarge {
                content_type: raw_content_type,
                length: body_len,
                limit,
            });
        }
        if !self.server_hello.is_complete() && content_type != TlsRecordContentType::Handshake {
            return Err(FlightError::ExpectedServerHelloRecord(raw_content_type));
        }

        self.body.clear();
        self.body
            .try_reserve(body_len)
            .map_err(|_| FlightError::AllocationFailed)?;
        self.active_record = Some((content_type, payload_len));
        Ok(())
    }

    fn finish_record(
        &mut self,
        content_type: TlsRecordContentType,
        payload_len: u16,
    ) -> Result<(), FlightError> {
        if self.records.len() == self.max_records {
            return Err(FlightError::TooManyRecords {
                limit: self.max_records,
            });
        }
        if !self.server_hello.is_complete() {
            self.server_hello.push(&self.body)?;
        }
        self.records
            .try_reserve(1)
            .map_err(|_| FlightError::AllocationFailed)?;
        self.records
            .push(TargetRecordShape::new(content_type, payload_len));

        self.header_len = 0;
        self.active_record = None;
        self.body.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn growing_record_reserves_the_complete_body_before_reading_it() {
        let mut observer = TargetRecordObserver::new(4, 1024);
        observer.body = Vec::with_capacity(8);
        observer.header = [
            TlsRecordContentType::Handshake as u8,
            0x03,
            0x03,
            0x00,
            0x10,
        ];
        observer.header_len = TLS_RECORD_HEADER_LEN;

        observer.begin_record().unwrap();

        assert!(observer.body.capacity() >= 16);
    }
}
