// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual socket receipts: retain the first outgoing record and bounded exact incoming CCS records.
use super::{Shared, err};
use aws_lc_rs::digest::{Context, SHA256};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::net::TcpStream;

const MAX_RECORD: usize = 16 * 1024 + 5;
const EXACT_CCS: [u8; 6] = [20, 3, 3, 0, 1, 1];
const MAX_CCS_RECORDS: usize = 64;

#[derive(Default)]
struct IncomingCcs {
    header: [u8; 5],
    header_bytes: usize,
    remaining: Option<usize>,
    candidate: bool,
    count: usize,
    captured: Vec<u8>,
    overflow: bool,
    error: Option<String>,
}
impl IncomingCcs {
    fn append(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() && self.error.is_none() {
            if self.remaining.is_none() {
                let count = (5 - self.header_bytes).min(bytes.len());
                self.header[self.header_bytes..self.header_bytes + count]
                    .copy_from_slice(&bytes[..count]);
                self.header_bytes += count;
                bytes = &bytes[count..];
                if self.header_bytes != 5 {
                    continue;
                }
                let length = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                if length > 16 * 1024 + 256 {
                    self.error = Some("incoming TLS record exceeds ciphertext bound".into());
                    return;
                }
                self.candidate = self.header == EXACT_CCS[..5];
                self.remaining = Some(length);
                if length == 0 {
                    self.finish_record();
                }
            } else if let Some(remaining) = self.remaining {
                let count = remaining.min(bytes.len());
                if self.candidate && bytes[0] != EXACT_CCS[5] {
                    self.candidate = false;
                }
                bytes = &bytes[count..];
                self.remaining = Some(remaining - count);
                if count == remaining {
                    self.finish_record();
                }
            }
        }
    }
    fn finish_record(&mut self) {
        if self.candidate {
            self.count = self.count.saturating_add(1);
            if self.captured.len() / EXACT_CCS.len() < MAX_CCS_RECORDS {
                self.captured.extend_from_slice(&EXACT_CCS);
            } else {
                self.overflow = true;
            }
        }
        self.header_bytes = 0;
        self.remaining = None;
        self.candidate = false;
    }
    fn verified_count(&self) -> usize {
        if self.error.is_none()
            && !self.overflow
            && self.captured.len() == self.count * EXACT_CCS.len()
        {
            self.count
        } else {
            0
        }
    }
    fn receipt(&self) -> Value {
        json!({"count":self.count,"captured_records":self.captured.len()/EXACT_CCS.len(),
            "capture_limit_records":MAX_CCS_RECORDS,"bytes":self.captured.len(),
            "bytes_hex":hex(&self.captured),"sha256":hex(aws_lc_rs::digest::digest(&SHA256,&self.captured).as_ref()),
            "overflow":self.overflow,"record_parser_error":self.error,
            "partial_header_bytes":self.header_bytes,"partial_payload_remaining":self.remaining,
            "match":"actual complete TLS records 140303000101; embedded payload bytes excluded"})
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    text
}

#[derive(Default)]
struct FirstRecord {
    bytes: Vec<u8>,
    length: Option<usize>,
    error: Option<String>,
}
impl FirstRecord {
    fn append(&mut self, mut bytes: &[u8]) {
        if self.error.is_some() {
            return;
        }
        if self.bytes.len() < 5 {
            let count = (5 - self.bytes.len()).min(bytes.len());
            self.bytes.extend_from_slice(&bytes[..count]);
            bytes = &bytes[count..];
            if self.bytes.len() == 5 {
                let length = 5 + usize::from(u16::from_be_bytes([self.bytes[3], self.bytes[4]]));
                if length > MAX_RECORD {
                    self.error = Some("first TLS record exceeds16KiB payload".into());
                    return;
                }
                self.length = Some(length);
            }
        }
        if let Some(length) = self.length {
            let count = (length - self.bytes.len()).min(bytes.len());
            self.bytes.extend_from_slice(&bytes[..count]);
        }
    }
    fn receipt(&self) -> Result<Value, String> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        if self.length != Some(self.bytes.len()) {
            return Err("first TLS record has not been fully written".into());
        }
        let hello = server_hello(&self.bytes);
        Ok(
            json!({"bytes":self.bytes.len(),"payload_bytes":self.bytes.len()-5,
            "bytes_hex":hex(&self.bytes),"sha256":hex(aws_lc_rs::digest::digest(&SHA256,&self.bytes).as_ref()),
            "content_type":self.bytes[0],"record_version":u16::from_be_bytes([self.bytes[1],self.bytes[2]]),
            "server_hello":hello.as_ref().ok(),"server_hello_parse_error":hello.as_ref().err()}),
        )
    }
}

fn take<'a>(bytes: &mut &'a [u8], length: usize) -> Result<&'a [u8], String> {
    if bytes.len() < length {
        return Err("truncated ServerHello field".into());
    }
    let (field, rest) = bytes.split_at(length);
    *bytes = rest;
    Ok(field)
}
fn number(bytes: &mut &[u8]) -> Result<u16, String> {
    let field = take(bytes, 2)?;
    Ok(u16::from_be_bytes([field[0], field[1]]))
}
fn server_hello(record: &[u8]) -> Result<Value, String> {
    if record.len() < 9 || record[0] != 22 || record[5] != 2 {
        return Err("first TLS record is not a ServerHello".into());
    }
    let length =
        (usize::from(record[6]) << 16) | (usize::from(record[7]) << 8) | usize::from(record[8]);
    if length + 9 != record.len() {
        return Err("ServerHello is fragmented or has trailing handshake bytes".into());
    }
    let mut bytes = &record[9..];
    let version = number(&mut bytes)?;
    take(&mut bytes, 32)?;
    let session_length = usize::from(take(&mut bytes, 1)?[0]);
    take(&mut bytes, session_length)?;
    let cipher = number(&mut bytes)?;
    take(&mut bytes, 1)?;
    let extension_length = usize::from(number(&mut bytes)?);
    let mut extensions = take(&mut bytes, extension_length)?;
    if !bytes.is_empty() {
        return Err("ServerHello extension length differs".into());
    }
    let (mut group, mut share, mut supported) = (None, None, None);
    while !extensions.is_empty() {
        let kind = number(&mut extensions)?;
        let length = usize::from(number(&mut extensions)?);
        let mut field = take(&mut extensions, length)?;
        match kind {
            43 => {
                if supported.is_some() || field.len() != 2 {
                    return Err("invalid ServerHello supported_version".into());
                }
                supported = Some(number(&mut field)?);
            }
            51 => {
                if group.is_some() {
                    return Err("duplicate ServerHello key_share".into());
                }
                group = Some(number(&mut field)?);
                let length = usize::from(number(&mut field)?);
                take(&mut field, length)?;
                if !field.is_empty() {
                    return Err("ServerHello key_share length differs".into());
                }
                share = Some(length);
            }
            _ => {}
        }
    }
    if supported != Some(0x0304) || group.is_none() || share.is_none() {
        return Err("ServerHello lacks real TLS13 supported_version/key_share".into());
    }
    Ok(
        json!({"message_len":length+4,"body_len":length,"legacy_version":version,
        "cipher_suite":cipher,"supported_version":supported,"key_share_group":group,"key_share_len":share}),
    )
}

pub(super) struct Wire {
    pub socket: TcpStream,
    first: FirstRecord,
    incoming_ccs: IncomingCcs,
    read_hash: Context,
    write_hash: Context,
    read: usize,
    written: usize,
    shared: std::sync::Arc<Shared>,
}
impl Wire {
    pub fn new(socket: TcpStream, shared: std::sync::Arc<Shared>) -> Self {
        Self {
            socket,
            first: FirstRecord::default(),
            incoming_ccs: IncomingCcs::default(),
            read_hash: Context::new(&SHA256),
            write_hash: Context::new(&SHA256),
            read: 0,
            written: 0,
            shared,
        }
    }
    pub fn first_record(&self) -> Result<Value, String> {
        self.first.receipt()
    }
    pub fn first_complete(&self) -> bool {
        self.first.length == Some(self.first.bytes.len())
    }
    pub fn verified_ccs_count(&self) -> usize {
        self.incoming_ccs.verified_count()
    }
    pub fn receipt(&self) -> Result<Value, String> {
        Ok(
            json!({"local":self.socket.local_addr().map_err(err)?,"peer":self.socket.peer_addr().map_err(err)?,
            "read":self.read,"written":self.written,"read_sha256":hex(self.read_hash.clone().finish().as_ref()),
            "written_sha256":hex(self.write_hash.clone().finish().as_ref()),
            "incoming_ccs_records":self.incoming_ccs.receipt()}),
        )
    }
    pub fn has_read(&self) -> bool {
        self.read != 0
    }
}
impl Read for Wire {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.socket.read(output)?;
        self.incoming_ccs.append(&output[..count]);
        self.read_hash.update(&output[..count]);
        self.read += count;
        self.shared.state.lock().unwrap().wire_read += count;
        Ok(count)
    }
}
impl Write for Wire {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let count = self.socket.write(input)?;
        self.first.append(&input[..count]);
        self.write_hash.update(&input[..count]);
        self.written += count;
        self.shared.state.lock().unwrap().wire_written += count;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incoming_ccs_receipt_requires_complete_records_at_actual_record_boundaries() {
        let mut captured = IncomingCcs::default();
        // A CCS-shaped sequence inside a handshake record is not a CCS record.
        let mut stream = vec![22, 3, 3, 0, 6];
        stream.extend_from_slice(&EXACT_CCS);
        stream.extend_from_slice(&EXACT_CCS);
        stream.extend_from_slice(&EXACT_CCS[..5]);
        for byte in &stream {
            captured.append(&[*byte]);
        }
        assert_eq!(captured.verified_count(), 1);
        captured.append(&EXACT_CCS[5..]);
        assert_eq!(captured.verified_count(), 2);
        let receipt = captured.receipt();
        assert_eq!(receipt["bytes_hex"], hex(&EXACT_CCS.repeat(2)));
        assert_eq!(receipt["bytes"], 12);
        assert_eq!(
            receipt["sha256"],
            hex(aws_lc_rs::digest::digest(&SHA256, &EXACT_CCS.repeat(2)).as_ref())
        );
        captured.append(&[20, 3, 3, 0, 1, 2]);
        captured.append(&[20, 3, 1, 0, 1, 1]);
        assert_eq!(captured.verified_count(), 2);
    }
    #[test]
    fn incoming_ccs_capture_overflow_or_malformed_records_disable_probe_witness() {
        let mut captured = IncomingCcs::default();
        captured.append(&EXACT_CCS.repeat(MAX_CCS_RECORDS + 1));
        assert_eq!(captured.captured.len(), MAX_CCS_RECORDS * EXACT_CCS.len());
        assert_eq!(captured.verified_count(), 0);
        assert_eq!(captured.receipt()["overflow"], true);
        let mut malformed = IncomingCcs::default();
        malformed.append(&EXACT_CCS.repeat(2));
        malformed.append(&[22, 3, 3, 0xff, 0xff]);
        assert_eq!(malformed.verified_count(), 0);
        assert!(malformed.receipt()["record_parser_error"].is_string());
    }
    fn record(share: u16) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&[0, 0x13, 1, 0]);
        let mut extensions = vec![0, 43, 0, 2, 3, 4, 0, 51];
        extensions.extend_from_slice(&(share + 4).to_be_bytes());
        extensions.extend_from_slice(&0x11ec_u16.to_be_bytes());
        extensions.extend_from_slice(&share.to_be_bytes());
        extensions.resize(extensions.len() + usize::from(share), 7);
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&extensions);
        let length = u16::try_from(body.len()).unwrap();
        let mut record = vec![22, 3, 3];
        record.extend_from_slice(&(length + 4).to_be_bytes());
        record.extend_from_slice(&[2, 0]);
        record.extend_from_slice(&length.to_be_bytes());
        record.extend_from_slice(&body);
        record
    }
    #[test]
    fn first_record_receipt_uses_only_actual_partial_write_bytes() {
        let record = record(1120);
        let mut captured = FirstRecord::default();
        for part in record.chunks(3) {
            captured.append(part);
        }
        captured.append(&[23, 3, 3, 0, 0]);
        let receipt = captured.receipt().unwrap();
        assert_eq!(receipt["bytes"], record.len());
        assert_eq!(receipt["bytes_hex"], hex(&record));
        assert_eq!(receipt["server_hello"]["key_share_group"], 0x11ec);
        assert_eq!(receipt["server_hello"]["key_share_len"], 1120);
        assert_eq!(receipt["server_hello"]["message_len"], record.len() - 5);
    }
    #[test]
    fn fragmented_server_hello_and_oversized_record_are_rejected() {
        let mut record = record(1120);
        record.truncate(1024);
        record[3..5].copy_from_slice(&1019_u16.to_be_bytes());
        let mut captured = FirstRecord::default();
        captured.append(&record);
        let receipt = captured.receipt().unwrap();
        assert!(receipt["server_hello"].is_null());
        assert!(
            receipt["server_hello_parse_error"]
                .as_str()
                .unwrap()
                .contains("fragmented")
        );
        let mut oversized = FirstRecord::default();
        oversized.append(&[22, 3, 3, 0xff, 0xff]);
        assert!(oversized.receipt().unwrap_err().contains("exceeds"));
    }
}
