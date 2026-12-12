// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded rustls/TCP owners; first-flight receipts are actual wire observations.

use super::{Config, IO, Shared, err, event, sha256, update};
use aws_lc_rs::digest::{Context, SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::{Value, json};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

const RECORD_LIMIT: usize = 18 * 1024;

#[derive(Default)]
struct ReceiptState {
    sent: Vec<u8>,
    length: Option<usize>,
    acknowledged: bool,
    released: bool,
    error: Option<String>,
}

#[derive(Default)]
pub(super) struct ReceiptGate {
    state: Mutex<ReceiptState>,
    changed: Condvar,
}

impl ReceiptGate {
    fn allowed_write(&self, input: &[u8]) -> io::Result<usize> {
        let mut state = self.state.lock().unwrap();
        if state.released || input.is_empty() {
            return Ok(input.len());
        }
        if state.length.is_none() {
            state.length = Some(record_length(input)?);
        }
        let deadline = Instant::now() + IO;
        loop {
            if let Some(error) = &state.error {
                return Err(io::Error::other(error.clone()));
            }
            let length = state.length.expect("record length inspected");
            if state.sent.len() < length {
                return Ok(input.len().min(length - state.sent.len()));
            }
            if state.acknowledged {
                state.released = true;
                return Ok(input.len());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "actual first-record receipt missing",
                ));
            }
            state = self.changed.wait_timeout(state, remaining).unwrap().0;
        }
    }

    fn sent(&self, bytes: &[u8]) {
        let mut state = self.state.lock().unwrap();
        if !state.released {
            state.sent.extend_from_slice(bytes);
        }
        self.changed.notify_all();
    }

    pub(super) fn acknowledge(&self, bytes: usize, hash: &str) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        let deadline = Instant::now() + IO;
        while state.length == Some(bytes) && state.sent.len() < bytes && state.error.is_none() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("target write-accounting receipt deadline".into());
            }
            state = self.changed.wait_timeout(state, remaining).unwrap().0;
        }
        let valid = state.length == Some(bytes)
            && state.sent.len() == bytes
            && sha256(&state.sent) == hash
            && bytes >= 9
            && state.sent[5] == 2;
        if !valid {
            return Err("actual received ServerHello differs from target wire prefix".into());
        }
        state.acknowledged = true;
        self.changed.notify_all();
        Ok(())
    }

    pub(super) fn abort(&self) {
        self.state.lock().unwrap().error = Some("owner stopped before receipt release".into());
        self.changed.notify_all();
    }

    pub(super) fn snapshot(&self) -> Value {
        let state = self.state.lock().unwrap();
        json!({"enabled":true,"record_bytes":state.length,"sent_bytes":state.sent.len(),
            "sent_sha256":sha256(&state.sent),"acknowledged":state.acknowledged,
            "released":state.released,"error":state.error})
    }
}

fn record_length(bytes: &[u8]) -> io::Result<usize> {
    if bytes.len() < 5 || bytes[..3] != [22, 3, 3] {
        return Err(io::Error::other(
            "first TLS record must be a ServerHello handshake record",
        ));
    }
    let length = 5 + usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
    if !(9..=RECORD_LIMIT).contains(&length) {
        return Err(io::Error::other(
            "first handshake record exceeds bounded receipt shape",
        ));
    }
    Ok(length)
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "Receipt selection, whole-flight selection and write outcomes are independent wire proofs"
)]
pub(super) struct Wire {
    pub(super) socket: TcpStream,
    shared: Shared,
    role: String,
    sequence: usize,
    gate: Option<Arc<ReceiptGate>>,
    local_ack: Option<Arc<ReceiptGate>>,
    receive_receipt: bool,
    received_prefix: Vec<u8>,
    received_length: Option<usize>,
    whole: bool,
    first_flight: Vec<u8>,
    accepted_chunks: Vec<usize>,
    socket_writes: Vec<usize>,
    flushed: bool,
    failed: bool,
    read: Context,
    written: Context,
    read_bytes: usize,
    written_bytes: usize,
}

impl Wire {
    fn new(
        socket: TcpStream,
        config: &Config,
        shared: Shared,
        sequence: usize,
        gate: Option<Arc<ReceiptGate>>,
        local_ack: Option<Arc<ReceiptGate>>,
    ) -> Result<Self, String> {
        socket.set_read_timeout(Some(IO)).map_err(err)?;
        socket.set_write_timeout(Some(IO)).map_err(err)?;
        socket.set_nodelay(true).map_err(err)?;
        let target = config.role == "app-target";
        Ok(Self {
            socket,
            shared,
            role: config.role.clone(),
            sequence,
            gate,
            local_ack,
            receive_receipt: !target && config.inner == "tls13" && config.first_flight == "receipt",
            received_prefix: Vec::new(),
            received_length: None,
            whole: target && config.first_flight == "whole-flight",
            first_flight: Vec::new(),
            accepted_chunks: Vec::new(),
            socket_writes: Vec::new(),
            flushed: false,
            failed: false,
            read: Context::new(&SHA256),
            written: Context::new(&SHA256),
            read_bytes: 0,
            written_bytes: 0,
        })
    }

    fn observe_prefix(&mut self, bytes: &[u8]) -> io::Result<()> {
        if !self.receive_receipt {
            return Ok(());
        }
        let remaining = self.received_length.unwrap_or(RECORD_LIMIT) - self.received_prefix.len();
        self.received_prefix
            .extend_from_slice(&bytes[..bytes.len().min(remaining)]);
        if self.received_length.is_none() && self.received_prefix.len() >= 5 {
            self.received_length = Some(record_length(&self.received_prefix)?);
        }
        if let Some(length) = self.received_length
            && self.received_prefix.len() >= length
        {
            self.received_prefix.truncate(length);
            let handshake_length = (usize::from(self.received_prefix[6]) << 16)
                | (usize::from(self.received_prefix[7]) << 8)
                | usize::from(self.received_prefix[8]);
            if self.received_prefix[5] != 2 || handshake_length + 9 != length {
                return Err(io::Error::other(
                    "received prefix is not one complete ServerHello",
                ));
            }
            let hash = sha256(&self.received_prefix);
            let receipt =
                json!({"bytes":length,"sha256":hash,"source":"actual application Wire::read"});
            update(&self.shared, "first_record", receipt.clone());
            if let Some(gate) = &self.local_ack {
                gate.acknowledge(length, &hash).map_err(io::Error::other)?;
            }
            event(&self.role, "FIRST_RECORD", self.sequence, receipt).map_err(io::Error::other)?;
            self.receive_receipt = false;
        }
        Ok(())
    }

    fn account_write(&mut self, bytes: &[u8]) {
        self.written.update(bytes);
        self.written_bytes += bytes.len();
    }

    fn flush_first_flight(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("failed first flight; replay forbidden"));
        }
        if self.flushed || self.first_flight.is_empty() {
            return self.socket.flush();
        }
        let mut offset = 0;
        while offset < self.first_flight.len() {
            let count = match self.socket.write(&self.first_flight[offset..]) {
                Ok(0) => {
                    self.failed = true;
                    return Err(io::ErrorKind::WriteZero.into());
                }
                Ok(count) => count,
                Err(error) => {
                    self.failed = true;
                    return Err(error);
                }
            };
            self.written
                .update(&self.first_flight[offset..offset + count]);
            self.written_bytes += count;
            self.socket_writes.push(count);
            offset += count;
        }
        if let Err(error) = self.socket.flush() {
            self.failed = true;
            return Err(error);
        }
        self.flushed = true;
        let records = tls_records(&self.first_flight)?;
        let complete = records
            .first()
            .is_some_and(|record| record["content_type"] == 22)
            && records
                .last()
                .is_some_and(|record| record["content_type"] == 23);
        if !complete {
            return Err(io::Error::other(
                "whole-flight does not contain complete TLS13 server flight",
            ));
        }
        update(
            &self.shared,
            "whole_flight",
            json!({"enabled":true,"flushed":true,"failed":false,
            "bytes":self.first_flight.len(),"sha256":sha256(&self.first_flight),"tls_records":records,
            "rustls_accepted_chunks":self.accepted_chunks,"actual_socket_write_counts":self.socket_writes,
            "physical_write_is_not_read_proof":true}),
        );
        Ok(())
    }

    fn snapshot(&self) -> Value {
        json!({"local":self.socket.local_addr().ok(),"peer":self.socket.peer_addr().ok(),
            "read_bytes":self.read_bytes,"written_bytes":self.written_bytes,
            "read_sha256":super::hex(self.read.clone().finish().as_ref()),
            "written_sha256":super::hex(self.written.clone().finish().as_ref())})
    }
}

fn tls_records(bytes: &[u8]) -> io::Result<Vec<Value>> {
    let mut records = Vec::new();
    let mut cursor = 0;
    while cursor < bytes.len() {
        if cursor + 5 > bytes.len() {
            return Err(io::Error::other("truncated first-flight TLS header"));
        }
        let end =
            cursor + 5 + usize::from(u16::from_be_bytes([bytes[cursor + 3], bytes[cursor + 4]]));
        if end > bytes.len() {
            return Err(io::Error::other("truncated first-flight TLS record"));
        }
        records.push(
            json!({"offset":cursor,"end":end,"content_type":bytes[cursor],"bytes":end-cursor}),
        );
        cursor = end;
    }
    Ok(records)
}

impl Read for Wire {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.socket.read(output)?;
        self.read.update(&output[..count]);
        self.read_bytes += count;
        self.observe_prefix(&output[..count])?;
        Ok(count)
    }
}

impl Write for Wire {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if self.whole && !self.flushed {
            if self.failed
                || self.first_flight.len() + input.len() > weneed_vision_core::MAX_FRAME_BODY_LEN
                || self.accepted_chunks.len() >= 64
            {
                self.failed = true;
                return Err(io::Error::other(
                    "first flight exceeds one bounded Vision frame",
                ));
            }
            self.first_flight.extend_from_slice(input);
            self.accepted_chunks.push(input.len());
            return Ok(input.len());
        }
        let limit = self
            .gate
            .as_ref()
            .map_or(Ok(input.len()), |gate| gate.allowed_write(input))?;
        let count = self.socket.write(&input[..limit])?;
        if let Some(gate) = &self.gate {
            gate.sent(&input[..count]);
        }
        self.account_write(&input[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.whole {
            self.flush_first_flight()
        } else {
            self.socket.flush()
        }
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        update(&self.shared, "wire", self.snapshot());
        if let Some(gate) = &self.gate {
            update(&self.shared, "first_record_gate", gate.snapshot());
        }
    }
}

pub(super) enum AppSocket {
    Plain(Wire),
    Client(StreamOwned<ClientConnection, Wire>),
    Server(StreamOwned<ServerConnection, Wire>),
}

impl AppSocket {
    pub(super) fn new(
        socket: TcpStream,
        config: &Config,
        shared: Shared,
        sequence: usize,
        gate: Option<Arc<ReceiptGate>>,
        local_ack: Option<Arc<ReceiptGate>>,
    ) -> Result<Self, String> {
        let wire = Wire::new(socket, config, shared, sequence, gate, local_ack)?;
        if config.inner == "none" {
            return Ok(Self::Plain(wire));
        }
        let (client, server) = tls_configs(config)?;
        if config.role == "app-target" {
            Ok(Self::Server(StreamOwned::new(
                ServerConnection::new(server).map_err(err)?,
                wire,
            )))
        } else {
            let connection =
                ClientConnection::new(client, ServerName::try_from("localhost").map_err(err)?)
                    .map_err(err)?;
            Ok(Self::Client(StreamOwned::new(connection, wire)))
        }
    }

    pub(super) fn version(&self) -> Option<u16> {
        let version = match self {
            Self::Plain(_) => return None,
            Self::Client(s) => s.conn.protocol_version(),
            Self::Server(s) => s.conn.protocol_version(),
        };
        version.map(u16::from)
    }

    pub(super) fn shutdown_write(&mut self) -> io::Result<()> {
        let tls = self.version().is_some();
        match self {
            Self::Plain(_) => {}
            Self::Client(s) => s.conn.send_close_notify(),
            Self::Server(s) => s.conn.send_close_notify(),
        }
        self.flush()?;
        if tls {
            let at = self
                .wire()
                .shared
                .lock()
                .unwrap()
                .started
                .elapsed()
                .as_millis();
            update(&self.wire().shared, "tls_close_notify_sent", json!(true));
            update(
                &self.wire().shared,
                "tls_close_notify_sent_at_ms",
                json!(at),
            );
        }
        self.wire().socket.shutdown(Shutdown::Write)?;
        let at = self
            .wire()
            .shared
            .lock()
            .unwrap()
            .started
            .elapsed()
            .as_millis();
        update(&self.wire().shared, "tcp_write_shutdown", json!(true));
        update(&self.wire().shared, "tcp_write_shutdown_at_ms", json!(at));
        Ok(())
    }

    pub(super) fn raw_eof(&mut self) -> io::Result<()> {
        let wire = match self {
            Self::Plain(wire) => wire,
            Self::Client(socket) => &mut socket.sock,
            Self::Server(socket) => &mut socket.sock,
        };
        let mut probe = [0; 1];
        if wire.read(&mut probe)? != 0 {
            return Err(io::Error::other(
                "unexpected raw TLS bytes after inner close_notify",
            ));
        }
        Ok(())
    }

    fn wire(&self) -> &Wire {
        match self {
            Self::Plain(s) => s,
            Self::Client(s) => &s.sock,
            Self::Server(s) => &s.sock,
        }
    }
}

impl Read for AppSocket {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(output),
            Self::Client(s) => s.read(output),
            Self::Server(s) => s.read(output),
        }
    }
}

impl Write for AppSocket {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(input),
            Self::Client(s) => s.write(input),
            Self::Server(s) => s.write(input),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Client(s) => s.flush(),
            Self::Server(s) => s.flush(),
        }
    }
}

fn tls_configs(config: &Config) -> Result<(Arc<ClientConfig>, Arc<ServerConfig>), String> {
    let cert = CertificateDer::from(fs::read(config.material.join("leaf.der")).map_err(err)?);
    let root = CertificateDer::from(fs::read(config.material.join("root.der")).map_err(err)?);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        fs::read(config.material.join("key.der")).map_err(err)?,
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let versions = if config.inner == "tls13" {
        vec![&rustls::version::TLS13]
    } else {
        vec![&rustls::version::TLS12]
    };
    let mut roots = RootCertStore::empty();
    roots.add(root).map_err(err)?;
    let mut client = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&versions)
        .map_err(err)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.resumption = rustls::client::Resumption::disabled();
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .map_err(err)?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(err)?;
    server.send_tls13_tickets = 0;
    Ok((Arc::new(client), Arc::new(server)))
}
