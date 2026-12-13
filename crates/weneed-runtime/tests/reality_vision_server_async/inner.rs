// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real TLS application sockets and bounded streaming wire receipts for the fixture.
use super::fixture::{IO, bound, err, sha256};
use aws_lc_rs::digest::{Context, SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::{Value, json};
use std::cell::Cell;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
pub(super) struct WireTotals {
    read: AtomicUsize,
    written: AtomicUsize,
    traces: Mutex<Vec<Value>>,
}
impl WireTotals {
    pub fn snapshot(&self) -> Value {
        json!({"read":self.read.load(Ordering::SeqCst),"written":self.written.load(Ordering::SeqCst),"closed":self.traces.lock().unwrap().len()})
    }
    pub fn traces(&self) -> Vec<Value> {
        self.traces.lock().unwrap().clone()
    }
}
pub(super) struct Wire {
    socket: TcpStream,
    read_timeout: Cell<Option<Duration>>,
    read: Context,
    written: Context,
    read_len: usize,
    written_len: usize,
    totals: Arc<WireTotals>,
}
impl Wire {
    fn new(socket: TcpStream, totals: Arc<WireTotals>) -> Result<Self, String> {
        bound(&socket)?;
        Ok(Self {
            socket,
            read_timeout: Cell::new(Some(IO)),
            read: Context::new(&SHA256),
            written: Context::new(&SHA256),
            read_len: 0,
            written_len: 0,
            totals,
        })
    }
}
impl Read for Wire {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.socket.read(output)?;
        self.read.update(&output[..count]);
        self.read_len += count;
        self.totals.read.fetch_add(count, Ordering::SeqCst);
        Ok(count)
    }
}
impl Write for Wire {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let count = self.socket.write(input)?;
        self.written.update(&input[..count]);
        self.written_len += count;
        self.totals.written.fetch_add(count, Ordering::SeqCst);
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
impl Drop for Wire {
    fn drop(&mut self) {
        let hex = |digest: &[u8]| {
            use std::fmt::Write as _;
            let mut output = String::with_capacity(digest.len() * 2);
            for byte in digest {
                write!(&mut output, "{byte:02x}").expect("writing hexadecimal to String");
            }
            output
        };
        let mut traces = self.totals.traces.lock().unwrap();
        // The fixture enforces <=1000 connections before constructing a Wire.
        assert!(traces.len() < 1000, "wire receipt capacity exceeded");
        traces.push(json!({"local":self.socket.local_addr().ok(),"peer":self.socket.peer_addr().ok(),
            "read":self.read_len,"written":self.written_len,
            "read_sha256":hex(self.read.clone().finish().as_ref()),"written_sha256":hex(self.written.clone().finish().as_ref())}));
    }
}

#[derive(Clone)]
pub(super) struct TlsConfigs {
    pub client: Arc<ClientConfig>,
    pub server: Arc<ServerConfig>,
}
impl TlsConfigs {
    pub fn load(directory: &Path, observation: bool) -> Result<Self, String> {
        let cert = CertificateDer::from(fs::read(directory.join("leaf.der")).map_err(err)?);
        let root = CertificateDer::from(fs::read(directory.join("root.der")).map_err(err)?);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            fs::read(directory.join("key.der")).map_err(err)?,
        ));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(root).map_err(err)?;
        let mut client = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(err)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.resumption = rustls::client::Resumption::disabled();
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(err)?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .map_err(err)?;
        server.send_tls13_tickets = 0;
        if observation {
            server.max_fragment_size = Some(1024);
        }
        Ok(Self {
            client: Arc::new(client),
            server: Arc::new(server),
        })
    }
}

pub(super) enum AppSocket {
    Plain(Wire),
    Client(StreamOwned<ClientConnection, Wire>),
    Server(StreamOwned<ServerConnection, Wire>),
}
impl AppSocket {
    pub fn plain(socket: TcpStream, totals: Arc<WireTotals>) -> Result<Self, String> {
        Ok(Self::Plain(Wire::new(socket, totals)?))
    }
    pub fn client(
        socket: TcpStream,
        config: Arc<ClientConfig>,
        totals: Arc<WireTotals>,
    ) -> Result<Self, String> {
        let connection =
            ClientConnection::new(config, ServerName::try_from("localhost").map_err(err)?)
                .map_err(err)?;
        Ok(Self::Client(StreamOwned::new(
            connection,
            Wire::new(socket, totals)?,
        )))
    }
    pub fn server(
        socket: TcpStream,
        config: Arc<ServerConfig>,
        totals: Arc<WireTotals>,
    ) -> Result<Self, String> {
        Ok(Self::Server(StreamOwned::new(
            ServerConnection::new(config).map_err(err)?,
            Wire::new(socket, totals)?,
        )))
    }
    fn wire(&self) -> &Wire {
        match self {
            Self::Plain(w) => w,
            Self::Client(s) => &s.sock,
            Self::Server(s) => &s.sock,
        }
    }
    fn wire_mut(&mut self) -> &mut Wire {
        match self {
            Self::Plain(w) => w,
            Self::Client(s) => &mut s.sock,
            Self::Server(s) => &mut s.sock,
        }
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.wire().socket.local_addr()
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.wire().socket.peer_addr()
    }
    pub fn wire_counts(&self) -> Value {
        json!({"local":self.wire().socket.local_addr().ok(),"read":self.wire().read_len,"written":self.wire().written_len})
    }
    pub fn set_read_timeout(&self, duration: Option<Duration>) -> io::Result<()> {
        self.wire().socket.set_read_timeout(duration)?;
        self.wire().read_timeout.set(duration);
        Ok(())
    }
    pub fn set_write_timeout(&self, duration: Option<Duration>) -> io::Result<()> {
        self.wire().socket.set_write_timeout(duration)
    }
    pub fn observation_flight_abandoned(&self) -> bool {
        matches!(self,Self::Server(s) if s.conn.is_handshaking() && s.sock.written_len>0)
    }
    pub fn shutdown(&mut self, how: Shutdown) -> io::Result<()> {
        if how == Shutdown::Write {
            match self {
                Self::Plain(_) => {}
                Self::Client(s) => s.conn.send_close_notify(),
                Self::Server(s) => s.conn.send_close_notify(),
            }
            self.flush()?;
        }
        self.wire().socket.shutdown(how)
    }
    pub fn raw_eof(&mut self) -> Result<(), String> {
        if self.wire().read_timeout.get() != Some(IO) {
            match self.set_read_timeout(Some(IO)) {
                Ok(()) => {}
                // macOS/XNU returns EINVAL for setsockopt(SO_RCVTIMEO) on a
                // post-FIN socket; keep enforcing the strict raw EOF read below.
                Err(error)
                    if cfg!(target_os = "macos")
                        && error.kind() == io::ErrorKind::InvalidInput => {}
                Err(error) => return Err(err(error)),
            }
        }
        let mut tail = [0; 1];
        if self.wire_mut().read(&mut tail).map_err(err)? != 0 {
            return Err("unexpected raw bytes after inner TLS end".into());
        }
        Ok(())
    }
}
impl Read for AppSocket {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(w) => w.read(output),
            Self::Client(s) => s.read(output),
            Self::Server(s) => s.read(output),
        }
    }
}
impl Write for AppSocket {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(w) => w.write(input),
            Self::Client(s) => s.write(input),
            Self::Server(s) => s.write(input),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(w) => w.flush(),
            Self::Client(s) => s.flush(),
            Self::Server(s) => s.flush(),
        }
    }
}

pub(super) fn generate_material(directory: &Path) -> Result<(), String> {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, date_time_ymd,
    };
    fs::create_dir(directory).map_err(err)?;
    let mut ca = CertificateParams::new(Vec::<String>::new()).map_err(err)?;
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca.not_before = date_time_ymd(2020, 1, 1);
    ca.not_after = date_time_ymd(2040, 1, 1);
    let issuer =
        CertifiedIssuer::self_signed(ca, KeyPair::generate().map_err(err)?).map_err(err)?;
    let mut leaf =
        CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).map_err(err)?;
    leaf.not_before = date_time_ymd(2020, 1, 1);
    leaf.not_after = date_time_ymd(2040, 1, 1);
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    // Valid non-critical private extension supplies genuine observation flight capacity.
    let mut extension = vec![4, 0x82, 0x10, 0];
    extension.extend_from_slice(&[0; 4096]);
    leaf.custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 55555, 30],
            extension,
        ));
    let key = KeyPair::generate().map_err(err)?;
    let leaf = leaf.signed_by(&key, &issuer).map_err(err)?;
    for (name, bytes) in [
        ("root.der", issuer.der().as_ref()),
        ("leaf.der", leaf.der().as_ref()),
        ("key.der", key.serialize_der().as_slice()),
    ] {
        fs::write(directory.join(name), bytes).map_err(err)?;
    }
    super::fixture::save(
        &directory.join("identity.json"),
        &json!({"test_only":true,"root_sha256":sha256(issuer.der()),"leaf_sha256":sha256(leaf.der()),"private_extension_bytes":4100,"validity":"2020..2040"}),
    )
}
