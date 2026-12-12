// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded, socket-free interoperability tool. Stdin/stdout carry TLS bytes;
//! diagnostics and receipts never enter the TLS stream. No TestMain/listener.
use std::fs;
use std::io::{self, Read, Write};
use std::sync::Arc;

use rustls::client::ClientHelloProfile;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
};

struct Stdio;
#[derive(Debug)]
struct FixtureTime;
impl weneed_reality_wire::UnixTimeSource for FixtureTime {
    fn unix_seconds(&self) -> Result<u64, weneed_reality_wire::UnixTimeError> {
        Ok(1_700_000_000)
    }
}
impl Read for Stdio {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        io::stdin().read(bytes)
    }
}
impl Write for Stdio {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        io::stdout().write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}
fn argument(name: &str, default: &str) -> String {
    let args: Vec<_> = std::env::args().collect();
    args.iter()
        .position(|arg| arg == name)
        .map_or_else(|| default.to_owned(), |at| args[at + 1].clone())
}
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    encoded
}
fn group(name: &str) -> NamedGroup {
    match name {
        "x25519mlkem768" => NamedGroup::X25519MLKEM768,
        "p256mlkem768" => NamedGroup::secp256r1MLKEM768,
        "p384mlkem1024" => NamedGroup::secp384r1MLKEM1024,
        "x25519" => NamedGroup::X25519,
        "p256" => NamedGroup::secp256r1,
        "p384" => NamedGroup::secp384r1,
        "p521" => NamedGroup::secp521r1,
        _ => panic!("unsupported group"),
    }
}
fn retry(sid: &[u8], selected: Option<NamedGroup>) -> Vec<u8> {
    let random = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    let mut body = vec![3, 3];
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(sid);
    body.extend_from_slice(&[0x13, 1, 0]);
    let mut exts = vec![0, 43, 0, 2, 3, 4];
    if let Some(group) = selected {
        exts.extend_from_slice(&[0, 51, 0, 2]);
        exts.extend_from_slice(&u16::from(group).to_be_bytes());
    }
    exts.extend_from_slice(&[0, 44, 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
    body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![2];
    hs.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut record = vec![22, 3, 3];
    record.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
    record.extend_from_slice(&hs);
    record
}
type Negotiated = (u16, String, String, String);
type ToolResult<T> = Result<T, Box<dyn std::error::Error>>;
fn emit_hello(
    provider: rustls::crypto::CryptoProvider,
    alpn: Vec<Vec<u8>>,
    name: String,
) -> ToolResult<()> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Golang1_26_8);
    config.alpn_protocols = alpn;
    if argument("--reality", "false") == "true" {
        // Public RFC7748 Bob key; this tool never reads workspace keys.
        let public = [
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4,
            0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14,
            0x6f, 0x88, 0x2b, 0x4f,
        ];
        config = config.with_client_hello_session_id_provider(Arc::new(
            weneed_reality_wire::RealitySessionIdProvider::with_time_source(
                [26, 6, 27],
                public,
                &[0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80],
                Arc::new(FixtureTime),
            )?,
        ));
    }
    let mut client = ClientConnection::new(Arc::new(config), ServerName::try_from(name)?)?;
    let mut first = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut first)?;
    }
    io::stdout().write_all(&first)?;
    let requested = argument("--retry-group", "");
    if !requested.is_empty() {
        let selected = if requested == "cookie-only" {
            None
        } else {
            Some(group(&requested))
        };
        let hrr = retry(&first[44..76], selected);
        client.read_tls(&mut hrr.as_slice())?;
        client.process_new_packets()?;
        while client.wants_write() {
            client.write_tls(&mut io::stdout())?;
        }
    }
    Ok(())
}
fn exchange_client(
    provider: rustls::crypto::CryptoProvider,
    cert: CertificateDer<'static>,
    alpn: Vec<Vec<u8>>,
    name: String,
    exchange: usize,
    stream: &mut Stdio,
) -> ToolResult<Negotiated> {
    Ok({
        let mut roots = RootCertStore::empty();
        roots.add(cert)?;
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
            .with_root_certificates(roots)
            .with_no_client_auth()
            .with_client_hello_profile(ClientHelloProfile::Golang1_26_8);
        config.alpn_protocols = alpn;
        let mut client = ClientConnection::new(Arc::new(config), ServerName::try_from(name)?)?;
        client.complete_io(&mut *stream)?;
        let payload: Vec<u8> = (0..exchange)
            .map(|n| u8::try_from(n % 251).unwrap())
            .collect();
        client.writer().write_all(&payload)?;
        while client.wants_write() {
            client.write_tls(&mut *stream)?;
        }
        stream.flush()?;
        let mut echoed = vec![0; exchange];
        let mut at = 0;
        while at < exchange {
            match client.reader().read(&mut echoed[at..]) {
                Ok(0) => return Err("EOF before echo".into()),
                Ok(n) => at += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    client.complete_io(&mut *stream)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        if echoed != payload {
            return Err("echo mismatch".into());
        }
        client.send_close_notify();
        while client.wants_write() {
            client.write_tls(&mut *stream)?;
        }
        stream.flush()?;
        (
            client
                .negotiated_key_exchange_group()
                .map_or(0, |g| u16::from(g.name())),
            format!("{:?}", client.handshake_kind()),
            format!("{:?}", client.protocol_version()),
            hex(client.alpn_protocol().unwrap_or_default()),
        )
    })
}
fn exchange_server(
    mut provider: rustls::crypto::CryptoProvider,
    cert: CertificateDer<'static>,
    alpn: Vec<Vec<u8>>,
    exchange: usize,
    stream: &mut Stdio,
) -> ToolResult<Negotiated> {
    Ok({
        let selected = group(&argument("--group", "x25519mlkem768"));
        provider.kx_groups.retain(|g| g.name() == selected);
        let versions = if argument("--version", "13") == "12" {
            vec![&rustls::version::TLS12]
        } else {
            vec![&rustls::version::TLS13]
        };
        let key = PrivatePkcs8KeyDer::from(fs::read(argument("--key-der", ""))?);
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&versions)?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())?;
        config.alpn_protocols = alpn;
        let mut server = ServerConnection::new(Arc::new(config))?;
        server.complete_io(&mut *stream)?;
        let mut payload = vec![0; exchange];
        let mut at = 0;
        while at < exchange {
            match server.reader().read(&mut payload[at..]) {
                Ok(0) => return Err("EOF before data".into()),
                Ok(n) => at += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    server.complete_io(&mut *stream)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        server.writer().write_all(&payload)?;
        server.send_close_notify();
        while server.wants_write() {
            server.write_tls(&mut *stream)?;
        }
        stream.flush()?;
        (
            server
                .negotiated_key_exchange_group()
                .map_or(0, |g| u16::from(g.name())),
            format!("{:?}", server.handshake_kind()),
            format!("{:?}", server.protocol_version()),
            hex(server.alpn_protocol().unwrap_or_default()),
        )
    })
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mode = argument("--mode", "client");
    let provider = rustls::crypto::aws_lc_rs::golang_1_26_8_provider()?;
    let alpn = argument("--alpn", "");
    let alpn: Vec<Vec<u8>> = if alpn.is_empty() {
        Vec::new()
    } else {
        alpn.split(',').map(|s| s.as_bytes().to_vec()).collect()
    };
    let name = argument("--name", "example.com");
    if mode == "hello" {
        return emit_hello(provider, alpn, name);
    }
    let cert = CertificateDer::from(fs::read(argument("--cert-der", ""))?);
    let exchange: usize = argument("--exchange", "32").parse()?;
    if exchange > 4096 {
        return Err("exchange must be <=4096".into());
    }
    let mut stream = Stdio;
    let (negotiated, kind, version, negotiated_alpn) = match mode.as_str() {
        "client" => exchange_client(provider, cert, alpn, name, exchange, &mut stream)?,
        "server" => exchange_server(provider, cert, alpn, exchange, &mut stream)?,
        _ => return Err("mode must be hello/client/server".into()),
    };
    let report = argument("--report", "");
    let receipt = format!(
        "{{\"group\":{negotiated},\"kind\":\"{kind}\",\"version\":\"{version}\",\"alpn_hex\":\"{negotiated_alpn}\",\"exchange\":{exchange},\"tcp_connections\":0,\"success\":true}}\n"
    );
    if report.is_empty() {
        eprint!("{receipt}");
    } else {
        fs::write(report, receipt)?;
    }
    Ok(())
}
