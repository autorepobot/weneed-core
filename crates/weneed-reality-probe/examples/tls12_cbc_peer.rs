// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded TLS component reference endpoint. It creates only the explicitly
//! requested owned IPv4 loopback connection/listener and reads synthetic keys.
use std::cell::RefCell;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use rustls::client::{ClientHelloProfile, Resumption};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct RecordingStream {
    inner: TcpStream,
    received: Rc<RefCell<Vec<u8>>>,
}

impl Read for RecordingStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buf)?;
        let mut received = self.received.borrow_mut();
        if received.len() < 65_536 {
            let take = (65_536 - received.len()).min(read);
            received.extend_from_slice(&buf[..take]);
        }
        Ok(read)
    }
}

impl Write for RecordingStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn server_hello_ems(bytes: &[u8]) -> Result<(u16, bool)> {
    let mut records = 0usize;
    let mut handshake = Vec::new();
    while records + 5 <= bytes.len() {
        let content_type = bytes[records];
        let len = usize::from(u16::from_be_bytes([bytes[records + 3], bytes[records + 4]]));
        if records + 5 + len > bytes.len() {
            break;
        }
        if content_type == 22 {
            handshake.extend_from_slice(&bytes[records + 5..records + 5 + len]);
        }
        records += 5 + len;
    }

    let mut offset = 0usize;
    while offset + 4 <= handshake.len() {
        let kind = handshake[offset];
        let len = ((handshake[offset + 1] as usize) << 16)
            | ((handshake[offset + 2] as usize) << 8)
            | handshake[offset + 3] as usize;
        if offset + 4 + len > handshake.len() {
            break;
        }
        if kind == 2 {
            let body = &handshake[offset + 4..offset + 4 + len];
            if body.len() < 38 {
                return Err("short ServerHello".into());
            }
            let session = usize::from(body[34]);
            let mut at = 35 + session;
            if at + 5 > body.len() {
                return Err("short ServerHello suite/extensions".into());
            }
            let suite = u16::from_be_bytes([body[at], body[at + 1]]);
            at += 3;
            if at == body.len() {
                return Ok((suite, false));
            }
            let extensions_len = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
            at += 2;
            if at + extensions_len != body.len() {
                return Err("bad ServerHello extension length".into());
            }
            let end = at + extensions_len;
            let mut ems = false;
            while at < end {
                if at + 4 > end {
                    return Err("truncated ServerHello extension".into());
                }
                let extension = u16::from_be_bytes([body[at], body[at + 1]]);
                let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
                at += 4;
                if at + len > end {
                    return Err("truncated ServerHello extension body".into());
                }
                if extension == 23 && len == 0 {
                    ems = true;
                }
                at += len;
            }
            return Ok((suite, ems));
        }
        offset += 4 + len;
    }
    Err("no complete ServerHello in bounded public handshake log".into())
}

fn arg(name: &str, default: &str) -> String {
    let args: Vec<_> = std::env::args().collect();
    args.iter()
        .position(|a| a == name)
        .map_or_else(|| default.to_owned(), |i| args[i + 1].clone())
}

fn json(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 32 => write!(out, "\\u{:04x}", u32::from(c)).unwrap(),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn hash(data: &[u8]) -> String {
    let mut encoded = String::with_capacity(64);
    for byte in digest::digest(&digest::SHA256, data).as_ref() {
        write!(encoded, "{byte:02x}").unwrap();
    }
    encoded
}

fn payload(n: usize, seed: usize) -> Vec<u8> {
    (0..n)
        .map(|i| u8::try_from((i * 29 + seed) % 251).unwrap())
        .collect()
}

fn write_frame(stream: &mut (impl Write + ?Sized), bytes: &[u8]) -> io::Result<()> {
    stream.write_all(&u32::try_from(bytes.len()).unwrap().to_be_bytes())?;
    stream.write_all(bytes)?;
    stream.flush()
}

fn read_frame(stream: &mut (impl Read + ?Sized), expected: usize) -> Result<Vec<u8>> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    if usize::try_from(u32::from_be_bytes(header))? != expected {
        return Err("frame length mismatch".into());
    }
    let mut data = vec![0u8; expected];
    stream.read_exact(&mut data)?;
    Ok(data)
}

fn exchange(
    stream: &mut (impl Read + Write + ?Sized),
    client: bool,
    lengths: &[usize],
) -> Result<String> {
    let mut rows = Vec::new();
    for (index, &n) in lengths.iter().enumerate() {
        let first = payload(n, 7 + index);
        let second = payload(n, 103 + index);
        if client {
            write_frame(stream, &first)?;
            if read_frame(stream, n)? != first {
                return Err("client echo mismatch".into());
            }
            let received = read_frame(stream, n)?;
            if received != second {
                return Err("server-origin payload mismatch".into());
            }
            write_frame(stream, &received)?;
        } else {
            let received = read_frame(stream, n)?;
            if received != first {
                return Err("client-origin payload mismatch".into());
            }
            write_frame(stream, &received)?;
            write_frame(stream, &second)?;
            if read_frame(stream, n)? != second {
                return Err("server echo mismatch".into());
            }
        }
        rows.push(format!("{{\"length\":{n},\"client_origin_sha256\":{},\"server_origin_sha256\":{},\"both_echoes_verified\":true}}",json(&hash(&first)),json(&hash(&second))));
    }
    Ok(format!("[{}]", rows.join(",")))
}

fn address() -> Result<SocketAddr> {
    let address: SocketAddr = arg("--addr", "127.0.0.1:39120").parse()?;
    if !address.is_ipv4() || address.ip().to_string() != "127.0.0.1" {
        return Err("owned IPv4 loopback only".into());
    }
    Ok(address)
}

fn profile(name: &str) -> Result<Option<ClientHelloProfile>> {
    Ok(match name {
        "go" => Some(ClientHelloProfile::Golang1_26_8),
        "chrome" => Some(ClientHelloProfile::Chrome133),
        "firefox" => Some(ClientHelloProfile::Firefox148),
        "safari" => Some(ClientHelloProfile::Safari26_3),
        "none" => None,
        _ => return Err("profile outside declared scope".into()),
    })
}

fn client_config(profile: Option<ClientHelloProfile>) -> Result<ClientConfig> {
    let provider = if profile == Some(ClientHelloProfile::Golang1_26_8) {
        rustls::crypto::aws_lc_rs::golang_1_26_8_provider()?
    } else {
        match arg("--provider", "compatibility").as_str() {
            "default" => rustls::crypto::aws_lc_rs::default_provider(),
            "legacy" => rustls::crypto::aws_lc_rs::tls12_legacy_compatibility_provider()?,
            "compatibility" | "cbc" => {
                rustls::crypto::aws_lc_rs::tls12_cbc_compatibility_provider()?
            }
            _ => return Err("unknown explicit provider".into()),
        }
    };
    let mut roots = RootCertStore::empty();
    let ca = arg("--ca-der", "");
    if !ca.is_empty() {
        roots.add(CertificateDer::from(fs::read(ca)?))?;
    }
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_root_certificates(roots);
    let client_cert = arg("--client-cert-der", "");
    let mut config = if client_cert.is_empty() {
        builder.with_no_client_auth()
    } else {
        let mut chain = vec![CertificateDer::from(fs::read(client_cert)?)];
        let client_ca = arg("--client-ca-der", "");
        if !client_ca.is_empty() {
            chain.push(CertificateDer::from(fs::read(client_ca)?));
        }
        let key = PrivatePkcs8KeyDer::from(fs::read(arg("--client-key-der", ""))?);
        builder.with_client_auth_cert(chain, key.into())?
    };
    if let Some(profile) = profile {
        config = config.with_client_hello_profile(profile);
    }
    let alpn = arg("--alpn", "http/1.1");
    if alpn != "template" {
        config.alpn_protocols = if alpn.is_empty() {
            vec![]
        } else {
            alpn.split(',').map(|s| s.as_bytes().to_vec()).collect()
        };
    }
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

fn server_config(expected: u16) -> Result<ServerConfig> {
    let mut provider = match arg("--provider", "compatibility").as_str() {
        "legacy" => rustls::crypto::aws_lc_rs::tls12_legacy_compatibility_provider()?,
        "compatibility" | "cbc" => rustls::crypto::aws_lc_rs::tls12_cbc_compatibility_provider()?,
        _ => return Err("unknown explicit server provider".into()),
    };
    provider
        .cipher_suites
        .retain(|s| u16::from(s.suite()) == expected);
    if provider.cipher_suites.len() != 1 {
        return Err("unsupported explicit component suite".into());
    }
    let cert = CertificateDer::from(fs::read(arg("--cert-der", ""))?);
    let ca = CertificateDer::from(fs::read(arg("--ca-der", ""))?);
    let key = PrivatePkcs8KeyDer::from(fs::read(arg("--key-der", ""))?);
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS12])?
        .with_no_client_auth()
        .with_single_cert(vec![cert, ca], key.into())?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

fn application_lengths() -> Result<Vec<usize>> {
    let lengths: Vec<usize> = arg(
        "--lengths",
        "0,1,15,16,17,31,32,255,256,257,16383,16384,16385,65536",
    )
    .split(',')
    .map(str::parse)
    .collect::<std::result::Result<_, _>>()?;
    if lengths.len() > 32 || lengths.iter().any(|&n| n > 65536) {
        return Err("application fixture bound exceeded".into());
    }
    Ok(lengths)
}

fn protocol(suite: u16) -> rustls::ProtocolVersion {
    if suite & 0xff00 == 0x1300 {
        rustls::ProtocolVersion::TLSv1_3
    } else {
        rustls::ProtocolVersion::TLSv1_2
    }
}

fn run_client(
    profile: Option<ClientHelloProfile>,
    name: String,
    expected: u16,
    expected_version: u16,
    lengths: &[usize],
    receipt: &mut String,
) -> Result<()> {
    let tcp = TcpStream::connect_timeout(&address()?, Duration::from_secs(5))?;
    tcp.set_read_timeout(Some(Duration::from_secs(20)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(20)))?;
    println!(
        "{{\"event\":\"tcp_connected\",\"pid\":{},\"local_port\":{}}}",
        std::process::id(),
        tcp.local_addr()?.port()
    );
    io::stdout().flush()?;
    let received = Rc::new(RefCell::new(Vec::new()));
    let recording = RecordingStream {
        inner: tcp,
        received: Rc::clone(&received),
    };
    let mut stream = StreamOwned::new(
        ClientConnection::new(
            Arc::new(client_config(profile)?),
            ServerName::try_from(name)?,
        )?,
        recording,
    );
    stream.conn.complete_io(&mut stream.sock)?;
    let actual = u16::from(
        stream
            .conn
            .negotiated_cipher_suite()
            .ok_or("no negotiated suite")?
            .suite(),
    );
    if actual != expected
        || stream.conn.protocol_version() != Some(protocol(expected))
        || stream.conn.is_handshaking()
    {
        return Err("actual version/suite/Finished mismatch".into());
    }
    let (server_suite, server_ems) = server_hello_ems(&received.borrow())?;
    if server_suite != expected {
        return Err("ServerHello ID differs from negotiated/requested suite".into());
    }
    let data = exchange(&mut stream, true, lengths)?;
    stream.conn.send_close_notify();
    stream.flush()?;
    write!(
        receipt,
        ",\"version\":{expected_version},\"cipher\":{actual},\"server_ems\":{server_ems},\"handshake_complete\":true,\"data\":{data},\"local_close_notify_flushed\":true,\"tcp_connect_calls\":1,\"tcp_accepted\":0"
    )?;
    Ok(())
}

fn run_server(
    expected: u16,
    expected_version: u16,
    lengths: &[usize],
    receipt: &mut String,
) -> Result<()> {
    let config = server_config(expected)?;
    let listener = TcpListener::bind(address()?)?;
    println!("{{\"event\":\"ready\",\"pid\":{}}}", std::process::id());
    io::stdout().flush()?;
    let (tcp, _) = listener.accept()?;
    drop(listener);
    println!("{{\"event\":\"accepted\",\"pid\":{}}}", std::process::id());
    io::stdout().flush()?;
    tcp.set_read_timeout(Some(Duration::from_secs(20)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(20)))?;
    let mut stream = StreamOwned::new(ServerConnection::new(Arc::new(config))?, tcp);
    stream.conn.complete_io(&mut stream.sock)?;
    let actual = u16::from(
        stream
            .conn
            .negotiated_cipher_suite()
            .ok_or("no negotiated suite")?
            .suite(),
    );
    if actual != expected
        || stream.conn.protocol_version() != Some(protocol(expected))
        || stream.conn.is_handshaking()
    {
        return Err("actual version/suite/Finished mismatch".into());
    }
    let data = exchange(&mut stream, false, lengths)?;
    stream.conn.send_close_notify();
    stream.flush()?;
    write!(
        receipt,
        ",\"version\":{expected_version},\"cipher\":{actual},\"handshake_complete\":true,\"data\":{data},\"local_close_notify_flushed\":true,\"tcp_connect_calls\":0,\"tcp_accepted\":1"
    )?;
    Ok(())
}

fn run() -> Result<String> {
    let role = arg("--role", "client");
    let name = arg("--name", "wire.invalid");
    let selected_profile = profile(&arg("--profile", "go"))?;
    if role == "hello" {
        let mut client = ClientConnection::new(
            Arc::new(client_config(selected_profile)?),
            ServerName::try_from(name)?,
        )?;
        while client.wants_write() {
            client.write_tls(&mut io::stdout())?;
        }
        return Ok(String::new());
    }
    let expected = u16::from_str_radix(arg("--suite", "c013").trim_start_matches("0x"), 16)?;
    let expected_version = if expected & 0xff00 == 0x1300 { 772 } else { 771 };
    let lengths = application_lengths()?;
    let mut receipt = format!(
        "\"role\":{},\"pid\":{},\"suite_requested\":{expected},\"profile\":{}",
        json(&role),
        std::process::id(),
        json(&arg("--profile", "go"))
    );
    match role.as_str() {
        "client" => run_client(
            selected_profile,
            name,
            expected,
            expected_version,
            &lengths,
            &mut receipt,
        )?,
        "server" => run_server(expected, expected_version, &lengths, &mut receipt)?,
        _ => return Err("unknown component role".into()),
    }
    Ok(format!(
        "{{{receipt},\"success\":true,\"success_scope\":\"actual full TLS{} handshake, authenticated bidirectional application cases and local notify flush; no physical peer EOF claim\"}}",
        if expected_version == 772 { "1.3" } else { "1.2" }
    ))
}

fn main() {
    let report = arg("--report", "");
    let (result, code) = match run() {
        Ok(s) => (s, 0),
        Err(e) => {
            eprintln!("{e:?}");
            (
                format!(
                    "{{\"success\":false,\"error\":{}}}",
                    json(&format!("{e:?}"))
                ),
                1,
            )
        }
    };
    if !result.is_empty() {
        if !report.is_empty() {
            let mut f = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(report)
                .expect("new report path");
            f.write_all(result.as_bytes()).unwrap();
            f.write_all(b"\n").unwrap();
        }
        println!("{result}");
    }
    if code != 0 {
        std::process::exit(code);
    }
}
