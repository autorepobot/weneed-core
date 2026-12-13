// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded TLS component reference endpoint. It creates only the explicitly
//! requested owned IPv4 loopback connection/listener and reads synthetic keys.
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use rustls::client::{ClientHelloProfile, Resumption};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

use weneed_tls_certs::browser_tls as runtime_browser_tls;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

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

fn hex_bytes(data: &[u8]) -> String {
    let mut encoded = String::with_capacity(data.len() * 2);
    for byte in data {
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
        "randomized" | "randomizedHardened" => Some(ClientHelloProfile::Randomized),
        "randomizedStrongShare" => Some(ClientHelloProfile::RandomizedStrongShare),
        "none" => None,
        _ => return Err("profile outside declared scope".into()),
    })
}

fn client_config(profile: Option<ClientHelloProfile>) -> Result<ClientConfig> {
    let _ = std::hint::black_box(runtime_browser_tls::xhttp_client);
    let fingerprint = match profile {
        Some(ClientHelloProfile::Chrome133) => {
            Some(weneed_config_adapter::BrowserFingerprint::Chrome133)
        }
        Some(ClientHelloProfile::Firefox148) => {
            Some(weneed_config_adapter::BrowserFingerprint::Firefox148)
        }
        Some(ClientHelloProfile::Safari26_3) => {
            Some(weneed_config_adapter::BrowserFingerprint::Safari26_3)
        }
        Some(ClientHelloProfile::Golang1_26_8) => {
            Some(weneed_config_adapter::BrowserFingerprint::Golang1_26_8)
        }
        Some(ClientHelloProfile::Randomized) => {
            Some(weneed_config_adapter::BrowserFingerprint::Randomized)
        }
        Some(ClientHelloProfile::RandomizedStrongShare) => {
            Some(weneed_config_adapter::BrowserFingerprint::RandomizedStrongShare)
        }
        None => None,
        Some(_) => return Err("profile outside declared scope".into()),
    };
    let provider = runtime_browser_tls::provider(
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        fingerprint,
    )?;
    let mut roots = RootCertStore::empty();
    let ca = arg("--ca-der", "");
    if !ca.is_empty() {
        roots.add(CertificateDer::from(fs::read(ca)?))?;
    }
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config = runtime_browser_tls::apply(config, fingerprint, false);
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
    let version = requested_version()?;
    let versions = if version == rustls::ProtocolVersion::TLSv1_3 {
        &[&rustls::version::TLS13][..]
    } else {
        &[&rustls::version::TLS12][..]
    };
    let mut provider = rustls::crypto::aws_lc_rs::tls12_cbc_compatibility_provider()?;
    provider.cipher_suites.retain(|suite| {
        suite.version().version == version
            && (expected == 0 || u16::from(suite.suite()) == expected)
    });
    if provider.cipher_suites.is_empty() || (expected != 0 && provider.cipher_suites.len() != 1) {
        return Err("unsupported explicit component suite/version".into());
    }
    let cert = CertificateDer::from(fs::read(arg("--cert-der", ""))?);
    let ca = CertificateDer::from(fs::read(arg("--ca-der", ""))?);
    let key = PrivatePkcs8KeyDer::from(fs::read(arg("--key-der", ""))?);
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)?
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

fn emit_hello(name: String, selected_profile: Option<ClientHelloProfile>) -> Result<String> {
    let mut client = ClientConnection::new(
        Arc::new(client_config(selected_profile)?),
        ServerName::try_from(name)?,
    )?;
    while client.wants_write() {
        client.write_tls(&mut io::stdout())?;
    }
    Ok(String::new())
}

fn requested_version() -> Result<rustls::ProtocolVersion> {
    Ok(match arg("--version", "12").as_str() {
        "12" => rustls::ProtocolVersion::TLSv1_2,
        "13" => rustls::ProtocolVersion::TLSv1_3,
        _ => return Err("version outside declared scope".into()),
    })
}

fn record_peer_settings(receipt: &mut String, connection: &ClientConnection) -> std::fmt::Result {
    let settings = connection.peer_application_settings().map(hex_bytes);
    write!(
        receipt,
        ",\"peer_application_settings_hex\":{}",
        settings
            .as_ref()
            .map_or_else(|| "null".to_owned(), |settings| json(settings))
    )
}

fn run() -> Result<String> {
    let role = arg("--role", "client");
    let name = arg("--name", "wire.invalid");
    let selected_profile = profile(&arg("--profile", "go"))?;
    if role == "hello" {
        return emit_hello(name, selected_profile);
    }
    let suite_text = arg("--suite", "c013");
    let expected = u16::from_str_radix(suite_text.trim_start_matches("0x"), 16)?;
    let expected_version = requested_version()?;
    let version_number = u16::from(expected_version);
    let lengths = application_lengths()?;
    let mut receipt = format!(
        "\"role\":{},\"pid\":{},\"suite_requested\":{expected},\"profile\":{}",
        json(&role),
        std::process::id(),
        json(&arg("--profile", "go"))
    );
    if role == "client" {
        let tcp = TcpStream::connect_timeout(&address()?, Duration::from_secs(5))?;
        tcp.set_read_timeout(Some(Duration::from_secs(20)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(20)))?;
        println!(
            "{{\"event\":\"tcp_connected\",\"pid\":{},\"local_port\":{}}}",
            std::process::id(),
            tcp.local_addr()?.port()
        );
        io::stdout().flush()?;
        let mut stream = StreamOwned::new(
            ClientConnection::new(
                Arc::new(client_config(selected_profile)?),
                ServerName::try_from(name)?,
            )?,
            tcp,
        );
        stream.conn.complete_io(&mut stream.sock)?;
        let actual = u16::from(
            stream
                .conn
                .negotiated_cipher_suite()
                .ok_or("no negotiated suite")?
                .suite(),
        );
        if (expected != 0 && actual != expected)
            || stream.conn.protocol_version() != Some(expected_version)
            || stream.conn.is_handshaking()
        {
            return Err("actual version/suite/Finished mismatch".into());
        }
        record_peer_settings(&mut receipt, &stream.conn)?;
        let data = exchange(&mut stream, true, &lengths)?;
        stream.conn.send_close_notify();
        stream.flush()?;
        write!(
            receipt,
            ",\"version\":{version_number},\"cipher\":{actual},\"handshake_complete\":true,\"data\":{data},\"local_close_notify_flushed\":true,\"tcp_connect_calls\":1,\"tcp_accepted\":0"
        )?;
    } else if role == "server" {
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
        if (expected != 0 && actual != expected)
            || stream.conn.protocol_version() != Some(expected_version)
            || stream.conn.is_handshaking()
        {
            return Err("actual version/suite/Finished mismatch".into());
        }
        let data = exchange(&mut stream, false, &lengths)?;
        stream.conn.send_close_notify();
        stream.flush()?;
        write!(
            receipt,
            ",\"version\":{version_number},\"cipher\":{actual},\"handshake_complete\":true,\"data\":{data},\"local_close_notify_flushed\":true,\"tcp_connect_calls\":0,\"tcp_accepted\":1"
        )?;
    } else {
        return Err("unknown component role".into());
    }
    Ok(format!(
        "{{{receipt},\"success\":true,\"success_scope\":\"actual full explicitly requested TLS handshake, authenticated bidirectional application cases and local notify flush; no physical peer EOF claim\"}}"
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
