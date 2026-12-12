// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_reality_wire::{RealityCertificateVerification, RealityClientAuth, RealityMldsa65Verifier};
use rustls::client::{ClientHelloProfile, WebPkiServerVerifier};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ProtocolVersion, RootCertStore};

const IO_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) fn connect_xray(
    address: &OsStr,
    server_name: &OsStr,
    public_key: &OsStr,
    short_id: &OsStr,
) -> Result<(), Box<dyn Error>> {
    connect_xray_expect(
        address,
        server_name,
        public_key,
        short_id,
        RealityCertificateVerification::RealityAuthenticated,
        None,
    )
}

pub(crate) fn connect_xray_mldsa65(
    address: &OsStr,
    server_name: &OsStr,
    public_key: &OsStr,
    short_id: &OsStr,
    mldsa65_verify_key: &OsStr,
) -> Result<(), Box<dyn Error>> {
    connect_xray_expect(
        address,
        server_name,
        public_key,
        short_id,
        RealityCertificateVerification::RealityAuthenticated,
        Some(mldsa65_verify_key),
    )
}

pub(crate) fn connect_xray_fallback(
    address: &OsStr,
    server_name: &OsStr,
    public_key: &OsStr,
    short_id: &OsStr,
) -> Result<(), Box<dyn Error>> {
    connect_xray_expect(
        address,
        server_name,
        public_key,
        short_id,
        RealityCertificateVerification::WebPkiFallback,
        None,
    )
}

fn connect_xray_expect(
    address: &OsStr,
    server_name: &OsStr,
    public_key: &OsStr,
    short_id: &OsStr,
    expected_verification: RealityCertificateVerification,
    mldsa65_verify_key: Option<&OsStr>,
) -> Result<(), Box<dyn Error>> {
    connect_xray_expect_with_timeout(
        address,
        server_name,
        public_key,
        short_id,
        expected_verification,
        mldsa65_verify_key,
        IO_TIMEOUT,
    )
}

fn connect_xray_expect_with_timeout(
    address: &OsStr,
    server_name: &OsStr,
    public_key: &OsStr,
    short_id: &OsStr,
    expected_verification: RealityCertificateVerification,
    mldsa65_verify_key: Option<&OsStr>,
    handshake_timeout: Duration,
) -> Result<(), Box<dyn Error>> {
    let address = required_utf8(address, "address")?;
    let server_name = required_utf8(server_name, "server name")?;
    let public_key: [u8; 32] = decode_hex(required_utf8(public_key, "public key")?)?
        .try_into()
        .map_err(|value: Vec<u8>| format!("public key is {} bytes; expected 32", value.len()))?;
    let short_id = decode_hex(required_utf8(short_id, "short ID")?)?;
    if short_id.len() > 8 {
        return Err(format!("short ID is {} bytes; maximum is 8", short_id.len()).into());
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<RootCertStore>();
    let fallback =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()?;
    let auth = match mldsa65_verify_key {
        Some(path) => {
            let encoded = fs::read(path)?;
            let verifier = Arc::new(RealityMldsa65Verifier::from_bytes(&encoded)?);
            RealityClientAuth::new_with_mldsa65(
                [26, 6, 27],
                public_key,
                &short_id,
                verifier,
                fallback,
            )?
        }
        None => RealityClientAuth::new([26, 6, 27], public_key, &short_id, fallback)?,
    };
    let observer = auth.client_handshake_observer();
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(auth.certificate_verifier())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Chrome133)
        .with_client_hello_session_id_provider(auth.session_id_provider());
    let config = match observer {
        Some(observer) => config.with_client_handshake_observer(observer),
        None => config,
    };
    let server_name = ServerName::try_from(server_name.to_owned())?;
    let mut connection = ClientConnection::new(Arc::new(config), server_name)?;
    let mut socket = TcpStream::connect(address)?;
    let handshake_started = Instant::now();

    while connection.is_handshaking() {
        let remaining = handshake_timeout
            .checked_sub(handshake_started.elapsed())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| handshake_timeout_error(handshake_timeout))?;
        socket.set_read_timeout(Some(remaining))?;
        socket.set_write_timeout(Some(remaining))?;
        let (read, written) = match connection.complete_io(&mut socket) {
            Ok(progress) => progress,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(handshake_timeout_error(handshake_timeout).into());
            }
            Err(error) => return Err(error.into()),
        };
        if read == 0 && written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TLS handshake stopped making progress",
            )
            .into());
        }
    }
    if connection.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err("Xray interop did not negotiate TLS 1.3".into());
    }
    let verification = auth.verification_outcome();
    if verification != expected_verification {
        return Err(format!(
            "certificate verification used {verification:?}; expected {expected_verification:?}"
        )
        .into());
    }

    let cipher_suite = connection.negotiated_cipher_suite().map_or_else(
        || "unknown".to_owned(),
        |suite| format!("{:?}", suite.suite()),
    );
    let alpn = connection.alpn_protocol().map_or_else(
        || "none".to_owned(),
        |value| String::from_utf8_lossy(value).into_owned(),
    );
    println!(
        "Xray TLS 1.3 handshake complete; verification={verification:?}; cipher={cipher_suite}; alpn={alpn}"
    );
    Ok(())
}

fn handshake_timeout_error(timeout: Duration) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("TLS handshake exceeded {timeout:?}"),
    )
}

fn required_utf8<'a>(value: &'a OsStr, name: &str) -> Result<&'a str, Box<dyn Error>> {
    value
        .to_str()
        .ok_or_else(|| format!("{name} is not valid UTF-8").into())
}

fn decode_hex(input: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !input.len().is_multiple_of(2) {
        return Err("hex input has an odd number of digits".into());
    }
    let (pairs, _) = input.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|&[hi, lo]| {
            let high = hex_nibble(hi)?;
            let low = hex_nibble(lo)?;
            Ok((high << 4) | low)
        })
        .collect()
}

fn hex_nibble(value: u8) -> Result<u8, Box<dyn Error>> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => Err(format!("invalid hexadecimal digit 0x{value:02x}").into()),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    use super::*;

    const TEST_PUBLIC_KEY_HEX: &str =
        "ed79f2c6bb9ef5c04367343234e15484c5554554db39780d50a6a6bc6b82fa36";

    #[test]
    fn decodes_mixed_case_hex() {
        assert_eq!(decode_hex("00aBfF").unwrap(), [0x00, 0xab, 0xff]);
    }

    #[test]
    fn rejects_odd_or_invalid_hex() {
        assert!(decode_hex("0").is_err());
        assert!(decode_hex("zz").is_err());
    }

    #[test]
    fn silent_tls_peer_is_cancelled_by_handshake_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = OsString::from(listener.local_addr().unwrap().to_string());
        let (release_tx, release_rx) = mpsc::channel();
        let peer = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            drop(socket);
        });

        let started = Instant::now();
        let error = connect_xray_expect_with_timeout(
            &address,
            OsStr::new("www.cloudflare.com"),
            OsStr::new(TEST_PUBLIC_KEY_HEX),
            OsStr::new("1020304050607080"),
            RealityCertificateVerification::RealityAuthenticated,
            None,
            Duration::from_millis(100),
        )
        .unwrap_err();
        let elapsed = started.elapsed();
        let _ = release_tx.send(());
        peer.join().unwrap();

        let error = error.downcast_ref::<io::Error>().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(elapsed < Duration::from_secs(2), "elapsed: {elapsed:?}");
    }
}
