#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

use std::env;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::agreement::{PrivateKey, X25519};
use rustls::client::ClientHelloProfile;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use weneed_reality_wire::{RealitySessionIdProvider, UnixTimeError, UnixTimeSource};

mod connect;

const SERVER_PRIVATE_KEY: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];
const SHORT_ID: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
const TIMESTAMP: u64 = 1_751_234_567;
const TLS_RECORD_HEADER_LEN: usize = 5;

#[derive(Debug)]
struct FixedTime;

impl UnixTimeSource for FixedTime {
    fn unix_seconds(&self) -> Result<u64, UnixTimeError> {
        Ok(TIMESTAMP)
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments = env::args_os().skip(1).collect::<Vec<_>>();
    match arguments.as_slice() {
        [flag] if flag == "--help" || flag == "-h" => {
            println!("Weneed Core REALITY probe\n{}", usage());
            Ok(())
        }
        [flag] if flag == "--version" || flag == "-V" => {
            println!("Weneed Core {} (REALITY probe)", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        [command, output] if command == "emit-auth-client-hello" => {
            emit_auth_client_hello(Path::new(output), None)
        }
        [command, output] if command == "emit-chrome133-auth-client-hello" => {
            emit_auth_client_hello(Path::new(output), Some(ClientHelloProfile::Chrome133))
        }
        [command, output] if command == "emit-randomized-auth-client-hello" => {
            emit_auth_client_hello(Path::new(output), Some(ClientHelloProfile::Randomized))
        }
        [command, address, server_name, public_key, short_id] if command == "connect-xray" => {
            connect::connect_xray(address, server_name, public_key, short_id)
        }
        [command, address, server_name, public_key, short_id]
            if command == "connect-xray-fallback" =>
        {
            connect::connect_xray_fallback(address, server_name, public_key, short_id)
        }
        [
            command,
            address,
            server_name,
            public_key,
            short_id,
            mldsa65_verify_key,
        ] if command == "connect-xray-mldsa65" => connect::connect_xray_mldsa65(
            address,
            server_name,
            public_key,
            short_id,
            mldsa65_verify_key,
        ),
        _ => Err(usage().into()),
    }
}

fn usage() -> &'static str {
    "usage:\n  weneed-reality-probe emit-auth-client-hello <output-path>\n  weneed-reality-probe emit-chrome133-auth-client-hello <output-path>\n  weneed-reality-probe emit-randomized-auth-client-hello <output-path>\n  weneed-reality-probe connect-xray <host:port> <server-name> <public-key-hex> <short-id-hex>\n  weneed-reality-probe connect-xray-fallback <host:port> <server-name> <public-key-hex> <short-id-hex>\n  weneed-reality-probe connect-xray-mldsa65 <host:port> <server-name> <public-key-hex> <short-id-hex> <mldsa65-verify-key-path>"
}

fn emit_auth_client_hello(
    output: &Path,
    profile: Option<ClientHelloProfile>,
) -> Result<(), Box<dyn Error>> {
    let private_key = PrivateKey::from_private_key(&X25519, &SERVER_PRIVATE_KEY)?;
    let server_public_key: [u8; 32] = private_key
        .compute_public_key()?
        .as_ref()
        .try_into()
        .map_err(|_| "X25519 public key is not 32 bytes")?;
    let provider = RealitySessionIdProvider::with_time_source(
        [26, 6, 27],
        server_public_key,
        &SHORT_ID,
        Arc::new(FixedTime),
    )?;
    let profile_versions = [&rustls::version::TLS13, &rustls::version::TLS12];
    let default_versions = [&rustls::version::TLS13];
    let versions = match profile {
        Some(_) => profile_versions.as_slice(),
        None => default_versions.as_slice(),
    };
    let crypto_provider = if profile.is_some_and(ClientHelloProfile::is_randomized) {
        Arc::new(rustls::crypto::aws_lc_rs::randomized_provider())
    } else {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    };
    let config = ClientConfig::builder_with_provider(crypto_provider)
    .with_protocol_versions(versions)?
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth();
    let config = match profile {
        Some(profile) => config.with_client_hello_profile(profile),
        None => config,
    };
    let config = Arc::new(config.with_client_hello_session_id_provider(Arc::new(provider)));
    let server_name = ServerName::try_from("www.microsoft.com")?.to_owned();
    let mut connection = ClientConnection::new(config, server_name)?;
    let mut record = Vec::new();
    connection.write_tls(&mut record)?;

    let payload = single_handshake_record_payload(&record)?;
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(output, payload)?;
    println!("wrote {} bytes to {}", payload.len(), output.display());
    Ok(())
}

fn single_handshake_record_payload(record: &[u8]) -> Result<&[u8], Box<dyn Error>> {
    let Some((&[content_type, _, _, len_hi, len_lo], payload)) =
        record.split_first_chunk::<TLS_RECORD_HEADER_LEN>()
    else {
        return Err("Rustls did not emit a TLS handshake record".into());
    };
    if content_type != 22 {
        return Err("Rustls did not emit a TLS handshake record".into());
    }
    let payload_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    if payload.len() != payload_len {
        return Err("Rustls emitted an unexpected number of TLS records".into());
    }
    Ok(payload)
}
