// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Crypto/verification regressions, independent of the wire comparator.
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rustls::client::ClientHelloProfile;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, Error, HandshakeKind, NamedGroup, RootCertStore, ServerConfig,
    ServerConnection,
};

const PROFILES: [ClientHelloProfile; 3] = [
    ClientHelloProfile::Chrome133,
    ClientHelloProfile::Firefox148,
    ClientHelloProfile::Safari26_3,
];

static ZLIB_CALLS: AtomicUsize = AtomicUsize::new(0);
#[derive(Debug)]
struct CountingZlib;
static COUNTING_ZLIB: CountingZlib = CountingZlib;
impl rustls::compress::CertDecompressor for CountingZlib {
    fn decompress(
        &self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), rustls::compress::DecompressionFailed> {
        ZLIB_CALLS.fetch_add(1, Ordering::SeqCst);
        rustls::compress::ZLIB_DECOMPRESSOR.decompress(input, output)
    }
    fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm {
        rustls::CertificateCompressionAlgorithm::Zlib
    }
}

fn pair(
    profile: ClientHelloProfile,
    group: Option<NamedGroup>,
    tls12: bool,
    trust: bool,
    name: &'static str,
    zlib: bool,
) -> (ClientConnection, ServerConnection) {
    let identity =
        rcgen::generate_simple_self_signed(vec!["example.com".into(), "127.0.0.1".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    if trust {
        roots.add(identity.cert.der().clone()).unwrap();
    }
    let mut client = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth()
    .with_client_hello_profile(profile);
    if zlib {
        for decompressor in &mut client.cert_decompressors {
            if decompressor.algorithm() == rustls::CertificateCompressionAlgorithm::Zlib {
                *decompressor = &COUNTING_ZLIB;
            }
        }
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if let Some(group) = group {
        provider
            .kx_groups
            .retain(|candidate| candidate.name() == group);
    }
    let versions = if tls12 {
        &[&rustls::version::TLS12][..]
    } else {
        &[&rustls::version::TLS13][..]
    };
    let mut server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into(),
        )
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    if zlib {
        server.cert_compressors = vec![rustls::compress::ZLIB_COMPRESSOR];
    }
    (
        ClientConnection::new(Arc::new(client), ServerName::try_from(name).unwrap()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

fn pump(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
    for _ in 0..32 {
        let mut moved = false;
        if client.wants_write() {
            let mut bytes = Vec::new();
            client.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                moved = true;
                server.read_tls(&mut bytes.as_slice()).unwrap();
                server.process_new_packets()?;
            }
        }
        if server.wants_write() {
            let mut bytes = Vec::new();
            server.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                moved = true;
                client.read_tls(&mut bytes.as_slice()).unwrap();
                client.process_new_packets()?;
            }
        }
        if !moved {
            return Ok(());
        }
    }
    panic!("bounded in-memory TLS exchange did not become quiescent");
}

fn exchange(client: &mut ClientConnection, server: &mut ServerConnection) {
    pump(client, server).unwrap();
    assert!(!client.is_handshaking() && !server.is_handshaking());
    client.writer().write_all(b"browser to server\0").unwrap();
    server.writer().write_all(b"server to browser\xff").unwrap();
    pump(client, server).unwrap();
    let mut forward = [0; 18];
    let mut reverse = [0; 18];
    server.reader().read_exact(&mut forward).unwrap();
    client.reader().read_exact(&mut reverse).unwrap();
    assert_eq!(&forward, b"browser to server\0");
    assert_eq!(&reverse, b"server to browser\xff");
    client.send_close_notify();
    server.send_close_notify();
    pump(client, server).unwrap();
    assert_eq!(client.reader().read(&mut [0]).unwrap(), 0);
    assert_eq!(server.reader().read(&mut [0]).unwrap(), 0);
}

#[test]
fn browser_profiles_negotiate_all_real_initial_shares_and_transfer_data() {
    for profile in PROFILES {
        for group in [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
        ] {
            let (mut client, mut server) =
                pair(profile, Some(group), false, true, "example.com", false);
            exchange(&mut client, &mut server);
            assert_eq!(
                client.negotiated_key_exchange_group().unwrap().name(),
                group
            );
            let expected =
                if group == NamedGroup::secp256r1 && profile != ClientHelloProfile::Firefox148 {
                    HandshakeKind::FullWithHelloRetryRequest
                } else {
                    HandshakeKind::Full
                };
            assert_eq!(
                client.handshake_kind(),
                Some(expected),
                "{profile:?}/{group:?}"
            );
        }
    }
}

#[test]
fn browser_profiles_complete_hrr_to_a_not_yet_offered_share() {
    for profile in PROFILES {
        let (mut client, mut server) = pair(
            profile,
            Some(NamedGroup::secp384r1),
            false,
            true,
            "example.com",
            false,
        );
        exchange(&mut client, &mut server);
        assert_eq!(
            client.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
    }
}

#[test]
fn browser_profiles_complete_ordinary_tls12_with_modern_cipher_suites() {
    for profile in PROFILES {
        let (mut client, mut server) = pair(profile, None, true, true, "example.com", false);
        exchange(&mut client, &mut server);
        assert_eq!(
            client.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2)
        );
        assert_eq!(client.alpn_protocol(), Some(b"h2".as_slice()));
    }
}

#[test]
fn browser_profiles_validate_certificates_and_host_names() {
    for profile in PROFILES {
        for (trust, name) in [(false, "example.com"), (true, "other.example")] {
            let (mut client, mut server) = pair(profile, None, false, trust, name, false);
            assert!(
                matches!(
                    pump(&mut client, &mut server),
                    Err(Error::InvalidCertificate(_))
                ),
                "{profile:?}/{trust}/{name}"
            );
        }
    }
}

#[test]
fn browser_profiles_omit_sni_for_ip_but_still_verify_ip_identity() {
    for profile in PROFILES {
        let (mut client, mut server) = pair(profile, None, false, true, "127.0.0.1", false);
        exchange(&mut client, &mut server);
        assert_eq!(server.server_name(), None);
        for (trust, name) in [(true, "127.0.0.2"), (false, "127.0.0.1")] {
            let (mut client, mut server) = pair(profile, None, false, trust, name, false);
            assert!(
                matches!(
                    pump(&mut client, &mut server),
                    Err(Error::InvalidCertificate(_))
                ),
                "{profile:?}/{trust}/{name}"
            );
            assert_eq!(server.server_name(), None);
        }
    }
}

#[test]
fn browser_profiles_reject_early_data_enabled_after_selecting_the_profile() {
    for profile in PROFILES {
        let mut config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(profile);
        config.enable_early_data = true;
        assert!(
            matches!(ClientConnection::new(Arc::new(config), ServerName::try_from("example.com").unwrap()), Err(Error::General(message)) if message.contains("0-RTT"))
        );
    }
}

#[test]
fn firefox_and_safari_really_decompress_zlib_certificates() {
    for profile in [
        ClientHelloProfile::Firefox148,
        ClientHelloProfile::Safari26_3,
    ] {
        let before = ZLIB_CALLS.load(Ordering::SeqCst);
        let (mut client, mut server) = pair(profile, None, false, true, "example.com", true);
        exchange(&mut client, &mut server);
        assert!(
            ZLIB_CALLS.load(Ordering::SeqCst) > before,
            "client must decompress the actual compressed certificate"
        );
    }
}

#[test]
fn zstd_certificate_decoder_checks_independent_go_vector_and_malformed_frames() {
    let plain = include_bytes!("fixtures/browser-profiles/source.bin");
    let compressed = include_bytes!("fixtures/browser-profiles/zstd.bin");
    let decoder = rustls::compress::ZSTD_DECOMPRESSOR;
    let mut output = vec![0; plain.len()];
    decoder.decompress(compressed, &mut output).unwrap();
    assert_eq!(output, plain);
    for length in [plain.len() - 1, plain.len() + 1] {
        assert!(decoder
            .decompress(compressed, &mut vec![0; length])
            .is_err());
    }
    for cut in [0, 4, compressed.len() - 1] {
        assert!(decoder.decompress(&compressed[..cut], &mut output).is_err());
    }
    let mut trailing = compressed.to_vec();
    trailing.push(0);
    assert!(decoder.decompress(&trailing, &mut output).is_err());
    let concatenated = [compressed.as_slice(), compressed.as_slice()].concat();
    assert!(decoder.decompress(&concatenated, &mut output).is_err());
    let mut corrupt_checksum = compressed.to_vec();
    *corrupt_checksum.last_mut().unwrap() ^= 1;
    assert!(decoder.decompress(&corrupt_checksum, &mut output).is_err());
}

#[test]
fn enabling_profile_dependencies_does_not_change_default_compression_advertisement() {
    let provider = CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    assert_eq!(
        config
            .cert_decompressors
            .iter()
            .map(|dec| dec.algorithm())
            .collect::<Vec<_>>(),
        vec![rustls::CertificateCompressionAlgorithm::Brotli]
    );
}
