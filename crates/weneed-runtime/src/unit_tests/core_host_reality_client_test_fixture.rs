// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

pub(super) fn client(server: SocketAddr) -> RealityClientStream {
    let key = [0x10,0x32,0x54,0x76,0x98,0xba,0xdc,0xfe,0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
        0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10,0x0f,0x1e,0x2d,0x3c,0x4b,0x5a,0x69,0x78];
    let public = weneed_vless_encryption::x25519_public_key(&key).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots),
        Arc::clone(&provider)).build().unwrap();
    let factory = weneed_transport_core::RealityClientConnectionFactory::new(
        [26,6,27], public, &[0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80], provider,
        verifier, Some(rustls::client::ClientHelloProfile::Chrome133)).unwrap();
    let deadlines = RealityClientDeadlinePolicy::new(Duration::from_secs(5),
        Duration::from_secs(2), Duration::from_secs(2), Duration::from_millis(10)).unwrap();
    let connector = RealityClientConnector::new(factory,
        ServerName::try_from("www.microsoft.com").unwrap().to_owned(), deadlines);
    let EstablishedRealityClient::RealityAuthenticated(stream) =
        connector.connect(server, CancellationToken::new()).unwrap() else {
        panic!("valid Reality client unexpectedly fell back")
    };
    stream
}
