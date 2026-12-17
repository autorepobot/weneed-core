// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_reality_server_runtime::{HandshakeFit, RuntimeError};

fn chrome_h1(short_id: &str) -> RealityClientConnector {
    configured_connector(
        "chrome",
        public_key(),
        None,
        short_id,
        PlatformNetwork::default(),
        &[b"http/1.1"],
    )
}

#[test]
fn h2_only_dest_alert_never_establishes_a_proxy_or_webpki_fallback() {
    for (short_id, fallback) in [("1020304050607080", false), ("0000000000000000", true)] {
        let (target_listener, target) = listener();
        let dest = Peer::spawn(move |cancel| {
            let mut io = accept(&target_listener, &cancel).unwrap();
            let mut tls = ServerConnection::new(ordinary_server(Some(b"h2"))).unwrap();
            loop {
                assert_ne!(tls.read_tls(&mut io).unwrap(), 0);
                if let Err(error) = tls.process_new_packets() {
                    assert_eq!(error, rustls::Error::NoApplicationProtocol);
                    break;
                }
            }
            assert!(tls.wants_write());
            while tls.wants_write() {
                tls.write_tls(&mut io).unwrap();
            }
            io.shutdown(std::net::Shutdown::Write).unwrap();
            drain_closed_socket(&mut io).unwrap();
        });
        let mut server = RealityServer::bind(
            &reality_plan(target, false),
            target,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let peer = Peer::spawn(move |cancel| {
            // TLS 1.3 emits ServerHello before the encrypted ALPN alert.
            // An authenticated session cannot fit its handshake into that alert.
            match server.accept(cancel).unwrap().handshake() {
                Err(RuntimeError::UnexpectedEof("target flight before routing decision"))
                    if !fallback => {}
                Ok(AcceptedConnection::Fallback(session)) if fallback => {
                    session.relay().unwrap();
                }
                Err(err) => panic!("unexpected observation failure: {err:?}"),
                Ok(_) => panic!("incorrect routing for fallback={fallback}"),
            }
        });
        let result = chrome_h1(short_id).connect(address, CancellationToken::new());
        let () = dest.join();
        let () = peer.join();
        let Err(error) = result else {
            panic!("H2-only target established a connection");
        };
        match error {
            RealityClientRuntimeError::Tls(rustls::Error::AlertReceived(
                rustls::AlertDescription::NoApplicationProtocol,
            )) if fallback => {}
            RealityClientRuntimeError::UnexpectedHandshakeEof if !fallback => {}
            RealityClientRuntimeError::Io { source, .. } if !fallback => assert!(matches!(
                source.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            )),
            other => panic!("unexpected client result for fallback={fallback}: {other:?}"),
        }
    }
}

fn small_cert_target() -> Arc<ServerConfig> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.serial_number = Some(1_u64.into());
    let cert = params.self_signed(&key).unwrap();
    assert!(cert.der().len() < ORDINARY_LEAF.len());
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

fn pending_records(tls: &mut ServerConnection) -> Vec<u8> {
    let mut wire = Vec::new();
    while tls.wants_write() {
        assert_ne!(tls.write_tls(&mut wire).unwrap(), 0);
    }
    wire
}

fn records(mut wire: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        if wire.is_empty() {
            return None;
        }
        let length = 5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        let (record, rest) = wire.split_at(length);
        wire = rest;
        Some(record)
    })
}

#[test]
fn chrome_h1_without_alps_fits_real_target_record_lengths_and_bounds_mldsa65() {
    let small = small_cert_target();
    for (name, target, proof, expected) in [
        (
            "ordinary",
            ordinary_server(Some(b"http/1.1")),
            false,
            HandshakeFit::Ready,
        ),
        ("small", small.clone(), false, HandshakeFit::Ready),
        ("small with proof", small, true, HandshakeFit::NeedMore),
        (
            "ML-DSA-65",
            large_observation_server_config(),
            true,
            HandshakeFit::Ready,
        ),
    ] {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 8443));
        let runtime = RealityServer::prepare_with_alpn_profile(
            &reality_plan(address, proof),
            address,
            RealityServerAlpnProfile::None,
        )
        .unwrap()
        .into_runtime();
        let connector = chrome_h1("1020304050607080");
        let mut client = connector
            .factory
            .lease()
            .unwrap()
            .into_connection(connector.server_name.clone())
            .unwrap();
        let mut hello = Vec::new();
        client.connection_mut().write_tls(&mut hello).unwrap();
        assert_eq!(super::super::tests::client_hello_alps(&hello), None);
        let mut dest = ServerConnection::new(target).unwrap();
        assert_eq!(dest.read_tls(&mut hello.as_slice()).unwrap(), hello.len());
        dest.process_new_packets().unwrap();
        assert_eq!(dest.alpn_protocol(), Some(b"http/1.1".as_slice()));
        let flight = pending_records(&mut dest);

        let lifetime = runtime
            .connection_lifetime_at(Instant::now(), CancellationToken::new())
            .unwrap();
        let mut parser = runtime.client_hello_accumulator().unwrap();
        parser.push(&hello).unwrap();
        let (parsed, wire) = parser.into_parts().unwrap();
        let auth = runtime
            .authenticate_at(&parsed, runtime.unix_time_now().unwrap())
            .unwrap()
            .unwrap();
        let prepared = runtime
            .prepare_authenticated(&auth, &wire, &lifetime)
            .unwrap();
        let mut observation = runtime.observation(&lifetime);
        let mut lengths = Vec::new();
        for record in records(&flight) {
            observation.ingest_at(Instant::now(), record).unwrap();
            if record[0] == 23 {
                lengths.push(record.len());
            }
            if prepared.observation_progress(&observation).unwrap() == HandshakeFit::Ready {
                break;
            }
        }
        assert_ne!(lengths, Vec::<usize>::new());
        assert_eq!(
            prepared.observation_progress(&observation).unwrap(),
            expected,
            "{name}"
        );
        if expected == HandshakeFit::Ready {
            let shape = prepared
                .finish_observation(observation, Instant::now())
                .unwrap();
            let mut shaped = prepared.into_shaped_connection(shape, &wire).unwrap();
            let local = pending_records(&mut shaped);
            let actual: Vec<_> = records(&local)
                .filter(|r| r[0] == 23)
                .map(<[u8]>::len)
                .collect();
            assert_eq!(actual, lengths, "{name}");
        }
    }
}
