// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the actual reload cutover with a blocked replacement record.
use super::*;
use base64ct::{Base64UrlUnpadded, Encoding};
use std::fs::{File, OpenOptions, TryLockError};
use std::net::TcpStream;
use std::path::Path;
use weneed_config_adapter::{
    CoreConfigPlan, ISSUED_CERTIFICATE_DIRECTORY, NativeCertificateProviderKind,
    PersistedCertMetadataWire, serialize_persisted_cert_metadata_json,
};
use weneed_tls_certs::cert_crypto::{
    cert_validity_unix, compute_ari_cert_id, pem_encode, sha256_hex,
};

fn due_selection(plan: &CoreConfigPlan) -> String {
    let NativeCertificateProviderKind::Acme(settings) = &plan.certificate_providers()[0].kind
    else {
        panic!("synthetic ACME plan expected");
    };
    let directory = &settings.data_dir;
    fs::create_dir_all(directory).expect("isolated provider directory");
    let subject = settings.domains[0].as_display_string();
    let issuer = rcgen::Issuer::new(
        rcgen::CertificateParams::default(),
        rcgen::KeyPair::generate().expect("synthetic issuer"),
    );
    let key = rcgen::KeyPair::generate().expect("synthetic leaf key");
    let mut params = rcgen::CertificateParams::new(vec![subject.clone()]).expect("names");
    params.use_authority_key_identifier_extension = true;
    let leaf = params.signed_by(&key, &issuer).expect("synthetic leaf");
    let id = compute_ari_cert_id(leaf.der()).expect("renewal id");
    let (start, end) = cert_validity_unix(leaf.der()).expect("dates");
    let fingerprint = sha256_hex(
        format!(
            "{}|default={}|{}|{:?}|{}",
            subject,
            settings.default_server_name,
            settings.ca.directory_url(),
            settings.key_type,
            settings.profile
        )
        .as_bytes(),
    );
    let meta = PersistedCertMetadataWire {
        provider_kind: "acme".to_owned(),
        domains_fingerprint: fingerprint,
        issued_at_unix: start,
        expires_at_unix: end,
        ari_cert_id: Some(id.clone()),
        ari_next_check_unix: None,
        ari_window_start_unix: None,
        ari_window_end_unix: None,
        ari_selected_renew_unix: Some(1),
        ari_last_replaced_cert_id: None,
    };
    let mut private = OpenOptions::new();
    private.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        private.mode(0o600);
    }
    private
        .open(directory.join("cert.key"))
        .expect("fixture file")
        .write_all(pem_encode("PRIVATE KEY", &key.serialize_der()).as_bytes())
        .expect("store synthetic key");
    fs::write(
        directory.join("cert.pem"),
        pem_encode("CERTIFICATE", leaf.der()),
    )
    .expect("legacy certificate");
    fs::write(
        directory.join("cert.meta.json"),
        serialize_persisted_cert_metadata_json(&meta).expect("metadata"),
    )
    .expect("legacy record");
    id
}

fn read_request(client: &mut TcpStream, deadline: Instant) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut chunk = [0; 512];
    let boundary = loop {
        client
            .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
            .expect("header budget");
        let size = client.read(&mut chunk).expect("local request");
        assert_ne!(size, 0, "short request");
        data.extend_from_slice(&chunk[..size]);
        assert!(data.len() <= 16_384);
        if let Some(end) = data.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            break end + 4;
        }
    };
    let header = std::str::from_utf8(&data[..boundary]).expect("request headers");
    let path = header
        .split_ascii_whitespace()
        .nth(1)
        .expect("request path")
        .to_owned();
    let length = header
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, s)| s.trim().parse::<usize>().expect("length"));
    assert!(length <= 32_768);
    while data.len() < boundary + length {
        client
            .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
            .expect("body budget");
        let size = client.read(&mut chunk).expect("request body");
        assert_ne!(size, 0, "short body");
        data.extend_from_slice(&chunk[..size]);
    }
    assert_eq!(data.len(), boundary + length);
    (path, data.split_off(boundary))
}

fn respond(stream: &mut TcpStream, code: u16, body: &str, origin: &str, number: u16) {
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .expect("write budget");
    let headers = format!(
        "HTTP/1.1 {code} Local\r\nContent-Length: {}\r\nReplay-Nonce: mock{number:04}\r\nLocation: {origin}/account/1\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(headers.as_bytes())
        .expect("fixture headers");
    stream.write_all(body.as_bytes()).expect("fixture body");
    stream.flush().expect("finish response");
}

fn next_order(listener: &TcpListener, round: u16) -> (TcpStream, serde_json::Value) {
    let deadline = Instant::now() + Duration::from_secs(60);
    let origin = format!(
        "http://{}",
        listener.local_addr().expect("authority address")
    );
    for index in 1..=8 {
        let mut client = loop {
            match listener.accept() {
                Ok((stream, peer)) => {
                    assert!(peer.ip().is_loopback());
                    break stream;
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::park_timeout(Duration::from_millis(10));
                }
                Err(err) => panic!("no order in round {round}: {err}"),
            }
        };
        client.set_nonblocking(false).expect("fixture read");
        let (path, bytes) = read_request(&mut client, deadline);
        let (code, body) = match path.as_str() {
            "/directory" => (
                200,
                serde_json::json!({
                    "newNonce":format!("{origin}/nonce"),"newAccount":format!("{origin}/account"),
                    "newOrder":format!("{origin}/new"),"renewalInfo":format!("{origin}/ari")
                })
                .to_string(),
            ),
            "/nonce" => (204, String::new()),
            "/account" => (201, r#"{"status":"valid"}"#.to_owned()),
            "/new" => {
                let request: serde_json::Value =
                    serde_json::from_slice(&bytes).expect("order envelope");
                let payload = Base64UrlUnpadded::decode_vec(
                    request["payload"].as_str().expect("order payload"),
                )
                .expect("decode payload");
                return (
                    client,
                    serde_json::from_slice(&payload).expect("order JSON"),
                );
            }
            _ => panic!("unexpected synthetic CA route"),
        };
        respond(&mut client, code, &body, &origin, round * 10 + index);
    }
    panic!("unexpected request count in round {round}")
}

fn hold_until_handoff(root: &Path, mut request: TcpStream, origin: &str) -> (File, File) {
    let storage = File::open(root.join("storage.lock")).expect("storage lease");
    storage
        .try_lock_shared()
        .expect("network waits without a storage lock");
    let issuer = OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("issuance.lock"))
        .expect("issuance file");
    assert!(matches!(issuer.try_lock(), Err(TryLockError::WouldBlock)));
    respond(
        &mut request,
        409,
        r#"{"type":"urn:ietf:params:acme:error:alreadyReplaced"}"#,
        origin,
        91,
    );
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        match issuer.try_lock() {
            Ok(()) => break,
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::park_timeout(Duration::from_millis(10));
            }
            Err(err) => panic!("first worker did not release issuance: {err}"),
        }
    }
    assert!(!root.join("replaced").try_exists().expect("blocked storage"));
    (storage, issuer)
}

#[test]
fn committed_host_inherits_a_replacement_that_could_not_be_saved() {
    let directory = temp_dir("replacement-cutover");
    let provider = directory.join("service").join("issued");
    let root = provider.join(ISSUED_CERTIFICATE_DIRECTORY);
    let listener = authority();
    let origin = format!("http://{}", listener.local_addr().expect("mock authority"));
    let parse = || {
        let port = crate::test_ports::reserve_v4_tcp().expect("inbound");
        let plan = local_plan(
            &listener,
            &provider,
            &serde_json::json!({
                "tag":"loop","protocol":"socks","listen":{"address":"127.0.0.1","port":port.local_addr().expect("local").port()},
                "settings":{"versions":["5"],"udpRelay":false},
                "security":{"type":"tls","settings":{"certificates":[{"provider":"auto"}]}}
            }),
        );
        load_core_config_json_at(&plan.to_string(), &directory).expect("local plan")
    };
    let prepare = |plan: CoreConfigPlan| {
        let lifecycle = plan.lifecycle();
        let network = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        crate::CoreInstanceBuilder::new(plan, NoDns, FirstAddress, network, test_policy())
            .prepare()
            .map(|prepared| (prepared, lifecycle))
    };
    let first = parse();
    let id = due_selection(&first);
    let (initial, lifecycle) = prepare(first).expect("first host");
    let mut host = CoreReloadHost::new(initial.start().expect("initial startup"), lifecycle);
    let (request, payload) = next_order(&listener, 1);
    assert!(
        payload["replaces"]
            .as_str()
            .is_some_and(|value| value == id)
    );
    let leases = hold_until_handoff(&root, request, &origin);
    host.reload_with(CoreReloadOptions::default(), || prepare(parse()))
        .expect("reload handoff");
    assert!(
        !root
            .join("replaced")
            .try_exists()
            .expect("no publication under reader")
    );
    drop(leases);
    let (mut next, ordinary) = next_order(&listener, 2);
    let confirmed = root.join("replaced").is_file();
    respond(&mut next, 503, "", &origin, 92);
    let (_, shutdown) = host.shutdown_and_take_control();
    assert!(
        shutdown
            .expect("host shutdown")
            .expect("active instance")
            .is_clean()
    );
    assert!(confirmed, "receipt missing before the next order");
    assert!(
        ordinary.get("replaces").is_none(),
        "successor repeated a replaced identifier"
    );
    fs::remove_dir_all(directory).expect("remove synthetic fixtures");
}
