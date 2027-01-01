// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use base64ct::{Base64, Encoding};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConnection, HandshakeKind, ServerConfig, ServerConnection};
use weneed_config_adapter::parse_native_config_json;

fn pem_block(label: &str, der: &[u8]) -> String {
    use std::fmt::Write as _;

    let encoded = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "weneed-live-reload-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn ca_and_leaf(san: &str) -> (String, String, String, Vec<u8>, Vec<u8>) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer =
        CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec![san.to_owned()]).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let key_der = leaf_key.serialize_der();
    (
        pem_block("CERTIFICATE", issuer.der().as_ref()),
        pem_block("CERTIFICATE", leaf_cert.der().as_ref()),
        pem_block("PRIVATE KEY", &key_der),
        leaf_cert.der().to_vec(),
        key_der,
    )
}

fn drive_handshake(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
    let mut buf = Vec::new();
    for _ in 0..32 {
        while client.wants_write() {
            buf.clear();
            client.write_tls(&mut buf).unwrap();
            let mut slice = &buf[..];
            server.read_tls(&mut slice).unwrap();
            server.process_new_packets()?;
        }
        while server.wants_write() {
            buf.clear();
            server.write_tls(&mut buf).unwrap();
            let mut slice = &buf[..];
            client.read_tls(&mut slice).unwrap();
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    panic!("TLS handshake did not settle")
}

#[test]
fn resource_reload_manager_stop_variants_join_without_detached_workers() {
    let registry = LiveReloadRegistry::new(&NativeTrustPlan::default()).unwrap();
    for iteration in 0..12 {
        let parent = CancellationToken::new();
        let manager = ResourceReloadManager::start(Arc::clone(&registry), parent.clone()).unwrap();
        match iteration % 3 {
            0 => {
                manager.cancel();
                assert!(manager.finish());
            }
            1 => drop(manager),
            _ => {
                parent.cancel();
                assert!(manager.finish());
            }
        }
    }
}

#[test]
fn live_hosts_table_reloads_and_preserves_old_on_bad_edit() {
    let dir = temp_dir("hosts");
    let hosts_path = dir.join("hosts.txt");
    fs::write(&hosts_path, "192.0.2.10 alpha.test\n").unwrap();

    let cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "dns": {{
                "resolvers": [{{
                    "tag": "h",
                    "type": "hosts",
                    "settings": {{"files": ["{}"]}}
                }}],
                "final": "h"
            }},
            "inbound": [{{"tag": "s", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": 10882}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#,
        hosts_path.to_string_lossy().replace('\\', "\\\\")
    );
    let plan = parse_native_config_json(&cfg).unwrap();
    let registry = LiveReloadRegistry::new(plan.trust()).unwrap();
    registry.register_dns_plan(plan.dns());
    assert_eq!(registry.snapshot().hosts_gen, 1);

    let table = plan.dns().unwrap().native().unwrap().live_hosts_tables()[0].clone();
    assert!(table.snapshot().contains_key("alpha.test"));

    // Invalid syntax fails safe: old table preserved and reload_failures increments once.
    fs::write(&hosts_path, "not-an-ip broken.test\n").unwrap();
    assert_eq!(registry.poll_once(), 0);
    assert_eq!(registry.snapshot().reload_failures, 1);
    assert!(table.snapshot().contains_key("alpha.test"));

    // Re-poll with unchanged corrupt file does not double-count failures.
    assert_eq!(registry.poll_once(), 0);
    assert_eq!(registry.snapshot().reload_failures, 1);

    // Valid updated hosts file swaps atomically and bumps hosts_gen.
    fs::write(&hosts_path, "198.51.100.42 beta.test\n").unwrap();
    assert_eq!(registry.poll_once(), 1);
    let snap = registry.snapshot();
    assert_eq!(snap.hosts_gen, 2);
    assert_eq!(snap.reload_successes, 1);
    assert!(!table.snapshot().contains_key("alpha.test"));
    assert!(table.snapshot().contains_key("beta.test"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end live-reload test verifies provider dedup, TLS 1.3 ticket resumption, corrupt rollback, and rotation"
)]
fn live_server_cert_provider_dedup_rotation_and_session_cache_reset() {
    let dir = temp_dir("srvcert");
    let (ca1_pem, cert1_pem, key1_pem, cert1_der, _) = ca_and_leaf("edge.test");
    let (ca2_pem, cert2_pem, key2_pem, cert2_der, _) = ca_and_leaf("edge.test");
    let cert_path = dir.join("srv.pem");
    let key_path = dir.join("srv.key");
    let ca_path = dir.join("ca.pem");
    fs::write(&cert_path, &cert1_pem).unwrap();
    fs::write(&key_path, &key1_pem).unwrap();
    fs::write(&ca_path, format!("{ca1_pem}\n{ca2_pem}")).unwrap();

    let cfg = format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "trust": {{"store": "none", "caCertFiles": ["{}"]}}
            }},
            "certificates": [{{
                "tag": "shared",
                "type": "static",
                "settings": {{
                    "certFile": "{}",
                    "keyFile": "{}"
                }}
            }}],
            "inbound": [
                {{
                    "tag": "v1",
                    "protocol": "vless",
                    "listen": {{"address": "127.0.0.1", "port": 14431}},
                    "settings": {{"users": [{{"uuid": "11111111-1111-4111-8111-111111111111"}}]}},
                    "transport": {{"type": "xhttp"}},
                    "security": {{"type": "tls", "settings": {{"certificates": [{{"provider": "shared"}}], "minVersion": "1.3", "maxVersion": "1.3", "sessionTickets": true}}}}
                }},
                {{
                    "tag": "v2",
                    "protocol": "vless",
                    "listen": {{"address": "127.0.0.1", "port": 14432}},
                    "settings": {{"users": [{{"uuid": "22222222-2222-4222-8222-222222222222"}}]}},
                    "transport": {{"type": "xhttp"}},
                    "security": {{"type": "tls", "settings": {{"certificates": [{{"provider": "shared"}}], "minVersion": "1.3", "maxVersion": "1.3", "sessionTickets": true}}}}
                }}
            ],
            "outbound": [
                {{"tag": "d", "protocol": "direct"}},
                {{
                    "tag": "c",
                    "protocol": "vless",
                    "server": {{"address": "edge.test", "port": 14431}},
                    "settings": {{"uuid": "11111111-1111-4111-8111-111111111111"}},
                    "transport": {{"type": "xhttp"}},
                    "security": {{"type": "tls", "settings": {{"serverName": "edge.test", "minVersion": "1.3", "maxVersion": "1.3", "sessionTickets": true}}}}
                }}
            ],
            "route": {{"final": "d"}}
        }}"#,
        ca_path.to_string_lossy().replace('\\', "\\\\"),
        cert_path.to_string_lossy().replace('\\', "\\\\"),
        key_path.to_string_lossy().replace('\\', "\\\\"),
    );
    let plan = parse_native_config_json(&cfg).unwrap();
    let registry = LiveReloadRegistry::new(plan.trust()).unwrap();
    let _scope = enter_prepare_scope(&registry);
    let _cert_mgr = crate::cert_manager::PreparedCertificateManager::prepare_registry(
        &plan, &registry,
    )
    .unwrap();

    let srv1_tls = match plan.inbounds()[0].stream().unwrap().security() {
        weneed_config_adapter::StreamSecurityPlan::Tls(t) => t.raw_server().unwrap().clone(),
        _ => unreachable!(),
    };
    let srv2_tls = match plan.inbounds()[1].stream().unwrap().security() {
        weneed_config_adapter::StreamSecurityPlan::Tls(t) => t.raw_server().unwrap().clone(),
        _ => unreachable!(),
    };
    let cli_tls = match plan.outbounds()[1].stream().unwrap().security() {
        weneed_config_adapter::StreamSecurityPlan::Tls(t) => t.raw_client().unwrap().clone(),
        _ => unreachable!(),
    };

    let s1 = crate::raw_tls_config::prepared_server(&srv1_tls).unwrap();
    let s2 = crate::raw_tls_config::prepared_server(&srv2_tls).unwrap();
    // Same shared certificates[] provider deduplicates to the exact same Arc<LiveServerCertResolver>.
    assert_eq!(
        registry.state.lock().unwrap().server_certs.len(),
        1
    );

    let cli_cfg = crate::raw_tls_config::prepared_client(&cli_tls).unwrap();
    let name = ServerName::try_from("edge.test".to_owned()).unwrap();

    // First handshake succeeds with cert1 and issues TLS 1.3 PSK ticket.
    let mut c1 = ClientConnection::new(Arc::clone(&cli_cfg), name.clone()).unwrap();
    let mut sv1 = ServerConnection::new(Arc::clone(&s1)).unwrap();
    drive_handshake(&mut c1, &mut sv1).unwrap();
    assert_eq!(c1.peer_certificates().unwrap()[0].as_ref(), cert1_der.as_slice());

    // Second handshake on s1 resumes session ticket.
    let mut c2 = ClientConnection::new(Arc::clone(&cli_cfg), name.clone()).unwrap();
    let mut sv2 = ServerConnection::new(Arc::clone(&s1)).unwrap();
    drive_handshake(&mut c2, &mut sv2).unwrap();
    assert_eq!(c2.handshake_kind(), Some(HandshakeKind::Resumed));

    // Corrupt key edit fails safe: reload_failures increments and cert1 continues working.
    fs::write(&key_path, "not-a-private-key").unwrap();
    assert_eq!(registry.poll_once(), 0);
    assert_eq!(registry.snapshot().reload_failures, 1);

    // Rotate to cert2/key2: server_cert_gen bumps and GenerationSessionStorage flushes ticket.
    fs::write(&cert_path, &cert2_pem).unwrap();
    fs::write(&key_path, &key2_pem).unwrap();
    assert_eq!(registry.poll_once(), 1);
    assert_eq!(registry.snapshot().server_cert_gen, 2);

    let mut c3 = ClientConnection::new(Arc::clone(&cli_cfg), name.clone()).unwrap();
    let mut sv3 = ServerConnection::new(Arc::clone(&s1)).unwrap();
    drive_handshake(&mut c3, &mut sv3).unwrap();
    assert_eq!(c3.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(c3.peer_certificates().unwrap()[0].as_ref(), cert2_der.as_slice());

    // Second inbound sharing the same provider also presents cert2 immediately.
    let mut c4 = ClientConnection::new(Arc::clone(&cli_cfg), name).unwrap();
    let mut sv4 = ServerConnection::new(Arc::clone(&s2)).unwrap();
    drive_handshake(&mut c4, &mut sv4).unwrap();
    assert_eq!(c4.peer_certificates().unwrap()[0].as_ref(), cert2_der.as_slice());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end live-reload test verifies default trust store and mTLS CA rotation together"
)]
fn general_trust_and_client_auth_live_reload_advance_generations() {
    let dir = temp_dir("trustauth");
    let (ca1_pem, srv1_pem, srv1_key, _, _) = ca_and_leaf("peer.test");
    let (ca2_pem, _srv2_pem, _srv2_key, srv2_der, srv2_key_der) = ca_and_leaf("peer.test");
    let trust_ca_path = dir.join("trust-ca.pem");
    let auth_ca_path = dir.join("auth-ca.pem");
    let srv_cert_path = dir.join("srv.pem");
    let srv_key_path = dir.join("srv.key");
    fs::write(&trust_ca_path, &ca1_pem).unwrap();
    fs::write(&auth_ca_path, &ca1_pem).unwrap();
    fs::write(&srv_cert_path, &srv1_pem).unwrap();
    fs::write(&srv_key_path, &srv1_key).unwrap();

    let cfg = format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "trust": {{"store": "none", "caCertFiles": ["{}"]}}
            }},
            "inbound": [{{
                "tag": "in-tls",
                "protocol": "vless",
                "listen": {{"address": "127.0.0.1", "port": 14433}},
                "settings": {{"users": [{{"uuid": "11111111-1111-4111-8111-111111111111"}}]}},
                "transport": {{"type": "xhttp"}},
                "security": {{
                    "type": "tls",
                    "settings": {{
                        "certificates": [{{"certFile": "{}", "keyFile": "{}"}}],
                        "clientAuth": {{
                            "enabled": true,
                            "required": true,
                            "verify": true,
                            "trust": {{"caCertFiles": ["{}"]}}
                        }}
                    }}
                }}
            }}],
            "outbound": [
                {{"tag": "d", "protocol": "direct"}},
                {{
                    "tag": "c",
                    "protocol": "vless",
                    "server": {{"address": "peer.test", "port": 14433}},
                    "settings": {{"uuid": "11111111-1111-4111-8111-111111111111"}},
                    "transport": {{"type": "xhttp"}},
                    "security": {{"type": "tls", "settings": {{"serverName": "peer.test"}}}}
                }}
            ],
            "route": {{"final": "d"}}
        }}"#,
        trust_ca_path.to_string_lossy().replace('\\', "\\\\"),
        srv_cert_path.to_string_lossy().replace('\\', "\\\\"),
        srv_key_path.to_string_lossy().replace('\\', "\\\\"),
        auth_ca_path.to_string_lossy().replace('\\', "\\\\"),
    );
    let plan = parse_native_config_json(&cfg).unwrap();
    let registry = LiveReloadRegistry::new(plan.trust()).unwrap();
    let _scope = enter_prepare_scope(&registry);
    let _cert_mgr = crate::cert_manager::PreparedCertificateManager::prepare_registry(
        &plan, &registry,
    )
    .unwrap();

    let srv_plan = match plan.inbounds()[0].stream().unwrap().security() {
        weneed_config_adapter::StreamSecurityPlan::Tls(t) => t.raw_server().unwrap().clone(),
        _ => unreachable!(),
    };
    let cli_plan = match plan.outbounds()[1].stream().unwrap().security() {
        weneed_config_adapter::StreamSecurityPlan::Tls(t) => t.raw_client().unwrap().clone(),
        _ => unreachable!(),
    };
    let prepared_srv = crate::raw_tls_config::prepared_server_with_admission(&srv_plan).unwrap();
    let cli_cfg = crate::raw_tls_config::prepared_client(&cli_plan).unwrap();

    let chain1 = certificates(srv1_pem.as_bytes(), 8).unwrap();
    let admission = prepared_srv.client_admission(Some(&chain1)).unwrap();
    assert!(admission.allows_request());

    // Initially CA1 verifies CA1 server, rejects CA2 server.
    let mut c1 = ClientConnection::new(
        Arc::clone(&cli_cfg),
        ServerName::try_from("peer.test".to_owned()).unwrap(),
    )
    .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let signing_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv2_key_der)))
        .unwrap();
    let static_srv2 = CertifiedKey::new(vec![CertificateDer::from(srv2_der)], signing_key);
    let s2_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(static_srv2))),
    );
    let mut sv_ca2 = ServerConnection::new(Arc::clone(&s2_cfg)).unwrap();
    assert!(drive_handshake(&mut c1, &mut sv_ca2).is_err());

    // Swap trust CA and auth CA to CA2; verify both tls_auth_gen & server_client_auth_gen advance.
    fs::write(&trust_ca_path, &ca2_pem).unwrap();
    fs::write(&auth_ca_path, &ca2_pem).unwrap();
    assert_eq!(registry.poll_once(), 2);
    let snap = registry.snapshot();
    assert_eq!(snap.tls_auth_gen, 2);
    assert_eq!(snap.server_client_auth_gen, 2);
    // Existing admitted session from CA1 is now denied!
    assert!(!admission.allows_request());

    // Client with same ClientConfig now trusts CA2 server.
    let mut c2 = ClientConnection::new(
        Arc::clone(&cli_cfg),
        ServerName::try_from("peer.test".to_owned()).unwrap(),
    )
    .unwrap();
    let mut server_after_reload = ServerConnection::new(s2_cfg).unwrap();
    drive_handshake(&mut c2, &mut server_after_reload).unwrap();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn build_trust_root_store_distinguishes_system_mozilla_chrome_and_none() {
    let mozilla_cfg = r#"{
        "general": {"schema": {"major": 1, "minor": 0}, "trust": {"store": "mozilla"}},
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10919}, "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    }"#;
    let chrome_cfg = r#"{
        "general": {"schema": {"major": 1, "minor": 0}, "trust": {"store": "chrome"}},
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10919}, "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    }"#;
    let system_cfg = r#"{
        "general": {"schema": {"major": 1, "minor": 0}, "trust": {"store": "system"}},
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10919}, "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    }"#;

    let mozilla_plan = parse_native_config_json(mozilla_cfg).unwrap();
    let chrome_plan = parse_native_config_json(chrome_cfg).unwrap();
    let system_plan = parse_native_config_json(system_cfg).unwrap();

    let mozilla_roots = build_trust_root_store(mozilla_plan.trust()).unwrap();
    let chrome_roots = build_trust_root_store(chrome_plan.trust()).unwrap();
    let system_roots = build_trust_root_store(system_plan.trust()).unwrap();

    assert!(!mozilla_roots.is_empty());
    assert!(!chrome_roots.is_empty());
    assert!(
        chrome_roots.len() < mozilla_roots.len(),
        "chrome root store ({}) must exclude Chrome-distrusted CAs present in Mozilla ({})",
        chrome_roots.len(),
        mozilla_roots.len()
    );
    assert!(
        !system_roots.is_empty(),
        "system root store must load OS root CAs cleanly"
    );
    assert!(build_trust_root_store(&NativeTrustPlan::default()).is_ok());

    let empty_dir = std::env::temp_dir().join(format!("weneed-empty-trust-none-{}", std::process::id()));
    let _ = fs::remove_dir_all(&empty_dir);
    fs::create_dir_all(&empty_dir).unwrap();
    let empty_dir_escaped = empty_dir.to_string_lossy().replace('\\', "\\\\");
    let none_empty_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}, "trust": {{"store": "none", "caCertDirs": ["{empty_dir_escaped}"]}}}},
            "inbound": [{{"tag": "s", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": 10919}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#
    );
    let none_res = parse_native_config_json(&none_empty_cfg)
        .map_err(|e| e.to_string())
        .and_then(|plan| build_trust_root_store(plan.trust()).map_err(|e| e.to_string()));
    let _ = fs::remove_dir_all(&empty_dir);
    assert!(none_res.is_err(), "empty store: none must fail-closed");
}

#[test]
fn disabled_ticketer_and_generation_ticketer_rotate_on_cert_and_client_auth_gen() {
    use rustls::server::ProducesTickets as _;

    let disabled = DisabledTicketer;
    assert!(!disabled.enabled());
    assert_eq!(disabled.lifetime(), 0);
    assert!(disabled.encrypt(b"secret-session-state").is_none());
    assert!(disabled.decrypt(b"any-ticket-bytes").is_none());

    let cert_gen = Arc::new(AtomicU64::new(1));
    let client_auth_gen = Arc::new(AtomicU64::new(1));
    let ticketer = GenerationTicketer::new(
        Some(Arc::clone(&cert_gen)),
        Some(Arc::clone(&client_auth_gen)),
    )
    .expect("initialize generation ticketer");
    assert!(ticketer.enabled());
    assert!(ticketer.lifetime() > 0);

    let ticket1 = ticketer
        .encrypt(b"session-payload-gen1")
        .expect("encrypt gen1 ticket");
    assert_eq!(
        ticketer.decrypt(&ticket1).as_deref(),
        Some(b"session-payload-gen1".as_slice())
    );

    // Advancing server_cert_gen MUST immediately rotate STEK and invalidate old tickets.
    cert_gen.fetch_add(1, Ordering::AcqRel);
    assert!(
        ticketer.decrypt(&ticket1).is_none(),
        "ticket from previous server_cert_gen must not decrypt after cert rotation"
    );
    let ticket2 = ticketer
        .encrypt(b"session-payload-gen2")
        .expect("encrypt gen2 ticket");
    assert_eq!(
        ticketer.decrypt(&ticket2).as_deref(),
        Some(b"session-payload-gen2".as_slice())
    );

    // Advancing server_client_auth_gen MUST also rotate STEK and invalidate old tickets.
    client_auth_gen.fetch_add(1, Ordering::AcqRel);
    assert!(
        ticketer.decrypt(&ticket2).is_none(),
        "ticket from previous server_client_auth_gen must not decrypt after clientAuth rotation"
    );
    let ticket3 = ticketer
        .encrypt(b"session-payload-gen3")
        .expect("encrypt gen3 ticket");
    assert_eq!(
        ticketer.decrypt(&ticket3).as_deref(),
        Some(b"session-payload-gen3".as_slice())
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end mTLS test verifies live cancellation on both CA rotation and NTP clock expiry"
)]
fn mtls_admission_wakes_immediately_on_rotation_and_ntp_clock_expiry() {
    use crate::cert_crypto::now_unix_secs;
    use crate::tls_client_auth::{ClientAuthStatus, bind_mtls_cancellation, mtls_drain_timeout};
    use weneed_config_adapter::{StreamSecurityPlan, parse_native_config_json};

    fn make_ca(cn: &str) -> (CertifiedIssuer<'static, KeyPair>, String) {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(rcgen::DnType::CommonName, cn);
        let key = KeyPair::generate().unwrap();
        let issuer = CertifiedIssuer::self_signed(params, key).unwrap();
        let pem = pem_block("CERTIFICATE", issuer.der().as_ref());
        (issuer, pem)
    }

    fn make_leaf(
        issuer: &CertifiedIssuer<'static, KeyPair>,
        san: &str,
        validity_secs: Option<u64>,
    ) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![san.to_owned()]).unwrap();
        if let Some(secs) = validity_secs {
            let now_st = std::time::SystemTime::now();
            params.not_before = (now_st - Duration::from_secs(60)).into();
            params.not_after = (now_st + Duration::from_secs(secs)).into();
        }
        let cert = params.signed_by(&key, issuer).unwrap();
        (
            pem_block("CERTIFICATE", cert.der().as_ref()),
            pem_block("PRIVATE KEY", &key.serialize_der()),
        )
    }

    // Verify bounded drain cap formula: minNonZero(connIdleTimeoutSecs, 30s).
    assert_eq!(mtls_drain_timeout(None), Duration::from_secs(30));
    assert_eq!(
        mtls_drain_timeout(Some(Duration::ZERO)),
        Duration::from_secs(30)
    );
    assert_eq!(
        mtls_drain_timeout(Some(Duration::from_secs(300))),
        Duration::from_secs(30)
    );
    assert_eq!(
        mtls_drain_timeout(Some(Duration::from_secs(12))),
        Duration::from_secs(12)
    );

    let dir = temp_dir("mtls-live-wake");
    let srv_cert_path = dir.join("srv.pem");
    let srv_key_path = dir.join("srv.key");
    let auth_ca_path = dir.join("auth-ca.pem");

    let (ca1, ca1_pem) = make_ca("mTLS Wake CA 1");
    let (ca2, ca2_pem) = make_ca("mTLS Wake CA 2");
    let (srv_pem, srv_key_pem) = make_leaf(&ca1, "mtls.test", None);
    let (short_cli_pem, _short_cli_key_pem) = make_leaf(&ca2, "client2.test", Some(60));
    fs::write(&srv_cert_path, &srv_pem).unwrap();
    fs::write(&srv_key_path, &srv_key_pem).unwrap();
    fs::write(&auth_ca_path, &ca1_pem).unwrap();

    let now = now_unix_secs();
    let chain1 = certificates(srv_pem.as_bytes(), 8).unwrap();
    let chain2 = certificates(short_cli_pem.as_bytes(), 8).unwrap();

    let cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "vless-in",
                "protocol": "vless",
                "listen": {{"address": "127.0.0.1", "port": 18444}},
                "security": {{
                    "type": "tls",
                    "settings": {{
                        "certificates": [{{"certFile": "{}", "keyFile": "{}"}}],
                        "clientAuth": {{
                            "enabled": true,
                            "required": true,
                            "verify": true,
                            "autoReload": true,
                            "trust": {{"caCertFiles": ["{}"]}}
                        }}
                    }}
                }},
                "settings": {{"users": [{{"uuid": "11111111-1111-4111-8111-111111111111"}}]}}
            }}],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#,
        srv_cert_path.to_string_lossy().replace('\\', "\\\\"),
        srv_key_path.to_string_lossy().replace('\\', "\\\\"),
        auth_ca_path.to_string_lossy().replace('\\', "\\\\"),
    );
    let plan = parse_native_config_json(&cfg).unwrap();
    let registry = LiveReloadRegistry::new(plan.trust()).unwrap();
    registry.set_ntp_enabled(true);
    let _scope = enter_prepare_scope(&registry);
    let StreamSecurityPlan::Tls(tls_plan) = plan.inbounds()[0].stream().unwrap().security() else {
        panic!("expected TLS inbound");
    };
    let prepared = crate::raw_tls_config::prepared_server_with_admission(
        tls_plan.raw_server().unwrap(),
    )
    .unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let adm1 = prepared.client_admission(Some(&chain1)).unwrap();
        assert!(adm1.allows_request());
        assert!(adm1.needs_monitoring());
        assert!(adm1.verified_principal().is_some());
        assert_eq!(adm1.admitted_auth_gen(), 1);

        let parent = weneed_reality_server_flight::CancellationToken::new();
        let (child1, _guard1) = bind_mtls_cancellation(&parent, &adm1);
        assert!(!child1.is_cancelled());

        // Rotate clientAuth CA from CA1 -> CA2: child1 MUST cancel immediately (< 500ms)!
        fs::write(&auth_ca_path, &ca2_pem).unwrap();
        assert_eq!(registry.poll_once(), 1);
        tokio::time::timeout(Duration::from_millis(500), child1.cancelled())
            .await
            .expect("mTLS rotation must cancel live connection immediately");
        assert_eq!(
            adm1.status(),
            ClientAuthStatus::GenerationRotated {
                still_verified: false
            }
        );
        assert!(adm1.is_explicitly_revoked());

        // Now admit short-lived chain2 under CA2 (valid for 60s).
        let adm2 = prepared.client_admission(Some(&chain2)).unwrap();
        assert!(adm2.allows_request());
        assert_eq!(adm2.admitted_auth_gen(), 2);
        assert_ne!(adm2.verified_principal(), adm1.verified_principal());

        let (child2, _guard2) = bind_mtls_cancellation(&parent, &adm2);
        assert!(!child2.is_cancelled());

        // Jump NTP clock forward by +120s past notAfter: child2 MUST cancel immediately (< 500ms)!
        let sync_ms = i64::try_from(now).unwrap() * 1000;
        registry.ntp_clock().apply_sample(120_000, sync_ms, 5);
        tokio::time::timeout(Duration::from_millis(500), child2.cancelled())
            .await
            .expect("NTP-adjusted cert expiry must cancel live connection immediately");
        assert_eq!(adm2.status(), ClientAuthStatus::Expired);
        assert!(adm2.is_expired());
        assert!(!adm2.allows_request());
    });

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end C1 trust test verifies combined root store dedup and live reload across extra CAs"
)]
fn combined_trust_stores_merge_dedup_and_support_auto_reload() {
    use std::collections::HashSet;

    let make_cfg = |trust_json: &str| {
        format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}, "trust": {trust_json}}},
                "inbound": [{{"tag": "s", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": 10921}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        )
    };

    let system_plan = parse_native_config_json(&make_cfg(r#"{"store": "system"}"#)).unwrap();
    let mozilla_plan = parse_native_config_json(&make_cfg(r#"{"store": "mozilla"}"#)).unwrap();
    let chrome_plan = parse_native_config_json(&make_cfg(r#"{"store": "chrome"}"#)).unwrap();
    let sys_moz_plan =
        parse_native_config_json(&make_cfg(r#"{"store": "systemAndMozilla"}"#)).unwrap();
    let sys_chr_plan =
        parse_native_config_json(&make_cfg(r#"{"store": "systemAndChrome"}"#)).unwrap();

    let system_roots = build_trust_root_store(system_plan.trust()).unwrap();
    let mozilla_roots = build_trust_root_store(mozilla_plan.trust()).unwrap();
    let chrome_roots = build_trust_root_store(chrome_plan.trust()).unwrap();
    let sys_moz_roots = build_trust_root_store(sys_moz_plan.trust()).unwrap();
    let sys_chr_roots = build_trust_root_store(sys_chr_plan.trust()).unwrap();

    let key_set = |store: &RootCertStore| -> HashSet<[u8; 32]> {
        store.roots.iter().map(trust_anchor_dedup_key).collect()
    };
    let sys_keys = key_set(&system_roots);
    let moz_keys = key_set(&mozilla_roots);
    let chr_keys = key_set(&chrome_roots);
    let sys_moz_keys = key_set(&sys_moz_roots);
    let sys_chr_keys = key_set(&sys_chr_roots);

    assert_eq!(sys_moz_roots.len(), sys_moz_keys.len());
    assert_eq!(sys_chr_roots.len(), sys_chr_keys.len());

    assert!(sys_keys.is_subset(&sys_moz_keys));
    assert!(moz_keys.is_subset(&sys_moz_keys));
    assert_eq!(sys_moz_keys.len(), sys_keys.union(&moz_keys).count());

    assert!(sys_keys.is_subset(&sys_chr_keys));
    assert!(chr_keys.is_subset(&sys_chr_keys));
    assert_eq!(sys_chr_keys.len(), sys_keys.union(&chr_keys).count());

    assert!(
        sys_moz_roots.len() < system_roots.len() + mozilla_roots.len(),
        "expected deduplication between system ({}) and mozilla ({}), got {}",
        system_roots.len(),
        mozilla_roots.len(),
        sys_moz_roots.len()
    );
    assert!(
        sys_chr_roots.len() < system_roots.len() + chrome_roots.len(),
        "expected deduplication between system ({}) and chrome ({}), got {}",
        system_roots.len(),
        chrome_roots.len(),
        sys_chr_roots.len()
    );

    assert!(!LiveReloadRegistry::new(system_plan.trust()).unwrap().has_custom_default_trust());
    assert!(LiveReloadRegistry::new(sys_moz_plan.trust()).unwrap().has_custom_default_trust());
    assert!(LiveReloadRegistry::new(sys_chr_plan.trust()).unwrap().has_custom_default_trust());

    let dir = temp_dir("c1-combined-reload");
    let (ca1_pem, _, _, srv1_der, srv1_key_der) = ca_and_leaf("c1.test");
    let (ca2_pem, _, _, srv2_der, srv2_key_der) = ca_and_leaf("c1.test");
    let (ca3_pem, _, _, srv3_der, srv3_key_der) = ca_and_leaf("c1.test");
    let ca_file = dir.join("extra-ca.pem");
    fs::write(&ca_file, &ca1_pem).unwrap();

    let combined_reload_cfg = make_cfg(&format!(
        r#"{{"store": "systemAndChrome", "caCertFiles": ["{}"], "caCerts": [{}], "autoReload": true}}"#,
        ca_file.to_string_lossy().replace('\\', "\\\\"),
        serde_json::to_string(&ca3_pem).unwrap(),
    ));
    let plan = parse_native_config_json(&combined_reload_cfg).unwrap();
    let registry = LiveReloadRegistry::new(plan.trust()).unwrap();
    assert!(registry.has_custom_default_trust());
    assert_eq!(registry.default_roots_snapshot().len(), sys_chr_roots.len() + 2);

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = registry.default_trust_verifier(&provider).unwrap();
    let cli_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    );

    let verify_server = |leaf_der: &[u8], key_der: &[u8]| -> Result<(), Error> {
        let signing_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                key_der.to_vec(),
            )))
            .unwrap();
        let ck = CertifiedKey::new(vec![CertificateDer::from(leaf_der.to_vec())], signing_key);
        let srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(ck))),
        );
        let mut c = ClientConnection::new(
            Arc::clone(&cli_cfg),
            ServerName::try_from("c1.test".to_owned()).unwrap(),
        )
        .unwrap();
        let mut s = ServerConnection::new(srv_cfg).unwrap();
        drive_handshake(&mut c, &mut s)
    };

    verify_server(&srv1_der, &srv1_key_der).unwrap();
    verify_server(&srv3_der, &srv3_key_der).unwrap();
    assert!(verify_server(&srv2_der, &srv2_key_der).is_err());

    fs::write(&ca_file, &ca2_pem).unwrap();
    assert_eq!(registry.poll_once(), 1);
    assert_eq!(registry.snapshot().tls_auth_gen, 2);
    assert!(verify_server(&srv1_der, &srv1_key_der).is_err());
    verify_server(&srv2_der, &srv2_key_der).unwrap();
    verify_server(&srv3_der, &srv3_key_der).unwrap();
    assert_eq!(registry.default_roots_snapshot().len(), sys_chr_roots.len() + 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end C2 trust test verifies empty bundle, atomic rename reloads, corrupt rollback, and rapid updates"
)]
fn android_user_ca_atomic_replace_empty_bundle_and_rollback() {
    let dir = temp_dir("c2-atomic-user-ca");
    let bundle_path = dir.join("android-user-cas.pem");
    let tmp_path = dir.join("android-user-cas.pem.tmp");
    let atomic_replace = |content: &[u8]| {
        fs::write(&tmp_path, content).unwrap();
        fs::rename(&tmp_path, &bundle_path).unwrap();
    };

    let (ca1_pem, _, _, srv1_der, srv1_key_der) = ca_and_leaf("android-ca.test");
    let (ca2_pem, _, _, srv2_der, srv2_key_der) = ca_and_leaf("android-ca.test");

    // 1. Start with 0 installed user CAs (0-byte file): system + Chrome roots must still load!
    fs::write(&bundle_path, "").unwrap();
    let cfg = format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "trust": {{
                    "store": "systemAndChrome",
                    "caCertFiles": ["{}"],
                    "autoReload": true
                }}
            }},
            "inbound": [{{"tag": "s", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": 10922}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#,
        bundle_path.to_string_lossy().replace('\\', "\\\\")
    );
    let plan = parse_native_config_json(&cfg).unwrap();
    let registry = LiveReloadRegistry::new(plan.trust()).unwrap();
    let base_root_count = registry.default_roots_snapshot().len();
    assert!(base_root_count >= crate::chrome_roots::CHROME_ROOT_STORE_ANCHOR_COUNT);

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = registry.default_trust_verifier(&provider).unwrap();
    let cli_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    );
    let verify_leaf = |leaf_der: &[u8], key_der: &[u8]| -> Result<(), Error> {
        let signing_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                key_der.to_vec(),
            )))
            .unwrap();
        let ck = CertifiedKey::new(vec![CertificateDer::from(leaf_der.to_vec())], signing_key);
        let srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(ck))),
        );
        let mut c = ClientConnection::new(
            Arc::clone(&cli_cfg),
            ServerName::try_from("android-ca.test".to_owned()).unwrap(),
        )
        .unwrap();
        let mut s = ServerConnection::new(srv_cfg).unwrap();
        drive_handshake(&mut c, &mut s)
    };

    assert!(verify_leaf(&srv1_der, &srv1_key_der).is_err());
    assert!(verify_leaf(&srv2_der, &srv2_key_der).is_err());

    // 2. Atomic write tmp -> rename exporting User CA 1 (with header comment).
    atomic_replace(format!("# Exported by Weneed-Android\n{ca1_pem}").as_bytes());
    assert_eq!(registry.poll_once(), 1);
    assert_eq!(registry.snapshot().tls_auth_gen, 2);
    assert_eq!(registry.default_roots_snapshot().len(), base_root_count + 1);
    verify_leaf(&srv1_der, &srv1_key_der).unwrap();
    assert!(verify_leaf(&srv2_der, &srv2_key_der).is_err());

    // 3. Atomic write tmp -> rename rotating to User CA 2.
    atomic_replace(ca2_pem.as_bytes());
    assert_eq!(registry.poll_once(), 1);
    assert_eq!(registry.snapshot().tls_auth_gen, 3);
    assert!(verify_leaf(&srv1_der, &srv1_key_der).is_err());
    verify_leaf(&srv2_der, &srv2_key_der).unwrap();

    // 4. Corrupt replacement fails safe: reload_failures increments, User CA 2 stays active.
    atomic_replace(b"corrupt non-pem payload\n");
    assert_eq!(registry.poll_once(), 0);
    assert_eq!(registry.snapshot().reload_failures, 1);
    assert_eq!(registry.snapshot().tls_auth_gen, 3);
    verify_leaf(&srv2_der, &srv2_key_der).unwrap();

    // 5. User removes all user CAs -> atomic empty 0-byte replacement revokes CA 2 and preserves base store!
    atomic_replace(b"");
    assert_eq!(registry.poll_once(), 1);
    assert_eq!(registry.snapshot().tls_auth_gen, 4);
    assert_eq!(registry.default_roots_snapshot().len(), base_root_count);
    assert!(verify_leaf(&srv2_der, &srv2_key_der).is_err());

    // 6. Repeated rapid atomic replace + concurrent poll convergence.
    for round in 0..8 {
        let payload = if round % 2 == 0 { &ca1_pem } else { &ca2_pem };
        atomic_replace(payload.as_bytes());
        assert_eq!(registry.poll_once(), 1);
    }
    // Last round (7) wrote ca2_pem.
    verify_leaf(&srv2_der, &srv2_key_der).unwrap();
    assert!(verify_leaf(&srv1_der, &srv1_key_der).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end C2 directory trust test verifies Android hash-named PEM/DER files, garbage tolerance, and autoReload"
)]
fn android_cacerts_added_dir_hash_named_pem_der_and_garbage_tolerance() {
    let dir = temp_dir("c2-cacerts-added");
    let cacerts_dir = dir.join("cacerts-added");
    fs::create_dir_all(&cacerts_dir).unwrap();

    let (ca1_pem, _, _, srv1_der, srv1_key_der) = ca_and_leaf("dir-ca.test");
    let (ca2_pem, _, _, srv2_der, srv2_key_der) = ca_and_leaf("dir-ca.test");
    let (ca3_pem, _, _, srv3_der, srv3_key_der) = ca_and_leaf("dir-ca.test");
    let ca2_der = certificates(ca2_pem.as_bytes(), 4).unwrap()[0].as_ref().to_vec();

    // Android hash-named <hash>.0 (PEM with OpenSSL text headers/trailers) + <hash>.1 (raw DER)
    // alongside non-PEM garbage, corrupt PEM, empty file, and subdirectory.
    fs::write(
        cacerts_dir.join("9a5ba575.0"),
        format!("Certificate:\n    Data:\n        Version: 3\n{ca1_pem}\nSHA1 Fingerprint=00:11:22\n"),
    )
    .unwrap();
    fs::write(cacerts_dir.join("deadbeef.1"), &ca2_der).unwrap();
    fs::write(cacerts_dir.join("0000bad0.0"), b"\x30\x05\xff\xfe\xfd\x00\x00").unwrap();
    fs::write(cacerts_dir.join("corrupt.pem"), "-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n").unwrap();
    fs::write(cacerts_dir.join("empty000.0"), b"").unwrap();
    fs::write(cacerts_dir.join("README.txt"), "ignored non-cert file").unwrap();
    fs::create_dir_all(cacerts_dir.join("subdir.pem")).unwrap();

    let cfg = format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "trust": {{
                    "store": "none",
                    "caCertDirs": ["{}"],
                    "autoReload": true
                }}
            }},
            "inbound": [{{"tag": "s", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": 10923}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#,
        cacerts_dir.to_string_lossy().replace('\\', "\\\\")
    );
    let plan = parse_native_config_json(&cfg).unwrap();
    let registry = LiveReloadRegistry::new(plan.trust()).unwrap();
    assert_eq!(registry.default_roots_snapshot().len(), 2);

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = registry.default_trust_verifier(&provider).unwrap();
    let cli_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    );
    let verify_leaf = |leaf_der: &[u8], key_der: &[u8]| -> Result<(), Error> {
        let signing_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                key_der.to_vec(),
            )))
            .unwrap();
        let ck = CertifiedKey::new(vec![CertificateDer::from(leaf_der.to_vec())], signing_key);
        let srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(ck))),
        );
        let mut c = ClientConnection::new(
            Arc::clone(&cli_cfg),
            ServerName::try_from("dir-ca.test".to_owned()).unwrap(),
        )
        .unwrap();
        let mut s = ServerConnection::new(srv_cfg).unwrap();
        drive_handshake(&mut c, &mut s)
    };

    // Both valid <hash>.0 PEM and <hash>.1 DER are trusted; CA 3 is not yet trusted.
    verify_leaf(&srv1_der, &srv1_key_der).unwrap();
    verify_leaf(&srv2_der, &srv2_key_der).unwrap();
    assert!(verify_leaf(&srv3_der, &srv3_key_der).is_err());

    // Adding a new Android hash-named CA triggers autoReload cleanly!
    fs::write(cacerts_dir.join("cafe1234.0"), &ca3_pem).unwrap();
    assert_eq!(registry.poll_once(), 1);
    assert_eq!(registry.snapshot().tls_auth_gen, 2);
    assert_eq!(registry.default_roots_snapshot().len(), 3);
    verify_leaf(&srv3_der, &srv3_key_der).unwrap();

    // Negative: garbage-only caCertDirs with store: "none" fails closed.
    let garbage_only = dir.join("garbage-only");
    fs::create_dir_all(&garbage_only).unwrap();
    fs::write(garbage_only.join("11223344.0"), b"garbage").unwrap();
    let bad_cfg = format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "trust": {{"store": "none", "caCertDirs": ["{}"]}}
            }},
            "inbound": [{{"tag": "s", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": 10924}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#,
        garbage_only.to_string_lossy().replace('\\', "\\\\")
    );
    assert!(parse_native_config_json(&bad_cfg).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end G-09 guard test verifies 3-level chain notAfter, clientCert reload, and CA reload"
)]
fn client_tls_session_guard_evicts_on_tls_auth_gen_client_cert_gen_and_chain_not_after() {
    use rcgen::date_time_ymd;

    let dir = temp_dir("g09-session-guard");
    let ca_file = dir.join("ca.pem");
    let cli_cert_file = dir.join("client.pem");
    let cli_key_file = dir.join("client.key");

    // Build a 3-cert chain where intermediate expires EARLIER (2035) than leaf (2045).
    let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.not_before = date_time_ymd(2020, 1, 1);
    root_params.not_after = date_time_ymd(2050, 1, 1);
    let root_issuer =
        CertifiedIssuer::self_signed(root_params, KeyPair::generate().unwrap()).unwrap();

    let mut inter_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    inter_params.not_before = date_time_ymd(2020, 1, 1);
    inter_params.not_after = date_time_ymd(2035, 1, 1);
    let inter_key = KeyPair::generate().unwrap();
    let inter_cert = inter_params.signed_by(&inter_key, &root_issuer).unwrap();
    let inter_issuer = rcgen::Issuer::new(inter_params, inter_key);

    let mut leaf_params = CertificateParams::new(vec!["chain.g09.test".to_owned()]).unwrap();
    leaf_params.not_before = date_time_ymd(2020, 1, 1);
    leaf_params.not_after = date_time_ymd(2045, 1, 1);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &inter_issuer).unwrap();

    let leaf_not_after =
        crate::raw_tls_config::cert_not_after_unix_secs(leaf_cert.der().as_ref()).unwrap();
    let inter_not_after =
        crate::raw_tls_config::cert_not_after_unix_secs(inter_cert.der().as_ref()).unwrap();
    assert!(inter_not_after < leaf_not_after);
    let chain = [leaf_cert.der().clone(), inter_cert.der().clone()];
    assert_eq!(
        crate::raw_tls_config::min_cert_chain_not_after_unix_secs(&chain),
        Some(inter_not_after),
        "chain notAfter must pick earliest expiry across leaf AND intermediates"
    );

    let (ca1_pem, cli1_pem, cli1_key, _, _) = ca_and_leaf("client1.g09.test");
    let (ca2_pem, cli2_pem, cli2_key, _, _) = ca_and_leaf("client2.g09.test");
    fs::write(&ca_file, &ca1_pem).unwrap();
    fs::write(&cli_cert_file, &cli1_pem).unwrap();
    fs::write(&cli_key_file, &cli1_key).unwrap();

    let cfg = format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "trust": {{
                    "store": "none",
                    "caCertFiles": ["{ca}"],
                    "autoReload": true
                }}
            }},
            "certificates": [{{
                "tag": "mtls-cli",
                "type": "static",
                "settings": {{
                    "certFile": "{cert}",
                    "keyFile": "{key}",
                    "autoReload": true
                }}
            }}],
            "inbound": [{{"tag": "s", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": 10925}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}],
            "outbound": [{{
                "tag": "p",
                "protocol": "http",
                "server": {{"address": "127.0.0.1", "port": 443}},
                "security": {{
                    "type": "tls",
                    "settings": {{
                        "serverName": "chain.g09.test",
                        "clientCert": {{"provider": "mtls-cli"}}
                    }}
                }}
            }}],
            "route": {{"final": "p"}}
        }}"#,
        ca = ca_file.to_string_lossy().replace('\\', "\\\\"),
        cert = cli_cert_file.to_string_lossy().replace('\\', "\\\\"),
        key = cli_key_file.to_string_lossy().replace('\\', "\\\\"),
    );
    let plan = parse_native_config_json(&cfg).unwrap();
    let registry = LiveReloadRegistry::new(plan.trust()).unwrap();
    let weneed_config_adapter::StreamSecurityPlan::Tls(tls_plan) =
        plan.outbounds()[0].stream().unwrap().security()
    else {
        panic!("expected TLS outbound");
    };
    let raw_tls = tls_plan.raw_client().unwrap();
    let meta = {
        let _scope = enter_prepare_scope(&registry);
        crate::raw_tls_config::prepared_client_meta(raw_tls).unwrap()
    };
    let template = meta.session_template();
    assert!(template.tls_auth_gen.is_some());
    assert!(template.client_cert_gen.is_some());

    // Pin NTP clock to 2030-01-01 (before intermediate 2035 expiry).
    let set_ntp_secs = |target_secs: i64| {
        let target_ms = target_secs * 1000;
        let offset = target_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
        registry.ntp_clock().apply_sample(offset, target_ms, 5);
    };
    set_ntp_secs(1_893_456_000); // 2030-01-01

    let guard1 = template.capture(Some(&chain));
    assert!(!guard1.is_stale(), "fresh guard under 2030 NTP must not be stale");

    // Negative 1: NTP clock passes intermediate 2035 notAfter (while leaf 2045 still valid).
    set_ntp_secs(inter_not_after + 60);
    assert!(
        guard1.is_stale(),
        "guard must become stale once NTP clock passes intermediate cert notAfter"
    );
    set_ntp_secs(1_893_456_000);
    assert!(!guard1.is_stale());

    // Negative 2: hot-reload clientCert -> BOTH client_cert_gen AND tls_auth_gen advance!
    let before_auth_gen = registry.snapshot().tls_auth_gen;
    let before_cli_gen = template
        .client_cert_gen
        .as_ref()
        .unwrap()
        .load(Ordering::Acquire);
    fs::write(&cli_cert_file, &cli2_pem).unwrap();
    fs::write(&cli_key_file, &cli2_key).unwrap();
    assert!(registry.poll_once() >= 1);
    assert!(
        registry.snapshot().tls_auth_gen > before_auth_gen,
        "clientCert reload must advance tls_auth_gen"
    );
    assert!(
        template
            .client_cert_gen
            .as_ref()
            .unwrap()
            .load(Ordering::Acquire)
            > before_cli_gen,
        "clientCert reload must advance client_cert_gen"
    );
    assert!(guard1.is_stale(), "clientCert hot-reload must invalidate guard1");

    // Positive + Negative 3: re-capture guard2 (fresh), then hot-reload CA -> guard2 stale.
    let guard2 = template.capture(Some(&chain));
    assert!(!guard2.is_stale());
    fs::write(&ca_file, &ca2_pem).unwrap();
    assert!(registry.poll_once() >= 1);
    assert!(guard2.is_stale(), "CA hot-reload must invalidate guard2");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ca_cert_dir_emits_warnings_for_subdir_empty_plain_text_and_unrecognized_files() {
    let dir = temp_dir("b03-ca-dir-warnings");
    let (ca_pem, _, _, _, _) = ca_and_leaf("b03.test");
    fs::write(dir.join("valid.pem"), &ca_pem).unwrap();
    fs::write(dir.join("empty.pem"), b"").unwrap();
    fs::write(dir.join("plain.crt"), b"just plain text without PEM headers\n").unwrap();
    fs::write(dir.join("notes.txt"), b"unrecognized filename").unwrap();
    fs::create_dir_all(dir.join("nested_subdir")).unwrap();
    fs::create_dir_all(dir.join("subdir.pem")).unwrap();

    let mut dir_warnings = Vec::new();
    let files = sorted_cert_files_in_dir_with_warn(&dir, |w| dir_warnings.push(w)).unwrap();
    assert_eq!(files.len(), 3, "only valid.pem, empty.pem, plain.crt are cert filenames");
    assert!(
        dir_warnings.iter().any(|w| w.contains("subdirectory") && w.contains("nested_subdir")),
        "missing subdir warning: {dir_warnings:?}"
    );
    assert!(
        dir_warnings.iter().any(|w| w.contains("subdirectory") && w.contains("subdir.pem")),
        "missing .pem-named subdir warning: {dir_warnings:?}"
    );
    assert!(
        dir_warnings.iter().any(|w| w.contains("non-certificate filename") && w.contains("notes.txt")),
        "missing unrecognized filename warning: {dir_warnings:?}"
    );

    let mut file_warnings = Vec::new();
    let mut loaded_certs = 0usize;
    for path in &files {
        loaded_certs +=
            load_trust_ca_dir_entry_certs_with_warn(path, 16, |w| file_warnings.push(w)).len();
    }
    assert_eq!(loaded_certs, 1, "valid cert must still load cleanly");
    assert!(
        file_warnings.iter().any(|w| w.contains("empty") && w.contains("empty.pem")),
        "missing empty file warning: {file_warnings:?}"
    );
    assert!(
        file_warnings.iter().any(|w| w.contains("non-PEM") && w.contains("plain.crt")),
        "missing plain non-PEM text warning: {file_warnings:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn only_published_certificate_notices_use_the_shared_management_budget() {
    use weneed_platform_net::{EventBus, EventDelivery};

    let bus = Arc::new(EventBus::with_capacity(1));
    let registry = LiveReloadRegistry::new(&NativeTrustPlan::default()).expect("local registry");
    registry.set_event_bus(Arc::clone(&bus));
    bus.publish("active", "{}".to_owned());
    registry.emit_cert_reload("serverCert", 2);
    assert_eq!(bus.replay_position(), (1, 1), "candidate must not evict");
    registry.activate_certificate_publication();
    let mut reader = bus.subscribe(None);
    registry.emit_cert_reload("serverCert", 3);
    assert_eq!(bus.replay_position(), (2, 2));
    assert!(matches!(reader.try_next(), Some(EventDelivery::Event(record))
        if record.kind == "certificateReload" && record.data_json.contains("serverCert")));
    registry.retire_certificate_publication();
    registry.emit_cert_reload("defaultTrust", 4);
    assert_eq!(bus.replay_position(), (2, 2), "retired authority cannot evict");
    assert_eq!(reader.try_next(), None);
}

#[test]
fn only_published_client_authority_can_invalidate_management_replay() {
    use weneed_platform_net::{EventBus, EventDelivery};

    let registry = LiveReloadRegistry::new(&NativeTrustPlan::default()).expect("local trust");
    let bus = Arc::new(EventBus::new());
    registry.set_event_bus(Arc::clone(&bus));
    bus.publish("visible", "{}".to_owned());
    registry.advance_server_client_auth_gen();
    assert_eq!(bus.replay_position(), (1, 1), "staged authority");
    let mut waiting = bus.subscribe(Some((None, 0)));
    registry.activate_certificate_publication();
    let watcher = registry.subscribe_server_client_auth_gen();
    let generation = registry.advance_server_client_auth_gen();
    assert_eq!(*watcher.borrow(), generation);
    assert_eq!(bus.replay_position(), (1, 2));
    assert!(matches!(
        waiting.try_next(),
        Some(EventDelivery::Gap {
            reason: "authChanged",
            from_seq: 1,
            next_seq: 2,
            ..
        })
    ));
    bus.publish("current", "{}".into());
    registry.retire_certificate_publication();
    registry.advance_server_client_auth_gen();
    assert_eq!(bus.replay_position(), (2, 2), "retired authority");
    assert!(matches!(waiting.try_next(), Some(EventDelivery::Event(r)) if r.kind == "current"));
}
