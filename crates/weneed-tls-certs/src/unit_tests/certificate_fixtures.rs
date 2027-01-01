// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::cert_crypto::{ManagedSigningKey, cert_validity_unix, pem_encode};
use crate::live_reload::LiveReloadRegistry;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rustls::sign::CertifiedKey;
use std::path::PathBuf;
use std::sync::Arc;
use weneed_config_adapter::{PersistedCertMetadataWire, parse_native_config_json};

pub(super) struct TestDirectory(pub(super) PathBuf);

impl TestDirectory {
    pub(super) fn new(label: &str) -> Self {
        let mut id = [0; 16];
        SystemRandom::new()
            .fill(&mut id)
            .expect("fixture identifier");
        let dir = std::env::temp_dir().join(format!("{label}-{:032x}", u128::from_be_bytes(id)));
        std::fs::create_dir(&dir).expect("unique certificate fixture directory");
        Self(dir)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            if std::thread::panicking() {
                eprintln!("fixture cleanup also failed: {error}");
            } else {
                panic!("fixture cleanup failed: {error}");
            }
        }
    }
}

pub(super) fn registry() -> Arc<LiveReloadRegistry> {
    let live = pending_registry();
    live.activate_certificate_publication();
    live
}

pub(super) fn pending_registry() -> Arc<LiveReloadRegistry> {
    let key = rcgen::KeyPair::generate().expect("test CA key");
    let mut params =
        rcgen::CertificateParams::new(Vec::<String>::new()).expect("test CA parameters");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = params.self_signed(&key).expect("test CA");
    let config = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0},
            "trust": {"store": "none", "caCerts": [pem_encode("CERTIFICATE", ca.der())]}},
        "inbound": [{"tag": "in", "protocol": "socks",
            "listen":{"address":"127.0.0.1","port":1080},"settings":{"udpRelay":false}}],
        "outbound": [{"tag":"direct","protocol":"direct"}],
        "route":{"final":"direct"}
    });
    let plan = parse_native_config_json(&config.to_string()).expect("isolated test trust");
    LiveReloadRegistry::new(plan.trust()).expect("synthetic roots")
}

pub(super) struct Identity {
    pub(super) cert: String,
    pub(super) key: String,
    pub(super) certified: CertifiedKey,
    pub(super) meta: PersistedCertMetadataWire,
}

pub(super) fn identity(name: &str) -> Identity {
    let params =
        rcgen::CertificateParams::new(vec![name.to_owned()]).expect("test leaf parameters");
    identity_with_dates(&params)
}

pub(super) fn short_identity() -> Identity {
    let mut params =
        rcgen::CertificateParams::new(vec!["shared.example.test".to_owned()]).expect("test names");
    params.not_before = rcgen::date_time_ymd(2029, 12, 31);
    params.not_after = rcgen::date_time_ymd(2030, 1, 2);
    identity_with_dates(&params)
}

fn identity_with_dates(params: &rcgen::CertificateParams) -> Identity {
    let pair = rcgen::KeyPair::generate().expect("generate synthetic identity");
    let leaf = params.self_signed(&pair).expect("test certificate");
    let (start, end) = cert_validity_unix(leaf.der()).expect("valid certificate dates");
    let key = pem_encode("PRIVATE KEY", &pair.serialize_der());
    let signer = ManagedSigningKey::from_pem_str(&key).expect("test signing key");
    let certified = CertifiedKey::new(
        vec![leaf.der().clone()],
        signer.to_rustls_signing_key().expect("convert test key"),
    );
    let meta = PersistedCertMetadataWire {
        provider_kind: "acme".to_owned(),
        domains_fingerprint: "fixture".to_owned(),
        issued_at_unix: start,
        expires_at_unix: end,
        ari_cert_id: None,
        ari_next_check_unix: None,
        ari_window_start_unix: None,
        ari_window_end_unix: None,
        ari_selected_renew_unix: None,
        ari_last_replaced_cert_id: None,
    };
    Identity {
        cert: pem_encode("CERTIFICATE", leaf.der()),
        key,
        certified,
        meta,
    }
}

pub(super) fn warning_log(
    path: &std::path::Path,
) -> Arc<weneed_platform_net::log_runtime::LogRuntime> {
    use weneed_config_adapter::{
        NativeLogFormat, NativeLogLevel, NativeLogOutputPlan, NativeLogOutputTarget, NativeLogPlan,
        NativeRuntimeLogPlan,
    };
    use weneed_platform_net::log_runtime::LogRuntime;

    let output = NativeLogOutputPlan {
        target: NativeLogOutputTarget::File {
            path: path.to_owned(),
            canonical_key: path.to_string_lossy().into_owned(),
            rotation: None,
        },
        format: NativeLogFormat::Text,
        timestamp: false,
    };
    let plan = NativeLogPlan {
        runtime: NativeRuntimeLogPlan {
            level: NativeLogLevel::Warn,
            outputs: Box::new([output]),
            ..NativeRuntimeLogPlan::default()
        },
        ..NativeLogPlan::default()
    };
    let log = LogRuntime::new_prepared(&plan);
    log.activate().expect("open isolated certificate log");
    log.commit_activated();
    log
}

/// Two calls can use identical names and dates while differing in both
/// leaf identity and the issuer-specific renewal identifier.
pub(super) fn renewal_identity(name: &str) -> Identity {
    let issuer = rcgen::Issuer::new(
        rcgen::CertificateParams::default(),
        rcgen::KeyPair::generate().expect("synthetic issuer"),
    );
    issued_by(name, &issuer)
}

pub(super) fn issued_by(name: &str, issuer: &rcgen::Issuer<'_, rcgen::KeyPair>) -> Identity {
    let pair = rcgen::KeyPair::generate().expect("synthetic leaf key");
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).expect("test names");
    params.use_authority_key_identifier_extension = true;
    let leaf = params.signed_by(&pair, issuer).expect("synthetic leaf");
    let (issued_at_unix, expires_at_unix) = cert_validity_unix(leaf.der()).expect("dates");
    let cert_id = crate::cert_crypto::compute_ari_cert_id(leaf.der()).expect("renewal identifier");
    let key = pem_encode("PRIVATE KEY", &pair.serialize_der());
    let signing_key = ManagedSigningKey::from_pem_str(&key).expect("synthetic key");
    let certified = CertifiedKey::new(
        vec![leaf.der().clone()],
        signing_key.to_rustls_signing_key().expect("signer"),
    );
    let meta = PersistedCertMetadataWire {
        provider_kind: "acme".to_owned(),
        domains_fingerprint: "fixture".to_owned(),
        issued_at_unix,
        expires_at_unix,
        ari_cert_id: Some(cert_id),
        ari_next_check_unix: None,
        ari_window_start_unix: None,
        ari_window_end_unix: None,
        ari_selected_renew_unix: None,
        ari_last_replaced_cert_id: None,
    };
    Identity {
        cert: pem_encode("CERTIFICATE", leaf.der()),
        key,
        certified,
        meta,
    }
}

pub(super) fn legacy_files(
    dir: &std::path::Path,
    leaf: &Identity,
    meta: &PersistedCertMetadataWire,
) {
    std::fs::write(dir.join("cert.pem"), &leaf.cert).expect("legacy chain");
    super::store::atomic_write_private_key(&dir.join("cert.key"), leaf.key.as_bytes())
        .expect("legacy key");
    let json = weneed_config_adapter::serialize_persisted_cert_metadata_json(meta)
        .expect("legacy metadata");
    std::fs::write(dir.join("cert.meta.json"), json).expect("legacy state");
}
