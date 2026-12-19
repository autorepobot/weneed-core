// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;

use serde_json::json;

use super::{RemoteTlsTrustExpr, TlsMaterial, supported_material_path};
use crate::parse_native_config_json;

#[test]
fn remote_tls_trust_expr_pinned_only_and_peer_expiry_algebra() {
    let pin_a = [0xAA_u8; 32];
    let pin_b = [0xBB_u8; 32];
    let pin_c = [0xCC_u8; 32];

    let only_a = RemoteTlsTrustExpr::PinnedCertificateOnly(Box::new([pin_a]));
    let only_ab = RemoteTlsTrustExpr::PinnedCertificateOnly(Box::new([pin_a, pin_b]));
    let legacy_a = RemoteTlsTrustExpr::PinnedCertificate(Box::new([pin_a]));
    let legacy_b = RemoteTlsTrustExpr::PinnedCertificate(Box::new([pin_b]));
    let ca_inline = RemoteTlsTrustExpr::CaCertificates(Arc::from([TlsMaterial::Inline(
        zeroize::Zeroizing::new(
            "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----".to_owned(),
        ),
    )]));
    let ca_dir = RemoteTlsTrustExpr::CaDirectories(Box::new(["/tmp/certs".into()]));
    let ca_pin = RemoteTlsTrustExpr::PinnedCaCertificate(Box::new([pin_a]));
    let spki_pin = RemoteTlsTrustExpr::PinnedPublicKey(Box::new([pin_a]));

    // 1. `is_pinned_certificate_only` must reject `Not(...)` and non-pin-only leaves.
    assert!(only_a.is_pinned_certificate_only());
    assert!(
        RemoteTlsTrustExpr::Any(Box::new([only_a.clone(), only_ab.clone()]))
            .is_pinned_certificate_only()
    );
    assert!(
        RemoteTlsTrustExpr::All(Box::new([only_a.clone(), only_ab.clone()]))
            .is_pinned_certificate_only()
    );
    assert!(!RemoteTlsTrustExpr::Not(Box::new(only_a.clone())).is_pinned_certificate_only());
    assert!(
        !RemoteTlsTrustExpr::All(Box::new([
            only_a.clone(),
            RemoteTlsTrustExpr::Not(Box::new(RemoteTlsTrustExpr::PinnedCertificateOnly(
                Box::new([pin_b])
            ))),
        ]))
        .is_pinned_certificate_only()
    );
    assert!(!legacy_a.is_pinned_certificate_only());
    assert!(!RemoteTlsTrustExpr::SystemRoots.is_pinned_certificate_only());

    // 2. Single-primitive expiry exemption checks.
    assert!(only_a.exempts_peer_expiry_for_leaf(&pin_a));
    assert!(!only_a.exempts_peer_expiry_for_leaf(&pin_b));
    assert!(only_ab.exempts_peer_expiry_for_leaf(&pin_b));
    assert!(!only_ab.exempts_peer_expiry_for_leaf(&pin_c));
    for enforcing in [
        &RemoteTlsTrustExpr::SystemRoots,
        &ca_inline,
        &ca_dir,
        &legacy_a,
        &ca_pin,
        &spki_pin,
    ] {
        assert!(!enforcing.exempts_peer_expiry_for_leaf(&pin_a));
    }

    // 3. `Any`: exempts iff the presented leaf matches a `PinnedCertificateOnly` branch.
    let any_ca_or_pin =
        RemoteTlsTrustExpr::Any(Box::new([RemoteTlsTrustExpr::SystemRoots, only_a.clone()]));
    assert!(any_ca_or_pin.exempts_peer_expiry_for_leaf(&pin_a));
    assert!(!any_ca_or_pin.exempts_peer_expiry_for_leaf(&pin_b));

    // 4. `All`: conjoining any expiry-enforcing branch still requires non-expired peer cert.
    let all_ca_and_pin =
        RemoteTlsTrustExpr::All(Box::new([RemoteTlsTrustExpr::SystemRoots, only_a.clone()]));
    assert!(!all_ca_and_pin.exempts_peer_expiry_for_leaf(&pin_a));
    let all_legacy_and_only =
        RemoteTlsTrustExpr::All(Box::new([legacy_a.clone(), only_a.clone()]));
    assert!(!all_legacy_and_only.exempts_peer_expiry_for_leaf(&pin_a));

    // 5. `Not`: never grants anchor alone or inside `Any`, works cleanly for leaf exclusions,
    //    and fails closed for CA/SPKI negations or matching blacklisted leaf hashes.
    let not_only_b = RemoteTlsTrustExpr::Not(Box::new(RemoteTlsTrustExpr::PinnedCertificateOnly(
        Box::new([pin_b]),
    )));
    assert!(!not_only_b.exempts_peer_expiry_for_leaf(&pin_a));
    assert!(
        !RemoteTlsTrustExpr::Any(Box::new([only_a.clone(), not_only_b.clone()]))
            .exempts_peer_expiry_for_leaf(&pin_a),
        "Any containing anchorless Not branch has_anchor() == false and must not exempt"
    );

    let all_pin_a_and_not_only_b =
        RemoteTlsTrustExpr::All(Box::new([only_ab.clone(), not_only_b]));
    assert!(all_pin_a_and_not_only_b.exempts_peer_expiry_for_leaf(&pin_a));
    assert!(!all_pin_a_and_not_only_b.exempts_peer_expiry_for_leaf(&pin_b));

    let all_pin_a_and_not_legacy_b = RemoteTlsTrustExpr::All(Box::new([
        only_a.clone(),
        RemoteTlsTrustExpr::Not(Box::new(legacy_b)),
    ]));
    assert!(all_pin_a_and_not_legacy_b.exempts_peer_expiry_for_leaf(&pin_a));

    let all_pin_a_and_not_legacy_a = RemoteTlsTrustExpr::All(Box::new([
        only_a.clone(),
        RemoteTlsTrustExpr::Not(Box::new(legacy_a)),
    ]));
    assert!(
        !all_pin_a_and_not_legacy_a.exempts_peer_expiry_for_leaf(&pin_a),
        "leaf blacklisted by Not(PinnedCertificate([PIN_A])) must fail closed"
    );

    let all_pin_a_and_not_system = RemoteTlsTrustExpr::All(Box::new([
        only_a.clone(),
        RemoteTlsTrustExpr::Not(Box::new(RemoteTlsTrustExpr::SystemRoots)),
    ]));
    assert!(
        !all_pin_a_and_not_system.exempts_peer_expiry_for_leaf(&pin_a),
        "negated CA/SPKI branch must conservatively enforce peer expiry"
    );

    let double_neg = RemoteTlsTrustExpr::All(Box::new([
        only_a.clone(),
        RemoteTlsTrustExpr::Not(Box::new(RemoteTlsTrustExpr::Not(Box::new(only_a)))),
    ]));
    assert!(double_neg.exempts_peer_expiry_for_leaf(&pin_a));
    assert!(!double_neg.exempts_peer_expiry_for_leaf(&pin_b));

    // 6. `verifyServerNames` warning is NOT emitted when `All` includes a `Not(PinnedCertificate)`
    //    branch whose inner verifier inspects server names.
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "in-s",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10809},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "out-h",
            "protocol": "http",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "example.test",
                    "verifyServerNames": ["alt.example.test"],
                    "trust": {
                        "all": [
                            {"pinnedCertSha256Only": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]},
                            {"not": {"pinnedCertSha256": ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]}}
                        ]
                    }
                }
            }
        }],
        "route": {"final": "out-h"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).expect("mixed trust parses");
    assert!(
        !plan
            .warnings()
            .iter()
            .any(|w| w.message.contains("pinnedCertSha256Only")),
        "mixed trust with Not(PinnedCertificate) must not falsely claim verifyServerNames is ignored: {:?}",
        plan.warnings()
    );
}

#[test]
fn not_over_name_verifying_trust_is_never_a_nameless_anchor() {
    use crate::RemoteTlsTrustExpr;

    let pin_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let pin_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    // Purely nameless denylist under `all` stays nameless.
    let pure_nameless_expr = RemoteTlsTrustExpr::All(
        vec![
            RemoteTlsTrustExpr::PinnedCertificateOnly(vec![[0xaa; 32]].into_boxed_slice()),
            RemoteTlsTrustExpr::Not(Box::new(RemoteTlsTrustExpr::PinnedCertificateOnly(
                vec![[0xbb; 32]].into_boxed_slice(),
            ))),
        ]
        .into_boxed_slice(),
    );
    assert!(pure_nameless_expr.is_nameless_predicate());
    assert!(pure_nameless_expr.has_nameless_anchor());

    // Name-verifying primitives inside `not` must NOT be treated as nameless in
    // `RemoteTlsTrustExpr::has_nameless_anchor`.
    let name_verifying_exprs = [
        RemoteTlsTrustExpr::SystemRoots,
        RemoteTlsTrustExpr::CaDirectories(vec!["/etc/ssl/certs".into()].into_boxed_slice()),
        RemoteTlsTrustExpr::PinnedCertificate(vec![[0xbb; 32]].into_boxed_slice()),
        RemoteTlsTrustExpr::PinnedPublicKey(vec![[0xbb; 32]].into_boxed_slice()),
        RemoteTlsTrustExpr::PinnedCaCertificate(vec![[0xbb; 32]].into_boxed_slice()),
        RemoteTlsTrustExpr::Any(
            vec![
                RemoteTlsTrustExpr::PinnedCertificateOnly(vec![[0xbb; 32]].into_boxed_slice()),
                RemoteTlsTrustExpr::SystemRoots,
            ]
            .into_boxed_slice(),
        ),
    ];
    for denied in name_verifying_exprs {
        assert!(!denied.is_nameless_predicate(), "must require name: {denied:?}");
        let expr = RemoteTlsTrustExpr::All(
            vec![
                RemoteTlsTrustExpr::PinnedCertificateOnly(vec![[0xaa; 32]].into_boxed_slice()),
                RemoteTlsTrustExpr::Not(Box::new(denied.clone())),
            ]
            .into_boxed_slice(),
        );
        assert!(
            !expr.has_nameless_anchor(),
            "Not({denied:?}) must require explicit serverName/verifyServerNames"
        );
    }

    // End-to-end config rejection: hopping.ips without serverName/verifyServerNames rejects
    // `all: [pinnedCertSha256Only, not: systemRoots]` / `not: pinnedCertSha256`.
    for (protocol, settings, denied) in [
        (
            "hysteria2",
            json!({"password": "pw", "hopping": {"ips": ["127.0.0.1", "127.0.0.2"]}}),
            json!({"systemRoots": true}),
        ),
        (
            "tuic",
            json!({"uuid": "b2fd7b8e-fd29-4cff-8273-dcdba8731ee8", "password": "pw", "hopping": {"ips": ["127.0.0.1", "127.0.0.2"]}}),
            json!({"pinnedCertSha256": [pin_b]}),
        ),
    ] {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "in-s",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 24092}
            }],
            "outbound": [{
                "tag": "out-p",
                "protocol": protocol,
                "server": {"port": 443},
                "settings": settings,
                "security": {
                    "type": "tls",
                    "settings": {
                        "trust": {
                            "all": [
                                {"pinnedCertSha256Only": [pin_a]},
                                {"not": denied}
                            ]
                        }
                    }
                }
            }],
            "route": {"final": "out-p"}
        });
        let err = parse_native_config_json(&cfg.to_string()).expect_err(
            "hopping.ips without serverName must reject name-verifying Not(...) denylist",
        );
        assert!(
            err.to_string().contains("pinnedCertSha256Only"),
            "unexpected error for {protocol}: {err}"
        );
    }
}

#[cfg(windows)]
#[test]
fn raw_tls_material_paths_reject_explicit_remote_and_device_namespaces() {
    // Pure string parsing; none of these paths is queried or opened.
    for value in [
        r"\\raw-tls-test.invalid\share\ca.pem",
        "//raw-tls-test.invalid/share/ca.pem",
        r"\\?\UNC\raw-tls-test.invalid\share\ca.pem",
        r"\\.\pipe\raw-tls-test",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\ca.pem",
        r"\\?\Volume{00000000-0000-0000-0000-000000000000}\ca.pem",
        r"C:ca.pem",
    ] {
        assert!(!supported_material_path(value));
    }
    for value in [
        r"C:\raw-tls-test\ca.pem",
        "C:/raw-tls-test/ca.pem",
        r"\\?\C:\raw-tls-test\ca.pem",
    ] {
        assert!(supported_material_path(value));
    }
}

#[cfg(not(windows))]
#[test]
fn raw_tls_material_paths_preserve_unix_absolute_paths() {
    assert!(supported_material_path("/tmp/raw-tls-test/ca.pem"));
    assert!(!supported_material_path("relative/ca.pem"));
    assert!(!supported_material_path("/tmp/ca\0.pem"));
}

#[cfg(unix)]
#[test]
fn supported_material_os_path_accepts_non_utf8_unix_absolute_path_and_rejects_nul() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::path::PathBuf;

    let non_utf8_abs = PathBuf::from(OsString::from_vec(
        b"/tmp/\xd6\xd0\xce\xc4/rules.json".to_vec(),
    ));
    assert!(super::supported_material_os_path(&non_utf8_abs));

    let non_utf8_rel = PathBuf::from(OsString::from_vec(
        b"\xd6\xd0\xce\xc4/rules.json".to_vec(),
    ));
    assert!(!super::supported_material_os_path(&non_utf8_rel));

    let embedded_nul = PathBuf::from(OsString::from_vec(
        b"/tmp/\xd6\xd0\x00/rules.json".to_vec(),
    ));
    assert!(!super::supported_material_os_path(&embedded_nul));
}
