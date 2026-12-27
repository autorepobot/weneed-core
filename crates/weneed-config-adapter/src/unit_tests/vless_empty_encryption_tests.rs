// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

const DOTTED_SUITE: &str =
    "mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
fn settings_with_value(field: &str, text: &str) -> JsonObject {
    let mut map = serde_json::Map::new();
    map.insert(field.to_owned(), Value::String(text.to_owned()));
    JsonObject::from_value(Value::Object(map), "settings".to_owned())
        .expect("test settings value is a JSON object")
}

#[test]
fn empty_decryption_string_is_rejected() {
    let mut settings = settings_with_value("decryption", "");
    let mut warnings = Vec::new();
    let outcome = inbound(&mut settings, &mut warnings);
    assert!(
        outcome.is_err(),
        "arch_cert_enc_vless_empty_string_shared_marker"
    );
}

#[test]
fn explicit_none_and_dotted_suite_still_parse() {
    let mut srv_none = settings_with_value("decryption", "none");
    let mut cli_plain = settings_with_value("encryption", "none");
    let mut key_cfg = settings_with_value("encryption", DOTTED_SUITE);
    let mut warnings = Vec::new();
    let mut flags = Vec::new();
    flags.push(
        inbound(&mut srv_none, &mut warnings)
            .is_ok_and(|plan| matches!(plan, VlessInboundDecryptionPlan::None)),
    );
    flags.push(
        outbound(&mut cli_plain, &mut warnings)
            .is_ok_and(|plan| matches!(plan, VlessOutboundEncryptionPlan::None)),
    );
    flags.push(
        outbound(&mut key_cfg, &mut warnings).is_ok_and(|plan| {
            matches!(plan, VlessOutboundEncryptionPlan::MlKem768X25519Plus { .. })
        }),
    );
    assert_eq!(flags, vec![true, true, true]);
}
