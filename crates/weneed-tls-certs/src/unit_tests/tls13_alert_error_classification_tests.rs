// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn kernel_and_userspace_alert_policy_preserves_version_semantics() {
    for level in [ALERT_LEVEL_WARNING, ALERT_LEVEL_FATAL, 255] {
        for description in 0..=u8::MAX {
            let alert = [level, description];
            let result = alert_closes_stream(TlsProtoVersion::Tls13, &alert, "TLS 1.3");
            match description {
                ALERT_DESC_CLOSE_NOTIFY => assert!(matches!(result, Ok(true))),
                ALERT_DESC_USER_CANCELED => assert!(matches!(result, Ok(false))),
                _ => assert!(result.is_err(), "unexpected acceptance: {alert:?}"),
            }
        }
    }
    assert!(matches!(alert_closes_stream(TlsProtoVersion::Tls12, &[1, 100], "TLS 1.2"), Ok(false)));
    assert!(alert_closes_stream(TlsProtoVersion::Tls12, &[2, 100], "TLS 1.2").is_err());
}

fn make_tls13_reader() -> io::Result<UserspaceTlsRecordReader> {
    let key_bytes = [0x3c_u8; 16];
    let unbound = UnboundKey::new(&AES_128_GCM, &key_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "test key rejected"))?;
    Ok(UserspaceTlsRecordReader {
        version: TlsProtoVersion::Tls13,
        aead: TlsAeadKind::Aes128Gcm,
        key: LessSafeKey::new(unbound),
        iv: [0x71_u8; 12],
        seq: 0,
        wire_buf: Vec::new(),
        wire_pos: 0,
        read_scratch: Vec::new(),
        plain_buf: Vec::new(),
        plain_pos: 0,
        hs_frag_buf: Vec::new(),
        peer_close_notify: false,
        observed_eof_boundary: None,
        kernel_conn: None,
    })
}

fn seal_tls13_alert_record(alert_body: &[u8]) -> io::Result<Vec<u8>> {
    let key_bytes = [0x3c_u8; 16];
    let iv = [0x71_u8; 12];
    let unbound = UnboundKey::new(&AES_128_GCM, &key_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "test key rejected"))?;
    let mut inner = alert_body.to_vec();
    inner.push(CONTENT_ALERT);
    let record_len = u16::try_from(inner.len() + AEAD_TAG_LEN)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "length overflow"))?;
    let len_be = record_len.to_be_bytes();
    let header = [CONTENT_APPLICATION_DATA, 0x03, 0x03, len_be[0], len_be[1]];
    let nonce = Nonce::assume_unique_for_key(xor_iv_seq(&iv, 0));
    LessSafeKey::new(unbound)
        .seal_in_place_append_tag(nonce, Aad::from(header), &mut inner)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "seal failed"))?;
    let mut record = Vec::with_capacity(5 + inner.len());
    record.extend_from_slice(&header);
    record.extend_from_slice(&inner);
    Ok(record)
}

fn run_tls13_alert_record(alert_body: &[u8]) -> io::Result<(bool, bool)> {
    let mut reader = make_tls13_reader()?;
    let wire = seal_tls13_alert_record(alert_body)?;
    reader.wire_buf.extend_from_slice(&wire);
    let parsed = reader.process_one_wire_record();
    Ok((parsed.is_ok(), reader.peer_close_notify()))
}

#[test]
fn tls13_warning_level_error_alerts_must_fail() {
    let bad_alerts: [&[u8]; 5] = [
        &[ALERT_LEVEL_WARNING, 20_u8],
        &[ALERT_LEVEL_WARNING, 10_u8],
        &[ALERT_LEVEL_WARNING, 40_u8],
        &[ALERT_LEVEL_WARNING, 100_u8],
        &[ALERT_LEVEL_WARNING, 200_u8],
    ];
    for body in bad_alerts {
        let built = make_tls13_reader();
        assert!(
            built.is_ok(),
            "tls13-error-alert-must-fail-regardless-of-level"
        );
        let Ok(mut reader) = built else {
            return;
        };
        let sealed = seal_tls13_alert_record(body);
        assert!(
            sealed.is_ok(),
            "tls13-error-alert-must-fail-regardless-of-level"
        );
        let Ok(wire_bytes) = sealed else {
            return;
        };
        reader.wire_buf.extend_from_slice(&wire_bytes);
        let parsed = reader.process_one_wire_record();
        assert!(
            parsed.is_err(),
            "tls13-error-alert-must-fail-regardless-of-level"
        );
        assert!(
            !reader.peer_close_notify(),
            "tls13-error-alert-must-fail-regardless-of-level"
        );
    }
}

#[test]
fn tls13_closure_alerts_and_fatal_controls_stay_consistent() {
    assert!(
        matches!(
            run_tls13_alert_record(&[ALERT_LEVEL_WARNING, ALERT_DESC_CLOSE_NOTIFY]),
            Ok((true, true))
        ),
        "tls13 warning close_notify must close cleanly"
    );
    assert!(
        matches!(
            run_tls13_alert_record(&[ALERT_LEVEL_WARNING, 90_u8]),
            Ok((true, false))
        ),
        "tls13 user_canceled warning must stay non-fatal"
    );
    assert!(
        matches!(
            run_tls13_alert_record(&[ALERT_LEVEL_FATAL, 20_u8]),
            Ok((false, false))
        ),
        "tls13 fatal bad_record_mac must fail"
    );
    assert!(
        matches!(
            run_tls13_alert_record(&[ALERT_LEVEL_WARNING, 20_u8, 30_u8]),
            Ok((false, false))
        ),
        "tls13 three-byte alert must fail length check"
    );
}
