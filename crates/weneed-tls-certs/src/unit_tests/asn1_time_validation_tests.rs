// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn invalid_calendar_and_clock_fields_return_err_without_panic() {
    let cases: &[(u8, &[u8])] = &[
        (TAG_GENERALIZED_TIME, b"20260300000000Z"),
        (TAG_UTC_TIME, b"260300000000Z"),
        (TAG_GENERALIZED_TIME, b"20260100000000Z"),
        (TAG_GENERALIZED_TIME, b"20260001000000Z"),
        (TAG_GENERALIZED_TIME, b"20261301000000Z"),
        (TAG_GENERALIZED_TIME, b"20260231000000Z"),
        (TAG_GENERALIZED_TIME, b"20230229000000Z"),
        (TAG_GENERALIZED_TIME, b"20260101240000Z"),
        (TAG_GENERALIZED_TIME, b"20260101006000Z"),
        (TAG_GENERALIZED_TIME, b"20260101000061Z"),
        (TAG_GENERALIZED_TIME, b"2026+301000000Z"),
        (TAG_UTC_TIME, b"26+301000000Z"),
        (TAG_GENERALIZED_TIME, b"20260301000000.abcZ"),
        (TAG_GENERALIZED_TIME, b"20260301000000.Z"),
        (TAG_GENERALIZED_TIME, b"20260301000000.1.2Z"),
    ];
    for (tag, body) in cases {
        assert!(
            parse_asn1_time_secs(*tag, body).is_err(),
            "ASN.1 time parser accepted invalid value {:?}",
            std::str::from_utf8(body).unwrap_or("<non-utf8>")
        );
    }
}

#[test]
fn valid_generalized_and_utc_times_still_parse_exactly() {
    assert_eq!(
        parse_asn1_time_secs(TAG_GENERALIZED_TIME, b"20240101000000Z"),
        Ok(1_704_067_200)
    );
    assert_eq!(
        parse_asn1_time_secs(TAG_GENERALIZED_TIME, b"20240229000000Z"),
        Ok(1_709_164_800)
    );
    assert_eq!(
        parse_asn1_time_secs(TAG_UTC_TIME, b"260101120000Z"),
        Ok(1_767_268_800)
    );
    assert_eq!(
        parse_asn1_time_secs(TAG_UTC_TIME, b"991231235959Z"),
        Ok(946_684_799)
    );
    assert!(
        parse_asn1_time_secs(TAG_GENERALIZED_TIME, b"20231231235960Z").is_ok(),
        "leap second 60 must remain accepted as before"
    );
    assert!(
        parse_asn1_time_secs(TAG_GENERALIZED_TIME, b"20240101000000.5Z").is_ok(),
        "well-formed decimal second fraction must remain accepted"
    );
    assert!(
        parse_asn1_time_secs(TAG_GENERALIZED_TIME, b"20260301000000").is_err(),
        "missing trailing Z must remain rejected"
    );
    assert!(
        parse_asn1_time_secs(TAG_UTC_TIME, b"500101000000Z").is_err(),
        "UTCTime 50 maps to 1950 (pre-epoch) and must remain rejected"
    );
}

#[test]
fn asn1_leap_seconds_require_the_last_utc_minute_of_a_month() {
    let invalid: &[(u8, &[u8])] = &[
        (TAG_GENERALIZED_TIME, b"20240101120060Z"),
        (TAG_GENERALIZED_TIME, b"20240101235960Z"),
        (TAG_GENERALIZED_TIME, b"20240228235960.25Z"),
        (TAG_GENERALIZED_TIME, b"20240229235860Z"),
        (TAG_UTC_TIME, b"240101120060Z"),
        (TAG_UTC_TIME, b"240101235960Z"),
    ];
    for &(tag, raw) in invalid {
        let result = parse_asn1_time_secs(tag, raw);
        assert!(
            result.is_err(),
            "unexpected acceptance of {raw:?}: {result:?}"
        );
    }
    for (leap, next) in [
        (b"20240229235960Z", b"20240301000000Z"),
        (b"20230331235960Z", b"20230401000000Z"),
        (b"20161231235960Z", b"20170101000000Z"),
    ] {
        let actual =
            parse_asn1_time_secs(TAG_GENERALIZED_TIME, leap).expect("month-end leap second");
        assert_eq!(Ok(actual), parse_asn1_time_secs(TAG_GENERALIZED_TIME, next));
    }
    assert_eq!(
        parse_asn1_time_secs(TAG_UTC_TIME, b"161231235960Z"),
        Ok(1_483_228_800)
    );
    assert_eq!(
        parse_asn1_time_secs(TAG_GENERALIZED_TIME, b"20161231235960.5Z"),
        Ok(1_483_228_800)
    );
}

#[test]
fn certificate_timestamps_check_leap_placement_after_offset_conversion() {
    assert!(parse_rfc3339_secs("2024-01-01T12:00:60Z").is_err());
    assert!(parse_rfc3339_secs("2024-01-01T23:59:60Z").is_err());
    assert!(parse_rfc3339_secs("2024-03-01T00:59:60+01:00").is_ok());
    assert!(parse_rfc3339_secs("2024-02-29T23:59:60+01:00").is_err());
    assert!(parse_http_date_secs("Mon, 01 Jan 2024 12:00:60 GMT").is_err());
    assert_eq!(
        parse_http_date_secs("Sat, 31 Dec 2016 23:59:60 GMT"),
        Ok(1_483_228_799)
    );
}
