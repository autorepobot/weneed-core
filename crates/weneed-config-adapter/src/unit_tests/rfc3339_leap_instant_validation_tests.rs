// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::parse_rfc3339_unix_ms;

#[test]
fn rejects_non_leap_instant_second_sixty() {
    for bad in [
        "2026-05-10T12:34:60Z",
        "1990-12-30T23:59:60Z",
        "1991-06-29T23:59:60Z",
        "1990-12-31T23:59:60-08:00",
    ] {
        assert!(
            parse_rfc3339_unix_ms(bad).is_err(),
            "RFC 3339 second 60 must be rejected outside UTC leap-second points"
        );
    }
}

#[test]
fn accepts_rfc3339_section_5_8_vectors_and_regular_seconds() {
    let r_1985 = parse_rfc3339_unix_ms("1985-04-12T23:20:50.52Z");
    assert!(
        r_1985 == Ok(482_196_050_520),
        "RFC 3339 section 5.8 fractional example epoch mismatch"
    );
    let r_1996 = parse_rfc3339_unix_ms("1996-12-19T16:39:57-08:00");
    assert!(
        r_1996 == Ok(851_042_397_000),
        "RFC 3339 section 5.8 offset example epoch mismatch"
    );
    let r_1996z = parse_rfc3339_unix_ms("1996-12-20T00:39:57Z");
    assert!(
        r_1996z == r_1996,
        "RFC 3339 section 5.8 UTC equivalent mismatch"
    );
    assert!(parse_rfc3339_unix_ms("2028-04-01T00:59:60+01:00").is_ok());
    let r_leap_z = parse_rfc3339_unix_ms("1990-12-31T23:59:60Z");
    assert!(
        r_leap_z == Ok(662_687_999_000),
        "genuine UTC leap second must remain accepted"
    );
    let r_leap_pst = parse_rfc3339_unix_ms("1990-12-31T15:59:60-08:00");
    assert!(
        r_leap_pst == r_leap_z,
        "RFC 3339 section 5.8 Pacific leap second equivalence broken"
    );
    let r_frac4 = parse_rfc3339_unix_ms("1985-04-12T23:20:50.5239Z");
    assert!(
        r_frac4 == Ok(482_196_050_523),
        "millisecond truncation of extra fraction digits changed"
    );
    let r_2026 = parse_rfc3339_unix_ms("2026-11-22T00:00:00+08:00");
    assert!(
        r_2026 == Ok(1_795_276_800_000),
        "offset timestamp conversion mismatch"
    );
}
