// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn mixed_plain_and_mapped_ipv4_endpoints_canonicalize_before_checks() {
    let v4_lo: IpAddr = "10.0.0.1".parse().expect("v4 lo");
    let mapped_hi: IpAddr = "::ffff:10.0.0.5".parse().expect("mapped hi");
    let v4_lo_canon: IpAddr = "10.0.0.1".parse().expect("v4 lo canon");
    let v4_hi_canon: IpAddr = "10.0.0.5".parse().expect("v4 hi canon");

    let iv_opt = IpInterval::new(v4_lo, mapped_hi);
    assert!(
        iv_opt.is_some(),
        "IPv4 interval with plain and mapped endpoints must be accepted"
    );
    if let Some(iv) = iv_opt {
        assert_eq!(iv.bounds(), (v4_lo_canon, v4_hi_canon));
        assert!(iv.contains("10.0.0.3".parse().expect("inside v4")));
        assert!(iv.contains("::ffff:10.0.0.3".parse().expect("inside mapped v4")));
        assert!(!iv.contains("10.0.0.6".parse().expect("outside v4")));
        assert!(!iv.contains("2001:db8::3".parse().expect("outside v6")));
    }

    // ::1 is a pure IPv6 endpoint while mapped_hi canonicalizes to IPv4: families differ after canonicalization.
    let pure_v6_lo: IpAddr = "::1".parse().expect("pure v6 lo");
    let cross = IpInterval::new(pure_v6_lo, mapped_hi);
    assert!(
        cross.is_none(),
        "cross-family canonical endpoints (::1 V6 to 10.0.0.5 V4) must be rejected"
    );
    if let Some(bad) = cross {
        assert!(!bad.contains("::100".parse().expect("v6 addr")));
    }
}

#[test]
fn single_family_and_reversed_intervals_unchanged() {
    let a: IpAddr = "10.0.0.1".parse().expect("a");
    let b: IpAddr = "10.0.0.5".parse().expect("b");
    let plain = IpInterval::new(a, b).expect("plain v4 interval");
    assert_eq!(plain.bounds(), (a, b));
    assert!(plain.contains("10.0.0.1".parse().expect("lo")));
    assert!(plain.contains("10.0.0.5".parse().expect("hi")));
    assert!(!plain.contains("10.0.0.0".parse().expect("below")));

    assert!(
        IpInterval::new(b, a).is_none(),
        "reversed plain v4 must be rejected"
    );
    let mapped_lo: IpAddr = "::ffff:10.0.0.5".parse().expect("mapped hi raw");
    assert!(
        IpInterval::new(mapped_lo, a).is_none(),
        "reversed mapped must be rejected"
    );

    let m1: IpAddr = "::ffff:10.0.0.1".parse().expect("m1");
    let m5: IpAddr = "::ffff:10.0.0.5".parse().expect("m5");
    let mapped_both = IpInterval::new(m1, m5).expect("both mapped v4");
    assert_eq!(
        mapped_both.bounds(),
        (a, b),
        "bounds must return canonical endpoints"
    );
    assert!(mapped_both.contains("10.0.0.3".parse().expect("mid")));

    let u1: IpAddr = "2001:db8::1".parse().expect("u1");
    let u5: IpAddr = "2001:db8::5".parse().expect("u5");
    let v6_iv = IpInterval::new(u1, u5).expect("v6 interval");
    assert!(v6_iv.contains(u5));
    assert!(!v6_iv.contains("2001:db8::6".parse().expect("u6")));
    assert!(
        IpInterval::new(u5, u1).is_none(),
        "reversed v6 must be rejected"
    );
}
