// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn mapped_loopback_ipv6_url_matches_plain_ipv4_canonicalization() {
    let mut warnings = Vec::new();
    let loopback_http = parse_remote_url(
        "http://[::ffff:127.0.0.1]:8080/a.txt",
        "$.url",
        None,
        None,
        &mut warnings,
    )
    .expect("mapped loopback HTTP URL must be accepted as loopback");
    assert!(
        loopback_http.is_loopback_literal,
        "mapped loopback URL must report is_loopback_literal"
    );
    assert_eq!(loopback_http.origin.host.as_ref(), "127.0.0.1");
    assert_eq!(
        loopback_http.canonical.as_str(),
        "http://127.0.0.1:8080/a.txt"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.message.contains("plaintext loopback HTTP"))
    );
    assert!(!warnings.iter().any(|w| w.message.contains("high severity")));

    let secure_https = parse_remote_url(
        "https://[::ffff:127.0.0.1]:8080/a.txt",
        "$.url",
        None,
        None,
        &mut Vec::new(),
    )
    .expect("mapped https loopback URL must parse");
    assert_eq!(secure_https.origin.host.as_ref(), "127.0.0.1");
    assert_eq!(
        secure_https.canonical.as_str(),
        "https://127.0.0.1:8080/a.txt"
    );

    let mapped_public = parse_remote_url(
        "https://[::ffff:192.0.2.5]/x",
        "$.url",
        None,
        None,
        &mut Vec::new(),
    )
    .expect("mapped public https URL must parse");
    assert!(!mapped_public.is_loopback_literal);
    assert_eq!(mapped_public.origin.host.as_ref(), "192.0.2.5");
    assert_eq!(mapped_public.canonical.as_str(), "https://192.0.2.5/x");
}

#[test]
fn ordinary_ipv4_ipv6_and_nonloopback_http_rules_unchanged() {
    let plain4 = parse_remote_url(
        "http://127.0.0.1:8080/a.txt",
        "$.url",
        None,
        None,
        &mut Vec::new(),
    )
    .expect("plain IPv4 loopback http must parse");
    assert!(plain4.is_loopback_literal);
    assert_eq!(plain4.origin.host.as_ref(), "127.0.0.1");
    assert_eq!(plain4.canonical.as_str(), "http://127.0.0.1:8080/a.txt");

    let plain6 = parse_remote_url(
        "https://[::1]:8443/a.txt",
        "$.url",
        None,
        None,
        &mut Vec::new(),
    )
    .expect("IPv6 loopback https must parse");
    assert!(plain6.is_loopback_literal);
    assert_eq!(plain6.origin.host.as_ref(), "::1");
    assert_eq!(plain6.canonical.as_str(), "https://[::1]:8443/a.txt");

    assert!(
        parse_remote_url(
            "http://[2001:db8::1]/a",
            "$.url",
            None,
            None,
            &mut Vec::new()
        )
        .is_err()
    );
    assert!(parse_remote_url("http://[::]:8080/a", "$.url", None, None, &mut Vec::new()).is_err());
    assert!(
        parse_remote_url(
            "http://[ff02::1]:8080/a",
            "$.url",
            None,
            None,
            &mut Vec::new()
        )
        .is_err()
    );
    assert!(parse_remote_url("https://[::1]:0/a", "$.url", None, None, &mut Vec::new()).is_err());
    assert!(
        parse_remote_url(
            "https://user@127.0.0.1/a",
            "$.url",
            None,
            None,
            &mut Vec::new()
        )
        .is_err()
    );
    assert!(
        parse_remote_url(
            "https://127.0.0.1/a#frag",
            "$.url",
            None,
            None,
            &mut Vec::new()
        )
        .is_err()
    );
}

#[test]
fn remote_origins_reject_prohibited_native_and_mapped_addresses() {
    for host in [
        "0.0.0.0",
        "[::]",
        "[::ffff:0.0.0.0]",
        "224.0.0.1",
        "[ff02::1]",
        "[::ffff:e000:1]",
        "255.255.255.255",
        "[::ffff:255.255.255.255]",
    ] {
        let url = format!("https://{host}:9443/rules");
        assert!(
            parse_remote_url(&url, "$.url", None, None, &mut Vec::new()).is_err(),
            "{url}"
        );
    }
}
