// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn mapped_ipv6_ui_authority_formats_unbracketed_ipv4_host() {
    assert!(
        ParsedUiUrl::parse("http://[::ffff:192.0.2.1]/bundle.tar.gz").is_ok_and(|parsed_url| {
            parsed_url.host_header.as_str() == "192.0.2.1"
                && parsed_url.connect_host.as_str() == "192.0.2.1"
                && parsed_url.path_and_query.as_str() == "/bundle.tar.gz"
                && parsed_url.canonical.as_str() == "http://192.0.2.1/bundle.tar.gz"
        }),
        "ipv4-mapped ipv6 ui host must not keep brackets on canonical ipv4 host"
    );
    assert!(
        ParsedUiUrl::parse("https://[::ffff:192.0.2.1]:8443?asset=1").is_ok_and(|parsed_url| {
            parsed_url.host_header.as_str() == "192.0.2.1:8443"
                && parsed_url.path_and_query.as_str() == "/?asset=1"
                && parsed_url.canonical.as_str() == "https://192.0.2.1:8443/?asset=1"
        }),
        "mapped ipv6 with query and explicit port must use unbracketed ipv4 host"
    );
    assert!(
        parse_authority("[::ffff:192.0.2.1]:443")
            == Ok((
                "192.0.2.1".to_owned(),
                "192.0.2.1".to_owned(),
                Some(443),
                false
            )),
        "authority parser second tuple element must not bracket canonical ipv4"
    );
    assert!(
        parse_authority("[::ffff:192.0.2.1]")
            == Ok(("192.0.2.1".to_owned(), "192.0.2.1".to_owned(), None, false)),
        "authority parser without port must return bare canonical ipv4 host form"
    );
    assert!(
        ParsedUiUrl::parse("http://[::ffff:192.0.2.1]:80/ui").is_ok_and(|parsed_url| {
            parsed_url.host_header.as_str() == "192.0.2.1"
                && parsed_url.canonical.as_str() == "http://192.0.2.1/ui"
        }),
        "explicit default port must elide cleanly on canonical ipv4 host"
    );
}

#[test]
fn ordinary_ui_authority_and_rejection_controls_remain_unchanged() {
    assert!(
        ParsedUiUrl::parse("https://[2001:db8::1]:8443/ui.js").is_ok_and(|parsed_url| {
            parsed_url.host_header.as_str() == "[2001:db8::1]:8443"
                && parsed_url.connect_host.as_str() == "2001:db8::1"
        }),
        "pure ipv6 explicit port host changed"
    );
    assert!(
        ParsedUiUrl::parse("https://[2001:db8::1]/ui.js").is_ok_and(|parsed_url| {
            parsed_url.host_header.as_str() == "[2001:db8::1]"
                && parsed_url.path_and_query.as_str() == "/ui.js"
        }),
        "pure ipv6 default port host changed"
    );
    assert!(
        ParsedUiUrl::parse("http://[::1]:8080/ui").is_ok_and(|parsed_url| {
            parsed_url.host_header.as_str() == "[::1]:8080"
                && parsed_url.connect_host.as_str() == "::1"
                && parsed_url.is_loopback_literal
        }),
        "ipv6 loopback literal behavior changed"
    );
    assert!(
        ParsedUiUrl::parse("http://[::ffff:127.0.0.1]/ui").is_ok_and(|parsed_url| {
            parsed_url.is_loopback_literal && parsed_url.connect_host.as_str() == "127.0.0.1"
        }),
        "mapped loopback exemption flag and connect host changed"
    );
    assert!(
        ParsedUiUrl::parse("http://192.0.2.1/ui.zip").is_ok_and(|parsed_url| {
            parsed_url.host_header.as_str() == "192.0.2.1"
                && parsed_url.connect_host.as_str() == "192.0.2.1"
                && !parsed_url.is_loopback_literal
        }),
        "plain ipv4 host changed"
    );
    assert!(
        ParsedUiUrl::parse("http://Example.COM:8080/ui.zip?x=1").is_ok_and(|parsed_url| {
            parsed_url.connect_host.as_str() == "example.com"
                && parsed_url.host_header.as_str() == "example.com:8080"
                && parsed_url.path_and_query.as_str() == "/ui.zip?x=1"
        }),
        "domain host normalization changed"
    );
    assert!(
        parse_authority("[127.0.0.1]").is_err(),
        "bracketed ipv4 must remain rejected"
    );
    assert!(
        parse_authority("[2001:db8::1]:0").is_err(),
        "zero port must remain rejected"
    );
    assert!(
        parse_authority("[::ffff:192.0.2.1]:0").is_err(),
        "zero port on mapped ipv6 must remain rejected"
    );
    assert!(
        parse_authority("[2001:db8::1]junk").is_err(),
        "unexpected suffix after bracket host must remain rejected"
    );
    assert!(
        parse_authority("example.com:badport").is_err(),
        "non-numeric port must remain rejected"
    );
    assert!(
        ParsedUiUrl::parse("ftp://[::ffff:192.0.2.1]/x").is_err(),
        "non-http scheme must remain rejected"
    );
    assert!(
        ParsedUiUrl::parse("http://user@example.com/x").is_err(),
        "userinfo authority must remain rejected"
    );
    assert!(
        ParsedUiUrl::parse("http://[::ffff:192.0.2.1]/x#frag").is_err(),
        "url fragment must remain rejected"
    );
}
