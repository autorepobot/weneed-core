// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn query_only_probe_urls_use_absolute_path_origin_form() {
    assert!(
        parse_probe_url("http://example.com?probe=1")
            .is_some_and(|parsed_url| parsed_url.path_and_query == "/?probe=1"),
        "probe URL origin-form target must include root slash before query"
    );
    assert!(
        parse_probe_url("http://example.com:8080?x=1&y=2")
            .is_some_and(|parsed_url| parsed_url.path_and_query == "/?x=1&y=2"),
        "probe URL origin-form target must include root slash before query"
    );
    assert!(
        parse_probe_url("https://[::1]?check=yes")
            .is_some_and(|parsed_url| parsed_url.path_and_query == "/?check=yes"),
        "probe URL origin-form target must include root slash before query"
    );
    assert!(
        parse_probe_url("http://example.com?")
            .is_some_and(|parsed_url| parsed_url.path_and_query == "/?"),
        "probe URL origin-form target must include root slash before query"
    );
}

#[test]
fn ordinary_and_invalid_probe_urls_keep_expected_targets() {
    assert!(
        parse_probe_url("http://example.com/generate_204")
            .is_some_and(|parsed_url| parsed_url.path_and_query == "/generate_204"
                && parsed_url.host_header == "example.com"),
        "ordinary probe path target changed"
    );
    assert!(
        parse_probe_url("https://[::1]:8443/check?a=1")
            .is_some_and(|parsed_url| parsed_url.path_and_query == "/check?a=1"
                && parsed_url.host_header == "[::1]:8443"),
        "explicit port probe path target changed"
    );
    assert!(
        parse_probe_url("https://[2001:db8::1]")
            .is_some_and(|parsed_url| parsed_url.path_and_query == "/"
                && parsed_url.host_header == "[2001:db8::1]"),
        "default path probe target changed"
    );
    assert!(
        parse_probe_url("http://example.com#frag")
            .is_some_and(|parsed_url| parsed_url.path_and_query == "/"),
        "fragment-only probe target changed"
    );
    assert!(
        parse_probe_url("http://example.com:0/generate_204").is_none(),
        "invalid probe URL must still be rejected"
    );
    assert!(
        parse_probe_url("http://example.com:+80/generate_204").is_none(),
        "invalid probe URL must still be rejected"
    );
    assert!(
        parse_probe_url("http://user@example.com/?a=1").is_none(),
        "invalid probe URL must still be rejected"
    );
    assert!(
        parse_probe_url("ftp://example.com/?a=1").is_none(),
        "invalid probe URL must still be rejected"
    );
    assert!(
        parse_probe_url("http://example.com:65536/?a=1").is_none(),
        "invalid probe URL must still be rejected"
    );
}
