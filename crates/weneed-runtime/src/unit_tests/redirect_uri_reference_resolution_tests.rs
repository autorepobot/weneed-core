// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn path_normalization_preserves_empty_and_escaped_segments() {
    for (path, expected) in [
        ("/a//b", "/a//b"),
        ("/a/.", "/a/"),
        ("/a/b/..", "/a/"),
        ("/../../g", "/g"),
        ("/%2e%2e/g", "/%2e%2e/g"),
    ] {
        assert_eq!(remove_dot_segments(path), expected, "{path}");
    }
}

#[test]
fn redirect_dot_segments_and_fragment_references_resolve_to_target_uri() {
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("../g"))
            .is_ok_and(|resolved| resolved.canonical == "http://a/b/g"
                && resolved.path_and_query == "/b/g"),
        "redirect Location reference must resolve per RFC 3986"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("/./g"))
            .is_ok_and(
                |resolved| resolved.canonical == "http://a/g" && resolved.path_and_query == "/g"
            ),
        "redirect Location reference must resolve per RFC 3986"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("/../g"))
            .is_ok_and(
                |resolved| resolved.canonical == "http://a/g" && resolved.path_and_query == "/g"
            ),
        "redirect Location reference must resolve per RFC 3986"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("g/../h"))
            .is_ok_and(|resolved| resolved.canonical == "http://a/b/c/h"
                && resolved.path_and_query == "/b/c/h"),
        "redirect Location reference must resolve per RFC 3986"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("../../../g"))
            .is_ok_and(
                |resolved| resolved.canonical == "http://a/g" && resolved.path_and_query == "/g"
            ),
        "redirect Location reference must resolve per RFC 3986"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("./g"))
            .is_ok_and(|resolved| resolved.canonical == "http://a/b/c/g"
                && resolved.path_and_query == "/b/c/g"),
        "redirect Location reference must resolve per RFC 3986"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("g?y/../x"))
            .is_ok_and(|resolved| resolved.canonical == "http://a/b/c/g?y/../x"
                && resolved.path_and_query == "/b/c/g?y/../x"),
        "redirect Location reference must resolve per RFC 3986"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("#s"))
            .is_ok_and(|resolved| resolved.canonical == "http://a/b/c/d;p?q"
                && resolved.path_and_query == "/b/c/d;p?q"),
        "redirect Location reference must resolve per RFC 3986"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("g#s"))
            .is_ok_and(|resolved| resolved.canonical == "http://a/b/c/g"
                && resolved.path_and_query == "/b/c/g"),
        "redirect Location reference must resolve per RFC 3986"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect(""))
            .is_ok_and(|resolved| resolved.canonical == "http://a/b/c/d;p?q"
                && resolved.path_and_query == "/b/c/d;p?q"),
        "redirect Location reference must resolve per RFC 3986"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("http://a/b/c/../d"))
            .is_ok_and(|resolved| resolved.canonical == "http://a/b/d"
                && resolved.path_and_query == "/b/d"),
        "redirect Location reference must resolve per RFC 3986"
    );
}

#[test]
fn simple_redirect_references_and_invalid_inputs_stay_consistent() {
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("g"))
            .is_ok_and(|resolved| resolved.canonical == "http://a/b/c/g"
                && resolved.path_and_query == "/b/c/g"),
        "simple relative redirect target changed"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("/g"))
            .is_ok_and(
                |resolved| resolved.canonical == "http://a/g" && resolved.path_and_query == "/g"
            ),
        "rooted redirect target changed"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("?y"))
            .is_ok_and(|resolved| resolved.canonical == "http://a/b/c/d;p?y"
                && resolved.path_and_query == "/b/c/d;p?y"),
        "query-only redirect target changed"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("//g"))
            .is_ok_and(
                |resolved| resolved.canonical == "http://g/" && resolved.path_and_query == "/"
            ),
        "network-path redirect target changed"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("http://a/g"))
            .is_ok_and(
                |resolved| resolved.canonical == "http://a/g" && resolved.path_and_query == "/g"
            ),
        "absolute redirect target changed"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("http://"))
            .is_err(),
        "invalid redirect reference must still be rejected"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("//"))
            .is_err(),
        "invalid redirect reference must still be rejected"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("ftp://example.com/x"))
            .is_err(),
        "invalid redirect reference must still be rejected"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("http://user@example.com/x"))
            .is_err(),
        "invalid redirect reference must still be rejected"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("/bad path"))
            .is_err(),
        "invalid redirect reference must still be rejected"
    );
    assert!(
        ParsedHttpUrl::parse("http://a/b/c/d;p?q")
            .and_then(|base| base.resolve_redirect("http://example.com:0/x"))
            .is_err(),
        "invalid redirect reference must still be rejected"
    );
}

#[test]
fn remote_origins_reject_prohibited_redirects_after_ip_normalization() {
    let base = ParsedHttpUrl::parse("https://rules.example/list").expect("base");
    for host in [
        "0.0.0.0",
        "[::]",
        "[::ffff:0.0.0.0]",
        "239.2.3.4",
        "[ff05::1]",
        "[::ffff:ef02:304]",
        "255.255.255.255",
        "[::ffff:ffff:ffff]",
    ] {
        let authority = format!("//{host}:8443/next");
        let absolute = format!("https:{authority}");
        assert!(ParsedHttpUrl::parse(&absolute).is_err(), "{absolute}");
        assert!(base.resolve_redirect(&authority).is_err(), "{authority}");
        assert!(base.resolve_redirect(&absolute).is_err(), "{absolute}");
    }
    let mapped = base
        .resolve_redirect("//[::ffff:127.0.0.1]:8080/r")
        .expect("loopback redirect");
    assert_eq!(mapped.canonical, "https://127.0.0.1:8080/r");
    assert!(mapped.is_loopback_literal);
    assert!(
        !base
            .resolve_redirect("//[::ffff:127.0.0.2]/r")
            .expect("unicast")
            .is_loopback_literal
    );
}
