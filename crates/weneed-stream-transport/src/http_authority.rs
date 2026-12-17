// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Authority parsing shared by XHTTP, legacy HTTP and HTTP Upgrade.

use std::net::{IpAddr, Ipv6Addr};

use http::uri::Authority;

/// Compares host names or IP literals, requiring a port only when configured.
#[must_use]
pub fn host_matches_authority(expected: &str, actual: &str) -> bool {
    let Some((actual_host, actual_port)) = parse_host_authority(actual) else {
        return false;
    };
    let Some((expected_host, expected_port)) = parse_host_authority(expected) else {
        return false;
    };
    if expected_port.is_some() && expected_port != actual_port {
        return false;
    }
    match (expected_host.parse::<IpAddr>(), actual_host.parse::<IpAddr>()) {
        (Ok(expected), Ok(actual)) => expected == actual,
        _ => expected_host.eq_ignore_ascii_case(actual_host),
    }
}

fn parse_nonzero_ascii_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port_str.parse::<u16>().ok().filter(|&port| port != 0)
}

pub(crate) fn parse_host_authority(value: &str) -> Option<(&str, Option<u16>)> {
    parse_host_authority_with_options(value, false)
}

/// Parse a host and optional port with a caller-selected IPv6 authority policy.
#[must_use]
pub fn parse_host_authority_with_options(
    value: &str,
    allow_unbracketed_ipv6: bool,
) -> Option<(&str, Option<u16>)> {
    if value.is_empty() || value.contains('@') {
        return None;
    }
    if allow_unbracketed_ipv6 && value.parse::<Ipv6Addr>().is_ok() {
        return Some((value, None));
    }
    let _ = value.parse::<Authority>().ok()?;
    if let Some(after_open) = value.strip_prefix('[') {
        let (inside, tail) = after_open.split_once(']')?;
        inside.parse::<Ipv6Addr>().ok()?;
        let port = if tail.is_empty() {
            None
        } else {
            Some(parse_nonzero_ascii_port(tail.strip_prefix(':')?)?)
        };
        return Some((inside, port));
    }
    if value.contains(['[', ']']) {
        return None;
    }
    if let Some((host, port_str)) = value.split_once(':') {
        if host.is_empty() {
            return None;
        }
        let port = parse_nonzero_ascii_port(port_str)?;
        return Some((host, Some(port)));
    }
    Some((value, None))
}

#[cfg(test)]
mod tests {
    use super::{host_matches_authority, parse_host_authority, parse_host_authority_with_options};

    #[test]
    fn authority_matches_names_addresses_and_explicit_ports() {
        assert!(host_matches_authority("Stream.Test", "stream.test:443"));
        assert!(host_matches_authority(
            "[::1]:8443",
            "[0:0:0:0:0:0:0:1]:8443"
        ));
        for actual in [
            "stream.test",
            "stream.test:80",
            "stream.test:bad",
            "stream.test:0",
            "stream.test:+443",
            "stream.test:",
            "user@stream.test:443",
            "[::1]garbage",
            "[::1]garbage:443",
            "[::1]:0",
            "[::1]:65536",
            "[::1]:+443",
            "[::1]:bad",
            "[not-ipv6]:443",
        ] {
            assert!(
                !host_matches_authority("stream.test:443", actual),
                "{actual}"
            );
        }
        for invalid in [
            "stream.test:65536",
            "stream.test:0",
            "stream.test:+443",
            "stream.test:",
            "[::1]garbage",
            "[::1]garbage:443",
            "[::1]:65536",
            "[::1]:bad",
            "[::1]:0",
            "[not-ipv6]",
            "user@stream.test",
            ":443",
        ] {
            assert!(
                parse_host_authority(invalid).is_none(),
                "expected parse_host_authority to reject {invalid:?}"
            );
        }
        assert_eq!(
            parse_host_authority_with_options("::1", true),
            Some(("::1", None))
        );
        assert!(parse_host_authority_with_options("::1", false).is_none());
        assert!(!host_matches_authority("stream.test", "stream.test:65536"));
        assert!(!host_matches_authority("", "stream.test"));
    }
}
