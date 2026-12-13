// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Authority matching shared by legacy HTTP and HTTP Upgrade.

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
    match (
        expected_host.parse::<std::net::IpAddr>(),
        actual_host.parse::<std::net::IpAddr>(),
    ) {
        (Ok(expected), Ok(actual)) => expected == actual,
        _ => expected_host.eq_ignore_ascii_case(&actual_host),
    }
}

fn parse_host_authority(value: &str) -> Option<(String, Option<u16>)> {
    if value.is_empty() || value.contains('@') {
        return None;
    }
    let authority = value.parse::<Authority>().ok()?;
    let host = authority.host().trim_matches(['[', ']']);
    if host.is_empty() {
        return None;
    }
    let has_port = if value.starts_with('[') {
        value.split_once(']')?.1.starts_with(':')
    } else {
        value.contains(':')
    };
    let port = authority.port_u16();
    if has_port && port.is_none() {
        return None;
    }
    Some((host.to_owned(), port))
}

#[cfg(test)]
mod tests {
    use super::host_matches_authority;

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
            "user@stream.test:443",
        ] {
            assert!(
                !host_matches_authority("stream.test:443", actual),
                "{actual}"
            );
        }
        assert!(!host_matches_authority("stream.test", "stream.test:65536"));
        assert!(!host_matches_authority("", "stream.test"));
    }
}
