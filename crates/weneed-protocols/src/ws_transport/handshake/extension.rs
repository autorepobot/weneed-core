// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! RFC 6455 sections 9.1 and 11.3.2. Validate offers without selecting
//! an extension or allocating per-parameter state.

use super::{Header, invalid, token_byte, valid_header_name};
use std::io;

pub(super) fn validate_offers(header: &Header<'_>) -> io::Result<()> {
    let mut present = false;
    let mut offered = false;
    for (name, value) in &header.fields {
        if !name.eq_ignore_ascii_case("sec-websocket-extensions") {
            continue;
        }
        present = true;
        // After unescaping, even a quoted parameter must be an HTTP token.
        // Consequently neither ',' nor ';' can occur in a legal value.
        for entry in value.split(',').map(trim).filter(|s| !s.is_empty()) {
            let mut parts = entry.split(';');
            if !parts
                .next()
                .is_some_and(|name| valid_header_name(trim(name)))
                || !parts.all(valid_parameter)
            {
                return Err(invalid("invalid WS extension offer"));
            }
            offered = true;
        }
    }
    if present && !offered {
        return Err(invalid("empty WS extension list"));
    }
    Ok(())
}

fn trim(value: &str) -> &str {
    value.trim_matches([' ', '\t'])
}

fn valid_parameter(parameter: &str) -> bool {
    let Some((name, value)) = parameter.split_once('=') else {
        return valid_header_name(trim(parameter));
    };
    if !valid_header_name(trim(name)) {
        return false;
    }
    let value = trim(value);
    let Some(quoted) = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return valid_header_name(value);
    };
    let mut bytes = quoted.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'\\' {
            if !bytes.next().is_some_and(token_byte) {
                return false;
            }
        } else if !token_byte(byte) {
            return false;
        }
    }
    !quoted.is_empty()
}
