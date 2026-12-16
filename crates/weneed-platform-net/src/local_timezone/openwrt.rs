// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Resolve the system section of a bounded UCI file when `OpenWrt` has not
//! materialized either /etc/TZ or a localtime file. Never invoke a shell.

use super::{CompiledTimeZone, TimeZoneDatabase, named_or_posix};

pub(super) fn from_uci(
    database: &TimeZoneDatabase,
    text: &str,
) -> Result<CompiledTimeZone, String> {
    let mut system = false;
    let mut name = None;
    let mut expression = None;
    for line in text.lines() {
        let mut input = line.trim_start();
        let Some(keyword) = word(&mut input)? else {
            continue;
        };
        if keyword == "config" {
            if system {
                break;
            }
            system = word(&mut input)?.as_deref() == Some("system");
        } else if system && keyword == "option" {
            let key = word(&mut input)?;
            let dest = match key.as_deref() {
                Some("zonename") => &mut name,
                Some("timezone") => &mut expression,
                _ => continue,
            };
            let value = word(&mut input)?.ok_or("missing UCI timezone value")?;
            if word(&mut input)?.is_some() || value.len() > 256 {
                return Err("invalid UCI timezone value".into());
            }
            *dest = (!value.is_empty()).then_some(value);
        }
    }
    if let Some(name) = name {
        let canonical = name.replace(' ', "_");
        match database.host_zone(&canonical) {
            Ok(zone) => return Ok(zone),
            Err(error) if expression.is_none() => return Err(error),
            Err(_) => {}
        }
    }
    named_or_posix(
        database,
        expression
            .as_deref()
            .ok_or("no OpenWrt timezone configured")?,
    )
}

// Parse only tokens needed for timezone discovery. UCI quotes and escapes
// delimit literal data; an unterminated value never becomes a partial ID.
fn word(input: &mut &str) -> Result<Option<String>, String> {
    let line = input.trim_start();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    let mut out = String::new();
    let mut quote = None;
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (None, c) if c.is_ascii_whitespace() => break,
            (None, '#') => {
                *input = "";
                return Ok(Some(out));
            }
            (Some(q), c) if q == c => quote = None,
            (None, '\'' | '"') => quote = Some(ch),
            (None | Some('"'), '\\') => out.push(chars.next().ok_or("incomplete UCI escape")?),
            _ => out.push(ch),
        }
    }
    if quote.is_some() {
        return Err("unterminated UCI timezone token".into());
    }
    *input = chars.as_str();
    Ok(Some(out))
}
