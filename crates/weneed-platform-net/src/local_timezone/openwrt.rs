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
    let mut input = text.chars();
    while !input.as_str().is_empty() {
        let mut fields = statement(&mut input)?.into_iter();
        let Some(keyword) = fields.next() else {
            continue;
        };
        if keyword == "config" {
            if system {
                break;
            }
            system = fields.next().as_deref() == Some("system");
        } else if system && keyword == "option" {
            let dest = match fields.next().as_deref() {
                Some("zonename") => &mut name,
                Some("timezone") => &mut expression,
                _ => continue,
            };
            let value = fields.next().ok_or("missing UCI timezone value")?;
            if fields.next().is_some() || value.len() > 256 {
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

// Consume every field, even on ignored options. A quoted newline can otherwise
// expose literal text as a new config or option directive.
fn statement(input: &mut std::str::Chars<'_>) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    while let Some(ch) = input.next() {
        match (quote, ch) {
            (None, '\n' | ';') => break,
            (None, '#') => {
                for c in input.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
                break;
            }
            (None, c) if c.is_ascii_whitespace() => {
                if let Some(field) = word.take() {
                    fields.push(field);
                }
            }
            (Some(q), c) if q == c => quote = None,
            (None, '\'' | '"') => {
                word.get_or_insert_default();
                quote = Some(ch);
            }
            (None | Some('"'), '\\') => match input.next().ok_or("incomplete UCI escape")? {
                '\n' => {}
                '\r' if input.as_str().starts_with('\n') => {
                    input.next();
                }
                escaped => word.get_or_insert_default().push(escaped),
            },
            _ => word.get_or_insert_default().push(ch),
        }
    }
    if quote.is_some() {
        return Err("unterminated UCI quoted field".into());
    }
    fields.extend(word);
    Ok(fields)
}
