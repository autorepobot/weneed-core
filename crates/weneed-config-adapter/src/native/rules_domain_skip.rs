// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Aggregated warning tracking and UTS #46/Punycode tolerance helpers for external rule sets.

use crate::ConfigError;

const MAX_SKIPPED_DOMAIN_SAMPLES: usize = 3;
#[cfg(not(test))]
const MAX_SKIPPED_DOMAIN_SAMPLE_CHARS: usize = 64;
#[cfg(test)]
pub(super) const MAX_SKIPPED_DOMAIN_SAMPLE_CHARS: usize = 64;

#[derive(Default)]
pub(in super::super) struct SkippedDomains {
    count: usize,
    samples: Vec<String>,
}

impl SkippedDomains {
    pub(in super::super) fn record(&mut self, raw: &str) {
        self.count = self.count.saturating_add(1);
        if self.samples.len() < MAX_SKIPPED_DOMAIN_SAMPLES {
            let sample = sanitize_domain_sample(raw);
            if !self.samples.iter().any(|existing| existing == &sample) {
                self.samples.push(sample);
            }
        }
    }

    pub(in super::super) const fn count(&self) -> usize {
        self.count
    }

    pub(in super::super) fn into_warning(self, format_label: &str, scope: &str) -> Option<String> {
        if self.count == 0 {
            return None;
        }
        let noun = if self.count == 1 { "entry" } else { "entries" };
        let samples = self
            .samples
            .iter()
            .map(|sample| format!("{sample:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        Some(format!(
            "{format_label} rule set {scope} skipped {} malformed UTS #46/Punycode domain {noun} (samples: [{samples}])",
            self.count,
        ))
    }
}

pub(in super::super) fn is_skippable_domain_syntax(raw: &str) -> bool {
    !raw.is_empty()
        && raw.chars().any(|ch| ch != '.')
        && raw.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(ch, '.' | '-' | '_')
                || (!ch.is_ascii() && !ch.is_whitespace() && !ch.is_control())
        })
}

pub(in super::super) fn external_hostname(
    candidate: &str,
    raw_sample: &str,
    path: &str,
    skipped: &mut SkippedDomains,
) -> Result<Option<String>, ConfigError> {
    match super::super::security::hostname(candidate, path) {
        Ok(normalized) => Ok(Some(normalized)),
        Err(err) => {
            if is_skippable_domain_syntax(candidate) {
                skipped.record(raw_sample);
                Ok(None)
            } else {
                Err(err)
            }
        }
    }
}

pub(super) fn sanitize_domain_sample(raw: &str) -> String {
    let mut out = String::new();
    let mut truncated = false;
    for (count, ch) in raw.chars().enumerate() {
        if count >= MAX_SKIPPED_DOMAIN_SAMPLE_CHARS {
            truncated = true;
            break;
        }
        if ch.is_ascii_graphic() {
            out.push(ch);
        } else if ch.is_control()
            || ch.is_whitespace()
            || matches!(
                ch,
                '\u{061C}'
                    | '\u{200E}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
        {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    if truncated {
        out.push_str("...");
    }
    out
}
