// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! RFC 9110 section 8.6 and RFC 9114 section 4.1.2.
//! Check all declared lengths and count DATA octets without collecting the body.

use http::{HeaderMap, header::CONTENT_LENGTH};

#[derive(Debug)]
pub(super) struct InvalidLength;

#[derive(Debug)]
pub(super) struct ContentLength {
    declared: Option<u64>,
    received: u64,
}

impl ContentLength {
    pub(super) fn from_headers(headers: &HeaderMap) -> Result<Self, InvalidLength> {
        let mut declared = None;
        for field in headers.get_all(CONTENT_LENGTH) {
            let raw = field.to_str().map_err(|_| InvalidLength)?;
            if raw.starts_with([' ', '\t']) || raw.ends_with([' ', '\t']) {
                return Err(InvalidLength);
            }
            for part in raw.split(',') {
                let digits = part.trim_matches([' ', '\t']);
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(InvalidLength);
                }
                let value = digits.parse::<u64>().map_err(|_| InvalidLength)?;
                if declared.is_some_and(|prior| prior != value) {
                    return Err(InvalidLength);
                }
                declared = Some(value);
            }
        }
        Ok(Self {
            declared,
            received: 0,
        })
    }

    pub(super) fn record(&mut self, bytes: usize) -> Result<(), InvalidLength> {
        let count = u64::try_from(bytes).map_err(|_| InvalidLength)?;
        let received = self.received.checked_add(count).ok_or(InvalidLength)?;
        if self.declared.is_some_and(|limit| received > limit) {
            return Err(InvalidLength);
        }
        self.received = received;
        Ok(())
    }

    pub(super) fn finish(self, trailers: Option<&HeaderMap>) -> Result<(), InvalidLength> {
        if self
            .declared
            .is_some_and(|expected| self.received != expected)
            || trailers.is_some_and(|fields| fields.contains_key(CONTENT_LENGTH))
        {
            return Err(InvalidLength);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_rejects_overflow_and_keeps_the_full_u64_range_on_narrow_platforms() {
        let mut fields = HeaderMap::new();
        fields.append(
            CONTENT_LENGTH,
            http::HeaderValue::from_static("18446744073709551615"),
        );
        let mut count = ContentLength::from_headers(&fields).expect("maximum length");
        count.received = u64::MAX - 1;
        count.record(1).expect("last possible byte");
        assert!(count.record(1).is_err());
        count.finish(None).expect("counter did not wrap");
    }

    #[test]
    fn duplicate_lengths_must_agree_across_fields_and_commas() {
        let mut fields = HeaderMap::new();
        fields.append(CONTENT_LENGTH, http::HeaderValue::from_static("2 ,\t02"));
        fields.append(CONTENT_LENGTH, http::HeaderValue::from_static("2"));
        let mut count = ContentLength::from_headers(&fields).expect("same decimal value");
        count.record(1).expect("first DATA fragment");
        count.record(1).expect("second DATA fragment");
        count.finish(None).expect("full message");
        for invalid in [
            "+2", "-2", "2,,2", "2,", " 2", "2 ", "2 , 3", "2, 2, 3", "0001", "invalid", "",
        ] {
            let mut copy = fields.clone();
            copy.append(CONTENT_LENGTH, http::HeaderValue::from_static(invalid));
            assert!(ContentLength::from_headers(&copy).is_err(), "{invalid:?}");
        }
    }
}
