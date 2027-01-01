// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Request equality is local to one live host. Feed typed fields to a
//! per-host keyed digest so a retained identifier never stores credentials.
use super::AdmissionError;
use aws_lc_rs::{hmac, rand};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(in crate::api_runtime) struct Identity(Arc<str>);

impl Identity {
    pub(in crate::api_runtime) fn parse(text: &str) -> Result<Self, &'static str> {
        if (1..=64).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            Ok(Self(text.into()))
        } else {
            Err("invalid operation ID")
        }
    }

    pub(in crate::api_runtime) fn generate() -> Result<Self, AdmissionError> {
        let mut bytes = [0_u8; 16];
        rand::fill(&mut bytes).map_err(|_| AdmissionError::Unavailable)?;
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Self::from_bytes(bytes)
    }

    fn from_bytes(bytes: [u8; 16]) -> Result<Self, AdmissionError> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut text = [b'-'; 36];
        let mut position = 0;
        for byte in bytes {
            if matches!(position, 8 | 13 | 18 | 23) {
                position += 1;
            }
            text[position] = HEX[usize::from(byte >> 4)];
            text[position + 1] = HEX[usize::from(byte & 15)];
            position += 2;
        }
        let value = std::str::from_utf8(&text).map_err(|_| AdmissionError::Unavailable)?;
        Ok(Self(value.into()))
    }

    pub(in crate::api_runtime) fn text(&self) -> &str {
        &self.0
    }
}

// Keep the entire SHA-256 result, without space reserved for other algorithms.
pub(in crate::api_runtime) struct MatchTag([u8; 32]);

impl MatchTag {
    pub(super) fn bytes(&self) -> &[u8] {
        self.0.as_ref()
    }

    pub(in crate::api_runtime) fn matches(&self, other: &Self) -> bool {
        crate::api_runtime::constant_time_eq(self.0.as_ref(), other.0.as_ref())
    }
}

pub(in crate::api_runtime) struct RequestDigest(hmac::Context);

impl RequestDigest {
    pub(super) fn new(key: &hmac::Key, domain: &[u8]) -> Self {
        let mut target = Self(hmac::Context::with_key(key));
        target.write(domain);
        target
    }

    pub(in crate::api_runtime) fn field<T: Hash + ?Sized>(&mut self, value: &T) {
        value.hash(self);
    }

    pub(in crate::api_runtime) fn finish_tag(self) -> MatchTag {
        // Registry keys are constructed only with HMAC_SHA256.
        let mut output = [0_u8; 32];
        output.copy_from_slice(self.0.sign().as_ref());
        MatchTag(output)
    }
}

// Keep primitive fields unambiguous, including length prefixes. No digest
// or Rust hash encoding is serialized as an operation identifier.
macro_rules! numeric_fields {
    ($($name:ident : $kind:ty),+ $(,)?) => {
        $(fn $name(&mut self, value: $kind) {
            self.write(&value.to_be_bytes());
        })+
    };
}

impl Hasher for RequestDigest {
    fn write(&mut self, bytes: &[u8]) {
        self.0.update(&bytes.len().to_be_bytes());
        self.0.update(bytes);
    }

    numeric_fields!(
        write_u8: u8, write_u16: u16, write_u32: u32, write_u64: u64,
        write_u128: u128, write_usize: usize, write_i8: i8, write_i16: i16,
        write_i32: i32, write_i64: i64, write_i128: i128, write_isize: isize,
    );

    fn finish(&self) -> u64 {
        // Required by the Hash interface. Receipt equality uses the full tag.
        self.0
            .clone()
            .sign()
            .as_ref()
            .iter()
            .take(8)
            .fold(0_u64, |n, &byte| (n << 8) | u64::from(byte))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_text_uses_the_existing_byte_order_and_group_boundaries() {
        let raw = 0x0011_2233_4455_4677_8899_aabb_ccdd_eeff_u128.to_be_bytes();
        let value = Identity::from_bytes(raw).expect("ASCII rendering");
        assert_eq!(value.text(), "00112233-4455-4677-8899-aabbccddeeff");
    }

    #[test]
    fn retained_tag_matches_the_complete_library_result() {
        let host = super::super::Registry::new(&Arc::new(crate::event_bus::EventBus::new()));
        let mut digest = host.request_digest().expect("digest");
        digest.field("same input");
        let reference = digest.0.clone().sign();
        let stored = digest.finish_tag();
        assert_eq!(stored.bytes(), reference.as_ref());
        assert_eq!(size_of::<MatchTag>(), 32);
        eprintln!(
            "tag_bytes={} stored_bytes={}",
            size_of::<hmac::Tag>(),
            size_of::<MatchTag>()
        );
    }
}
