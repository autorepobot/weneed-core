// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stable type tags and length-prefixed big-endian fields used only as
//! inputs to configuration identities. This does not change native JSON.

use serde_json::Value;

pub(crate) fn push_str(out: &mut Vec<u8>, s: &str) {
    push_bytes(out, s.as_bytes());
}

pub(crate) fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

pub(crate) fn canonical_json_bytes(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.push(0),
        Value::Bool(b) => out.push(if *b { 2 } else { 1 }),
        Value::Number(n) => {
            out.push(3);
            push_str(out, &n.to_string());
        }
        Value::String(s) => {
            out.push(4);
            push_str(out, s);
        }
        Value::Array(arr) => {
            out.push(5);
            out.extend_from_slice(&(arr.len() as u64).to_be_bytes());
            for item in arr {
                canonical_json_bytes(item, out);
            }
        }
        Value::Object(map) => {
            out.push(6);
            append_fields(map.iter(), out);
        }
    }
}

/// Exclude one nested collection that has its own identity rules.
pub(crate) fn fields_except(value: &Value, except: &str, out: &mut Vec<u8>) {
    let fields = value
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(name, _)| name.as_str() != except);
    append_fields(fields, out);
}

fn append_fields<'a>(fields: impl Iterator<Item = (&'a String, &'a Value)>, out: &mut Vec<u8>) {
    let mut entries: Vec<_> = fields.collect();
    entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
    out.extend_from_slice(&(entries.len() as u64).to_be_bytes());
    for (k, v) in entries {
        push_str(out, k);
        canonical_json_bytes(v, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cache_identity_retains_type_tags_big_endian_lengths_and_object_order() {
        let mut out = Vec::new();
        canonical_json_bytes(&json!({"z":true,"a":[null,"1",1]}), &mut out);
        let mut expected = vec![6];
        expected.extend_from_slice(&2u64.to_be_bytes());
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(b"a");
        expected.push(5);
        expected.extend_from_slice(&3u64.to_be_bytes());
        expected.extend_from_slice(&[0, 4]);
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(b"1");
        expected.push(3);
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(b"1");
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(&[b'z', 2]);
        assert_eq!(out, expected);
    }
}
