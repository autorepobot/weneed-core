// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Independent test encoder and decoder for the peer operation messages.
use std::collections::BTreeMap;

pub(super) fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 128 {
        out.push(u8::try_from(value & 127).expect("seven bits") | 128);
        value >>= 7;
    }
    out.push(u8::try_from(value).expect("terminal byte"));
}

#[derive(Default)]
pub(super) struct Message(pub Vec<u8>);

impl Message {
    pub(super) fn text(self, number: u8, text: &str) -> Self {
        self.bytes(number, text.as_bytes())
    }

    pub(super) fn nested(mut self, number: u8, value: Self) -> Self {
        self.length(number, value.0.len());
        self.0.extend(value.0);
        self
    }

    fn length(&mut self, number: u8, size: usize) {
        varint(&mut self.0, (u64::from(number) << 3) | 2);
        varint(&mut self.0, u64::try_from(size).expect("message size"));
    }

    pub(super) fn bytes(mut self, number: u8, bytes: &[u8]) -> Self {
        self.length(number, bytes.len());
        self.0.extend_from_slice(bytes);
        self
    }

    pub(super) fn integer(mut self, number: u8, value: u64) -> Self {
        varint(&mut self.0, u64::from(number) << 3);
        varint(&mut self.0, value);
        self
    }

    pub(super) fn frame(self) -> Vec<u8> {
        let mut out = vec![0];
        out.extend_from_slice(
            &u32::try_from(self.0.len())
                .expect("fixture request size")
                .to_be_bytes(),
        );
        out.extend(self.0);
        out
    }
}

fn consume(src: &mut &[u8]) -> u64 {
    let mut value = 0_u64;
    for index in 0..10 {
        let (byte, tail) = src.split_first().expect("truncated varint");
        *src = tail;
        assert!(index < 9 || *byte <= 1);
        value |= u64::from(byte & 127) << (7 * index);
        if byte & 128 == 0 {
            return value;
        }
    }
    panic!("overlong response varint")
}

#[derive(Debug)]
enum Value {
    Number(u64),
    Bytes(Vec<u8>),
}

#[derive(Default, Debug)]
pub(super) struct Fields(BTreeMap<u64, Vec<Value>>);

impl Fields {
    pub(super) fn parse(mut input: &[u8]) -> Self {
        let mut values = Self::default();
        while !input.is_empty() {
            let tag = consume(&mut input);
            assert!(tag >> 3 != 0);
            let value = match tag & 7 {
                0 => Value::Number(consume(&mut input)),
                2 => {
                    let size = usize::try_from(consume(&mut input)).expect("field size");
                    let (bytes, rest) = input.split_at_checked(size).expect("truncated response");
                    input = rest;
                    Value::Bytes(bytes.to_vec())
                }
                other => panic!("unexpected response wire type {other}"),
            };
            values.0.entry(tag >> 3).or_default().push(value);
        }
        values
    }

    pub(super) fn nested(&self, number: u64) -> Option<Self> {
        self.bytes(number).map(Self::parse)
    }

    pub(super) fn bytes(&self, number: u64) -> Option<&[u8]> {
        let [Value::Bytes(bytes)] = self.0.get(&number)?.as_slice() else {
            panic!("field {number} must occur once as bytes")
        };
        Some(bytes)
    }

    pub(super) fn text(&self, number: u64) -> Option<&str> {
        Some(std::str::from_utf8(self.bytes(number)?).expect("UTF-8"))
    }

    pub(super) fn strings(&self, number: u64) -> Vec<&str> {
        self.0
            .get(&number)
            .into_iter()
            .flatten()
            .map(|value| {
                let Value::Bytes(raw) = value else {
                    panic!("expected a string list")
                };
                std::str::from_utf8(raw).expect("UTF-8 list item")
            })
            .collect()
    }

    pub(super) fn integer(&self, number: u64) -> Option<u64> {
        let [Value::Number(value)] = self.0.get(&number)?.as_slice() else {
            panic!("field {number} must occur once as an integer")
        };
        Some(*value)
    }

    pub(super) fn rows(&self) -> Vec<Self> {
        self.0
            .get(&1)
            .into_iter()
            .flatten()
            .map(|field| {
                let Value::Bytes(bytes) = field else {
                    panic!("expected nested receipt")
                };
                Self::parse(bytes)
            })
            .collect()
    }
}
