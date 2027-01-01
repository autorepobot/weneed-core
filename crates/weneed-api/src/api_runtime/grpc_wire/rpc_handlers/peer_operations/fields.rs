// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Borrow singular fields directly from a bounded gRPC payload. The requests
//! use the field numbers in the published schema, not zero-based indexes.
use super::{Fault, ProtoField, visit_proto_fields};

pub(super) struct Fields<'a, const N: usize>([Option<ProtoField<'a>>; N]);

impl<'a, const N: usize> Fields<'a, N> {
    pub(super) fn query(payload: &'a [u8]) -> Result<Self, Fault> {
        Self::decode(payload, false)
    }

    pub(super) fn write(payload: &'a [u8]) -> Result<Self, Fault> {
        Self::decode(payload, true)
    }

    fn decode(payload: &'a [u8], strict: bool) -> Result<Self, Fault> {
        let mut values = [None; N];
        let mut issue = None;
        visit_proto_fields(payload, |number, value| {
            let Some(slot) = usize::try_from(number - 1)
                .ok()
                .and_then(|i| values.get_mut(i))
            else {
                // Do not accept a write whose requested changes would be lost.
                if strict {
                    issue = Some("unknown peer change field");
                }
                return;
            };
            if slot.replace(value).is_some() {
                issue = Some("duplicate operation field");
            }
        })
        .map_err(|message| ("3", message))?;
        if let Some(reason) = issue {
            return Err(("3", reason));
        }
        Ok(Self(values))
    }

    fn field(&self, number: usize) -> Option<ProtoField<'a>> {
        self.0.get(number.checked_sub(1)?).copied().flatten()
    }

    pub(super) fn has(&self, number: usize) -> bool {
        self.field(number).is_some()
    }

    pub(super) fn bytes(&self, number: usize) -> Result<Option<&'a [u8]>, Fault> {
        match self.field(number) {
            Some(ProtoField::Len(bytes)) => Ok(Some(bytes)),
            None => Ok(None),
            _ => Err(("3", "expected a length-delimited field")),
        }
    }

    pub(super) fn text(&self, number: usize) -> Result<Option<&'a str>, Fault> {
        self.bytes(number)?.map(utf8).transpose()
    }

    pub(super) fn integer(&self, number: usize) -> Result<Option<u64>, Fault> {
        match self.field(number) {
            Some(ProtoField::Varint(n)) => Ok(Some(n)),
            None => Ok(None),
            _ => Err(("3", "expected an integer")),
        }
    }

    pub(super) fn unsigned(&self, number: usize) -> Result<Option<u32>, Fault> {
        self.integer(number)?
            .map(|n| u32::try_from(n).map_err(|_| ("3", "integer exceeds uint32")))
            .transpose()
    }
}

pub(super) fn utf8(bytes: &[u8]) -> Result<&str, Fault> {
    std::str::from_utf8(bytes).map_err(|_| ("3", "expected UTF-8 text"))
}
