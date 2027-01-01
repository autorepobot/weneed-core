// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Adapter aliases are compared by Windows. Receipts retain the original spelling.
use std::io;
use windows_sys::Win32::Globalization::{
    CSTR_EQUAL, CSTR_GREATER_THAN, CSTR_LESS_THAN, CompareStringOrdinal,
};

pub(crate) struct OrdinalName {
    units: Vec<u16>,
    count: i32,
}

impl OrdinalName {
    pub(crate) fn encode(value: &str) -> io::Result<Self> {
        let units = value.encode_utf16().collect::<Vec<_>>();
        let count = i32::try_from(units.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Windows adapter name too long")
        })?;
        Ok(Self { units, count })
    }

    pub(crate) fn matches(&self, other: &Self) -> io::Result<bool> {
        if self.count == 0 || other.count == 0 {
            return Ok(self.count == other.count);
        }
        // SAFETY: both immutable UTF-16 buffers remain alive throughout the call.
        // Each positive count is the checked length in code units, without a NUL sentinel.
        let result = unsafe {
            CompareStringOrdinal(
                self.units.as_ptr(),
                self.count,
                other.units.as_ptr(),
                other.count,
                1,
            )
        };
        match result {
            CSTR_EQUAL => Ok(true),
            CSTR_LESS_THAN | CSTR_GREATER_THAN => Ok(false),
            0 => Err(io::Error::last_os_error()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Windows ordinal result",
            )),
        }
    }
}

/// One short-lived set per configuration or preflight, with each name encoded once.
#[doc(hidden)]
#[derive(Default)]
pub struct AdapterNameSet(Vec<OrdinalName>);

impl AdapterNameSet {
    /// Returns false when the native ordinal comparison finds an existing name.
    ///
    /// # Errors
    /// A failed comparison never makes a name available.
    pub fn insert(&mut self, name: &str) -> io::Result<bool> {
        let next = OrdinalName::encode(name)?;
        for prior in &self.0 {
            if next.matches(prior)? {
                return Ok(false);
            }
        }
        self.0.push(next);
        Ok(true)
    }
}
