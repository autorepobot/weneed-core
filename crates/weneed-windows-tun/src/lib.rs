// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Owned Windows Wintun boundary. Nothing changes the network until `Session::create`.
//!
//! Existing adapters are opened only by exact dead-instance recovery; it never deletes the shared
//! Wintun driver, configure addresses, routes, DNS, firewall, or system proxies.
//! Only the handle returned by this invocation's create operation is closed.
//! Wintun itself may upgrade a shared driver during create and perform global
//! orphan-device cleanup during close; read the network proposal before use.
#![forbid(unsafe_op_in_unsafe_fn)]
#![forbid(clippy::undocumented_unsafe_blocks)]
#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]
use std::fmt;
use std::io;

mod verification;
pub use verification::{CloseObservation, CloseVerification, verify_adapter_closed};

/// Canonical adapter GUID; byte order matches the textual GUID, not native memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdapterGuid(pub [u8; 16]);

impl AdapterGuid {
    /// Parse one GUID with optional braces.
    ///
    /// # Errors
    /// Returns `InvalidInput` for malformed or nil GUIDs.
    pub fn parse(text: &str) -> io::Result<Self> {
        let text = text
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .unwrap_or(text);
        if text.len() != 36
            || ![8, 13, 18, 23]
                .into_iter()
                .all(|n| text.as_bytes().get(n) == Some(&b'-'))
        {
            return Err(invalid("malformed adapter GUID"));
        }
        let mut bytes = [0; 16];
        let mut cursor = 0;
        for part in text.split('-') {
            for pair in part.as_bytes().as_chunks::<2>().0 {
                let digits = std::str::from_utf8(pair).map_err(|_| invalid("non-ASCII GUID"))?;
                let Some(slot) = bytes.get_mut(cursor) else {
                    return Err(invalid("malformed adapter GUID"));
                };
                *slot = u8::from_str_radix(digits, 16).map_err(|_| invalid("non-hex GUID"))?;
                cursor += 1;
            }
        }
        if cursor != 16 || bytes == [0; 16] {
            return Err(invalid("nil or malformed GUID"));
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for AdapterGuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, value) in self.0.iter().enumerate() {
            if [4, 6, 8, 10].contains(&index) {
                f.write_str("-")?;
            }
            write!(f, "{value:02x}")?;
        }
        Ok(())
    }
}

/// Explicit create identity. Names outside this candidate's namespace are refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateOptions {
    pub name: String,
    pub guid: AdapterGuid,
    pub mtu: usize,
    pub ring_capacity: u32,
}

impl CreateOptions {
    /// Validate without loading any DLL or accessing a network device.
    ///
    /// # Errors
    /// Returns `InvalidInput` for a nonexclusive name, nil GUID, MTU or ring size.
    pub fn validate(&self) -> io::Result<()> {
        if self.name != format!("WeneedTcp-{}", self.guid) {
            return Err(invalid(
                "adapter name must be WeneedTcp- followed by its full GUID",
            ));
        }
        self.validate_named()
    }

    /// The Windows adapter name buffer includes its terminating UTF-16 NUL.
    ///
    /// # Errors
    /// Returns `InvalidInput` for an invalid name, nil GUID, MTU, or ring size.
    pub fn validate_named(&self) -> io::Result<()> {
        if self.name.is_empty()
            || self.name.encode_utf16().nth(127).is_some()
            || self
                .name
                .bytes()
                .any(|b| b < 0x20 || b"\\/:?\"<>|".contains(&b))
        {
            return Err(invalid("invalid Windows TUN adapter name"));
        }
        if self.guid.0 == [0; 16] {
            return Err(invalid("nil adapter GUID"));
        }
        if !(576..=65535).contains(&self.mtu) {
            return Err(invalid("MTU outside IPv4 bounds"));
        }
        if !(0x2_0000..=0x0400_0000).contains(&self.ring_capacity)
            || !self.ring_capacity.is_power_of_two()
        {
            return Err(invalid(
                "Wintun ring size must be a power of two from 128KiB to 64MiB",
            ));
        }
        Ok(())
    }
}

/// Nonsensitive ownership evidence returned immediately after successful create.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreationReceipt {
    pub name: String,
    pub guid: AdapterGuid,
    pub luid: u64,
    pub interface_index: u32,
    pub mtu: usize,
    pub ring_capacity: u32,
}

/// Read-only adapter identity. Raw host snapshots should remain local and private.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdapterIdentity {
    pub name: String,
    pub guid: AdapterGuid,
    pub luid: u64,
    pub interface_index: u32,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(windows)]
mod control;
#[cfg(windows)]
mod identity;
#[cfg(windows)]
mod ordinal;
#[cfg(windows)]
#[doc(hidden)]
pub use ordinal::AdapterNameSet;
#[cfg(windows)]
pub mod wfp;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use control::{
    atomic_create, atomic_replace, current_process_start, exclusive_file, process_matches,
};
#[cfg(windows)]
pub use windows::{
    AdapterHold, Session, adapter_snapshot, close_recovered_adapter, protect_ipv4_socket,
    protect_ipv6_socket,
};

/// Stub adapter snapshot on non-Windows hosts.
///
/// # Errors
/// Always returns `Unsupported` on non-Windows targets.
#[cfg(not(windows))]
pub fn adapter_snapshot() -> io::Result<Vec<AdapterIdentity>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows TUN requires Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_roundtrip_and_validation() {
        let guid = AdapterGuid::parse("{cfb12ea1-a0bf-41db-a391-74dbba315d68}").unwrap();
        assert_eq!(guid.to_string(), "cfb12ea1-a0bf-41db-a391-74dbba315d68");
        for text in [
            "",
            "00000000-0000-0000-0000-000000000000",
            "cfb12ea1-a0bf-41db-a391-74dbba315d6z",
            "cfb12ea1-a0bf-41db-a391-74dbba315d68}",
        ] {
            assert!(AdapterGuid::parse(text).is_err());
        }
    }

    #[test]
    fn named_adapter_validation_rejects_confirmed_invalid_characters() {
        let mut options = CreateOptions {
            name: String::new(),
            guid: AdapterGuid([1; 16]),
            mtu: 1500,
            ring_capacity: 0x2_0000,
        };
        for name in [
            "wnlab:0",
            "wnlab?",
            "wnlab|0",
            "wnlab\"0",
            "wnlab<0",
            "wnlab>0",
        ] {
            options.name = name.into();
            assert_eq!(
                options.validate_named().expect_err(name).kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for name in ["wnlab0", "wnlab%", "wnlab%d", "wnlab*"] {
            options.name = name.into();
            assert!(options.validate_named().is_ok(), "{name:?}");
        }
    }

    #[test]
    fn named_adapter_validation_counts_utf16_code_units() {
        let mut options = CreateOptions {
            name: String::new(),
            guid: AdapterGuid([1; 16]),
            mtu: 1500,
            ring_capacity: 0x2_0000,
        };
        for name in [
            "a".repeat(127),
            "\u{7f51}".repeat(43),
            "\u{7f51}".repeat(127),
            "\u{1f310}".repeat(32),
            "\u{1f310}".repeat(63),
            format!("{}\u{7f51}", "\u{1f310}".repeat(63)),
        ] {
            options.name = name;
            assert!(options.validate_named().is_ok(), "{:?}", options.name);
        }
        for name in [
            "a".repeat(128),
            "\u{7f51}".repeat(128),
            "\u{1f310}".repeat(64),
            format!("{}\u{7f51}\u{7f51}", "\u{1f310}".repeat(63)),
        ] {
            options.name = name;
            assert_eq!(
                options.validate_named().expect_err("overlong adapter name").kind(),
                io::ErrorKind::InvalidInput,
                "{:?}", options.name
            );
        }
    }

    #[test]
    fn configuration_validation_performs_no_device_work() {
        let guid = AdapterGuid([1; 16]);
        let mut options = CreateOptions {
            name: format!("WeneedTcp-{guid}"),
            guid,
            mtu: 1500,
            ring_capacity: 0x2_0000,
        };
        assert!(options.validate().is_ok());
        for name in [
            "sing-tun",
            "WeneedTcp-",
            "WeneedTcp-../existing",
            "WeneedTcp-\0hidden",
        ] {
            options.name = name.into();
            assert!(options.validate().is_err());
        }
        options.name = format!("WeneedTcp-{guid}");
        for capacity in [0, 0x1_0000, 0x3_0000, 0x0800_0000] {
            options.ring_capacity = capacity;
            assert!(options.validate().is_err());
        }
    }
}
