// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

use weneed_vless_wire::WireError;

/// Failure while changing the atomically indexed account registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistryError {
    /// Another account already has the same VLESS masked UUID.
    DuplicateUserId,
    /// Another account already has the same normalized non-empty email.
    DuplicateEmail,
    /// An operation requiring an email received an empty value.
    EmptyEmail,
    /// No matching account exists.
    NotFound,
    /// A prior panic poisoned the registry lock; no state was trusted.
    Poisoned,
    /// The two internal indexes did not describe the same account.
    InconsistentIndexes,
}

impl fmt::Display for RegistryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DuplicateUserId => "duplicate VLESS account identifier",
            Self::DuplicateEmail => "duplicate VLESS account email",
            Self::EmptyEmail => "VLESS account email is empty",
            Self::NotFound => "VLESS account was not found",
            Self::Poisoned => "VLESS account registry is unavailable",
            Self::InconsistentIndexes => "VLESS account registry indexes are inconsistent",
        })
    }
}

impl std::error::Error for RegistryError {}

/// Failure while performing one consuming VLESS session transition.
#[derive(Debug)]
pub enum SessionError {
    /// The bounded wire codec rejected or could not transfer a header.
    Wire(WireError),
    /// Account lookup could not safely inspect the registry.
    Registry(RegistryError),
    /// The request identifier did not authenticate an account.
    UnknownAccount,
}

impl fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(error) => write!(formatter, "VLESS session wire transition failed: {error}"),
            Self::Registry(error) => {
                write!(formatter, "VLESS session account lookup failed: {error}")
            }
            Self::UnknownAccount => formatter.write_str("VLESS request account is unknown"),
        }
    }
}

impl std::error::Error for SessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Wire(error) => Some(error),
            Self::Registry(error) => Some(error),
            Self::UnknownAccount => None,
        }
    }
}

impl From<WireError> for SessionError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

impl From<RegistryError> for SessionError {
    fn from(error: RegistryError) -> Self {
        Self::Registry(error)
    }
}
