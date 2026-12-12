// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::{borrow::Cow, fmt};

/// Stable category for one configuration conversion failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigErrorKind {
    /// The document is not valid JSON.
    InvalidJson,
    /// A value has the wrong JSON type.
    WrongType { expected: &'static str },
    /// A required field is absent.
    MissingField { field: String },
    /// The same key occurred twice in a native JSON object.
    DuplicateField,
    /// The native schema version is outside the supported range.
    UnsupportedSchemaVersion {
        requested: (u64, u64),
        supported: (u64, u64),
    },
    /// Multiple case variants target the same official field.
    AmbiguousField {
        canonical: String,
        aliases: Vec<String>,
    },
    /// A field is unknown or not implemented by this runtime slice.
    UnsupportedField { field: String },
    /// An integer or integer range has invalid syntax.
    InvalidIntegerRange,
    /// A parsed integer cannot be represented by the required type.
    IntegerOutOfRange { target: &'static str },
    /// A value has the right JSON type but violates a field invariant.
    InvalidValue { reason: &'static str },
    /// Two individually valid fields cannot be enabled together.
    ConflictingFields {
        first: &'static str,
        second: &'static str,
    },
}

/// Configuration error with a deterministic JSON path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigError {
    path: String,
    kind: ConfigErrorKind,
    location: Option<(usize, usize)>,
}

impl ConfigError {
    pub(crate) fn new(path: impl Into<String>, kind: ConfigErrorKind) -> Self {
        Self {
            path: path.into(),
            kind,
            location: None,
        }
    }

    pub(crate) fn invalid_json(line: usize, column: usize) -> Self {
        Self {
            path: "$".to_owned(),
            kind: ConfigErrorKind::InvalidJson,
            location: Some((line, column)),
        }
    }

    /// Returns the JSON path at which conversion failed.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the stable error category.
    #[must_use]
    pub const fn kind(&self) -> &ConfigErrorKind {
        &self.kind
    }

    /// Returns a one-based JSON line and column for syntax failures.
    #[must_use]
    pub const fn location(&self) -> Option<(usize, usize)> {
        self.location
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "configuration error at {}: ", self.path)?;
        match &self.kind {
            ConfigErrorKind::InvalidJson => {
                if let Some((line, column)) = self.location {
                    write!(formatter, "invalid JSON at line {line}, column {column}")
                } else {
                    formatter.write_str("invalid JSON")
                }
            }
            ConfigErrorKind::WrongType { expected } => {
                write!(formatter, "expected {expected}")
            }
            ConfigErrorKind::MissingField { field } => {
                write!(formatter, "required field {field:?} is missing")
            }
            ConfigErrorKind::DuplicateField => formatter.write_str("duplicate JSON key"),
            ConfigErrorKind::UnsupportedSchemaVersion {
                requested,
                supported,
            } => write!(
                formatter,
                "schema {}.{} is incompatible with supported schema {}.{}",
                requested.0, requested.1, supported.0, supported.1,
            ),
            ConfigErrorKind::AmbiguousField { canonical, aliases } => {
                write!(
                    formatter,
                    "multiple keys {aliases:?} target official field {canonical:?}"
                )
            }
            ConfigErrorKind::UnsupportedField { field } => {
                write!(formatter, "field {field:?} is not supported")
            }
            ConfigErrorKind::InvalidIntegerRange => formatter.write_str(
                "expected an integer or a string containing one integer or an integer range",
            ),
            ConfigErrorKind::IntegerOutOfRange { target } => {
                write!(formatter, "integer cannot be represented as {target}")
            }
            ConfigErrorKind::InvalidValue { reason } => formatter.write_str(reason),
            ConfigErrorKind::ConflictingFields { first, second } => {
                write!(formatter, "fields {first:?} and {second:?} conflict")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// A non-fatal diagnostic emitted while validating native configuration.
#[derive(Debug)]
pub struct ConfigWarning {
    pub(crate) path: String,
    pub(crate) message: Cow<'static, str>,
}

impl fmt::Display for ConfigWarning {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "configuration warning at {}: {}",
            self.path, self.message
        )
    }
}
