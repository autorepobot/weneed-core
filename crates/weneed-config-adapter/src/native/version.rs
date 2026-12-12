// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cmp::Ordering;

use crate::json::JsonObject;
use crate::{ConfigError, ConfigErrorKind, ConfigWarning};

use super::{invalid, optional_string};

#[derive(Clone, Copy)]
struct Version<'a> {
    core: [&'a str; 3],
    prerelease: Option<&'a str>,
}

impl<'a> Version<'a> {
    fn parse(text: &'a str) -> Option<Self> {
        let (precedence, build) = text
            .split_once('+')
            .map_or((text, None), |(head, tail)| (head, Some(tail)));
        if build.is_some_and(|value| !identifiers(value, false)) {
            return None;
        }
        let (core, prerelease) = precedence
            .split_once('-')
            .map_or((precedence, None), |(head, tail)| (head, Some(tail)));
        if prerelease.is_some_and(|value| !identifiers(value, true)) {
            return None;
        }
        let mut numbers = core.split('.');
        let core = [numbers.next()?, numbers.next()?, numbers.next()?];
        if numbers.next().is_some() || !core.iter().all(|number| decimal(number)) {
            return None;
        }
        Some(Self { core, prerelease })
    }

    fn compare(self, other: Self) -> Ordering {
        self.core
            .into_iter()
            .zip(other.core)
            .find_map(|(left, right)| {
                let order = compare_number(left, right);
                (order != Ordering::Equal).then_some(order)
            })
            .unwrap_or_else(|| compare_prerelease(self.prerelease, other.prerelease))
    }
}

fn decimal(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text.len() == 1 || !text.starts_with('0'))
}

fn identifiers(text: &str, prerelease: bool) -> bool {
    text.split('.').all(|item| {
        !item.is_empty()
            && item
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && (!prerelease || !item.bytes().all(|byte| byte.is_ascii_digit()) || decimal(item))
    })
}

fn compare_number(left: &str, right: &str) -> Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn compare_prerelease(left: Option<&str>, right: Option<&str>) -> Ordering {
    match (left, right) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(left), Some(right)) => {
            let mut left = left.split('.');
            let mut right = right.split('.');
            loop {
                let order = match (left.next(), right.next()) {
                    (Some(left), Some(right)) => match (decimal(left), decimal(right)) {
                        (true, true) => compare_number(left, right),
                        (true, false) => Ordering::Less,
                        (false, true) => Ordering::Greater,
                        (false, false) => left.cmp(right),
                    },
                    (Some(_), None) => return Ordering::Greater,
                    (None, Some(_)) => return Ordering::Less,
                    (None, None) => return Ordering::Equal,
                };
                if order != Ordering::Equal {
                    return order;
                }
            }
        }
    }
}

pub(super) fn validate(mut lock: JsonObject) -> Result<(), ConfigError> {
    let minimum = optional_string(&mut lock, "min")?;
    let maximum = optional_string(&mut lock, "max")?;
    let min = minimum
        .as_deref()
        .map(|text| parse_bound(&lock, "min", text))
        .transpose()?;
    let max = maximum
        .as_deref()
        .map(|text| parse_bound(&lock, "max", text))
        .transpose()?;
    if min.is_none() && max.is_none() {
        return Err(invalid(lock.path(), "coreVersion requires min or max"));
    }
    if min
        .zip(max)
        .is_some_and(|(min, max)| min.compare(max) == Ordering::Greater)
    {
        return Err(invalid(
            lock.field_path("max"),
            "coreVersion maximum is below its minimum",
        ));
    }
    let current = Version::parse(env!("CARGO_PKG_VERSION"))
        .ok_or_else(|| invalid(lock.path(), "invalid workspace Cargo SemVer"))?;
    if min.is_some_and(|min| current.compare(min) == Ordering::Less) {
        return Err(invalid(
            lock.field_path("min"),
            concat!(
                "Core ",
                env!("CARGO_PKG_VERSION"),
                " is below the configured minimum"
            ),
        ));
    }
    if max.is_some_and(|max| current.compare(max) == Ordering::Greater) {
        return Err(invalid(
            lock.field_path("max"),
            concat!(
                "Core ",
                env!("CARGO_PKG_VERSION"),
                " exceeds the configured maximum"
            ),
        ));
    }
    lock.finish()
}

fn parse_bound<'a>(
    lock: &JsonObject,
    field: &str,
    text: &'a str,
) -> Result<Version<'a>, ConfigError> {
    Version::parse(text)
        .ok_or_else(|| invalid(lock.field_path(field), "expected a strict SemVer version"))
}

pub(super) fn validate_schema_version_against(
    major: u64,
    minor: u64,
    supported: (u64, u64),
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    if major != supported.0 || minor > supported.1 {
        return Err(ConfigError::new(
            "$.general.schema",
            ConfigErrorKind::UnsupportedSchemaVersion {
                requested: (major, minor),
                supported,
            },
        ));
    }
    if minor < supported.1 {
        warnings.push(ConfigWarning {
            path: "$.general.schema.minor".to_owned(),
            message: format!(
                "schema {major}.{minor} is older than supported {}.{}; validating with backward-compatible rules",
                supported.0, supported.1
            )
            .into(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_schema_version_against;
    use crate::{ConfigErrorKind, ConfigWarning};

    #[test]
    fn exact_schema_version_passes_without_warning() {
        let mut warnings = Vec::<ConfigWarning>::new();
        validate_schema_version_against(1, 0, (1, 0), &mut warnings).unwrap();
        assert!(warnings.is_empty());
    }

    #[test]
    fn same_major_lower_minor_emits_compatibility_warning() {
        let mut warnings = Vec::<ConfigWarning>::new();
        validate_schema_version_against(1, 0, (1, 2), &mut warnings).unwrap();
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].path, "$.general.schema.minor");
        assert!(warnings[0].message.contains("1.0"));
        assert!(warnings[0].message.contains("1.2"));
    }

    #[test]
    fn higher_minor_or_different_major_fails_closed() {
        let mut warnings = Vec::new();
        let err_minor = validate_schema_version_against(1, 3, (1, 2), &mut warnings).unwrap_err();
        assert!(matches!(
            err_minor.kind(),
            ConfigErrorKind::UnsupportedSchemaVersion {
                requested: (1, 3),
                supported: (1, 2),
            }
        ));
        let err_major = validate_schema_version_against(2, 0, (1, 2), &mut warnings).unwrap_err();
        assert!(matches!(
            err_major.kind(),
            ConfigErrorKind::UnsupportedSchemaVersion {
                requested: (2, 0),
                supported: (1, 2),
            }
        ));
        assert!(warnings.is_empty());
    }
}
