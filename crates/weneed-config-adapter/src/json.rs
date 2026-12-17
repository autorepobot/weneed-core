// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Map, Value};

use crate::{ConfigError, ConfigErrorKind};

pub(crate) mod canonical;

#[derive(Clone)]
pub(crate) struct JsonObject {
    path: String,
    fields: Map<String, Value>,
}

impl JsonObject {
    pub(crate) fn empty(path: String) -> Self {
        Self {
            path,
            fields: Map::new(),
        }
    }

    pub(crate) fn from_value(value: Value, path: String) -> Result<Self, ConfigError> {
        let Value::Object(fields) = value else {
            return Err(ConfigError::new(
                path,
                ConfigErrorKind::WrongType { expected: "object" },
            ));
        };
        Ok(Self { path, fields })
    }

    pub(crate) fn contains_key_ignore_case(&self, field: &str) -> bool {
        self.fields
            .keys()
            .any(|key| key.eq_ignore_ascii_case(field))
    }

    pub(crate) fn take_exact(&mut self, field: &str) -> Option<Value> {
        self.fields.remove(field)
    }

    pub(crate) fn get_exact(&self, field: &str) -> Option<&Value> {
        self.fields.get(field)
    }

    pub(crate) fn into_single_field(self) -> Result<(String, Value), ConfigError> {
        let mut iter = self.fields.into_iter();
        match (iter.next(), iter.next()) {
            (Some(pair), None) => Ok(pair),
            _ => Err(ConfigError::new(
                self.path,
                ConfigErrorKind::InvalidValue {
                    reason: "a condition must contain exactly one key",
                },
            )),
        }
    }

    #[cfg(test)]
    pub(crate) fn take(&mut self, canonical: &str) -> Result<Option<Value>, ConfigError> {
        let mut aliases = self
            .fields
            .keys()
            .filter(|key| key.eq_ignore_ascii_case(canonical))
            .cloned()
            .collect::<Vec<_>>();
        aliases.sort_unstable();
        match aliases.as_slice() {
            [] => Ok(None),
            [key] => Ok(self.fields.remove(key)),
            _ => Err(ConfigError::new(
                self.path.clone(),
                ConfigErrorKind::AmbiguousField {
                    canonical: canonical.to_owned(),
                    aliases,
                },
            )),
        }
    }

    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    pub(crate) fn validate_allowed_fields(&self, allowed: &[&str]) -> Result<(), ConfigError> {
        for field in self.fields.keys() {
            if !allowed.iter().any(|expected| expected == field) {
                return Err(ConfigError::new(
                    field_path(&self.path, field),
                    ConfigErrorKind::UnsupportedField {
                        field: field.clone(),
                    },
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<(), ConfigError> {
        let Some((field, _)) = self.fields.into_iter().next() else {
            return Ok(());
        };
        Err(ConfigError::new(
            field_path(&self.path, &field),
            ConfigErrorKind::UnsupportedField { field },
        ))
    }

    pub(crate) fn field_path(&self, field: &str) -> String {
        field_path(&self.path, field)
    }

    pub(crate) fn into_fields(self) -> (String, Map<String, Value>) {
        (self.path, self.fields)
    }
}

pub(crate) fn field_path(parent: &str, field: &str) -> String {
    if field
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        format!("{parent}.{field}")
    } else {
        format!("{parent}[{field:?}]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_object(input: &str) -> JsonObject {
        let value: Value = serde_json::from_str(input).unwrap();
        JsonObject::from_value(value, "$".to_owned()).unwrap()
    }

    #[test]
    fn official_fields_match_ascii_case_insensitively() {
        let mut object = test_object(r#"{"INBOUNDS": []}"#);
        assert_eq!(
            object.take("inbounds").unwrap(),
            Some(Value::Array(Vec::new()))
        );
        object.finish().unwrap();
    }

    #[test]
    fn case_variant_collision_is_rejected_deterministically() {
        let mut object = test_object(r#"{"inbounds": [], "INBOUNDS": []}"#);
        let error = object.take("inbounds").unwrap_err();
        assert_eq!(error.path(), "$");
        assert_eq!(
            error.kind(),
            &ConfigErrorKind::AmbiguousField {
                canonical: "inbounds".to_owned(),
                aliases: vec!["INBOUNDS".to_owned(), "inbounds".to_owned()],
            }
        );
    }

    #[test]
    fn unsupported_field_reports_its_path_without_value_disclosure() {
        let object = test_object(r#"{"privateKey": "do-not-print"}"#);
        let error = object.finish().unwrap_err();
        assert_eq!(error.path(), "$.privateKey");
        assert!(!error.to_string().contains("do-not-print"));
    }
}
