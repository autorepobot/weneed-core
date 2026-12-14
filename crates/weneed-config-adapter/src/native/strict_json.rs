// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

use serde_core::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::ConfigError;
use crate::json::{JsonObject, field_path};

const MAX_JSON_NESTING: u16 = 256;

pub(crate) fn parse(input: &str) -> Result<(JsonObject, Option<String>), ConfigError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut deserializer = serde_json::Deserializer::from_str(input);
    // Native all/any nodes add both an object and an array. Count JSON
    // containers separately so 100 rule levels fit inside a bounded document.
    deserializer.disable_recursion_limit();
    let mut duplicate = None;
    let value = (ValueReader {
        path: "$",
        duplicate: &mut duplicate,
        depth: 0,
    })
    .deserialize(serde_stacker::Deserializer::new(&mut deserializer))
    .and_then(|value| deserializer.end().map(|()| value))
    .map_err(|error| ConfigError::invalid_json(error.line(), error.column()))?;
    Ok((JsonObject::from_value(value, "$".to_owned())?, duplicate))
}

struct ValueReader<'a> {
    path: &'a str,
    duplicate: &'a mut Option<String>,
    depth: u16,
}

impl<'de> DeserializeSeed<'de> for ValueReader<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        if self.depth > MAX_JSON_NESTING {
            return Err(D::Error::custom(
                "configuration nesting exceeds the document limit",
            ));
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ValueReader<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: Error>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E: Error>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E: Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_string<E: Error>(self, value: String) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(ValueReader {
            path: &format!("{}[{}]", self.path, values.len()),
            duplicate: self.duplicate,
            depth: self.depth + 1,
        })? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut fields = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let path = field_path(self.path, &key);
            if self.duplicate.is_none() && fields.contains_key(&key) {
                *self.duplicate = Some(path.clone());
            }
            let value = map.next_value_seed(ValueReader {
                path: &path,
                duplicate: self.duplicate,
                depth: self.depth + 1,
            })?;
            fields.insert(key, value);
        }
        Ok(Value::Object(fields))
    }
}
