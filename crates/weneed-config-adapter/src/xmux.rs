// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::Value;

use crate::json::JsonObject;
use crate::{ConfigError, ConfigErrorKind, Int32Range, Presence};

/// Presence-aware official XHTTP XMUX configuration.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct XmuxPlan {
    max_concurrency: Presence<Int32Range>,
    max_connections: Presence<Int32Range>,
    c_max_reuse_times: Presence<Int32Range>,
    h_max_request_times: Presence<Int32Range>,
    h_max_reusable_secs: Presence<Int32Range>,
    h_keep_alive_period: i64,
}

impl XmuxPlan {
    /// Maximum logical uses per physical HTTP client, if explicitly set.
    #[must_use]
    pub const fn max_concurrency(&self) -> &Presence<Int32Range> {
        &self.max_concurrency
    }

    /// Maximum physical HTTP clients, if explicitly set.
    #[must_use]
    pub const fn max_connections(&self) -> &Presence<Int32Range> {
        &self.max_connections
    }

    /// Maximum client reuse count, if explicitly set.
    #[must_use]
    pub const fn c_max_reuse_times(&self) -> &Presence<Int32Range> {
        &self.c_max_reuse_times
    }

    /// Maximum requests per HTTP parent, if explicitly set.
    #[must_use]
    pub const fn h_max_request_times(&self) -> &Presence<Int32Range> {
        &self.h_max_request_times
    }

    /// Maximum reusable lifetime per HTTP parent, if explicitly set.
    #[must_use]
    pub const fn h_max_reusable_secs(&self) -> &Presence<Int32Range> {
        &self.h_max_reusable_secs
    }

    /// Keepalive period in seconds. Omission, `null`, and explicit zero all
    /// map to zero.
    #[must_use]
    pub const fn h_keep_alive_period(&self) -> i64 {
        self.h_keep_alive_period
    }

    pub(crate) fn validate_at(&self, path: &str) -> Result<(), ConfigError> {
        validate_topology_presence(&self.max_concurrency, path, "maxConcurrency")?;
        validate_topology_presence(&self.max_connections, path, "maxConnections")?;
        Ok(())
    }
}

pub(crate) fn parse_xmux_object(mut object: JsonObject) -> Result<XmuxPlan, ConfigError> {
    let max_concurrency = take_topology_range(&mut object, "maxConcurrency")?;
    let max_connections = take_topology_range(&mut object, "maxConnections")?;
    let c_max_reuse_times = take_range(&mut object, "cMaxReuseTimes")?;
    let h_max_request_times = take_range(&mut object, "hMaxRequestTimes")?;
    let h_max_reusable_secs = take_range(&mut object, "hMaxReusableSecs")?;
    let h_keep_alive_period = take_i64_or_zero(&mut object, "hKeepAlivePeriod")?;
    object.finish()?;

    Ok(XmuxPlan {
        max_concurrency,
        max_connections,
        c_max_reuse_times,
        h_max_request_times,
        h_max_reusable_secs,
        h_keep_alive_period,
    })
}

fn take_topology_range(
    object: &mut JsonObject,
    field: &str,
) -> Result<Presence<Int32Range>, ConfigError> {
    let value = take_range(object, field)?;
    let Presence::Present(range) = value else {
        return Ok(Presence::Omitted);
    };
    validate_topology_range(range, object.field_path(field))?;
    if range.from() < 0 && range.to() <= 0 {
        return Ok(Presence::Present(Int32Range::fixed(-1)));
    }
    Ok(Presence::Present(range))
}

fn validate_topology_presence(
    value: &Presence<Int32Range>,
    path: &str,
    field: &str,
) -> Result<(), ConfigError> {
    let Presence::Present(range) = value else {
        return Ok(());
    };
    validate_topology_range(*range, format!("{path}.{field}"))
}

fn validate_topology_range(range: Int32Range, path: String) -> Result<(), ConfigError> {
    let from = range.from();
    let to = range.to();
    if (from == 0 && to <= 1) || (from < 0 && to <= 0) || from > 0 {
        return Ok(());
    }
    Err(ConfigError::new(
        path,
        ConfigErrorKind::InvalidValue {
            reason: "XMUX topology limit must be 0 (auto), a negative off value, or a strictly positive integer range",
        },
    ))
}

fn take_range(object: &mut JsonObject, field: &str) -> Result<Presence<Int32Range>, ConfigError> {
    let Some(value) = object.take(field)? else {
        return Ok(Presence::Omitted);
    };
    let path = object.field_path(field);
    Int32Range::parse(&value, &path).map(Presence::Present)
}

fn take_i64_or_zero(object: &mut JsonObject, field: &str) -> Result<i64, ConfigError> {
    let Some(value) = object.take(field)? else {
        return Ok(0);
    };
    let path = object.field_path(field);
    match value {
        Value::Null => Ok(0),
        Value::Number(number) => number.as_i64().ok_or_else(|| {
            ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "i64" })
        }),
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "integer",
            },
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_xmux_doc(input: &str) -> Result<XmuxPlan, ConfigError> {
        let value: Value = serde_json::from_str(input).unwrap();
        let object = JsonObject::from_value(value, "$".to_owned())?;
        let path = object.path().to_owned();
        let plan = parse_xmux_object(object)?;
        plan.validate_at(&path)?;
        Ok(plan)
    }

    #[test]
    fn omission_explicit_zero_and_null_remain_distinct_for_ranges() {
        let omitted = parse_xmux_doc("{}").unwrap();
        assert_eq!(omitted.max_concurrency(), &Presence::Omitted);
        assert_eq!(omitted.h_keep_alive_period(), 0);

        let zero = parse_xmux_doc(r#"{"maxConcurrency": 0}"#).unwrap();
        assert_eq!(
            zero.max_concurrency(),
            &Presence::Present(Int32Range::default())
        );

        let null = parse_xmux_doc(r#"{"maxConcurrency": null}"#).unwrap();
        assert_eq!(
            null.max_concurrency(),
            &Presence::Present(Int32Range::default())
        );
    }

    #[test]
    fn parses_all_ranges_and_keepalive_without_resolving_policy() {
        let plan = parse_xmux_doc(
            r#"{
                "maxConcurrency": "16-32",
                "cMaxReuseTimes": 0,
                "hMaxRequestTimes": "600-900",
                "hMaxReusableSecs": "3000-1800",
                "hKeepAlivePeriod": 45
            }"#,
        )
        .unwrap();

        assert_eq!(
            plan.max_concurrency(),
            &Presence::Present(
                Int32Range::parse(&Value::String("16-32".to_owned()), "$x").unwrap()
            )
        );
        assert_eq!(plan.max_connections(), &Presence::Omitted);
        assert_eq!(
            plan.h_max_reusable_secs().as_ref().map(|range| (
                range.left(),
                range.right(),
                range.from(),
                range.to()
            )),
            Some((3000, 1800, 1800, 3000))
        );
        assert_eq!(plan.h_keep_alive_period(), 45);
    }

    #[test]
    fn accepts_positive_connection_controls_together() {
        parse_xmux_doc(r#"{"maxConcurrency": "16-32", "maxConnections": 6}"#).unwrap();
    }

    #[test]
    fn explicit_zero_does_not_conflict_with_a_positive_other_control() {
        parse_xmux_doc(r#"{"maxConcurrency": 0, "maxConnections": 6}"#).unwrap();
    }

    #[test]
    fn field_matching_is_case_insensitive_but_unknown_fields_fail() {
        let plan = parse_xmux_doc(r#"{"HKEEPALIVEPERIOD": 45}"#).unwrap();
        assert_eq!(plan.h_keep_alive_period(), 45);

        let error = parse_xmux_doc(r#"{"futurePolicy": 1}"#).unwrap_err();
        assert_eq!(error.path(), "$.futurePolicy");
    }

    #[test]
    fn dual_positive_topology_controls_are_valid() {
        let plan = parse_xmux_doc(
            r#"{
                "maxConcurrency": "32-64",
                "maxConnections": 3
            }"#,
        )
        .expect("xmux permits a soft concurrency limit with a physical hard cap");

        assert!(
            matches!(plan.max_concurrency(), Presence::Present(range) if range.from() == 32 && range.to() == 64)
        );
        assert!(
            matches!(plan.max_connections(), Presence::Present(range) if range.from() == 3 && range.to() == 3)
        );
    }

    #[test]
    fn rejects_ranges_that_cross_xmux_semantic_domains() {
        for range in ["0-2", "-1-1", "-1-2"] {
            let source = format!(r#"{{"maxConcurrency":"{range}"}}"#);
            let error = parse_xmux_doc(&source)
                .expect_err("xmux rejects ranges spanning auto/off/positive domains");
            assert_eq!(error.path(), "$.maxConcurrency");
        }
    }

    #[test]
    fn canonicalizes_non_positive_aliases_to_off() {
        for value in [r"-7", r#""-9--2""#, r#""-3-0""#] {
            let source = format!(r#"{{"maxConnections":{value}}}"#);
            let plan = parse_xmux_doc(&source).unwrap();
            assert!(
                matches!(plan.max_connections(), Presence::Present(range) if range.left() == -1
                    && range.right() == -1
                    && range.from() == -1
                    && range.to() == -1),
                "non-positive XMUX alias {value} was not normalized to canonical off"
            );
        }
    }
}
