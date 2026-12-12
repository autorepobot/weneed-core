// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;

use serde_json::Value;

use crate::json::{JsonObject, field_path};
use crate::{ConfigError, ConfigWarning};

use super::{invalid, optional_bool, wrong_type};

/// Scope configuration for `general.stats.inbound` and `general.stats.outbound`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeStatsScopePlan {
    pub enabled: bool,
    pub include_tags: Option<Box<[Box<str>]>>,
}

impl Default for NativeStatsScopePlan {
    fn default() -> Self {
        Self {
            enabled: true,
            include_tags: None,
        }
    }
}

/// Account-level statistics policy for `general.stats.users`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeUserStatsPlan {
    pub enabled: bool,
    pub track_online_ips: bool,
}

/// Validated `general.stats` plan decoupling metrics/accounting from `connectionPolicy`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeStatsPlan {
    pub enabled: bool,
    pub inbound: NativeStatsScopePlan,
    pub outbound: NativeStatsScopePlan,
    pub users: NativeUserStatsPlan,
    pub connections: bool,
    pub connection_notes: bool,
}

impl NativeStatsPlan {
    #[must_use]
    pub const fn effective_inbound_enabled(&self) -> bool {
        self.enabled && self.inbound.enabled
    }

    #[must_use]
    pub const fn effective_outbound_enabled(&self) -> bool {
        self.enabled && self.outbound.enabled
    }

    #[must_use]
    pub const fn effective_users_enabled(&self) -> bool {
        self.enabled && self.users.enabled
    }

    #[must_use]
    pub const fn effective_connections_enabled(&self) -> bool {
        self.enabled && self.connections
    }

    #[must_use]
    pub const fn effective_connection_notes_enabled(&self) -> bool {
        self.enabled && self.connections && self.connection_notes
    }
}

#[derive(Default)]
pub(super) struct PendingStats {
    plan: NativeStatsPlan,
    inbound_tags_path: Option<String>,
    outbound_tags_path: Option<String>,
}

impl PendingStats {
    pub(super) fn validate_tags(
        self,
        declared_inbounds: &[&str],
        declared_outbounds: &[&str],
    ) -> Result<NativeStatsPlan, ConfigError> {
        if let (Some(path), Some(tags)) =
            (self.inbound_tags_path.as_deref(), self.plan.inbound.include_tags.as_deref())
        {
            for (idx, tag) in tags.iter().enumerate() {
                if !declared_inbounds.contains(&tag.as_ref()) {
                    return Err(invalid(
                        format!("{path}[{idx}]"),
                        "stats.inbound.includeTags references an unknown inbound tag",
                    ));
                }
            }
        }
        if let (Some(path), Some(tags)) =
            (self.outbound_tags_path.as_deref(), self.plan.outbound.include_tags.as_deref())
        {
            for (idx, tag) in tags.iter().enumerate() {
                if !declared_outbounds.contains(&tag.as_ref()) {
                    return Err(invalid(
                        format!("{path}[{idx}]"),
                        "stats.outbound.includeTags references an unknown outbound tag",
                    ));
                }
            }
        }
        Ok(self.plan)
    }
}

pub(super) fn parse(
    mut object: JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<PendingStats, ConfigError> {
    let stats_path = object.path().to_owned();
    let enabled = optional_bool(&mut object, "enabled")?.unwrap_or(false);

    let has_sibling = [
        "inbound",
        "outbound",
        "users",
        "connections",
        "connectionNotes",
    ]
    .iter()
    .any(|field| object.get_exact(field).is_some());

    if !enabled && has_sibling {
        warnings.push(ConfigWarning {
            path: stats_path.clone(),
            message: "general.stats is disabled; sibling stats settings will be ignored".into(),
        });
    }

    let (inbound, inbound_tags_path) =
        parse_scope(&mut object, "inbound", warnings)?;
    let (outbound, outbound_tags_path) =
        parse_scope(&mut object, "outbound", warnings)?;
    let users = parse_users(&mut object, warnings)?;

    let connections = optional_bool(&mut object, "connections")?.unwrap_or(false);
    let connection_notes_path = object.field_path("connectionNotes");
    let raw_connection_notes = optional_bool(&mut object, "connectionNotes")?.unwrap_or(false);
    let connection_notes = if raw_connection_notes && !connections {
        if enabled {
            warnings.push(ConfigWarning {
                path: connection_notes_path,
                message: "connectionNotes is ignored when general.stats.connections is false".into(),
            });
        }
        false
    } else {
        raw_connection_notes
    };

    object.finish()?;
    Ok(PendingStats {
        plan: NativeStatsPlan {
            enabled,
            inbound,
            outbound,
            users,
            connections,
            connection_notes,
        },
        inbound_tags_path,
        outbound_tags_path,
    })
}

fn parse_scope(
    stats: &mut JsonObject,
    field: &str,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(NativeStatsScopePlan, Option<String>), ConfigError> {
    let path = stats.field_path(field);
    let Some(value) = stats.take_exact(field) else {
        return Ok((NativeStatsScopePlan::default(), None));
    };
    match value {
        Value::Bool(enabled) => Ok((
            NativeStatsScopePlan {
                enabled,
                include_tags: None,
            },
            None,
        )),
        Value::Object(_) => {
            let mut obj = JsonObject::from_value(value, path)?;
            let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(true);
            let tags_path = obj.field_path("includeTags");
            let mut parsed_tags_path = None;
            let include_tags = match obj.take_exact("includeTags") {
                None => None,
                Some(Value::Array(items)) => {
                    if items.is_empty() {
                        warnings.push(ConfigWarning {
                            path: tags_path.clone(),
                            message: "stats includeTags is empty; no tags will be included".into(),
                        });
                        if !enabled {
                            warnings.push(ConfigWarning {
                                path: obj.field_path("enabled"),
                                message: "includeTags is ignored when this stats scope is disabled".into(),
                            });
                        }
                        Some(Vec::new().into_boxed_slice())
                    } else {
                        let mut seen = HashSet::with_capacity(items.len());
                        let mut tags = Vec::with_capacity(items.len());
                        for (idx, item) in items.into_iter().enumerate() {
                            let item_path = field_path(&tags_path, &format!("[{idx}]"));
                            let Value::String(tag) = item else {
                                return Err(wrong_type(item_path, "string"));
                            };
                            if tag.is_empty() {
                                return Err(invalid(item_path, "stats tag must not be empty"));
                            }
                            if !seen.insert(tag.clone()) {
                                return Err(invalid(item_path, "duplicate tag in stats includeTags"));
                            }
                            tags.push(tag.into_boxed_str());
                        }
                        if !enabled {
                            warnings.push(ConfigWarning {
                                path: tags_path.clone(),
                                message: "includeTags is ignored when this stats scope is disabled".into(),
                            });
                        }
                        parsed_tags_path = Some(tags_path);
                        Some(tags.into_boxed_slice())
                    }
                }
                Some(_) => return Err(wrong_type(tags_path, "array")),
            };
            obj.finish()?;
            Ok((
                NativeStatsScopePlan {
                    enabled,
                    include_tags,
                },
                parsed_tags_path,
            ))
        }
        _ => Err(wrong_type(path, "boolean or object")),
    }
}

fn parse_users(
    stats: &mut JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeUserStatsPlan, ConfigError> {
    let path = stats.field_path("users");
    let Some(value) = stats.take_exact("users") else {
        return Ok(NativeUserStatsPlan::default());
    };
    match value {
        Value::Bool(enabled) => Ok(NativeUserStatsPlan {
            enabled,
            track_online_ips: false,
        }),
        Value::Object(_) => {
            let mut obj = JsonObject::from_value(value, path)?;
            let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(true);
            let track_path = obj.field_path("trackOnlineIps");
            let raw_track = optional_bool(&mut obj, "trackOnlineIps")?.unwrap_or(false);
            let track_online_ips = if raw_track && !enabled {
                warnings.push(ConfigWarning {
                    path: track_path,
                    message: "trackOnlineIps is ignored when general.stats.users is disabled".into(),
                });
                false
            } else {
                raw_track
            };
            obj.finish()?;
            Ok(NativeUserStatsPlan {
                enabled,
                track_online_ips,
            })
        }
        _ => Err(wrong_type(path, "boolean or object")),
    }
}
