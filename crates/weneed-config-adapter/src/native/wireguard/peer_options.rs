// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Normalize alternative spellings for peer-operation comparison only.
use super::super::api::{ApiUserCreateRequest, ApiUserPatchRequest};
use super::endpoints::parse_live_allowed_ips;
use super::{parse_keepalive_value, parse_reserved};
use serde_json::Value;
use std::borrow::Cow;

// Only validated spellings are equivalent. Leave submitted values untouched
// and avoid copying large, invalid objects into the comparison key.
fn wireguard_match_options<'a>(
    allowed_ips: Option<&'a [String]>,
    keepalive: Option<&'a Value>,
    reserved: Option<&'a Value>,
) -> impl std::hash::Hash + 'a {
    // Match the device's masked, first-occurrence order. Conflicts with
    // other peers depend on live state and must not affect a retry. Keep
    // invalid lists distinct from both absence and every valid list.
    let prefixes =
        allowed_ips.map(|items| parse_live_allowed_ips(items, &[], None).map_err(|_| items));
    let interval = keepalive.map(|value| {
        if let Some(fields) = value.as_object()
            && fields.len() == 2
            && fields.get("min").is_some_and(Value::is_u64)
            && fields.get("min") == fields.get("max")
            && let Ok(parsed) = parse_keepalive_value(value.clone(), "persistentKeepaliveSecs")
            && parsed.min == parsed.max
        {
            return Cow::Owned(Value::from(parsed.min));
        }
        Cow::Borrowed(value)
    });
    let bytes = reserved.map(|value| {
        if value.as_str().is_some_and(|text| text.len() == 4)
            && let Ok(octets) = parse_reserved(value.clone(), "reserved")
        {
            return Cow::Owned(Value::from(octets));
        }
        Cow::Borrowed(value)
    });
    (prefixes, interval, bytes)
}

impl ApiUserCreateRequest {
    /// Comparison key for peer settings with multiple native spellings.
    #[must_use]
    pub fn wireguard_match_options(&self) -> impl std::hash::Hash + '_ {
        wireguard_match_options(
            self.allowed_ips.as_deref(),
            self.persistent_keepalive_secs.as_ref(),
            self.reserved.as_ref(),
        )
    }
}

impl ApiUserPatchRequest {
    /// Comparison key for peer settings with multiple native spellings.
    #[must_use]
    pub fn wireguard_match_options(&self) -> impl std::hash::Hash + '_ {
        wireguard_match_options(
            self.allowed_ips.as_deref(),
            self.persistent_keepalive_secs.as_ref(),
            self.reserved.as_ref(),
        )
    }
}
