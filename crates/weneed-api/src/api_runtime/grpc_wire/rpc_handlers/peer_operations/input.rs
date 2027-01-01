// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Convert typed fields into the same mutation requests the HTTP adapter
//! produces. Business validation remains with the live endpoint manager.
use super::fields::{Fields, utf8};
use super::{Action, Fault, ProtoField, peer_operations::Change, visit_proto_fields};
use weneed_config_adapter::{
    ApiNullableUpdate as Update, ApiUserCreateRequest, ApiUserDeleteRequest, ApiUserKickRequest,
    ApiUserPatchRequest, parse_rfc3339_unix_ms,
};

pub(super) fn decode(action: Action, input: Option<&[u8]>) -> Result<Change, Fault> {
    match (action, input) {
        (Action::Create, Some(body)) => create(body).map(Box::new).map(Change::Create),
        (Action::Patch, Some(body)) => patch(body).map(Box::new).map(Change::Patch),
        (Action::Delete, None) => Ok(Change::Delete(ApiUserDeleteRequest::default())),
        (Action::Kick, None) => Ok(Change::Kick(ApiUserKickRequest::default())),
        (Action::Create | Action::Patch, None) => Err(("3", "peer message is required")),
        (Action::Delete | Action::Kick, Some(_)) => Err(("3", "unexpected peer changes")),
    }
}

fn enabled(fields: &Fields<'_, 18>) -> Result<Option<bool>, Fault> {
    match fields.integer(3)? {
        None => Ok(None),
        Some(0) => Ok(Some(false)),
        Some(1) => Ok(Some(true)),
        Some(_) => Err(("3", "expected a boolean")),
    }
}

fn timestamp(input: &str) -> Result<i64, Fault> {
    parse_rfc3339_unix_ms(input).map_err(|reason| ("3", reason))
}

fn prefixes(input: &[u8]) -> Result<Vec<String>, Fault> {
    let mut items = Vec::new();
    let mut invalid = false;
    visit_proto_fields(input, |number, field| {
        if invalid {
            return;
        }
        if let (1, ProtoField::Len(raw)) = (number, field)
            && let Ok(prefix) = std::str::from_utf8(raw)
        {
            items.push(prefix.to_owned());
        } else {
            invalid = true;
        }
    })
    .map_err(|reason| ("3", reason))?;
    if invalid {
        return Err(("3", "invalid peer prefix field"));
    }
    Ok(items)
}

// The existing adapter stores these two compound settings as native values.
// Infer that type from the request without a second JSON parser or dependency.
fn address<V>(input: &[u8]) -> Result<V, Fault>
where
    V: From<String> + From<u32> + FromIterator<(&'static str, V)>,
{
    let fields = Fields::<2>::write(input)?;
    let host = fields.text(1)?.ok_or(("3", "missing peer address"))?;
    let port = fields.unsigned(2)?.ok_or(("3", "missing peer port"))?;
    Ok([
        ("address", V::from(host.to_owned())),
        ("port", V::from(port)),
    ]
    .into_iter()
    .collect())
}

fn keepalive<V>(fields: &Fields<'_, 18>) -> Result<Option<V>, Fault>
where
    V: From<u32> + FromIterator<(&'static str, u32)>,
{
    match (fields.unsigned(10)?, fields.bytes(11)?) {
        (None, None) => Ok(None),
        (Some(value), None) => Ok(Some(value.into())),
        (None, Some(body)) => {
            let limits = Fields::<2>::write(body)?;
            let min = limits
                .unsigned(1)?
                .ok_or(("3", "missing keepalive minimum"))?;
            let max = limits
                .unsigned(2)?
                .ok_or(("3", "missing keepalive maximum"))?;
            Ok(Some([("min", min), ("max", max)].into_iter().collect()))
        }
        (Some(_), Some(_)) => Err(("3", "conflicting keepalive alternatives")),
    }
}

fn reserved(input: &[u8]) -> Result<[u8; 3], Fault> {
    input
        .try_into()
        .map_err(|_| ("3", "reserved must contain exactly three bytes"))
}

fn create(input: &[u8]) -> Result<ApiUserCreateRequest, Fault> {
    let fields = Fields::<18>::write(input)?;
    if (13..=18).any(|n| fields.has(n)) {
        return Err(("3", "a creation cannot clear fields"));
    }
    Ok(ApiUserCreateRequest {
        public_key: fields.text(1)?.map(str::to_owned),
        name: fields.text(2)?.map(str::to_owned),
        enabled: enabled(&fields)?.unwrap_or(true),
        not_before_unix_ms: fields.text(4)?.map(timestamp).transpose()?,
        expires_at_unix_ms: fields.text(5)?.map(timestamp).transpose()?,
        policy: fields.text(6)?.map(str::to_owned),
        pre_shared_key: fields.text(7)?.map(|value| value.to_owned().into()),
        endpoint: fields.bytes(8)?.map(address).transpose()?,
        allowed_ips: fields.bytes(9)?.map(prefixes).transpose()?,
        persistent_keepalive_secs: keepalive(&fields)?,
        reserved: fields.bytes(12)?.map(reserved).transpose()?.map(Into::into),
        ..ApiUserCreateRequest::default()
    })
}

fn update<T>(
    fields: &Fields<'_, 18>,
    value: usize,
    clear: usize,
    decode: impl FnOnce(&[u8]) -> Result<Update<T>, Fault>,
) -> Result<Update<T>, Fault> {
    match (fields.bytes(value)?, fields.bytes(clear)?) {
        (None, None) => Ok(Update::Omitted),
        (None, Some([])) => Ok(Update::Clear),
        (Some(raw), None) => decode(raw),
        (None, Some(_)) => Err(("3", "clear marker must be empty")),
        (Some(_), Some(_)) => Err(("3", "conflicting update alternatives")),
    }
}

fn time_change(raw: &[u8]) -> Result<Update<i64>, Fault> {
    if raw.is_empty() {
        Ok(Update::Clear)
    } else {
        timestamp(utf8(raw)?).map(Update::Set)
    }
}

fn patch(input: &[u8]) -> Result<ApiUserPatchRequest, Fault> {
    let fields = Fields::<18>::write(input)?;
    let name = match update(&fields, 2, 13, |raw| Ok(Update::Set(utf8(raw)?.to_owned())))? {
        Update::Omitted => None,
        Update::Clear => Some(String::new()),
        Update::Set(value) => Some(value),
    };
    Ok(ApiUserPatchRequest {
        public_key: fields.text(1)?.map(str::to_owned),
        name,
        enabled: enabled(&fields)?,
        not_before_unix_ms: update(&fields, 4, 14, time_change)?,
        expires_at_unix_ms: update(&fields, 5, 15, time_change)?,
        policy: update(&fields, 6, 16, |raw| {
            if raw.is_empty() {
                return Err(("3", "policy cannot be empty"));
            }
            Ok(Update::Set(utf8(raw)?.to_owned()))
        })?,
        pre_shared_key: update(&fields, 7, 17, |raw| {
            if raw.is_empty() {
                return Ok(Update::Clear);
            }
            Ok(Update::Set(utf8(raw)?.to_owned().into()))
        })?,
        endpoint: update(&fields, 8, 18, |raw| address(raw).map(Update::Set))?,
        allowed_ips: fields.bytes(9)?.map(prefixes).transpose()?,
        persistent_keepalive_secs: keepalive(&fields)?,
        reserved: fields.bytes(12)?.map(reserved).transpose()?.map(Into::into),
        ..ApiUserPatchRequest::default()
    })
}
