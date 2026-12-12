// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::num::NonZeroUsize;

use serde_json::Value;
use zeroize::Zeroizing;

use super::rules::{array_entries, string};
use super::{integer, invalid, optional_string, required, take_object, wrong_type};
use crate::json::JsonObject;
use crate::vless::{
    VlessTicketLimits, parse_inbound_decryption, parse_outbound_encryption, parse_public_key,
    parse_secret_key,
};
use crate::{
    ConfigError, ConfigWarning, VlessInboundDecryptionPlan, VlessOutboundEncryptionPlan,
    VlessPaddingPlan, VlessPaddingRange, VlessRoundTrip, VlessXorMode,
};

pub(super) fn inbound(
    settings: &mut JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<VlessInboundDecryptionPlan, ConfigError> {
    let path = settings.field_path("decryption");
    match settings.take_exact("decryption") {
        None => Ok(VlessInboundDecryptionPlan::None),
        Some(Value::String(text)) => {
            compatibility_warning(&path, warnings);
            let text = Zeroizing::new(text);
            if text.is_empty() {
                Ok(VlessInboundDecryptionPlan::None)
            } else {
                let parsed = parse_inbound_decryption(&text, &path)?;
                normalize_legacy_inbound_decryption(parsed, &path)
            }
        }
        Some(value) => {
            let mut crypto = JsonObject::from_value(value, path)?;
            let xor_mode = mode(&mut crypto)?;
            let keys_path = crypto.field_path("privateKeys");
            let secret_keys = array_entries(
                required(&mut crypto, "privateKeys")?,
                &keys_path,
                |value, path| parse_secret_key(&Zeroizing::new(string(value, path)?), path),
            )?
            .into_vec();
            let (seconds_from, seconds_to) = ticket(&mut crypto)?;
            let padding = padding(&mut crypto)?;
            let ticket_limits = ticket_limits(&mut crypto)?;
            crypto.finish()?;
            Ok(VlessInboundDecryptionPlan::MlKem768X25519Plus {
                xor_mode,
                seconds_from,
                seconds_to: Some(seconds_to),
                closed_ticket_range: true,
                padding: Some(padding),
                secret_keys,
                ticket_limits: Some(ticket_limits),
            })
        }
    }
}

pub(super) fn outbound(
    settings: &mut JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<VlessOutboundEncryptionPlan, ConfigError> {
    let path = settings.field_path("encryption");
    match settings.take_exact("encryption") {
        None => Ok(VlessOutboundEncryptionPlan::None),
        Some(Value::String(text)) => {
            compatibility_warning(&path, warnings);
            let text = Zeroizing::new(text);
            if text.is_empty() {
                Ok(VlessOutboundEncryptionPlan::None)
            } else {
                let parsed = parse_outbound_encryption(&text, &path)?;
                normalize_legacy_outbound_encryption(parsed, &path)
            }
        }
        Some(value) => {
            let mut crypto = JsonObject::from_value(value, path)?;
            let xor_mode = mode(&mut crypto)?;
            let round_trip = match optional_string(&mut crypto, "rtt")?.as_deref() {
                None | Some("0rtt") => VlessRoundTrip::ZeroRtt,
                Some("1rtt") => VlessRoundTrip::OneRtt,
                _ => return Err(invalid(crypto.field_path("rtt"), "expected 0rtt or 1rtt")),
            };
            let keys_path = crypto.field_path("publicKeys");
            let public_keys = array_entries(
                required(&mut crypto, "publicKeys")?,
                &keys_path,
                |value, path| parse_public_key(&string(value, path)?, path),
            )?
            .into_vec();
            let padding = padding(&mut crypto)?;
            crypto.finish()?;
            Ok(VlessOutboundEncryptionPlan::MlKem768X25519Plus {
                xor_mode,
                round_trip,
                padding: Some(padding),
                public_keys,
            })
        }
    }
}

fn compatibility_warning(path: &str, warnings: &mut Vec<ConfigWarning>) {
    warnings.push(ConfigWarning {
        path: path.to_owned(),
        message: "legacy VLESS encryption string. Use a structured object to enable encryption".into(),
    });
}

fn validate_and_close_legacy_padding(
    padding: Option<VlessPaddingPlan>,
    path: &str,
) -> Result<Option<VlessPaddingPlan>, ConfigError> {
    let Some(plan) = padding else {
        return Ok(None);
    };
    let mut delay_total = 0u32;
    for gap in plan.gaps_millis() {
        delay_total = delay_total
            .checked_add(gap.to())
            .filter(|total| *total <= 30000)
            .ok_or_else(|| {
                invalid(
                    path,
                    "total maximum padding delay exceeds 30000 milliseconds",
                )
            })?;
    }
    Ok(Some(VlessPaddingPlan::native(
        plan.lengths().to_vec(),
        plan.gaps_millis().to_vec(),
    )))
}

fn normalize_legacy_inbound_decryption(
    parsed: VlessInboundDecryptionPlan,
    path: &str,
) -> Result<VlessInboundDecryptionPlan, ConfigError> {
    match parsed {
        VlessInboundDecryptionPlan::None => Ok(VlessInboundDecryptionPlan::None),
        VlessInboundDecryptionPlan::MlKem768X25519Plus {
            xor_mode,
            seconds_from,
            seconds_to,
            padding,
            secret_keys,
            ticket_limits,
            ..
        } => {
            let max_secs = seconds_to.unwrap_or(seconds_from);
            if seconds_from > u64::from(u16::MAX) || max_secs > u64::from(u16::MAX) {
                return Err(invalid(path, "ticket lifetime exceeds 65535 seconds"));
            }
            let padding = validate_and_close_legacy_padding(padding, path)?;
            Ok(VlessInboundDecryptionPlan::MlKem768X25519Plus {
                xor_mode,
                seconds_from,
                seconds_to,
                closed_ticket_range: true,
                padding,
                secret_keys,
                ticket_limits,
            })
        }
    }
}

fn normalize_legacy_outbound_encryption(
    parsed: VlessOutboundEncryptionPlan,
    path: &str,
) -> Result<VlessOutboundEncryptionPlan, ConfigError> {
    match parsed {
        VlessOutboundEncryptionPlan::None => Ok(VlessOutboundEncryptionPlan::None),
        VlessOutboundEncryptionPlan::MlKem768X25519Plus {
            xor_mode,
            round_trip,
            padding,
            public_keys,
        } => {
            let padding = validate_and_close_legacy_padding(padding, path)?;
            Ok(VlessOutboundEncryptionPlan::MlKem768X25519Plus {
                xor_mode,
                round_trip,
                padding,
                public_keys,
            })
        }
    }
}

fn mode(object: &mut JsonObject) -> Result<VlessXorMode, ConfigError> {
    if optional_string(object, "scheme")?.is_some_and(|scheme| scheme != "mlkem768x25519plus") {
        return Err(invalid(
            object.field_path("scheme"),
            "unsupported VLESS encryption scheme",
        ));
    }
    match optional_string(object, "mode")?.as_deref() {
        None | Some("native") => Ok(VlessXorMode::Native),
        Some("xorpub") => Ok(VlessXorMode::XorPublic),
        Some("random") => Ok(VlessXorMode::Random),
        _ => Err(invalid(
            object.field_path("mode"),
            "unsupported VLESS encryption mode",
        )),
    }
}

fn ticket(object: &mut JsonObject) -> Result<(u64, u64), ConfigError> {
    let path = object.field_path("ticketSecs");
    let Some(value) = object.take_exact("ticketSecs") else {
        return Ok((300, 600));
    };
    if value.is_number() {
        let seconds = integer(&path, &value)?;
        if seconds > u64::from(u16::MAX) {
            return Err(invalid(&path, "ticket lifetime exceeds 65535 seconds"));
        }
        return Ok((seconds.div_ceil(2), seconds));
    }
    let mut range = JsonObject::from_value(value, path.clone())?;
    let min = integer(&range.field_path("min"), &required(&mut range, "min")?)?;
    let max = integer(&range.field_path("max"), &required(&mut range, "max")?)?;
    range.finish()?;
    if min > max || max > u64::from(u16::MAX) {
        return Err(invalid(
            &path,
            "expected a closed ticket range in 0..=65535",
        ));
    }
    Ok((min, max))
}

fn ticket_limits(object: &mut JsonObject) -> Result<VlessTicketLimits, ConfigError> {
    let mut limits = take_object(object, "limits")?
        .unwrap_or_else(|| super::empty_object(object.field_path("limits")));
    let max_sessions = positive_limit(&mut limits, "maxSessions", 4096)?;
    let max_replays = positive_limit(&mut limits, "maxReplays", 262_144)?;
    let max_replays_per_session = positive_limit(&mut limits, "maxReplaysPerSession", 65536)?;
    limits.finish()?;
    Ok(VlessTicketLimits {
        max_sessions,
        max_replays,
        max_replays_per_session,
    })
}

fn positive_limit(
    object: &mut JsonObject,
    name: &str,
    default: u64,
) -> Result<NonZeroUsize, ConfigError> {
    let path = object.field_path(name);
    let value = object
        .take_exact(name)
        .map(|value| integer(&path, &value))
        .transpose()?
        .unwrap_or(default);
    usize::try_from(value)
        .ok()
        .and_then(NonZeroUsize::new)
        .ok_or_else(|| invalid(&path, "expected a positive limit within host integer width"))
}

fn padding(object: &mut JsonObject) -> Result<VlessPaddingPlan, ConfigError> {
    let path = object.field_path("padding");
    let Some(value) = object.take_exact("padding") else {
        return Ok(VlessPaddingPlan::native(
            vec![
                VlessPaddingRange::native(100, 111, 1111),
                VlessPaddingRange::native(50, 0, 3333),
            ],
            vec![VlessPaddingRange::native(75, 0, 111)],
        ));
    };
    let parts = array_entries(value, &path, |value, path| {
        let mut fragment = JsonObject::from_value(value, path.to_owned())?;
        let length = range(&mut fragment, "minBytes", "maxBytes")?;
        let delay = take_object(&mut fragment, "delayAfter")?
            .map(|mut delay| {
                let range = range(&mut delay, "minMs", "maxMs")?;
                delay.finish()?;
                Ok::<_, ConfigError>(range)
            })
            .transpose()?;
        fragment.finish()?;
        Ok((length, delay))
    })?;
    let (first, _) = parts
        .first()
        .ok_or_else(|| wrong_type(&path, "non-empty padding array"))?;
    if first.probability_percent() != 100 || first.from() < 35 {
        return Err(invalid(
            format!("{path}[0]"),
            "first padding fragment requires probability 100 and at least 35 bytes",
        ));
    }
    let mut length_total = 0u32;
    let mut delay_total = 0u32;
    let mut lengths = Vec::with_capacity(parts.len());
    let mut gaps = Vec::with_capacity(parts.len());
    for (length, delay) in parts.into_vec() {
        let delay = delay.unwrap_or(VlessPaddingRange::native(0, 0, 0));
        length_total = length_total
            .checked_add(length.to())
            .filter(|total| *total <= 65553)
            .ok_or_else(|| invalid(&path, "total maximum padding exceeds 65553 bytes"))?;
        delay_total = delay_total
            .checked_add(delay.to())
            .filter(|total| *total <= 30000)
            .ok_or_else(|| {
                invalid(
                    &path,
                    "total maximum padding delay exceeds 30000 milliseconds",
                )
            })?;
        lengths.push(length);
        gaps.push(delay);
    }
    Ok(VlessPaddingPlan::native(lengths, gaps))
}

fn range(
    object: &mut JsonObject,
    min_field: &str,
    max_field: &str,
) -> Result<VlessPaddingRange, ConfigError> {
    let probability = integer(
        &object.field_path("probability"),
        &required(object, "probability")?,
    )?;
    let probability = u8::try_from(probability)
        .ok()
        .filter(|value| *value <= 100)
        .ok_or_else(|| {
            invalid(
                object.field_path("probability"),
                "probability must be in 0..=100",
            )
        })?;
    let min = nonnegative_u32(object, min_field)?;
    let max = nonnegative_u32(object, max_field)?;
    if min > max {
        return Err(invalid(
            object.field_path(max_field),
            "maximum must be at least the minimum",
        ));
    }
    Ok(VlessPaddingRange::native(probability, min, max))
}

fn nonnegative_u32(object: &mut JsonObject, name: &str) -> Result<u32, ConfigError> {
    let path = object.field_path(name);
    u32::try_from(integer(&path, &required(object, name)?)?)
        .map_err(|_| invalid(&path, "range value exceeds u32"))
}
