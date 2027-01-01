// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Preserve absent, empty, disabled and unrelated property-list entries.

use super::Value;
use objc2_core_foundation::{
    CFArray, CFDictionary, CFMutableDictionary, CFNumber, CFRetained, CFString, CFType,
};
use objc2_system_configuration::{SCError, SCPreferences};
use std::io::{self, Result};

pub(super) type Properties = CFDictionary<CFString, CFType>;
pub(super) type Dict = CFRetained<Properties>;
pub(super) type Config = CFMutableDictionary<CFString, CFType>;
pub(super) fn cf(s: &str) -> CFRetained<CFString> {
    CFString::from_str(s)
}
pub(super) fn failure() -> io::Error {
    io::Error::other(format!("SystemConfiguration error {}", SCError()))
}
pub(super) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid macOS proxy attribute")
}

// Read the plist directly. A NULL protocol configuration can also mean an empty dictionary.
fn dictionary(value: CFRetained<CFType>) -> Result<Dict> {
    let dict = value.downcast::<CFDictionary>().map_err(|_| invalid())?;
    // SAFETY: preferences property lists have CFString keys and CFType values.
    let dict: Dict = unsafe { CFRetained::cast_unchecked(dict) };
    if dict.contains_key(&cf("__LINK__")) {
        return Err(invalid());
    }
    Ok(dict)
}

pub(super) fn root(prefs: &SCPreferences, key: &str) -> Result<Dict> {
    dictionary(prefs.value(&cf(key)).ok_or_else(failure)?)
}
pub(super) fn child(parent: &Properties, key: &str) -> Result<Option<Dict>> {
    parent.get(&cf(key)).map(dictionary).transpose()
}

pub(super) fn config(source: &Properties) -> Result<CFRetained<Config>> {
    // SAFETY: a typed property list is supplied with the default allocator.
    // Core Foundation copies its key/value callbacks and retains each object.
    unsafe {
        CFMutableDictionary::new_copy(None, 0, Some(source.as_opaque()))
            .map(|d| CFRetained::cast_unchecked(d))
    }
    .ok_or_else(failure)
}

pub(super) fn proxies(all: &Properties, id: &str) -> Result<Option<Dict>> {
    // A missing protocol does not mean the service was deleted.
    child(all, id)?
        .map(|service| child(&service, "Proxies")?.ok_or_else(invalid))
        .transpose()
}

pub(super) fn copy_dictionary(source: &Properties) -> Result<Dict> {
    let copy = CFDictionary::new_copy(None, Some(source.as_opaque())).ok_or_else(failure)?;
    dictionary(copy.into())
}

// A lossy conversion would make two distinct service IDs or original
// proxy values indistinguishable when checking a later restoration.
pub(super) fn string(value: &CFString) -> Result<String> {
    let text = value.to_string();
    if &*cf(&text) != value {
        return Err(invalid());
    }
    Ok(text)
}

pub(super) fn snapshot(dict: &Properties, group: &str) -> Result<Value> {
    let text = |v: &CFType| string(v.downcast_ref::<CFString>().ok_or_else(invalid)?);
    if group == "ExceptionsList" {
        let Some(value) = dict.get(&cf(group)) else {
            return Ok(Value::Bypass(None));
        };
        let array = value.downcast_ref::<CFArray>().ok_or_else(invalid)?;
        // SAFETY: elements of a property-list array are CF objects.
        let items = unsafe { array.cast_unchecked::<CFType>() };
        return items
            .iter()
            .map(|v| text(&v))
            .collect::<Result<_>>()
            .map(Some)
            .map(Value::Bypass);
    }
    let field = |suffix: &str| dict.get(&cf(&format!("{group}{suffix}")));
    if field("User").is_some() || field("Password").is_some() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to redirect an authenticated proxy",
        ));
    }
    let integer = |v: &CFType| {
        v.downcast_ref::<CFNumber>()
            .filter(|number| !number.is_float_type())
            .and_then(CFNumber::as_i64)
            .and_then(|value| i32::try_from(value).ok())
            .ok_or_else(invalid)
    };
    let number = |key| field(key).as_deref().map(integer).transpose();
    Ok(Value::Endpoint(
        number("Enable")?,
        field("Proxy").as_deref().map(text).transpose()?,
        number("Port")?,
    ))
}

pub(super) fn replace(dict: &Config, group: &str, value: &Value) {
    let set = |suffix: &str, field: Option<CFRetained<CFType>>| {
        let key = cf(&format!("{group}{suffix}"));
        match field {
            Some(v) => dict.set(&key, &v),
            None => dict.remove(&key),
        }
    };
    let array = |list: &[String]| {
        let entries: Vec<_> = list.iter().map(|s| cf(s)).collect();
        CFArray::from_retained_objects(&entries).as_opaque().into()
    };
    let number = |n| CFNumber::new_i32(n).into();
    match value {
        Value::Bypass(list) => set("", list.as_deref().map(array)),
        Value::Endpoint(enable, host, port) => {
            set("Enable", enable.map(number));
            set("Proxy", host.as_deref().map(cf).map(Into::into));
            set("Port", port.map(number));
        }
    }
}

#[test]
fn proxy_values_round_trip_preserving_empty_fields_and_unrelated_keys() -> Result<()> {
    let dict = Config::empty();
    dict.set(&cf("ProxyAutoConfigEnable"), &CFNumber::new_i32(1));
    for (group, value) in [
        ("HTTP", Value::Endpoint(None, Some(String::new()), Some(0))),
        (
            "HTTPS",
            Value::Endpoint(Some(1), Some("::1".into()), Some(443)),
        ),
        ("SOCKS", Value::Endpoint(Some(0), None, None)),
        (
            "ExceptionsList",
            Value::Bypass(Some(vec!["*.corp".into(), "\u{672c}\u{5730}".into()])),
        ),
        ("ExceptionsList", Value::Bypass(Some(Vec::new()))),
    ] {
        let before = snapshot(&dict, group)?;
        replace(&dict, group, &value);
        assert_eq!(snapshot(config(&dict)?.as_ref(), group)?, value);
        replace(&dict, group, &before);
        assert_eq!(dict.len(), 1);
    }
    dict.set(&cf("HTTPUser"), &cf("admin"));
    assert!(snapshot(&dict, "HTTP").is_err());
    Ok(())
}

#[test]
fn missing_service_invalid_protocol_and_empty_protocol_are_distinct() -> Result<()> {
    let (all, service) = (Config::empty(), Config::empty());
    let key = cf("Proxies");
    assert!(proxies(&all, "wifi")?.is_none());
    all.set(&cf("wifi"), &service);
    assert!(proxies(&all, "wifi").is_err());
    service.set(&key, &CFNumber::new_i32(1));
    assert!(proxies(&all, "wifi").is_err());
    service.set(&key, &Config::empty());
    assert!(proxies(&all, "wifi")?.is_some_and(|p| p.is_empty()));
    Ok(())
}

#[test]
fn invalid_configuration_does_not_become_a_writable_default() -> Result<()> {
    let d = Config::empty();
    d.set(&cf("HTTPEnable"), &CFNumber::new_f64(1.25));
    assert!(snapshot(&d, "HTTP").is_err());
    d.set(&cf("HTTPEnable"), &CFNumber::new_i32(1));
    d.set(&cf("HTTPPort"), &CFNumber::new_i64(i64::MAX));
    assert!(snapshot(&d, "HTTP").is_err());
    d.remove(&cf("HTTPPort"));
    d.set(&cf("HTTPPassword"), &cf(""));
    assert_eq!(
        snapshot(&d, "HTTP").expect_err("authenticated HTTP").kind(),
        io::ErrorKind::PermissionDenied
    );
    d.remove(&cf("HTTPPassword"));
    d.set(&cf("ExceptionsList"), &cf("not an array"));
    assert!(snapshot(&d, "ExceptionsList").is_err());
    let before = copy_dictionary(&d)?;
    d.set(&cf("HTTPEnable"), &CFNumber::new_i32(0));
    assert_ne!(&*before, &**d);
    assert_eq!(
        snapshot(&before, "HTTP")?,
        Value::Endpoint(Some(1), None, None)
    );
    Ok(())
}
