// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Resolve new targets in the current location. Restore by global service ID.

use objc2_core_foundation::{CFArray, CFDictionary, CFMutableDictionary, CFNumber, CFRetained, CFString, CFType};
use objc2_security::{AuthorizationCreate, AuthorizationFlags, AuthorizationFree, AuthorizationRef};
use objc2_system_configuration::{SCError, SCNetworkProtocol, SCNetworkService, SCNetworkSet, SCPreferences, kSCStatusPrefsBusy};
use std::{io::{self, Result}, net::SocketAddr, ptr};
use super::{Changes, Failures, Value, Values, lock_with_retry, publish, stage_services, targets, update_services};

type Properties = CFDictionary<CFString, CFType>;
type Dict = CFRetained<Properties>;
type Config = CFMutableDictionary<CFString, CFType>;
fn cf(s: &str) -> CFRetained<CFString> { CFString::from_str(s) }
fn failure() -> io::Error { io::Error::other(format!("SystemConfiguration error {}", SCError())) }
fn invalid() -> io::Error { io::Error::new(io::ErrorKind::InvalidData, "invalid macOS proxy attribute") }

struct Authorization(AuthorizationRef);
impl Drop for Authorization {
    fn drop(&mut self) {
        // SAFETY: only constructed for a successful AuthorizationCreate.
        unsafe { AuthorizationFree(self.0, AuthorizationFlags::Defaults) };
    }
}

fn authorization() -> Result<Option<Authorization>> {
    // SAFETY: geteuid takes no arguments.
    if unsafe { libc::geteuid() } == 0 { return Ok(None) }
    let mut auth = ptr::null();
    // SAFETY: empty rights and environment, valid out pointer.
    let status = unsafe { AuthorizationCreate(ptr::null(), ptr::null(), AuthorizationFlags::Defaults, &raw mut auth) };
    if status != 0 || auth.is_null() { return Err(io::ErrorKind::PermissionDenied.into()) }
    Ok(Some(Authorization(auth)))
}

// Read the plist directly. A NULL protocol configuration can also mean an empty dictionary.
fn dictionary(value: CFRetained<CFType>) -> Result<Dict> {
    let dict = value.downcast::<CFDictionary>().map_err(|_| invalid())?;
    // SAFETY: preferences property lists have CFString keys and CFType values.
    let dict: Dict = unsafe { CFRetained::cast_unchecked(dict) };
    if dict.contains_key(&cf("__LINK__")) { return Err(invalid()); }
    Ok(dict)
}

fn root(prefs: &SCPreferences, key: &str) -> Result<Dict> {
    dictionary(prefs.value(&cf(key)).ok_or_else(failure)?)
}
fn child(parent: &Properties, key: &str) -> Result<Option<Dict>> {
    parent.get(&cf(key)).map(dictionary).transpose()
}

fn enabled_services(prefs: &SCPreferences) -> Result<Vec<String>> {
    let set = SCNetworkSet::current(prefs).ok_or_else(failure)?;
    let id = set.set_id().ok_or_else(invalid)?.to_string();
    let location = child(root(prefs, "Sets")?.as_ref(), &id)?.ok_or_else(invalid)?;
    let members = child(&location, "Network")?.map_or(Ok(None), |n| child(&n, "Service"))?.unwrap_or_else(Properties::empty);
    let services = set.services().ok_or_else(failure)?;
    // CopyServices may silently omit broken links. Reject partial sets.
    if services.len() != members.len() { return Err(invalid()) }
    if services.is_empty() { return Ok(Vec::new()) }
    let all = root(prefs, "NetworkServices")?;
    // SAFETY: SCNetworkSetCopyServices returns an array of SCNetworkService.
    let services = unsafe { services.cast_unchecked::<SCNetworkService>() };
    let mut ids = Vec::new();
    let inactive = cf("__INACTIVE__");
    for service in services.iter() {
        let id = service.service_id().ok_or_else(invalid)?;
        if !members.contains_key(&id) { return Err(invalid()); }
        let id = id.to_string();
        if id.is_empty() || id.contains('/') || ids.contains(&id) { return Err(invalid()); }
        let entry = child(&all, &id)?.ok_or_else(invalid)?;
        let Some(proxy) = child(&entry, "Proxies")? else { continue };
        if !entry.contains_key(&inactive) && !proxy.contains_key(&inactive) { ids.push(id); }
    }
    Ok(ids)
}

fn config(source: &CFDictionary) -> Result<CFRetained<Config>> {
    // SAFETY: copy a checked property-list dictionary with its original callbacks.
    unsafe { CFMutableDictionary::new_copy(None, 0, Some(source)).map(|d| CFRetained::cast_unchecked(d)) }
        .ok_or_else(failure)
}

fn proxies(all: &Properties, id: &str) -> Result<Option<Dict>> {
    // A missing protocol does not mean the service was deleted.
    child(all, id)?.map(|service| child(&service, "Proxies")?.ok_or_else(invalid)).transpose()
}

fn snapshot(dict: &Properties, group: &str) -> Result<Value> {
    let text = |v: &CFType| v.downcast_ref::<CFString>().map(ToString::to_string).ok_or_else(invalid);
    if group == "ExceptionsList" {
        let Some(value) = dict.get(&cf(group)) else { return Ok(Value::Bypass(None)) };
        let array = value.downcast_ref::<CFArray>().ok_or_else(invalid)?;
        // SAFETY: elements of a property-list array are CF objects.
        let items = unsafe { array.cast_unchecked::<CFType>() };
        return items.iter().map(|v| text(&v)).collect::<Result<_>>().map(Some).map(Value::Bypass);
    }
    let field = |suffix: &str| dict.get(&cf(&format!("{group}{suffix}")));
    if field("User").is_some() || field("Password").is_some() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "refusing to redirect an authenticated proxy"));
    }
    let integer = |v: &CFType| v.downcast_ref::<CFNumber>().and_then(CFNumber::as_i32).ok_or_else(invalid);
    let number = |key| field(key).as_deref().map(integer).transpose();
    Ok(Value::Endpoint(number("Enable")?, field("Proxy").as_deref().map(text).transpose()?, number("Port")?))
}

fn replace(dict: &Config, group: &str, value: &Value) {
    let set = |suffix: &str, field: Option<CFRetained<CFType>>| {
        let key = cf(&format!("{group}{suffix}"));
        match field { Some(v) => dict.set(&key, &v), None => dict.remove(&key) }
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

fn stage(protocol: &SCNetworkProtocol, data: &Properties) -> Result<()> {
    // SAFETY: data is a property list for the same service's Proxies protocol.
    unsafe { protocol.set_configuration(Some(data.as_opaque())) }.then_some(()).ok_or_else(failure)
}

fn write(prefs: &SCPreferences, all: &Properties, changes: &Changes, failures: Failures<'_>) -> Result<()> {
    let originals = stage_services(changes, failures, |id, groups| {
        let before = proxies(all, id)?.ok_or(io::ErrorKind::NotFound)?;
        let copy = config(before.as_opaque())?;
        for field in groups { replace(&copy, field.group, field.value); }
        let service = SCNetworkService::copy(prefs, &cf(id)).ok_or_else(failure)?;
        let protocol = service.protocol(&cf("Proxies")).ok_or_else(failure)?;
        stage(&protocol, &copy)?;
        Ok((protocol, before))
    })?;
    if originals.is_empty() { return Ok(()) }
    let check = |ok: bool, phase| ok.then_some(()).ok_or_else(|| io::Error::other(format!("{phase}: {}", failure())));
    let save = || check(prefs.commit_changes(), "commit").and_then(|()| check(prefs.apply_changes(), "apply"));
    publish(save, || originals.iter().try_for_each(|(protocol, before)| stage(protocol, before)))
}

struct Unlock<'a>(&'a SCPreferences);
impl Drop for Unlock<'_> { fn drop(&mut self) { self.0.unlock(); } }

fn transaction(previous: &Changes, resolve: impl FnOnce(&SCPreferences) -> Result<Option<Values>>) -> Result<(Changes, Changes)> {
    let auth = authorization()?;
    let name = cf("weneed-core");
    let prefs = match &auth {
        None => SCPreferences::new(None, &name, None),
        // SAFETY: auth outlives prefs, including on lock or read failure.
        Some(a) => unsafe { SCPreferences::with_authorization(None, &name, None, a.0) },
    }.ok_or_else(failure)?;
    lock_with_retry(|| {
        if prefs.lock(false) { return Ok(()) }
        let code = SCError();
        if u32::try_from(code) == Ok(kSCStatusPrefsBusy) { return Err(io::ErrorKind::WouldBlock.into()) }
        Err(io::Error::other(format!("SCPreferencesLock failed: {code}")))
    })?;
    let _lock = Unlock(&prefs);
    let target = resolve(&prefs)?;
    if target.as_ref().is_none_or(Values::is_empty) && previous.edits.is_empty() { return Ok(Default::default()) }
    let all = root(&prefs, "NetworkServices")?;
    update_services(
        previous, target,
        |(id, group)| proxies(&all, id)?.map(|dict| snapshot(&dict, group)).transpose(),
        |changes, failures| write(&prefs, &all, changes, failures),
    )
}

/// Apply under one lock and return separate shutdown and rollback receipts.
///
/// # Errors
/// Fails on authorization, lock, read, staging or publication errors.
pub fn apply(endpoint: SocketAddr, socks: bool, bypass: Vec<String>, previous: Option<&Changes>) -> Result<(Changes, Changes)> {
    transaction(previous.unwrap_or(&Changes::default()), |prefs| {
        Ok(Some(targets(enabled_services(prefs)?, endpoint, socks, bypass)))
    })
}

/// Restore unchanged groups from the candidate undo or shutdown receipt.
///
/// # Errors
/// Reports failures after trying all readable groups.
pub fn restore(changes: &Changes) -> Result<()> {
    if changes.edits.is_empty() { return Ok(()) }
    transaction(changes, |_| Ok(None)).map(drop)
}

#[test] fn proxy_values_round_trip_preserving_empty_fields_and_unrelated_keys() -> Result<()> {
    let dict = Config::empty();
    dict.set(&cf("ProxyAutoConfigEnable"), &CFNumber::new_i32(1));
    for (group, value) in [
        ("HTTP", Value::Endpoint(None, Some(String::new()), Some(0))),
        ("HTTPS", Value::Endpoint(Some(1), Some("::1".into()), Some(443))),
        ("SOCKS", Value::Endpoint(Some(0), None, None)),
        ("ExceptionsList", Value::Bypass(Some(vec!["*.corp".into(), "本地".into()]))),
        ("ExceptionsList", Value::Bypass(Some(Vec::new()))),
    ] {
        let before = snapshot(&dict, group)?;
        replace(&dict, group, &value);
        assert_eq!(snapshot(config(dict.as_opaque())?.as_ref(), group)?, value);
        replace(&dict, group, &before);
        assert_eq!(dict.len(), 1);
    }
    dict.set(&cf("HTTPUser"), &cf("admin"));
    assert!(snapshot(&dict, "HTTP").is_err());
    Ok(())
}

#[test] fn missing_service_invalid_protocol_and_empty_protocol_are_distinct() -> Result<()> {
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
