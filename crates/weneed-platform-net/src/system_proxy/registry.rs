// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Process configuration and the concrete Windows registry adapter.
#[cfg(any(test, feature = "test-support"))]
use std::cell::RefCell;
use std::io;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::OnceLock;

use super::wininet::{
    ProxyAttr, ProxyValue, RegistryTextKinds, SystemProxyBackend, WinInetProxyState,
};

type Observed = (WinInetProxyState, RegistryTextKinds);

mod observation;

/// Default Windows `WinINet` per-user proxy registry key.
pub const DEFAULT_WINDOWS_INTERNET_SETTINGS_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static PROCESS_REG_KEY: OnceLock<String> = OnceLock::new();

/// Overrides the default Windows registry key used by `general.systemProxy` for this process
/// (intended for live smoke tests so real host proxy settings are never touched).
///
/// Must be called before starting a `CoreInstance` with `general.systemProxy` enabled.
///
/// # Errors
/// Returns an error if `key` is empty, contains NUL/newlines, does not start with `HKCU\`,
/// or if this process override was already set.
pub fn set_process_default_registry_key(key: impl Into<String>) -> Result<(), &'static str> {
    let key = key.into();
    validate_reg_key(&key)?;
    PROCESS_REG_KEY
        .set(key)
        .map_err(|_| "process systemProxy registry key override already configured")
}

fn validate_reg_key(key: &str) -> Result<(), &'static str> {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed != key
        || key.contains('\0')
        || key.contains('\r')
        || key.contains('\n')
    {
        return Err("systemProxy registry key must be a non-empty single-line string");
    }
    if !key.starts_with(r"HKCU\") {
        return Err("systemProxy registry key override must live under HKCU\\");
    }
    if key.len() <= 5 {
        return Err("systemProxy registry key must specify a subkey under HKCU\\");
    }
    Ok(())
}

/// Windows registry backend operating on a single `WinINet` `HKCU\...` subkey.
#[derive(Clone, Debug)]
pub struct WindowsRegistryProxyBackend {
    reg_key: String,
}

impl WindowsRegistryProxyBackend {
    #[must_use]
    pub fn for_process_default() -> Self {
        #[cfg(all(any(test, feature = "test-support"), windows))]
        if let Some(key) = active_windows_reg_key_for_test() {
            return Self { reg_key: key };
        }
        let reg_key = PROCESS_REG_KEY
            .get()
            .cloned()
            .unwrap_or_else(|| DEFAULT_WINDOWS_INTERNET_SETTINGS_KEY.to_owned());
        Self { reg_key }
    }

    /// Creates a backend targeting an explicit registry key for isolated tests.
    ///
    /// # Errors
    /// Rejects keys outside `HKCU\` or containing whitespace/control characters.
    pub fn for_key(reg_key: impl Into<String>) -> Result<Self, &'static str> {
        let reg_key = reg_key.into();
        validate_reg_key(&reg_key)?;
        Ok(Self { reg_key })
    }

    #[must_use]
    pub fn reg_key(&self) -> &str {
        &self.reg_key
    }

    fn reg_command() -> Command {
        #[cfg_attr(
            not(windows),
            allow(
                unused_mut,
                reason = "Windows sets CREATE_NO_WINDOW creation flags on Command"
            )
        )]
        let mut cmd = Command::new("reg");
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }

    #[cfg(windows)]
    fn query_key(key: &str, field: Option<ProxyAttr>) -> io::Result<Option<Observed>> {
        let observed = weneed_network_source::windows_wininet::read_proxy_settings(
            key,
            field.map(ProxyAttr::registry_name),
        )?;
        Ok(observed.map(|values| {
            let kinds = RegistryTextKinds {
                server_expandable: values.server.as_ref().is_some_and(|v| v.expandable),
                bypass_expandable: values.bypass.as_ref().is_some_and(|v| v.expandable),
            };
            let state = WinInetProxyState {
                proxy_enable: values.enable,
                proxy_server: values.server.map(|v| v.raw),
                proxy_override: values.bypass.map(|v| v.raw),
            };
            (state, kinds)
        }))
    }

    #[cfg(not(windows))]
    fn query_key(_key: &str, _field: Option<ProxyAttr>) -> io::Result<Option<Observed>> {
        Err(io::ErrorKind::Unsupported.into())
    }

    #[cfg(windows)]
    fn write_text(key: &str, attr: ProxyAttr, raw: &str, expandable: bool) -> io::Result<()> {
        weneed_network_source::windows_wininet::write_proxy_text(
            key,
            attr.registry_name(),
            raw,
            expandable,
        )
    }

    #[cfg(not(windows))]
    fn write_text(_key: &str, _attr: ProxyAttr, _raw: &str, _expandable: bool) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Deletes the entire custom test registry key (refuses to delete the real Windows key).
    ///
    /// # Errors
    /// Returns `io::ErrorKind::PermissionDenied` if targeting the real Windows key, or propagates
    /// any `reg delete` command failure.
    #[cfg(any(test, feature = "test-support"))]
    pub fn delete_test_key(&self) -> io::Result<()> {
        if self
            .reg_key
            .trim_end_matches('\\')
            .eq_ignore_ascii_case(DEFAULT_WINDOWS_INTERNET_SETTINGS_KEY)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to delete real Windows Internet Settings key",
            ));
        }
        let output = Self::reg_command()
            .arg("delete")
            .arg(&self.reg_key)
            .arg("/f")
            .output()?;
        if !output.status.success() {
            observation::verify_absence(
                "key",
                &output.stderr,
                Self::query_key(self.reg_key(), None).map(|key| key.is_none()),
            )?;
        }
        Ok(())
    }
}

impl SystemProxyBackend for WindowsRegistryProxyBackend {
    fn store_identity(&self) -> super::ProxyStore<'_> {
        super::ProxyStore::registry(self.reg_key())
    }

    fn read_state(&self) -> io::Result<WinInetProxyState> {
        Ok(self.read_state_with_types()?.0)
    }

    fn read_state_with_types(&self) -> io::Result<Observed> {
        Ok(Self::query_key(self.reg_key(), None)?.unwrap_or_default())
    }

    fn read_for_restore(&self, attr: ProxyAttr) -> io::Result<Observed> {
        Ok(Self::query_key(self.reg_key(), Some(attr))?.unwrap_or_default())
    }

    fn write_expandable(&self, attr: ProxyAttr, raw: &str) -> io::Result<()> {
        Self::write_text(self.reg_key(), attr, raw, true)
    }

    fn write_attr(&self, attr: ProxyAttr, value: Option<ProxyValue<'_>>) -> io::Result<()> {
        match value {
            None => {
                let output = Self::reg_command()
                    .arg("delete")
                    .arg(&self.reg_key)
                    .arg("/v")
                    .arg(attr.registry_name())
                    .arg("/f")
                    .output()?;
                if output.status.success() {
                    Ok(())
                } else {
                    observation::verify_delete(
                        attr,
                        &output.stderr,
                        Self::query_key(self.reg_key(), Some(attr))
                            .map(|key| key.map(|(state, _)| state)),
                    )
                }
            }
            Some(ProxyValue::Dword(num)) => {
                let data = format!("0x{num:x}");
                let output = Self::reg_command()
                    .arg("add")
                    .arg(&self.reg_key)
                    .arg("/v")
                    .arg(attr.registry_name())
                    .arg("/t")
                    .arg("REG_DWORD")
                    .arg("/d")
                    .arg(&data)
                    .arg("/f")
                    .output()?;
                if !output.status.success() {
                    return Err(io::Error::other(format!(
                        "reg add {} failed: {}",
                        attr.registry_name(),
                        String::from_utf8_lossy(&output.stderr).trim()
                    )));
                }
                Ok(())
            }
            Some(ProxyValue::String(raw)) => Self::write_text(self.reg_key(), attr, raw, false),
        }
    }

    fn finish_mutation(&self) -> io::Result<()> {
        #[cfg(windows)]
        {
            weneed_network_source::windows_wininet::notify_proxy_settings_changed()
        }
        #[cfg(not(windows))]
        {
            Ok(())
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static TEST_REG_KEY_OVERRIDE: RefCell<Option<String>> = const { RefCell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
pub struct TestRegKeyScope(Option<String>);

#[cfg(any(test, feature = "test-support"))]
impl Drop for TestRegKeyScope {
    fn drop(&mut self) {
        // Thread-local teardown can already have destroyed the override.
        drop(TEST_REG_KEY_OVERRIDE.try_with(|cell| cell.replace(self.0.take())));
    }
}

#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn enter_test_registry_key(key: &str) -> TestRegKeyScope {
    let prev = TEST_REG_KEY_OVERRIDE.with(|cell| cell.borrow_mut().replace(key.to_owned()));
    TestRegKeyScope(prev)
}

#[cfg(all(any(test, feature = "test-support"), windows))]
#[must_use]
pub fn active_windows_reg_key_for_test() -> Option<String> {
    TEST_REG_KEY_OVERRIDE.with(|cell| cell.borrow().clone())
}
