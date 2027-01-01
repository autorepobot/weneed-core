// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Typed `WinINet` writes. Keep the previous values private to their rollback journal.
use super::recovery::{self, Refresh, Write};
use crate::LogRuntime;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use weneed_config_adapter::{NativeLogLevel, NativeSystemProxyPlan, NativeSystemProxyTargetKind};

/// Default LAN & loopback bypass list written when `general.systemProxy.bypass` is omitted.
pub const DEFAULT_WINDOWS_SYSTEM_PROXY_BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;[::1];<local>";

/// Active `WinINet` registry attribute name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyAttr {
    ProxyEnable,
    ProxyServer,
    ProxyOverride,
}

impl ProxyAttr {
    #[must_use]
    pub const fn registry_name(self) -> &'static str {
        match self {
            Self::ProxyEnable => "ProxyEnable",
            Self::ProxyServer => "ProxyServer",
            Self::ProxyOverride => "ProxyOverride",
        }
    }
}

/// Snapshot of system proxy attributes read from or written to the OS backend.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WinInetProxyState {
    pub proxy_enable: Option<u32>,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

/// Native registry string types captured together with their unexpanded values.
/// Ordinary backends work entirely with plain strings.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RegistryTextKinds {
    pub server_expandable: bool,
    pub bypass_expandable: bool,
}

/// Abstract OS system-proxy attribute backend for production and isolated tests.
pub trait SystemProxyBackend: Send + Sync {
    /// Stable storage identity across wrapper instances. No backend I/O is permitted.
    #[doc(hidden)]
    fn store_identity(&self) -> super::ProxyStore<'_> {
        super::ProxyStore::instance(self)
    }

    /// Reads the current system proxy attribute snapshot from the backend.
    ///
    /// # Errors
    /// Returns an `io::Error` if querying the underlying OS proxy store fails.
    fn read_state(&self) -> io::Result<WinInetProxyState>;

    /// Reads both values and native text types in a single observation.
    ///
    /// # Errors
    /// Returns the underlying snapshot error.
    #[doc(hidden)]
    fn read_state_with_types(&self) -> io::Result<(WinInetProxyState, RegistryTextKinds)> {
        Ok((self.read_state()?, RegistryTextKinds::default()))
    }

    /// Reads only the attribute being reversed when the store supports it.
    /// Other entries in this projection are unspecified.
    ///
    /// # Errors
    /// Fails on inaccessible data. A missing value is a valid observation.
    #[doc(hidden)]
    fn read_for_restore(
        &self,
        _attr: ProxyAttr,
    ) -> io::Result<(WinInetProxyState, RegistryTextKinds)> {
        self.read_state_with_types()
    }

    /// Restores raw expandable text without evaluating environment variables.
    ///
    /// # Errors
    /// Fails closed if a backend cannot reproduce the stored type.
    #[doc(hidden)]
    fn write_expandable(&self, _attr: ProxyAttr, _raw: &str) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Writes or deletes a single system proxy attribute on the backend.
    ///
    /// # Errors
    /// Returns an `io::Error` if mutating the underlying OS proxy store fails.
    fn write_attr(&self, attr: ProxyAttr, value: Option<ProxyValue<'_>>) -> io::Result<()>;
    /// Broadcasts a post-mutation refresh notification to OS proxy consumers (e.g. Windows `WinINet`).
    ///
    /// # Errors
    /// Returns an `io::Error` if the OS refresh notification fails; callers log a warning and
    /// preserve already-committed registry writes.
    fn finish_mutation(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Typed registry value passed to [`SystemProxyBackend::write_attr`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyValue<'a> {
    Dword(u32),
    String(&'a str),
}

fn format_proxy_server(endpoint: SocketAddr, kind: NativeSystemProxyTargetKind) -> String {
    let ip = endpoint.ip().to_canonical();
    let host_port = match ip {
        IpAddr::V4(v4) => format!("{v4}:{}", endpoint.port()),
        IpAddr::V6(v6) => format!("[{v6}]:{}", endpoint.port()),
    };
    match kind {
        NativeSystemProxyTargetKind::Http => host_port,
        NativeSystemProxyTargetKind::Socks => format!("socks={host_port}"),
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ManagedValues {
    enable: Option<u32>,
    server: Option<String>,
    bypass_override: Option<String>,
    // Installed values are plain text. The baseline may contain REG_EXPAND_SZ.
    baseline_types: RegistryTextKinds,
}

impl ManagedValues {
    fn from_plan(plan: &NativeSystemProxyPlan, baseline_types: RegistryTextKinds) -> Self {
        let bypass_override = match plan.bypass() {
            Some(list) => list.join(";"),
            None => DEFAULT_WINDOWS_SYSTEM_PROXY_BYPASS.to_owned(),
        };
        Self {
            enable: Some(1),
            server: Some(format_proxy_server(plan.endpoint(), plan.target_kind())),
            bypass_override: Some(bypass_override),
            baseline_types,
        }
    }
}

/// Owned typed registry value recorded so a candidate can undo its own writes.
#[derive(Clone, Debug, Eq, PartialEq)]
enum OwnedProxyValue {
    Dword(u32),
    Text(String),
    Expandable(String),
}

fn write_value(
    backend: &dyn SystemProxyBackend,
    attr: ProxyAttr,
    value: Option<&OwnedProxyValue>,
) -> io::Result<()> {
    match value {
        Some(OwnedProxyValue::Expandable(raw)) => backend.write_expandable(attr, raw),
        Some(OwnedProxyValue::Dword(dword)) => {
            backend.write_attr(attr, Some(ProxyValue::Dword(*dword)))
        }
        Some(OwnedProxyValue::Text(text)) => {
            backend.write_attr(attr, Some(ProxyValue::String(text)))
        }
        None => backend.write_attr(attr, None),
    }
}

impl RegistryTextKinds {
    fn value(self, state: &WinInetProxyState, attr: ProxyAttr) -> Option<OwnedProxyValue> {
        let (text, expandable) = match attr {
            ProxyAttr::ProxyEnable => return state.proxy_enable.map(OwnedProxyValue::Dword),
            ProxyAttr::ProxyServer => (&state.proxy_server, self.server_expandable),
            ProxyAttr::ProxyOverride => (&state.proxy_override, self.bypass_expandable),
        };
        let raw = text.clone()?;
        Some(if expandable {
            OwnedProxyValue::Expandable(raw)
        } else {
            OwnedProxyValue::Text(raw)
        })
    }
}

#[derive(Default)]
pub(super) struct Undo(Vec<Write<ProxyAttr, Option<OwnedProxyValue>>>);

impl Undo {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(super) fn cede_to(&mut self, newer: &Self) {
        recovery::cede(&mut self.0, &newer.0);
    }
    pub(super) fn blocked(&self) -> bool {
        recovery::blocked(&self.0)
    }
}

pub(super) struct Applied {
    pub(super) baseline: WinInetProxyState,
    pub(super) written: ManagedValues,
}

pub(super) fn apply(
    plan: &NativeSystemProxyPlan,
    backend: &dyn SystemProxyBackend,
    previous: Option<(WinInetProxyState, ManagedValues)>,
    stopped: Option<&AtomicBool>,
    undo: &mut Undo,
    log: Option<&LogRuntime>,
) -> io::Result<Applied> {
    let (current, types) = backend.read_state_with_types()?;
    let mut target = ManagedValues::from_plan(plan, types);
    let mut baseline = current.clone();
    let mut prev_bypass_written = None;
    if let Some((prior, written)) = previous {
        if current.proxy_enable == written.enable {
            baseline.proxy_enable = prior.proxy_enable;
        }
        if !types.server_expandable && current.proxy_server == written.server {
            baseline.proxy_server = prior.proxy_server;
            target.baseline_types.server_expandable = written.baseline_types.server_expandable;
        }
        if !types.bypass_expandable && current.proxy_override == written.bypass_override {
            baseline.proxy_override = prior.proxy_override;
            target.baseline_types.bypass_expandable = written.baseline_types.bypass_expandable;
        }
        prev_bypass_written = written.bypass_override;
    }
    let mut set = |attr, value: Option<OwnedProxyValue>| -> io::Result<()> {
        write_value(backend, attr, value.as_ref())?;
        undo.0.push(Write::new(
            attr,
            value,
            types.value(&current, attr),
            target.baseline_types.value(&baseline, attr),
        ));
        Ok(())
    };
    let result: io::Result<()> = (|| {
        if let Some(server) = &target.server {
            set(
                ProxyAttr::ProxyServer,
                Some(OwnedProxyValue::Text(server.clone())),
            )?;
        }
        if let Some(bypass) = &target.bypass_override {
            set(
                ProxyAttr::ProxyOverride,
                Some(OwnedProxyValue::Text(bypass.clone())),
            )?;
        } else if let Some(previous) = prev_bypass_written {
            if !types.bypass_expandable && current.proxy_override.as_ref() == Some(&previous) {
                set(
                    ProxyAttr::ProxyOverride,
                    target
                        .baseline_types
                        .value(&baseline, ProxyAttr::ProxyOverride),
                )?;
            } else {
                emit_external_change_warning(log, ProxyAttr::ProxyOverride);
            }
        }
        if let Some(enable) = target.enable {
            set(ProxyAttr::ProxyEnable, Some(OwnedProxyValue::Dword(enable)))?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        if !undo.is_empty()
            && let Err(rollback) = recovery::replay(
                &Registry {
                    backend,
                    log,
                    phase: "rollback",
                },
                &mut undo.0,
                stopped,
                Refresh::Required,
            )
        {
            return Err(io::Error::new(
                error.kind(),
                format!("{error}; systemProxy rollback failed: {rollback}"),
            ));
        }
        return Err(error);
    }
    if !undo.is_empty()
        && let Err(error) = backend.finish_mutation()
    {
        emit_refresh_failure_warning(log, "apply", &error);
    }
    Ok(Applied {
        baseline,
        written: target,
    })
}

fn emit_external_change_warning(log: Option<&LogRuntime>, attr: ProxyAttr) {
    if let Some(log) = log {
        log.emit_runtime(
            NativeLogLevel::Warn,
            "core.systemProxy",
            &format!(
                "systemProxy attribute {} was modified externally; preserving external value instead of overwriting",
                attr.registry_name()
            ),
        );
    }
}

fn emit_refresh_failure_warning(log: Option<&LogRuntime>, phase: &str, err: &io::Error) {
    let msg = format!(
        "WinINet systemProxy refresh notification failed after {phase} (registry writes preserved): {err}"
    );
    warn(log, &msg);
}

fn warn(log: Option<&LogRuntime>, message: &str) {
    if let Some(log) = log {
        log.emit_runtime(NativeLogLevel::Warn, "core.systemProxy", message);
    } else {
        crate::log_runtime::emit_global_runtime_warn("core.systemProxy", message);
    }
}

pub(super) fn terminal(baseline: &WinInetProxyState, written: ManagedValues) -> Undo {
    let writes = [
        (
            ProxyAttr::ProxyOverride,
            written.bypass_override.map(OwnedProxyValue::Text),
        ),
        (
            ProxyAttr::ProxyServer,
            written.server.map(OwnedProxyValue::Text),
        ),
        (
            ProxyAttr::ProxyEnable,
            written.enable.map(OwnedProxyValue::Dword),
        ),
    ]
    .into_iter()
    .filter_map(|(key, expected)| {
        let value = expected?;
        let terminal = written.baseline_types.value(baseline, key);
        Some(Write::new(key, Some(value), terminal.clone(), terminal))
    })
    .collect();
    Undo(writes)
}

pub(super) fn revert(
    backend: &dyn SystemProxyBackend,
    undo: &mut Undo,
    stopped: Option<&AtomicBool>,
    log: Option<&LogRuntime>,
    refresh: Refresh<'_>,
) -> io::Result<()> {
    let phase = if stopped.is_some() {
        "candidate rollback"
    } else {
        "restore"
    };
    recovery::replay(
        &Registry {
            backend,
            log,
            phase,
        },
        &mut undo.0,
        stopped,
        refresh,
    )
}

struct Registry<'a> {
    backend: &'a dyn SystemProxyBackend,
    log: Option<&'a LogRuntime>,
    phase: &'static str,
}

impl recovery::Store for Registry<'_> {
    type Key = ProxyAttr;
    type Value = Option<OwnedProxyValue>;

    fn read(&self, key: &ProxyAttr) -> io::Result<Self::Value> {
        let (current, types) = self.backend.read_for_restore(*key)?;
        Ok(types.value(&current, *key))
    }

    fn replace(&self, key: &ProxyAttr, _: &Self::Value, value: &Self::Value) -> io::Result<()> {
        write_value(self.backend, *key, value.as_ref())
    }

    fn external(&self, key: &ProxyAttr) {
        emit_external_change_warning(self.log, *key);
    }
    fn describe(&self, key: &ProxyAttr, error: &io::Error) -> String {
        format!("{}: {error}", key.registry_name())
    }
    fn refresh(&self) {
        if let Err(error) = self.backend.finish_mutation() {
            emit_refresh_failure_warning(self.log, self.phase, &error);
        }
    }
}
