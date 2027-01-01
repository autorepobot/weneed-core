// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! OS system proxy ownership (`general.systemProxy`), partial rollback, and
//! external-change preservation.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use weneed_config_adapter::{NativeLogLevel, NativeSystemProxyPlan, NativeSystemProxyTargetKind};

use crate::LogRuntime;
#[cfg(target_os = "macos")]
use weneed_network_source::macos_proxy;

/// Default Windows `WinINet` per-user proxy registry key.
pub const DEFAULT_WINDOWS_INTERNET_SETTINGS_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

/// Default LAN & loopback bypass list written when `general.systemProxy.bypass` is omitted.
pub const DEFAULT_WINDOWS_SYSTEM_PROXY_BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;[::1];<local>";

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

/// Abstract OS system-proxy attribute backend for production and isolated tests.
pub trait SystemProxyBackend: Send + Sync {
    /// Reads the current system proxy attribute snapshot from the backend.
    ///
    /// # Errors
    /// Returns an `io::Error` if querying the underlying OS proxy store fails.
    fn read_state(&self) -> io::Result<WinInetProxyState>;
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

/// Windows `reg.exe` backend operating on a single `WinINet` `HKCU\...` subkey.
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
            allow(unused_mut, reason = "Windows sets CREATE_NO_WINDOW creation flags on Command")
        )]
        let mut cmd = Command::new("reg");
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }

    fn query_key(&self) -> io::Result<Option<Vec<u8>>> {
        let query = |key: &str| Self::reg_command().args(["query", key]).output();
        let out = query(&self.reg_key)?;
        if out.status.success() {
            let valid = out.stderr.trim_ascii().is_empty() && valid_listing(&out.stdout, &self.reg_key, None);
            return valid.then_some(Some(out.stdout)).ok_or_else(|| io::Error::other("unrecognized reg query output"));
        }
        let absent = registry_key_absent(&self.reg_key, |key| {
            let row = query(key)?;
            if !row.status.success() { return Ok(None) }
            if !row.stderr.trim_ascii().is_empty() { return Err(io::Error::other("unexpected reg query diagnostics")) }
            Ok(Some(row.stdout))
        });
        require_absence("query", &self.reg_key, &out.stderr, absent)?;
        Ok(None)
    }

    /// Deletes the entire custom test registry key (refuses to delete the real Windows key).
    ///
    /// # Errors
    /// Returns `io::ErrorKind::PermissionDenied` if targeting the real Windows key, or propagates
    /// any `reg delete` command failure.
    #[cfg(any(test, feature = "test-support"))]
    pub fn delete_test_key(&self) -> io::Result<()> {
        if self.reg_key.eq_ignore_ascii_case(DEFAULT_WINDOWS_INTERNET_SETTINGS_KEY) {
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
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Localized reg.exe diagnostics vary. Only suppress a failed
            // delete when a successful parent listing confirms absence.
            let (parent, leaf) = self.reg_key.rsplit_once('\\').ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "missing registry parent")
            })?;
            let listing = Self::reg_command().args(["query", parent]).output()?;
            if !listing.status.success() || !test_subkey_absent(&listing.stdout, parent, leaf) {
                return Err(io::Error::other(format!("reg delete key failed: {stderr}")));
            }
        }
        Ok(())
    }
}

// Stop at the first readable ancestor. A failed query alone never proves absence.
fn registry_key_absent(mut key: &str, mut query: impl FnMut(&str) -> io::Result<Option<Vec<u8>>>) -> io::Result<bool> {
    while let Some((parent, leaf)) = key.rsplit_once('\\') {
        key = parent;
        let Some(listing) = query(parent)? else { continue };
        return Ok(listing.trim_ascii().is_empty() || test_subkey_absent(&listing, parent, leaf));
    }
    Ok(false)
}

fn test_subkey_absent(listing: &[u8], parent: &str, leaf: &str) -> bool {
    !leaf.is_empty() && leaf.is_ascii() && parent.is_ascii() && !listing.trim_ascii().is_empty()
        && valid_listing(listing, parent, Some(leaf))
}

// Only headers in the requested scope and their indented value rows prove absence.
fn valid_listing(listing: &[u8], parent: &str, absent: Option<&str>) -> bool {
    let leaf = absent.unwrap_or_default();
    let Some(path) = parent.strip_prefix("HKCU") else {
        return false;
    };
    if (!path.is_empty() && !path.starts_with('\\'))
        || listing.contains(&0)
    {
        return false;
    }
    let full_parent = format!("HKEY_CURRENT_USER{path}");
    let parent_prefix = format!("{full_parent}\\");
    let target = format!("{parent_prefix}{leaf}");
    let full_parent = full_parent.as_bytes();
    let parent_prefix = parent_prefix.as_bytes();
    let target = target.as_bytes();

    let mut saw_parent_scope = false;
    for raw_line in listing.split(|&b| b == b'\n') {
        let line = raw_line.trim_ascii_end();
        if line.is_empty() || (saw_parent_scope && line[0].is_ascii_whitespace()) { continue }
        if line.eq_ignore_ascii_case(target) {
            return false;
        }
        if line.eq_ignore_ascii_case(full_parent)
            || (line.len() > parent_prefix.len()
                && line
                    .get(..parent_prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(parent_prefix)))
        {
            saw_parent_scope = true;
        } else {
            return false;
        }
    }
    true
}

#[test]
fn registry_absence_requires_an_unambiguous_parent_listing() {
    let parent = r"HKCU\Software";
    // Parent header line present (parent key has values and subkeys).
    let with_header = b"\r\nHKEY_CURRENT_USER\\Software\r\nHKEY_CURRENT_USER\\Software\\Child\r\n";
    assert!(test_subkey_absent(with_header, parent, "Another"));
    assert!(!test_subkey_absent(with_header, parent, "child"));
    assert!(!test_subkey_absent(with_header, r"HKCU\Other", "child"));

    // Real Windows `reg query HKCU\Software` omits the standalone parent header
    // when the parent key has only subkeys and no direct values.
    let subkeys_only =
        b"\r\nHKEY_CURRENT_USER\\Software\\Alpha\r\nHKEY_CURRENT_USER\\Software\\Child\r\n";
    assert!(test_subkey_absent(subkeys_only, parent, "Another"));
    assert!(!test_subkey_absent(subkeys_only, parent, "CHILD"));

    // Non-UTF-8 (e.g. GBK/CP936) sibling subkeys must not invalidate an ASCII target check.
    let gbk_sibling = b"\r\nHKEY_CURRENT_USER\\Software\\\xb2\xe2\xca\xd4\r\n";
    assert!(test_subkey_absent(gbk_sibling, parent, "Another"));
    let gbk_plus_target =
        b"\r\nHKEY_CURRENT_USER\\Software\\\xb2\xe2\xca\xd4\r\nHKEY_CURRENT_USER\\Software\\Child\r\n";
    assert!(!test_subkey_absent(gbk_plus_target, parent, "child"));

    // Similar parent prefixes (e.g. Software2) must never satisfy HKCU\Software.
    let similar_prefix =
        b"\r\nHKEY_CURRENT_USER\\Software2\r\nHKEY_CURRENT_USER\\Software2\\Child\r\n";
    assert!(!test_subkey_absent(similar_prefix, parent, "Another"));

    // Empty or malformed listings cannot prove absence.
    assert!(!test_subkey_absent(b"", parent, "child"));
    assert!(!test_subkey_absent(b"\xff", parent, "child"));
    assert!(!test_subkey_absent(b"HKEY_CURRENT_USER\\Software\r\nbad data\r\n", parent, "child"));
    assert!(!test_subkey_absent(b"HKEY_CURRENT_USER\\Software\\\r\n", parent, "child"));
}

fn require_absence(action: &str, name: &str, stderr: &[u8], absent: io::Result<bool>) -> io::Result<()> {
    if matches!(absent, Ok(true)) { return Ok(()) }
    let msg = format!("reg {action} {name} failed: {}", String::from_utf8_lossy(stderr).trim());
    if let Err(err) = absent { return Err(io::Error::other(format!("{msg}; absence check failed: {err}"))) }
    Err(io::Error::other(msg))
}

// Even an unexpected type counts as present. Compare the first token as raw bytes.
fn verify_delete(attr: ProxyAttr, stderr: &[u8], query: io::Result<Option<Vec<u8>>>) -> io::Result<()> {
    let name = attr.registry_name();
    let present = |line: &[u8]| line.trim_ascii_start().split(u8::is_ascii_whitespace)
        .next().is_some_and(|token| token.eq_ignore_ascii_case(name.as_bytes()));
    let absent = query.map(|bytes| !bytes.unwrap_or_default().split(|&b| b == b'\n').any(present));
    require_absence("delete", name, stderr, absent)
}

#[test] fn registry_key_absence_walks_only_to_a_successful_ancestor() {
    let key = r"HKCU\Software\WeneedTest\Child";
    for (sibling, missing) in [("Other", true), ("WeneedTest", false)] {
        let listing = format!("HKEY_CURRENT_USER\\Software\\{sibling}\r\n").into_bytes();
        let mut parents = [r"HKCU\Software\WeneedTest", r"HKCU\Software"].into_iter();
        let found = registry_key_absent(key, |parent| {
            assert_eq!(parents.next(), Some(parent));
            Ok((parent == r"HKCU\Software").then(|| listing.clone()))
        }).unwrap();
        assert_eq!((found, parents.len()), (missing, 0));
    }
    let absent = |row: &str| registry_key_absent(key, |_| Ok(Some(row.as_bytes().to_vec()))).unwrap();
    assert!(absent("\r\n") && !absent("unrecognized output"));
    assert!(!registry_key_absent(key, |_| Ok(None)).unwrap());
    assert!(registry_key_absent(key, |_| Err(io::Error::other("query failed"))).is_err());
}

#[test] fn failed_registry_delete_requires_proven_absence() {
    let check = |query| verify_delete(ProxyAttr::ProxyServer, b"delete failed", query);
    let listing = |row: &[u8]| check(Ok(Some(row.into())));
    assert!(check(Ok(None)).is_ok() && listing(b"").is_ok());
    assert!(listing(b"HKEY_CURRENT_USER\\Test\r\n    ProxyServerExtra REG_SZ other\r\n").is_ok());
    assert!(listing(b"HKEY_CURRENT_USER\\Test\r\n    PROXYSERVER REG_BINARY \xff\r\n").is_err());
    let msg = check(Err(io::Error::other("query denied"))).unwrap_err().to_string();
    assert!(msg.contains("delete failed") && msg.contains("query denied"));
}

#[test] fn reg_query_only_accepts_the_requested_key_or_its_children() {
    let valid = |bytes: &[u8]| valid_listing(bytes, r"HKCU\Software\Test", None);
    assert!(valid(b"\r\n") && !valid(b"unrecognized output"));
    assert!(valid(b"HKEY_CURRENT_USER\\Software\\TEST\r\n    Other    REG_SZ    \xff\r\n"));
    assert!(valid(b"HKEY_CURRENT_USER\\Software\\Test\\Child\r\n"));
    assert!(!valid(b"HKEY_CURRENT_USER\\Software\\Test2\r\n"));
    assert!(!valid(b"HKEY_CURRENT_USER\\Software\\Test\r\n\0"));
}

impl SystemProxyBackend for WindowsRegistryProxyBackend {
    fn read_state(&self) -> io::Result<WinInetProxyState> {
        let listing = self.query_key()?.unwrap_or_default();
        let text = String::from_utf8_lossy(&listing);
        Ok(parse_reg_query_output(&text))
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
                    verify_delete(attr, &output.stderr, self.query_key())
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
            Some(ProxyValue::String(s)) => {
                let output = Self::reg_command()
                    .arg("add")
                    .arg(&self.reg_key)
                    .arg("/v")
                    .arg(attr.registry_name())
                    .arg("/t")
                    .arg("REG_SZ")
                    .arg("/d")
                    .arg(s)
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

fn parse_reg_query_output(stdout: &str) -> WinInetProxyState {
    let mut state = WinInetProxyState::default();
    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches(&['\r', '\n'][..]);
        let trimmed = line.trim_start();
        for attr in [
            ProxyAttr::ProxyEnable,
            ProxyAttr::ProxyServer,
            ProxyAttr::ProxyOverride,
        ] {
            let name = attr.registry_name();
            if let Some((prefix, suffix)) = trimmed.split_at_checked(name.len())
                && prefix.eq_ignore_ascii_case(name)
                && suffix.starts_with(|c: char| c.is_ascii_whitespace())
            {
                let rest = suffix.trim_start();
                let (reg_type, after_type) = match rest
                    .find(|c: char| c.is_ascii_whitespace())
                    .and_then(|idx| rest.split_at_checked(idx))
                {
                    Some((ty, tail)) => {
                        // `reg query` separates columns with 4 spaces (`    `).
                        let val = tail.strip_prefix("    ").unwrap_or_else(|| tail.trim_start());
                        (ty, val)
                    }
                    None => (rest, ""),
                };
                match (attr, reg_type) {
                    (ProxyAttr::ProxyEnable, "REG_DWORD") => {
                        let s = after_type.trim();
                        let parsed = s
                            .strip_prefix("0x")
                            .or_else(|| s.strip_prefix("0X"))
                            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                            .or_else(|| s.parse::<u32>().ok());
                        state.proxy_enable = parsed;
                    }
                    (ProxyAttr::ProxyServer, "REG_SZ" | "REG_EXPAND_SZ") => {
                        state.proxy_server = Some(after_type.to_owned());
                    }
                    (ProxyAttr::ProxyOverride, "REG_SZ" | "REG_EXPAND_SZ") => {
                        state.proxy_override = Some(after_type.to_owned());
                    }
                    _ => {}
                }
            }
        }
    }
    state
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
}

impl ManagedValues {
    // Every plan writes all three attributes, including the default or empty bypass list.
    fn fields(&self) -> [(ProxyAttr, Option<ProxyValue<'_>>); 3] {
        [
            (ProxyAttr::ProxyServer, self.server.as_deref().map(ProxyValue::String)),
            (ProxyAttr::ProxyOverride, self.bypass_override.as_deref().map(ProxyValue::String)),
            (ProxyAttr::ProxyEnable, self.enable.map(ProxyValue::Dword)),
        ]
    }

    fn from_plan(plan: &NativeSystemProxyPlan) -> Self {
        let bypass_override = match plan.bypass() {
            Some(list) => list.join(";"),
            None => DEFAULT_WINDOWS_SYSTEM_PROXY_BYPASS.to_owned(),
        };
        Self {
            enable: Some(1),
            server: Some(format_proxy_server(plan.endpoint(), plan.target_kind())),
            bypass_override: Some(bypass_override),
        }
    }
}

#[derive(Clone)]
pub enum HandoffSlotKind {
    #[cfg(target_os = "macos")]
    MacOs(macos_proxy::Changes),
    WinInet {
        backend: Arc<dyn SystemProxyBackend>,
        baseline: WinInetProxyState,
        written: ManagedValues,
    },
    Desktop {
        backend: Arc<dyn DesktopKvBackend>,
        baseline: BTreeMap<String, Option<String>>,
        written: BTreeMap<String, Option<String>>,
    },
}

pub struct HandoffSlotState {
    kind: HandoffSlotKind,
    log: Option<Arc<LogRuntime>>,
    adopted: bool,
    restored: bool,
    /// Set while this slot has taken over a still-active predecessor but the reload has not
    /// committed yet; cleared by [`SystemProxyHandoffGuard::mark_adopted`].
    takeover: Option<PendingTakeover>,
}

fn wininet_attr_value(state: &WinInetProxyState, attr: ProxyAttr) -> Option<ProxyValue<'_>> {
    match attr {
        ProxyAttr::ProxyEnable => state.proxy_enable.map(ProxyValue::Dword),
        ProxyAttr::ProxyServer => state.proxy_server.as_deref().map(ProxyValue::String),
        ProxyAttr::ProxyOverride => state.proxy_override.as_deref().map(ProxyValue::String),
    }
}

/// One desktop entry written by `apply_with_kv_backend` and the value it replaced.
#[derive(Clone, Debug)]
struct DesktopWrite {
    key: String,
    written: Option<String>,
    previous: Option<String>,
}

enum TakeoverWrites {
    #[cfg(target_os = "macos")]
    MacOs(macos_proxy::Changes),
    WinInet(WinInetProxyState),
    Desktop(Vec<DesktopWrite>),
}

/// Uncommitted takeover of a predecessor generation's OS proxy state.
struct PendingTakeover {
    predecessor: Arc<Mutex<HandoffSlotState>>,
    writes: TakeoverWrites,
}

/// Weakly referenced handle carried from the active `CoreInstance` into `CoreReloadHost`.
#[derive(Clone)]
pub struct SystemProxyHandoffHandle {
    state: Arc<Mutex<HandoffSlotState>>,
}

struct ActiveHandoffFrame {
    prev: Option<Arc<Mutex<HandoffSlotState>>>,
}

thread_local! {
    static SYSPROXY_HANDOFF_STACK: RefCell<Vec<ActiveHandoffFrame>> = const { RefCell::new(Vec::new()) };
}

/// Scoped guard active during `CoreReloadHost::reload_with` to hand over system-proxy
/// baseline & ownership across hot reloads without flicker or external-edit loss.
pub struct SystemProxyHandoffGuard {
    pushed: bool,
    prev: Option<Arc<Mutex<HandoffSlotState>>>,
    old_stopped: bool,
    adopted: bool,
}

impl SystemProxyHandoffGuard {
    pub fn mark_old_stopped(&mut self) {
        self.old_stopped = true;
    }

    /// Commits the candidate generation's takeover of the previous generation's OS proxy state.
    ///
    /// Until commit the previous generation keeps restore ownership: a candidate rolled back
    /// while the previous generation is still active reverts only its own writes to the
    /// predecessor's values instead of resetting the OS proxy to the pre-Core baseline.
    pub fn mark_adopted(&mut self, candidate: Option<&SystemProxyHandoffHandle>) {
        let Some(candidate) = candidate else {
            return;
        };
        let takeover = candidate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .takeover
            .take();
        if let Some(takeover) = takeover {
            takeover
                .predecessor
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .adopted = true;
            self.adopted = true;
        }
    }
}

impl Drop for SystemProxyHandoffGuard {
    fn drop(&mut self) {
        if !self.pushed {
            return;
        }
        // The frame only scopes `current_handoff_prev`; during thread-local teardown there is
        // nothing left to pop.
        drop(SYSPROXY_HANDOFF_STACK.try_with(|stack| stack.borrow_mut().pop()));
        if !self.adopted
            && self.old_stopped
            && let Some(slot) = &self.prev
        {
            restore_slot(slot);
        }
    }
}

#[must_use]
pub fn enter_system_proxy_handoff(
    handle: Option<&SystemProxyHandoffHandle>,
) -> SystemProxyHandoffGuard {
    let prev = handle.map(|h| Arc::clone(&h.state));
    SYSPROXY_HANDOFF_STACK.with(|stack| {
        stack.borrow_mut().push(ActiveHandoffFrame { prev: prev.clone() });
    });
    SystemProxyHandoffGuard {
        pushed: true,
        prev,
        old_stopped: false,
        adopted: false,
    }
}

fn current_handoff_prev() -> Option<Arc<Mutex<HandoffSlotState>>> {
    SYSPROXY_HANDOFF_STACK
        .try_with(|stack| {
            stack
                .borrow()
                .last()
                .and_then(|frame| frame.prev.as_ref().map(Arc::clone))
        })
        .ok()
        .flatten()
}

fn is_current_handoff_predecessor(slot: &Arc<Mutex<HandoffSlotState>>) -> bool {
    SYSPROXY_HANDOFF_STACK
        .try_with(|stack| {
            stack.borrow().iter().any(|frame| {
                frame
                    .prev
                    .as_ref()
                    .is_some_and(|prev| Arc::ptr_eq(prev, slot))
            })
        })
        .unwrap_or(false)
}

/// Active OS system-proxy transaction guard owned by `CoreOwned` until shutdown.
pub struct SystemProxyGuard {
    slot: Option<Arc<Mutex<HandoffSlotState>>>,
}

impl SystemProxyGuard {
    fn installed(
        kind: HandoffSlotKind, log: Option<Arc<LogRuntime>>,
        predecessor: Option<Arc<Mutex<HandoffSlotState>>>, writes: TakeoverWrites,
    ) -> Self {
        let takeover = predecessor.map(|predecessor| PendingTakeover { predecessor, writes });
        let slot = HandoffSlotState { kind, log, adopted: false, restored: false, takeover };
        Self { slot: Some(Arc::new(Mutex::new(slot))) }
    }

    /// Applies OS system proxy settings using the active platform's native backend.
    ///
    /// # Errors
    /// Returns an `io::Error` if writing to the active OS proxy backend fails.
    pub fn apply_default(
        plan: &NativeSystemProxyPlan,
        log: Option<Arc<LogRuntime>>,
    ) -> io::Result<Self> {
        #[cfg(windows)]
        {
            let backend: Arc<dyn SystemProxyBackend> =
                Arc::new(WindowsRegistryProxyBackend::for_process_default());
            Self::apply_with_backend(plan, backend, log)
        }
        #[cfg(target_os = "macos")]
        {
            let (predecessor, prior) = current_handoff_prev().and_then(|slot| {
                let state = slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let HandoffSlotKind::MacOs(changes) = &state.kind else { return None };
                (!state.restored && !state.adopted).then(|| (Arc::clone(&slot), changes.clone()))
            }).unzip();
            let runner = Arc::new(SystemCommandRunner);
            if prior.is_none() && MacOsNetworkSetupBackend::discover(runner)?.is_none() {
                emit_system_proxy_warning(log.as_deref(), "no active macOS network services found; skipping general.systemProxy");
                return Ok(Self { slot: None });
            }
            let socks = plan.target_kind() == NativeSystemProxyTargetKind::Socks;
            let bypass = resolved_bypass_list(plan, DEFAULT_MACOS_BYPASS_DOMAINS);
            let (changes, undo) = macos_proxy::apply(plan.endpoint(), socks, bypass, prior.as_ref())?;
            Ok(Self::installed(HandoffSlotKind::MacOs(changes), log, predecessor, TakeoverWrites::MacOs(undo)))
        }
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        {
            Self::apply_gnome_kde_with_runner(plan, Arc::new(SystemCommandRunner), log)
        }
        #[cfg(not(any(
            windows,
            target_os = "macos",
            target_os = "linux",
            target_os = "freebsd"
        )))]
        {
            let _ = plan;
            if let Some(log) = log {
                log.emit_runtime(
                    NativeLogLevel::Warn,
                    "core.systemProxy",
                    "general.systemProxy is not supported on this host OS; skipping without modifying system proxy",
                );
            }
            Ok(Self { slot: None })
        }
    }

    #[cfg(any(test, target_os = "linux", target_os = "freebsd"))]
    fn apply_gnome_kde_with_runner(
        plan: &NativeSystemProxyPlan,
        runner: Arc<dyn CommandRunner>,
        log: Option<Arc<LogRuntime>>,
    ) -> io::Result<Self> {
        if let Some(backend) = LinuxDesktopProxyBackend::discover(runner) {
            Self::apply_with_kv_backend(plan, Arc::new(backend), log)
        } else {
            if let Some(log) = log {
                log.emit_runtime(
                    NativeLogLevel::Warn,
                    "core.systemProxy",
                    "no active GNOME/KDE desktop proxy session detected; skipping general.systemProxy without modifying system proxy",
                );
            }
            Ok(Self { slot: None })
        }
    }

    /// Applies `plan` against an explicit [`SystemProxyBackend`] with partial-failure rollback
    /// and reload baseline preservation.
    ///
    /// # Errors
    /// Returns an `io::Error` if reading or writing any attribute fails after rolling back
    /// previously written attributes.
    pub fn apply_with_backend(
        plan: &NativeSystemProxyPlan,
        backend: Arc<dyn SystemProxyBackend>,
        log: Option<Arc<LogRuntime>>,
    ) -> io::Result<Self> {
        let target = ManagedValues::from_plan(plan);
        let prior = current_handoff_prev().and_then(|slot| {
            let state = slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let HandoffSlotKind::WinInet { baseline, written, .. } = &state.kind else { return None };
            if state.restored || state.adopted { return None }
            let previous = WinInetProxyState {
                proxy_enable: written.enable.or(baseline.proxy_enable),
                proxy_server: written.server.as_ref().or(baseline.proxy_server.as_ref()).cloned(),
                proxy_override: written.bypass_override.as_ref().or(baseline.proxy_override.as_ref()).cloned(),
            };
            Some((Some(Arc::clone(&slot)), baseline.clone(), previous))
        });
        let (active_prev, baseline, previous) = if let Some(info) = prior { info } else {
            let initial = backend.read_state()?;
            (None, initial.clone(), initial)
        };

        // Preserve the pre-write read: a failed query must abort even during handoff.
        backend.read_state()?;
        let fields = target.fields();
        for (index, &(attr, value)) in fields.iter().enumerate() {
            let Err(err) = backend.write_attr(attr, value) else { continue };
            return Err(rollback_wininet_writes(backend.as_ref(), &fields[..index], &previous, log.as_deref(), err));
        }
        if let Err(err) = backend.finish_mutation() {
            emit_refresh_failure_warning(log.as_deref(), "apply", &err);
        }

        let kind = HandoffSlotKind::WinInet { backend, baseline, written: target };
        Ok(Self::installed(kind, log, active_prev, TakeoverWrites::WinInet(previous)))
    }

    /// Applies `plan` against a key/value desktop proxy backend with rollback and reload handoff.
    ///
    /// # Errors
    /// Returns an `io::Error` if reading or mutating any desktop proxy entry fails.
    pub fn apply_with_kv_backend(
        plan: &NativeSystemProxyPlan,
        backend: Arc<dyn DesktopKvBackend>,
        log: Option<Arc<LogRuntime>>,
    ) -> io::Result<Self> {
        let target = backend.target_entries(plan);
        let (active_prev, prev_baseline, prev_written) = current_handoff_prev()
            .and_then(|prev_arc| {
                let prev = prev_arc.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let HandoffSlotKind::Desktop { backend: prev_backend, baseline, written } = &prev.kind else {
                    return None;
                };
                if prev.restored || prev.adopted || prev_backend.backend_tag() != backend.backend_tag() {
                    return None;
                }
                Some((Some(Arc::clone(&prev_arc)), baseline.clone(), written.clone()))
            }).unwrap_or_default();

        // Read both generations' keys before changing any of them.
        let mut keys = prev_written.clone();
        keys.extend(target.clone());
        let current = backend.read_entries(&keys)?;
        if keys.keys().any(|key| !current.contains_key(key)) {
            return Err(io::Error::other("incomplete desktop system proxy snapshot"));
        }
        let mut baseline = current.clone();
        baseline.extend(prev_baseline.into_iter().filter(|(key, _)| {
            prev_written.get(key).is_some_and(|written| current.get(key) == Some(written))
        }));

        // Release predecessor-only keys first, preserving external edits.
        let release = prev_written.iter().filter_map(|(key, written)| {
            if target.contains_key(key) {
                return None;
            }
            if current.get(key) != Some(written) {
                warn_external_change(log.as_deref(), key);
                return None;
            }
            Some((key, baseline.get(key).and_then(Option::as_deref)))
        });
        let mut applied = Vec::new();
        for (key, desired) in release.chain(target.iter().map(|(key, value)| (key, value.as_deref()))) {
            if let Err(err) = apply_desktop_write(
                backend.as_ref(), key, current.get(key).and_then(Option::as_deref), desired, &mut applied,
            ) {
                revert_desktop_takeover(backend.as_ref(), &applied, log.as_deref());
                return Err(err);
            }
        }
        backend.finish_mutation();

        // A released key must be snapshotted again if a later generation reclaims it.
        baseline.retain(|key, _| target.contains_key(key));
        let written = applied.iter().filter(|write| target.contains_key(&write.key))
            .map(|write| (write.key.clone(), write.written.clone())).collect();

        let kind = HandoffSlotKind::Desktop { backend, baseline, written };
        Ok(Self::installed(kind, log, active_prev, TakeoverWrites::Desktop(applied)))
    }

    #[must_use]
    pub fn handoff_handle(&self) -> Option<SystemProxyHandoffHandle> {
        self.slot.as_ref().map(|state| SystemProxyHandoffHandle {
            state: Arc::clone(state),
        })
    }

    /// Restores managed attributes whose current value still matches what this guard wrote,
    /// preserving any external modifications.
    pub fn restore(&mut self) {
        if let Some(slot) = self.slot.take() {
            restore_slot(&slot);
        }
    }
}

impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        if self.slot.as_ref().is_some_and(is_current_handoff_predecessor) {
            return;
        }
        self.restore();
    }
}

fn rollback_wininet_writes(
    backend: &dyn SystemProxyBackend,
    applied: &[(ProxyAttr, Option<ProxyValue<'_>>)],
    previous: &WinInetProxyState,
    log: Option<&LogRuntime>,
    cause: io::Error,
) -> io::Error {
    let mut failures = Vec::new();
    for &(attr, _) in applied.iter().rev() {
        if let Err(err) = backend.write_attr(attr, wininet_attr_value(previous, attr)) {
            failures.push(format!("{}: {err}", attr.registry_name()));
        }
    }
    if !applied.is_empty() && let Err(refresh_err) = backend.finish_mutation() {
        emit_refresh_failure_warning(log, "rollback", &refresh_err);
    }
    if failures.is_empty() { return cause }
    let msg = format!("systemProxy rollback failed: {}", failures.join("; "));
    warn_or_global(log, &msg);
    io::Error::new(cause.kind(), format!("{cause}; {msg}"))
}

fn emit_refresh_failure_warning(log: Option<&LogRuntime>, phase: &str, err: &io::Error) {
    let msg = format!(
        "WinINet systemProxy refresh notification failed after {phase} (registry writes preserved): {err}"
    );
    warn_or_global(log, &msg);
}

fn warn_or_global(log: Option<&LogRuntime>, msg: &str) {
    if log.is_some() { return emit_system_proxy_warning(log, msg) }
    crate::log_runtime::emit_global_runtime_warn("core.systemProxy", msg);
}

// Shutdown restores the baseline. A rejected candidate undoes its writes in reverse order.
fn restore_wininet_slot(
    backend: &dyn SystemProxyBackend,
    previous: &WinInetProxyState,
    written: &ManagedValues,
    candidate: bool,
    log: Option<&LogRuntime>,
) {
    let phase = if candidate { "candidate rollback" } else { "shutdown restore" };
    let current = match backend.read_state() {
        Ok(state) => state,
        Err(err) => return warn_or_global(log, &format!("failed to query system proxy state during {phase}: {err}")),
    };
    let [server, bypass, enable] = written.fields();
    let fields = if candidate { [enable, bypass, server] } else { [enable, server, bypass] };
    let mut mutated = false;
    for (attr, expected) in fields {
        let name = attr.registry_name();
        if wininet_attr_value(&current, attr) != expected {
            warn_external_change(log, name);
            continue;
        }
        match backend.write_attr(attr, wininet_attr_value(previous, attr)) {
            Ok(()) => mutated = true,
            Err(err) if candidate => warn_or_global(log, &format!("failed to revert {name} during candidate rollback: {err}")),
            Err(err) => warn_or_global(log, &format!("failed to restore {name}: {err}")),
        }
    }
    if mutated && let Err(refresh_err) = backend.finish_mutation() {
        emit_refresh_failure_warning(log, if candidate { phase } else { "restore" }, &refresh_err);
    }
}

fn read_desktop_entry(
    backend: &dyn DesktopKvBackend,
    key: &str,
    written: Option<&str>,
) -> io::Result<Option<String>> {
    backend.read_entries(&BTreeMap::from([(key.to_owned(), written.map(str::to_owned))]))?
        .remove(key)
        .ok_or_else(|| io::Error::other(format!("missing desktop system proxy snapshot for {key}")))
}

// Never claim an arbitrary readback as our write. If verification itself fails,
// keep only the predictable receipt for a compare-before-restore rollback.
fn apply_desktop_write(
    backend: &dyn DesktopKvBackend,
    key: &str,
    previous: Option<&str>,
    desired: Option<&str>,
    applied: &mut Vec<DesktopWrite>,
) -> io::Result<()> {
    let expected = backend.expected_after_write(key, previous, desired);
    backend.write_entry(key, desired)?;
    let observed = read_desktop_entry(backend, key, expected.as_deref());
    if observed.as_ref().is_ok_and(|value| value != &expected && value.as_deref() != desired) {
        return Err(io::Error::other(format!("systemProxy attribute {key} changed during write")));
    }
    applied.push(DesktopWrite {
        key: key.to_owned(),
        written: observed.as_ref().unwrap_or(&expected).clone(),
        previous: previous.map(str::to_owned),
    });
    observed.map(|_| ())
}

fn restore_desktop_slot(
    backend: &dyn DesktopKvBackend,
    baseline: &BTreeMap<String, Option<String>>,
    written: &BTreeMap<String, Option<String>>,
    log: Option<&LogRuntime>,
) {
    let entries = written.iter().map(|(key, value)| (key.as_str(), value.as_deref(), baseline.get(key).and_then(Option::as_deref)));
    restore_desktop_entries(backend, entries, false, log);
}

fn emit_system_proxy_warning(log: Option<&LogRuntime>, message: &str) {
    if let Some(log) = log {
        log.emit_runtime(NativeLogLevel::Warn, "core.systemProxy", message);
    }
}

/// Revert a candidate's desktop writes while preserving external edits.
fn revert_desktop_takeover(
    backend: &dyn DesktopKvBackend,
    writes: &[DesktopWrite],
    log: Option<&LogRuntime>,
) {
    let entries = writes.iter().rev().map(|w| (w.key.as_str(), w.written.as_deref(), w.previous.as_deref()));
    restore_desktop_entries(backend, entries, true, log);
}

fn restore_desktop_entries<'a>(
    backend: &dyn DesktopKvBackend,
    entries: impl Iterator<Item = (&'a str, Option<&'a str>, Option<&'a str>)>,
    candidate: bool,
    log: Option<&LogRuntime>,
) {
    let mut mutated = false;
    for (key, written, previous) in entries {
        let current = match read_desktop_entry(backend, key, written) {
            Ok(value) => value,
            Err(err) => {
                emit_system_proxy_warning(log, &format!("failed to read systemProxy attribute {key}: {err}"));
                continue;
            }
        };
        if current.as_deref() != written {
            warn_external_change(log, key);
            continue;
        }
        match backend.write_entry(key, previous) {
            Ok(()) => mutated = true,
            Err(err) if candidate => emit_system_proxy_warning(log, &format!("failed to revert systemProxy attribute {key} during candidate rollback: {err}")),
            Err(err) => emit_system_proxy_warning(log, &format!("failed to restore systemProxy attribute {key}: {err}")),
        }
    }
    // Shutdown always refreshes. Rollback refreshes only after a successful write.
    if !candidate || mutated { backend.finish_mutation(); }
}

fn warn_external_change(log: Option<&LogRuntime>, key: &str) {
    emit_system_proxy_warning(log, &format!(
        "systemProxy attribute {key} was modified externally; preserving external value instead of overwriting"
    ));
}

#[cfg(target_os = "macos")]
fn restore_macos(changes: &macos_proxy::Changes, log: Option<&LogRuntime>) {
    let Err(e) = macos_proxy::restore(changes) else { return };
    warn_or_global(log, &format!("failed to restore macOS system proxy: {e}"));
}

fn restore_slot(slot_arc: &Arc<Mutex<HandoffSlotState>>) {
    let mut slot = slot_arc
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if slot.adopted || slot.restored {
        return;
    }
    slot.restored = true;
    // Lock order: candidate slot, then its strictly older predecessor.
    let takeover = slot.takeover.take().filter(|t| {
        let prev = t.predecessor.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        !prev.adopted && !prev.restored
    });
    let log = slot.log.as_deref();
    match (&slot.kind, takeover.as_ref().map(|t| &t.writes)) {
        #[cfg(target_os = "macos")]
        (HandoffSlotKind::MacOs(_), Some(TakeoverWrites::MacOs(undo))) => restore_macos(undo, log),
        #[cfg(target_os = "macos")]
        (HandoffSlotKind::MacOs(changes), _) => restore_macos(changes, log),
        (HandoffSlotKind::WinInet { backend, written, .. }, Some(TakeoverWrites::WinInet(previous))) =>
            restore_wininet_slot(backend.as_ref(), previous, written, true, log),
        (HandoffSlotKind::WinInet { backend, baseline, written }, _) =>
            restore_wininet_slot(backend.as_ref(), baseline, written, false, log),
        (HandoffSlotKind::Desktop { backend, .. }, Some(TakeoverWrites::Desktop(writes))) =>
            revert_desktop_takeover(backend.as_ref(), writes, log),
        (HandoffSlotKind::Desktop { backend, baseline, written }, _) =>
            restore_desktop_slot(backend.as_ref(), baseline, written, log),
    }
}

/// Output captured from invoking a desktop configuration CLI tool (`networksetup`, `gsettings`, KDE).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CmdOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Injectable command/env abstraction enabling deterministic tests of macOS and Linux proxy backends.
pub trait CommandRunner: Send + Sync {
    /// Runs `program` with `args` and returns captured exit status and streams.
    ///
    /// # Errors
    /// Propagates any process spawn or I/O error.
    fn run(&self, program: &str, args: &[&str]) -> io::Result<CmdOutput>;
    fn env_var(&self, name: &str) -> Option<String>;
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "freebsd"))]
struct SystemCommandRunner;

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "freebsd"))]
impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<CmdOutput> {
        #[cfg(target_os = "macos")]
        let program = match (program, args) {
            ("networksetup", ["-listallnetworkservices"]) => "/usr/sbin/networksetup",
            _ => return Err(io::ErrorKind::Unsupported.into()),
        };
        let mut cmd = Command::new(program);
        #[cfg(target_os = "macos")]
        cmd.env("LC_ALL", "C");
        cmd.args(args);
        let out = cmd.output()?;
        Ok(CmdOutput {
            success: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn env_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

pub trait DesktopKvBackend: Send + Sync {
    fn backend_tag(&self) -> &'static str;
    fn target_entries(&self, plan: &NativeSystemProxyPlan) -> BTreeMap<String, Option<String>>;
    /// Reads current desktop proxy entries corresponding to `keys_of_interest`.
    /// Return every requested key, using `None` only for an absent value.
    ///
    /// # Errors
    /// Returns an `io::Error` if invoking the desktop configuration backend fails.
    fn read_entries(
        &self,
        keys_of_interest: &BTreeMap<String, Option<String>>,
    ) -> io::Result<BTreeMap<String, Option<String>>>;
    /// Writes or clears a single desktop proxy entry.
    ///
    /// # Errors
    /// Returns an `io::Error` if updating the desktop configuration backend fails.
    fn write_entry(&self, key: &str, value: Option<&str>) -> io::Result<()>;
    /// Predict a backend-specific representation of the requested write.
    fn expected_after_write(
        &self, _key: &str, _previous: Option<&str>, desired: Option<&str>,
    ) -> Option<String> {
        desired.map(str::to_owned)
    }
    fn finish_mutation(&self) {}
}

const DEFAULT_POSIX_BYPASS_DOMAINS: &[&str] = &[
    "localhost",
    "127.0.0.0/8",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "*.local",
];

const DEFAULT_MACOS_BYPASS_DOMAINS: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "::1",
    "*.local",
    "169.254/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

fn resolved_bypass_list(
    plan: &NativeSystemProxyPlan,
    default_entries: &'static [&'static str],
) -> Vec<String> {
    match plan.bypass() {
        Some(list) => list.to_vec(),
        None => default_entries.iter().map(|s| (*s).to_owned()).collect(),
    }
}

/// The macOS guard uses this command backend for discovery only.
pub struct MacOsNetworkSetupBackend {
    runner: Arc<dyn CommandRunner>,
    services: Vec<String>,
}

impl MacOsNetworkSetupBackend {
    /// Discovers enabled macOS network services via `networksetup -listallnetworkservices`.
    ///
    /// # Errors
    /// Returns an `io::Error` if running `networksetup` fails or returns non-zero status.
    pub fn discover(runner: Arc<dyn CommandRunner>) -> io::Result<Option<Self>> {
        let mut backend = Self { runner, services: Vec::new() };
        let list = backend.proxy_command(&["-listallnetworkservices"])?;
        backend.services = list.lines().map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with("An asterisk") && !s.starts_with('*'))
            .map(str::to_owned).collect();
        Ok((!backend.services.is_empty()).then_some(backend))
    }

    fn key(service: &str, attr: &str) -> String {
        format!("svc:{service}:{attr}")
    }

    fn parse_key(key: &str) -> Option<(&str, &str)> {
        key.strip_prefix("svc:")?.rsplit_once(':')
    }

    fn proxy_flags(attr: &str) -> Option<[&'static str; 3]> {
        match attr {
            "web" => Some(["-getwebproxy", "-setwebproxy", "-setwebproxystate"]),
            "secureweb" => Some(["-getsecurewebproxy", "-setsecurewebproxy", "-setsecurewebproxystate"]),
            "socks" => Some(["-getsocksfirewallproxy", "-setsocksfirewallproxy", "-setsocksfirewallproxystate"]),
            _ => None,
        }
    }

    fn read_proxy_triplet(&self, svc: &str, get_flag: &str) -> io::Result<String> {
        let stdout = self.proxy_command(&[get_flag, svc])?;
        let invalid = || io::Error::other("incomplete networksetup proxy response");
        let field = |prefix: &str| stdout.lines().rev()
            .find_map(|line| line.trim().strip_prefix(prefix).map(str::trim)).ok_or_else(invalid);
        let enabled = field("Enabled:")?;
        if !enabled.eq_ignore_ascii_case("yes") && !enabled.eq_ignore_ascii_case("no") {
            return Err(invalid());
        }
        let port = field("Port:")?.parse::<u16>().map_err(|_| invalid())?;
        Ok(format!("{}\n{}\n{port}", u8::from(enabled.eq_ignore_ascii_case("yes")), field("Server:")?))
    }

    fn endpoint(triplet: &str) -> &str {
        triplet.split_once('\n').map_or("\n0", |(_, endpoint)| endpoint)
    }

    fn expected_triplet(previous: &str, desired: &str) -> String {
        let (server, port) = Self::endpoint(desired).split_once('\n').unwrap_or(("", "0"));
        if desired.starts_with("0\n") && (server.is_empty() || port == "0") {
            // Disabling a proxy without a usable endpoint leaves its previous endpoint dormant.
            return format!("0\n{}", Self::endpoint(previous));
        }
        desired.to_owned()
    }

    fn proxy_command(&self, args: &[&str]) -> io::Result<String> {
        let out = self.runner.run("networksetup", args)?;
        if out.success { return Ok(out.stdout) }
        let command = args[..args.len().min(2)].join(" ");
        Err(io::Error::other(format!("networksetup {command} failed: {}", out.stderr.trim())))
    }

    // Each failed command returns the states immediately before and after that
    // command, not arbitrary values observed after an error.
    fn write_triplet_commands(
        &self, svc: &str, set_flag: &str, state_flag: &str, before: &str, desired: &str,
    ) -> Result<(), (io::Error, String, String)> {
        let expected = Self::expected_triplet(before, desired);
        let endpoint = Self::endpoint(&expected);
        let mut stage = before.to_owned();
        if endpoint != Self::endpoint(before) {
            let (server, port) = endpoint.split_once('\n').unwrap_or(("", "0"));
            // networksetup's endpoint setters also enable the corresponding proxy.
            let next = format!("1\n{endpoint}");
            self.proxy_command(&[set_flag, svc, server, port])
                .map(|_| ()).map_err(|err| (err, stage, next.clone()))?;
            stage = next;
        }
        if stage == expected {
            return Ok(());
        }
        let toggle = if expected.starts_with("1\n") { "on" } else { "off" };
        self.proxy_command(&[state_flag, svc, toggle]).map(|_| ()).map_err(|err| (err, stage, expected))
    }

    fn write_proxy_triplet(&self, svc: &str, flags: [&str; 3], encoded: Option<&str>) -> io::Result<()> {
        let [get, set, state] = flags;
        let before = self.read_proxy_triplet(svc, get)?;
        let desired = encoded.unwrap_or("0\n\n0");
        let Err((err, prior, attempted)) = self.write_triplet_commands(svc, set, state, &before, desired)
            else { return Ok(()) };
        match self.compensate(svc, flags, &before, &prior, &attempted) {
            Ok(()) => Err(err),
            Err(rollback) => Err(io::Error::other(format!("{err}; local compensation failed: {rollback}"))),
        }
    }

    fn compensate(&self, svc: &str, [get, set, state]: [&str; 3], before: &str, prior: &str, attempted: &str) -> io::Result<()> {
        let observed = self.read_proxy_triplet(svc, get)?;
        if observed == before { return Ok(()) }
        if observed != prior && observed != attempted {
            return Err(io::Error::other("proxy changed externally; skipping local compensation"));
        }
        self.write_triplet_commands(svc, set, state, &observed, before).map_err(|(err, ..)| err)?;
        let restored = self.read_proxy_triplet(svc, get)?;
        if restored == before || restored == Self::expected_triplet(&observed, before) { return Ok(()) }
        Err(io::Error::other("networksetup compensation verification mismatch"))
    }
}

impl DesktopKvBackend for MacOsNetworkSetupBackend {
    fn backend_tag(&self) -> &'static str {
        "macos-networksetup"
    }

    fn target_entries(&self, plan: &NativeSystemProxyPlan) -> BTreeMap<String, Option<String>> {
        let mut map = BTreeMap::new();
        let host = plan.endpoint().ip().to_canonical().to_string();
        let port = plan.endpoint().port();
        let val = format!("1\n{host}\n{port}");
        let bypass = resolved_bypass_list(plan, DEFAULT_MACOS_BYPASS_DOMAINS).join("\n");
        let attrs: &[&str] = match plan.target_kind() {
            NativeSystemProxyTargetKind::Http => &["web", "secureweb"],
            NativeSystemProxyTargetKind::Socks => &["socks"],
        };
        for service in &self.services {
            map.extend(attrs.iter().map(|attr| (Self::key(service, attr), Some(val.clone()))));
            map.insert(Self::key(service, "bypass"), Some(bypass.clone()));
        }
        map
    }

    fn read_entries(
        &self,
        keys_of_interest: &BTreeMap<String, Option<String>>,
    ) -> io::Result<BTreeMap<String, Option<String>>> {
        let mut out = BTreeMap::new();
        for key in keys_of_interest.keys() {
            let Some((svc, attr)) = Self::parse_key(key) else {
                continue;
            };
            let val = if attr == "bypass" {
                let list = self.proxy_command(&["-getproxybypassdomains", svc])?;
                let domains = list.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("There aren't any"));
                Some(domains.collect::<Vec<_>>().join("\n"))
            } else {
                Self::proxy_flags(attr).map(|[get, ..]| self.read_proxy_triplet(svc, get)).transpose()?
            };
            out.insert(key.clone(), val);
        }
        Ok(out)
    }

    fn expected_after_write(
        &self, key: &str, previous: Option<&str>, desired: Option<&str>,
    ) -> Option<String> {
        if Self::parse_key(key).is_some_and(|(_, attr)| Self::proxy_flags(attr).is_some())
            && let Some(previous) = previous
        {
            return Some(Self::expected_triplet(previous, desired.unwrap_or("0\n\n0")));
        }
        desired.map(str::to_owned)
    }

    fn write_entry(&self, key: &str, value: Option<&str>) -> io::Result<()> {
        let Some((svc, attr)) = Self::parse_key(key) else { return Ok(()) };
        if let Some(flags) = Self::proxy_flags(attr) { return self.write_proxy_triplet(svc, flags, value) }
        if attr != "bypass" { return Ok(()) }
        let mut args = vec!["-setproxybypassdomains", svc];
        args.extend(value.unwrap_or_default().lines().map(str::trim).filter(|line| !line.is_empty()));
        if args.len() == 2 { args.push("Empty"); }
        self.proxy_command(&args).map(drop)
    }
}

#[derive(Clone, Copy)]
enum LinuxDesktopFlavor {
    Gnome,
    Kde {
        read_bin: &'static str,
        write_bin: &'static str,
    },
}

/// Shared Linux/FreeBSD desktop backend supporting GNOME (`gsettings`) and KDE (`kreadconfig`/`kwriteconfig`).
pub struct LinuxDesktopProxyBackend {
    runner: Arc<dyn CommandRunner>,
    flavor: LinuxDesktopFlavor,
}

impl LinuxDesktopProxyBackend {
    pub fn discover(runner: Arc<dyn CommandRunner>) -> Option<Self> {
        let desktop = runner
            .env_var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let session = runner
            .env_var("DESKTOP_SESSION")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let kde_hint = desktop.contains("kde")
            || desktop.contains("plasma")
            || session.contains("kde")
            || session.contains("plasma")
            || runner.env_var("KDE_FULL_SESSION").as_deref() == Some("true");

        let try_gnome = |r: &dyn CommandRunner| -> Option<LinuxDesktopFlavor> {
            let dbus = r.env_var("DBUS_SESSION_BUS_ADDRESS");
            if dbus.as_deref().is_some_and(|v| v.trim().is_empty()) {
                return None;
            }
            let ok = r
                .run("gsettings", &["get", "org.gnome.system.proxy", "mode"])
                .is_ok_and(|o| o.success);
            ok.then_some(LinuxDesktopFlavor::Gnome)
        };

        let try_kde = |r: &dyn CommandRunner| -> Option<LinuxDesktopFlavor> {
            for (read_bin, write_bin) in [
                ("kreadconfig6", "kwriteconfig6"),
                ("kreadconfig5", "kwriteconfig5"),
            ] {
                let probe_read = r.run(
                    read_bin,
                    &[
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "ProxyType",
                    ],
                );
                let probe_write = r.run(write_bin, &["--help"]);
                if probe_read.is_ok() && probe_write.is_ok() {
                    return Some(LinuxDesktopFlavor::Kde {
                        read_bin,
                        write_bin,
                    });
                }
            }
            None
        };

        let flavor = if kde_hint {
            try_kde(runner.as_ref()).or_else(|| try_gnome(runner.as_ref()))
        } else {
            try_gnome(runner.as_ref()).or_else(|| try_kde(runner.as_ref()))
        }?;
        Some(Self { runner, flavor })
    }

    fn format_gnome_list(items: &[String]) -> String {
        if items.is_empty() {
            return "[]".to_owned();
        }
        let quoted: Vec<String> = items
            .iter()
            .map(|s| format!("'{}'", s.replace('\'', "")))
            .collect();
        format!("[{}]", quoted.join(", "))
    }

    fn canonicalize_gnome_val(schema: &str, key: &str, raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if key == "ignore-hosts" || trimmed == "@as []" {
            if trimmed == "@as []" || trimmed == "[]" {
                return Some("[]".to_owned());
            }
            if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                let items: Vec<String> = inner
                    .split(',')
                    .map(|p| p.trim().trim_matches('\'').to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                return Some(Self::format_gnome_list(&items));
            }
        }
        let _ = schema;
        Some(trimmed.trim_matches('\'').to_owned())
    }
}

impl DesktopKvBackend for LinuxDesktopProxyBackend {
    fn backend_tag(&self) -> &'static str {
        match self.flavor {
            LinuxDesktopFlavor::Gnome => "linux-gnome",
            LinuxDesktopFlavor::Kde { .. } => "linux-kde",
        }
    }

    fn target_entries(&self, plan: &NativeSystemProxyPlan) -> BTreeMap<String, Option<String>> {
        let mut map = BTreeMap::new();
        let ip = plan.endpoint().ip().to_canonical();
        let port = plan.endpoint().port();
        let bypass = resolved_bypass_list(plan, DEFAULT_POSIX_BYPASS_DOMAINS);
        match self.flavor {
            LinuxDesktopFlavor::Gnome => {
                let host = ip.to_string();
                let port_s = port.to_string();
                map.insert(
                    "org.gnome.system.proxy:mode".to_owned(),
                    Some("manual".to_owned()),
                );
                map.insert(
                    "org.gnome.system.proxy:ignore-hosts".to_owned(),
                    Some(Self::format_gnome_list(&bypass)),
                );
                match plan.target_kind() {
                    NativeSystemProxyTargetKind::Http => {
                        map.insert(
                            "org.gnome.system.proxy.http:enabled".to_owned(),
                            Some("true".to_owned()),
                        );
                        map.insert(
                            "org.gnome.system.proxy.http:host".to_owned(),
                            Some(host.clone()),
                        );
                        map.insert(
                            "org.gnome.system.proxy.http:port".to_owned(),
                            Some(port_s.clone()),
                        );
                        map.insert("org.gnome.system.proxy.https:host".to_owned(), Some(host));
                        map.insert("org.gnome.system.proxy.https:port".to_owned(), Some(port_s));
                    }
                    NativeSystemProxyTargetKind::Socks => {
                        map.insert("org.gnome.system.proxy.socks:host".to_owned(), Some(host));
                        map.insert("org.gnome.system.proxy.socks:port".to_owned(), Some(port_s));
                    }
                }
            }
            LinuxDesktopFlavor::Kde { .. } => {
                let host_port = match ip {
                    IpAddr::V4(v4) => format!("{v4}:{port}"),
                    IpAddr::V6(v6) => format!("[{v6}]:{port}"),
                };
                map.insert("ProxyType".to_owned(), Some("1".to_owned()));
                map.insert("NoProxyFor".to_owned(), Some(bypass.join(",")));
                match plan.target_kind() {
                    NativeSystemProxyTargetKind::Http => {
                        let url = format!("http://{host_port}");
                        map.insert("httpProxy".to_owned(), Some(url.clone()));
                        map.insert("httpsProxy".to_owned(), Some(url));
                    }
                    NativeSystemProxyTargetKind::Socks => {
                        map.insert("socksProxy".to_owned(), Some(format!("socks://{host_port}")));
                    }
                }
            }
        }
        map
    }

    fn read_entries(
        &self,
        keys_of_interest: &BTreeMap<String, Option<String>>,
    ) -> io::Result<BTreeMap<String, Option<String>>> {
        let mut out = BTreeMap::new();
        match self.flavor {
            LinuxDesktopFlavor::Gnome => {
                for full_key in keys_of_interest.keys() {
                    let Some((schema, key)) = full_key.split_once(':') else {
                        continue;
                    };
                    let res = self.runner.run("gsettings", &["get", schema, key])?;
                    if !res.success {
                        return Err(io::Error::other(format!(
                            "gsettings get {schema}.{key} failed: {}", res.stderr.trim()
                        )));
                    }
                    let value = Self::canonicalize_gnome_val(schema, key, &res.stdout)
                        .ok_or_else(|| io::Error::other(format!("empty gsettings response for {schema}.{key}")))?;
                    out.insert(full_key.clone(), Some(value));
                }
            }
            LinuxDesktopFlavor::Kde { read_bin, .. } => {
                for key in keys_of_interest.keys() {
                    // A present empty string differs from a missing KDE key.
                    const MISSING: &str = "__weneed_missing_proxy_value__";
                    const OTHER: &str = "__weneed_missing_proxy_value_second__";
                    let read = |default| -> io::Result<String> {
                        let res = self.runner.run(
                            read_bin,
                            &["--file", "kioslaverc", "--group", "Proxy Settings",
                                "--key", key, "--default", default],
                        )?;
                        if !res.success {
                            return Err(io::Error::other(format!("{read_bin} read {key} failed: {}", res.stderr.trim())));
                        }
                        Ok(res.stdout.strip_suffix('\n').unwrap_or(&res.stdout).to_owned())
                    };
                    let value = read(MISSING)?;
                    let value = if value == MISSING {
                        let value = read(OTHER)?;
                        (value != OTHER).then_some(value)
                    } else {
                        Some(value)
                    };
                    out.insert(key.clone(), value);
                }
            }
        }
        Ok(out)
    }

    fn write_entry(&self, key: &str, value: Option<&str>) -> io::Result<()> {
        match self.flavor {
            LinuxDesktopFlavor::Gnome => {
                let Some((schema, k)) = key.split_once(':') else {
                    return Ok(());
                };
                let res = match value {
                    Some(v) => self.runner.run("gsettings", &["set", schema, k, v])?,
                    None => self.runner.run("gsettings", &["reset", schema, k])?,
                };
                if !res.success {
                    return Err(io::Error::other(format!(
                        "gsettings update {schema}.{k} failed: {}",
                        res.stderr.trim()
                    )));
                }
                Ok(())
            }
            LinuxDesktopFlavor::Kde { write_bin, .. } => {
                let res = match value {
                    Some(v) => self.runner.run(
                        write_bin,
                        &[
                            "--file",
                            "kioslaverc",
                            "--group",
                            "Proxy Settings",
                            "--key",
                            key,
                            v,
                        ],
                    )?,
                    None => self.runner.run(
                        write_bin,
                        &[
                            "--file",
                            "kioslaverc",
                            "--group",
                            "Proxy Settings",
                            "--key",
                            key,
                            "--delete",
                        ],
                    )?,
                };
                if !res.success {
                    return Err(io::Error::other(format!(
                        "{write_bin} update {key} failed: {}",
                        res.stderr.trim()
                    )));
                }
                Ok(())
            }
        }
    }

    fn finish_mutation(&self) {
        if let LinuxDesktopFlavor::Kde { .. } = self.flavor {
            let _ = self.runner.run(
                "dbus-send",
                &[
                    "--type=method_call",
                    "--dest=org.kde.KIO.Scheduler",
                    "/KIO/Scheduler",
                    "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                    "string:",
                ],
            );
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/system_proxy_desktop_tests.rs"]
mod desktop_tests;

#[cfg(test)]
mod wininet_refresh_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use weneed_config_adapter::{
        TunHostPlatform, load_core_config_json_at, parse_native_config_json_for_platform,
    };

    struct MockWinInetBackend {
        state: Mutex<WinInetProxyState>,
        fail_write_attr: Mutex<Option<ProxyAttr>>,
        fail_delete_attr: Mutex<Option<ProxyAttr>>,
        fail_refresh: AtomicBool,
        refresh_calls: AtomicUsize,
    }

    impl MockWinInetBackend {
        fn new(initial: WinInetProxyState) -> Self {
            Self {
                state: Mutex::new(initial),
                fail_write_attr: Mutex::new(None),
                fail_delete_attr: Mutex::new(None),
                fail_refresh: AtomicBool::new(false),
                refresh_calls: AtomicUsize::new(0),
            }
        }
    }

    impl SystemProxyBackend for MockWinInetBackend {
        fn read_state(&self) -> io::Result<WinInetProxyState> {
            Ok(self.state.lock().unwrap().clone())
        }

        fn write_attr(&self, attr: ProxyAttr, value: Option<ProxyValue<'_>>) -> io::Result<()> {
            if *self.fail_write_attr.lock().unwrap() == Some(attr) {
                return Err(io::Error::other(format!("injected write failure on {attr:?}")));
            }
            if value.is_none() && *self.fail_delete_attr.lock().unwrap() == Some(attr) {
                return Err(io::Error::other(format!("injected delete failure on {attr:?}")));
            }
            let mut st = self.state.lock().unwrap();
            match (attr, value) {
                (ProxyAttr::ProxyEnable, Some(ProxyValue::Dword(v))) => st.proxy_enable = Some(v),
                (ProxyAttr::ProxyEnable, None) => st.proxy_enable = None,
                (ProxyAttr::ProxyServer, Some(ProxyValue::String(s))) => {
                    st.proxy_server = Some(s.to_owned());
                }
                (ProxyAttr::ProxyServer, None) => st.proxy_server = None,
                (ProxyAttr::ProxyOverride, Some(ProxyValue::String(s))) => {
                    st.proxy_override = Some(s.to_owned());
                }
                (ProxyAttr::ProxyOverride, None) => st.proxy_override = None,
                _ => {}
            }
            Ok(())
        }

        fn finish_mutation(&self) -> io::Result<()> {
            self.refresh_calls.fetch_add(1, Ordering::AcqRel);
            if self.fail_refresh.load(Ordering::Acquire) {
                return Err(io::Error::other("simulated WinINet InternetSetOptionW failure"));
            }
            Ok(())
        }
    }

    fn sample_system_proxy_plan() -> NativeSystemProxyPlan {
        system_proxy_plan_on_port(18080)
    }

    fn system_proxy_plan_on_port(port: u16) -> NativeSystemProxyPlan {
        let cfg = serde_json::json!({
            "general": {
                "schema": { "major": 1, "minor": 0 },
                "systemProxy": {
                    "enabled": true,
                    "inbound": "http-in",
                    "bypass": ["localhost", "127.*"]
                }
            },
            "inbound": [{
                "tag": "http-in",
                "protocol": "http",
                "listen": { "address": "127.0.0.1", "port": port }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": { "final": "direct" }
        });
        let core = parse_native_config_json_for_platform(
            &cfg.to_string(),
            None,
            TunHostPlatform::Windows,
        )
        .expect("valid systemProxy config");
        core.system_proxy().expect("systemProxy plan").clone()
    }

    fn pre_core_state() -> WinInetProxyState {
        WinInetProxyState {
            proxy_enable: Some(0),
            proxy_server: None,
            proxy_override: None,
        }
    }

    #[test]
    fn candidate_rollback_before_commit_hands_proxy_back_to_active_predecessor() {
        let mock = Arc::new(MockWinInetBackend::new(pre_core_state()));
        let backend = Arc::clone(&mock) as Arc<dyn SystemProxyBackend>;
        let mut active = SystemProxyGuard::apply_with_backend(
            &system_proxy_plan_on_port(18080),
            Arc::clone(&backend),
            None,
        )
        .expect("active generation applies");
        let active_state = mock.read_state().expect("read active state");
        let active_handle = active.handoff_handle().expect("active slot");

        let handoff = enter_system_proxy_handoff(Some(&active_handle));
        let mut candidate = SystemProxyGuard::apply_with_backend(
            &system_proxy_plan_on_port(28080),
            Arc::clone(&backend),
            None,
        )
        .expect("candidate applies");
        assert_eq!(
            mock.read_state().expect("read candidate state").proxy_server.as_deref(),
            Some("127.0.0.1:28080")
        );
        // A later candidate startup step fails while the active generation keeps serving.
        candidate.restore();
        drop(handoff);
        assert_eq!(
            mock.read_state().expect("read state after candidate rollback"),
            active_state,
            "candidate rollback must hand the OS proxy back to the active generation"
        );

        // The active generation still owns the pre-Core baseline restore.
        active.restore();
        assert_eq!(mock.read_state().expect("read final state"), pre_core_state());
    }

    #[test]
    fn committed_candidate_owns_restore_and_predecessor_shutdown_is_a_no_op() {
        let mock = Arc::new(MockWinInetBackend::new(pre_core_state()));
        let backend = Arc::clone(&mock) as Arc<dyn SystemProxyBackend>;
        let mut retiring = SystemProxyGuard::apply_with_backend(
            &system_proxy_plan_on_port(18080),
            Arc::clone(&backend),
            None,
        )
        .expect("active generation applies");
        let retiring_handle = retiring.handoff_handle().expect("active slot");

        let mut handoff = enter_system_proxy_handoff(Some(&retiring_handle));
        let mut candidate = SystemProxyGuard::apply_with_backend(
            &system_proxy_plan_on_port(28080),
            Arc::clone(&backend),
            None,
        )
        .expect("candidate applies");
        handoff.mark_adopted(candidate.handoff_handle().as_ref());
        handoff.mark_old_stopped();
        drop(handoff);
        let candidate_state = mock.read_state().expect("read committed state");
        assert_eq!(candidate_state.proxy_server.as_deref(), Some("127.0.0.1:28080"));

        retiring.restore();
        assert_eq!(
            mock.read_state().expect("read state after predecessor shutdown"),
            candidate_state,
            "a retired predecessor must not clobber the committed candidate"
        );
        candidate.restore();
        assert_eq!(mock.read_state().expect("read final state"), pre_core_state());
    }

    #[test]
    fn dropped_candidate_during_handoff_and_post_restore_failure_never_leak_stale_proxy() {
        let mock = Arc::new(MockWinInetBackend::new(pre_core_state()));
        let backend = Arc::clone(&mock) as Arc<dyn SystemProxyBackend>;

        // 1. Fresh candidate (predecessor had no systemProxy) dropped while handoff is active
        // must still restore the pre-Core baseline instead of leaking candidate writes.
        let handoff_none = enter_system_proxy_handoff(None);
        let candidate_only = SystemProxyGuard::apply_with_backend(
            &system_proxy_plan_on_port(28081),
            Arc::clone(&backend),
            None,
        )
        .expect("fresh candidate applies");
        assert_eq!(
            mock.read_state().expect("read candidate state").proxy_server.as_deref(),
            Some("127.0.0.1:28081")
        );
        drop(candidate_only);
        drop(handoff_none);
        assert_eq!(
            mock.read_state().expect("read restored baseline"),
            pre_core_state(),
            "dropping an uncommitted candidate inside handoff(None) must restore baseline"
        );

        // 2. If the predecessor has already been restored before candidate apply fails mid-write,
        // rollback must restore the live pre-Core baseline rather than the dead predecessor port.
        let mut active = SystemProxyGuard::apply_with_backend(
            &system_proxy_plan_on_port(18082),
            Arc::clone(&backend),
            None,
        )
        .expect("active generation applies");
        let active_handle = active.handoff_handle().expect("active slot");
        let handoff = enter_system_proxy_handoff(Some(&active_handle));
        active.restore();
        assert_eq!(mock.read_state().expect("predecessor restored"), pre_core_state());

        *mock.fail_write_attr.lock().expect("fail_write_attr lock") = Some(ProxyAttr::ProxyEnable);
        assert!(
            SystemProxyGuard::apply_with_backend(
                &system_proxy_plan_on_port(28082),
                Arc::clone(&backend),
                None,
            )
            .is_err()
        );
        *mock.fail_write_attr.lock().expect("fail_write_attr lock") = None;
        drop(handoff);
        assert_eq!(
            mock.read_state().expect("read state after mid-apply failure"),
            pre_core_state(),
            "mid-apply rollback after predecessor restore must not write dead predecessor state"
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "covers apply, rollback, external preservation, and WinINet refresh error degradation"
    )]
    fn wininet_backend_triggers_refresh_on_apply_rollback_restore_and_degrades_on_error() {
        let plan = sample_system_proxy_plan();

        // 1. Positive: apply triggers 1 refresh, restore triggers 1 refresh.
        let mock = Arc::new(MockWinInetBackend::new(WinInetProxyState {
            proxy_enable: Some(0),
            proxy_server: None,
            proxy_override: None,
        }));
        let mut guard = SystemProxyGuard::apply_with_backend(
            &plan,
            Arc::clone(&mock) as Arc<dyn SystemProxyBackend>,
            None,
        )
        .expect("apply succeeds");
        assert_eq!(mock.refresh_calls.load(Ordering::Acquire), 1);
        assert_eq!(mock.read_state().unwrap().proxy_enable, Some(1));
        assert_eq!(
            mock.read_state().unwrap().proxy_server.as_deref(),
            Some("127.0.0.1:18080")
        );

        guard.restore();
        assert_eq!(mock.refresh_calls.load(Ordering::Acquire), 2);
        assert_eq!(mock.read_state().unwrap().proxy_enable, Some(0));
        assert_eq!(mock.read_state().unwrap().proxy_server, None);

        // 2. Negative (no-op restore): if all attributes were modified externally, restore preserves them and skips refresh.
        let mock_ext = Arc::new(MockWinInetBackend::new(WinInetProxyState::default()));
        let mut guard_ext = SystemProxyGuard::apply_with_backend(
            &plan,
            Arc::clone(&mock_ext) as Arc<dyn SystemProxyBackend>,
            None,
        )
        .expect("apply succeeds");
        assert_eq!(mock_ext.refresh_calls.load(Ordering::Acquire), 1);
        {
            let mut st = mock_ext.state.lock().unwrap();
            st.proxy_enable = Some(0);
            st.proxy_server = Some("10.0.0.1:3128".to_owned());
            st.proxy_override = Some("*.corp.local".to_owned());
        }
        guard_ext.restore();
        assert_eq!(
            mock_ext.refresh_calls.load(Ordering::Acquire),
            1,
            "restore with zero mutated attributes must not issue spurious refresh"
        );

        // 3. Partial write failure rollback still invokes refresh once to broadcast rolled-back state.
        let mock_rb = Arc::new(MockWinInetBackend::new(WinInetProxyState {
            proxy_enable: Some(0),
            proxy_server: Some("192.168.1.1:8080".to_owned()),
            proxy_override: None,
        }));
        *mock_rb.fail_write_attr.lock().unwrap() = Some(ProxyAttr::ProxyEnable);
        let Err(err) = SystemProxyGuard::apply_with_backend(
            &plan,
            Arc::clone(&mock_rb) as Arc<dyn SystemProxyBackend>,
            None,
        ) else {
            panic!("apply must fail when ProxyEnable write fails");
        };
        assert!(err.to_string().contains("ProxyEnable"));
        assert_eq!(
            mock_rb.refresh_calls.load(Ordering::Acquire),
            1,
            "rollback after partial write must notify WinINet"
        );
        assert_eq!(
            mock_rb.read_state().unwrap().proxy_server.as_deref(),
            Some("192.168.1.1:8080")
        );

        // 4. Error degradation: refresh failure emits WARN logs on apply & restore without failing or rolling back writes.
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_root = std::env::temp_dir().join(format!("weneed-sysproxy-g22-warn-{uniq}"));
        let log_cfg = serde_json::json!({
            "general": {
                "schema": { "major": 1, "minor": 0 },
                "log": {
                    "runtime": {
                        "level": "warn",
                        "outputs": [{ "type": "file", "path": "sysproxy.log", "format": "text" }]
                    }
                }
            },
            "inbound": [{
                "tag": "s",
                "protocol": "socks",
                "listen": { "address": "127.0.0.1", "port": 10922 }
            }],
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "route": { "final": "d" }
        });
        let core_log = load_core_config_json_at(&log_cfg.to_string(), &temp_root).unwrap();
        let log_rt = Arc::new(LogRuntime::new_prepared(core_log.log()));
        log_rt.activate().unwrap();

        let mock_err = Arc::new(MockWinInetBackend::new(WinInetProxyState::default()));
        mock_err.fail_refresh.store(true, Ordering::Release);
        let mut guard_err = SystemProxyGuard::apply_with_backend(
            &plan,
            Arc::clone(&mock_err) as Arc<dyn SystemProxyBackend>,
            Some(Arc::clone(&log_rt)),
        )
        .expect("WinINet refresh error must degrade gracefully instead of failing apply");
        assert_eq!(mock_err.read_state().unwrap().proxy_enable, Some(1));
        assert_eq!(mock_err.refresh_calls.load(Ordering::Acquire), 1);

        guard_err.restore();
        assert_eq!(mock_err.read_state().unwrap().proxy_enable, None);
        assert_eq!(mock_err.refresh_calls.load(Ordering::Acquire), 2);
        drop(log_rt);

        let log_text = std::fs::read_to_string(temp_root.join("sysproxy.log"))
            .expect("sysproxy warning log should be written");
        let lines: Vec<&str> = log_text.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 2, "expected apply + restore WARN lines: {lines:?}");
        assert!(lines[0].contains("WARN") && lines[0].contains("after apply"));
        assert!(lines[1].contains("WARN") && lines[1].contains("after restore"));
        let _ = std::fs::remove_dir_all(&temp_root);
    }

    #[test] fn partial_apply_reports_rollback_delete_failure_and_continues_restoring() {
        let mock = Arc::new(MockWinInetBackend::new(pre_core_state()));
        *mock.fail_write_attr.lock().unwrap() = Some(ProxyAttr::ProxyEnable);
        *mock.fail_delete_attr.lock().unwrap() = Some(ProxyAttr::ProxyOverride);
        let err = SystemProxyGuard::apply_with_backend(&sample_system_proxy_plan(), mock.clone(), None).map(drop).unwrap_err();
        let msg = err.to_string();
        assert!(["ProxyEnable", "rollback failed", "ProxyOverride"].iter().all(|s| msg.contains(s)), "{msg}");
        let expected = WinInetProxyState { proxy_override: Some("localhost;127.*".into()), ..pre_core_state() };
        assert_eq!(mock.read_state().unwrap(), expected);
        assert_eq!(mock.refresh_calls.load(Ordering::Acquire), 1);
    }

    #[cfg(windows)]
    #[test]
    fn windows_registry_proxy_backend_live_wininet_refresh_succeeds() {
        let plan = sample_system_proxy_plan();
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let key = format!(r"HKCU\Software\WeneedTest\WinInetRefreshG22-{uniq}");
        let backend = Arc::new(WindowsRegistryProxyBackend::for_key(&key).expect("valid HKCU key"));

        // Direct live refresh call succeeds without touching real Internet Settings keys.
        backend
            .finish_mutation()
            .expect("live WindowsRegistryProxyBackend::finish_mutation must succeed");

        let mut guard = SystemProxyGuard::apply_with_backend(
            &plan,
            Arc::clone(&backend) as Arc<dyn SystemProxyBackend>,
            None,
        )
        .expect("live apply on isolated HKCU test key succeeds");
        let applied = backend.read_state().expect("read applied state");
        assert_eq!(applied.proxy_enable, Some(1));
        assert_eq!(applied.proxy_server.as_deref(), Some("127.0.0.1:18080"));
        assert_eq!(applied.proxy_override.as_deref(), Some("localhost;127.*"));

        guard.restore();
        let restored = backend.read_state().expect("read restored state");
        assert_eq!(restored.proxy_enable, None);
        assert_eq!(restored.proxy_server, None);
        assert_eq!(restored.proxy_override, None);
        backend.write_attr(ProxyAttr::ProxyServer, None).unwrap();

        backend
            .delete_test_key()
            .expect("cleanup isolated HKCU test key");
        assert_eq!(backend.read_state().unwrap(), WinInetProxyState::default());
        backend.write_attr(ProxyAttr::ProxyServer, None).unwrap();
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
        let _ = TEST_REG_KEY_OVERRIDE.try_with(|cell| {
            *cell.borrow_mut() = self.0.take();
        });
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
