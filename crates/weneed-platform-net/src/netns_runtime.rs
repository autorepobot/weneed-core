// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Linux `general.networkNamespaces` privilege checks, atomic `pidFile` helpers,
//! and reload holder reuse/migration.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(any(test, all(target_os = "linux", feature = "tun-tcp")))]
mod tun_domains;

static PID_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Host Linux capability class observed when evaluating `CLONE_NEWUSER` / `CLONE_NEWNET` eligibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnshareCapabilityLevel {
    /// Process holds `CAP_SYS_ADMIN` in its current namespace.
    CapSysAdmin,
    /// Process holds partial capabilities without `CAP_SYS_ADMIN` (fail-closed).
    PartialWithoutSysAdmin,
    /// Process is completely unprivileged (`euid != 0 && cap_eff == 0`).
    CompletelyUnprivileged,
    /// Capability state is ambiguous or unsupported (fail-closed).
    Other,
}

/// Typed privilege probe input for [`evaluate_unshare_privilege`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnsharePrivilegeInput {
    pub capabilities: UnshareCapabilityLevel,
    pub in_unprivileged_userns: bool,
    pub threads: u32,
}

impl UnsharePrivilegeInput {
    #[cfg(target_os = "linux")]
    #[must_use]
    pub const fn from_linux_state(
        state: &weneed_network_source::linux::LinuxUsernsPrivilegeState,
    ) -> Self {
        let capabilities = if state.has_cap_sys_admin {
            UnshareCapabilityLevel::CapSysAdmin
        } else if state.has_partial_caps_without_sys_admin {
            UnshareCapabilityLevel::PartialWithoutSysAdmin
        } else if state.is_completely_unprivileged {
            UnshareCapabilityLevel::CompletelyUnprivileged
        } else {
            UnshareCapabilityLevel::Other
        };
        Self {
            capabilities,
            in_unprivileged_userns: state.in_unprivileged_userns,
            threads: state.threads,
        }
    }
}

/// Evaluates whether the current Linux process may create/enter an unshared `netns`,
/// and whether single-threaded `CLONE_NEWUSER` entry is required first.
///
/// Returns `Ok(false)` when already capable (`CAP_SYS_ADMIN` or already inside an unprivileged userns),
/// `Ok(true)` when completely unprivileged and single-threaded (`threads == 1`),
/// or `Err(...)` (fail-closed) when partial capabilities are held without `CAP_SYS_ADMIN`
/// or multiple threads already exist before entering `CLONE_NEWUSER`.
///
/// # Errors
/// Returns a static diagnostic string when the process holds partial capabilities without
/// `CAP_SYS_ADMIN`, fails the unprivileged check, or is already multi-threaded.
pub const fn evaluate_unshare_privilege(
    input: UnsharePrivilegeInput,
) -> Result<bool, &'static str> {
    if input.in_unprivileged_userns {
        return Ok(false);
    }
    match input.capabilities {
        UnshareCapabilityLevel::CapSysAdmin => Ok(false),
        UnshareCapabilityLevel::PartialWithoutSysAdmin => Err(
            "Linux unshare network namespace requires CAP_SYS_ADMIN or an unprivileged single-threaded userns (partial capabilities detected)",
        ),
        UnshareCapabilityLevel::Other => {
            Err("Linux unshare network namespace privilege check failed")
        }
        UnshareCapabilityLevel::CompletelyUnprivileged => {
            if input.threads > 1 {
                return Err(
                    "Linux unshare network namespace cannot enter CLONE_NEWUSER in a multi-threaded unprivileged process (L347)",
                );
            }
            Ok(true)
        }
    }
}

/// Bootstraps Linux `CLONE_NEWUSER` on a single-threaded CLI process before Tokio threads spawn
/// whenever `config_json` declares at least one `type: "unshare"` namespace.
///
/// No-op on non-Linux hosts or when no `unshare` namespace is declared.
///
/// # Errors
/// Returns an error if privilege probing, capability checks, thread-count checks, or entering
/// `CLONE_NEWUSER` fails.
pub fn bootstrap_linux_userns_for_config_json(config_json: &str) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        if !weneed_config_adapter::config_declares_unshare_netns(config_json) {
            return Ok(());
        }
        let state = weneed_network_source::linux::probe_linux_userns_state()
            .map_err(|err| format!("failed probing Linux user namespace privileges: {err}"))?;
        let need_enter = evaluate_unshare_privilege(UnsharePrivilegeInput::from_linux_state(&state))
            .map_err(str::to_owned)?;
        if need_enter {
            weneed_network_source::linux::enter_unprivileged_userns_main_thread()
                .map_err(|err| format!("failed entering unprivileged CLONE_NEWUSER namespace: {err}"))?;
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config_json;
        Ok(())
    }
}

/// Atomically writes `pid\n` to `path` via a sibling temporary file + `rename`.
///
/// # Errors
/// Returns an `io::Error` if writing or renaming fails; cleans up temporary file on failure.
pub fn write_pid_file_atomic(path: &Path, pid: u32) -> io::Result<()> {
    let seq = PID_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("netns.pid");
    let tmp_path = path.with_file_name(format!(
        ".{file_name}.tmp.{}.{nanos}.{seq}",
        std::process::id()
    ));
    let payload = format!("{pid}\n");
    {
        let mut f = std::fs::File::create(&tmp_path)?;
        if let Err(err) = io::Write::write_all(&mut f, payload.as_bytes()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        let _ = f.sync_all();
    }
    match std::fs::rename(&tmp_path, path) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            if path.exists() {
                let _ = std::fs::remove_file(path);
                if std::fs::rename(&tmp_path, path).is_ok() {
                    return Ok(());
                }
            }
            let _ = std::fs::remove_file(&tmp_path);
            Err(first_err)
        }
    }
}

/// Removes `path` only when its content parses as `expected_pid`.
pub fn remove_pid_file_if_matches(path: &Path, expected_pid: u32) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    if text.trim().parse::<u32>().ok() == Some(expected_pid) {
        let _ = std::fs::remove_file(path);
    }
}

pub trait UnsharePlatformOps: Send + Sync {
    type Netns: Send + 'static;
    type Holder: Send + 'static;

    /// Ensures the process has privilege or enters an unprivileged user namespace.
    ///
    /// # Errors
    /// Returns an `io::Error` if privilege verification or userns entry fails.
    fn prepare_privilege(&self) -> io::Result<()>;
    /// Creates a new isolated network namespace handle.
    ///
    /// # Errors
    /// Returns an `io::Error` if namespace creation fails.
    fn create_netns(&self) -> io::Result<Self::Netns>;
    /// Spawns a holder process anchored inside `netns`, returning `(holder, pid)`.
    ///
    /// # Errors
    /// Returns an `io::Error` if spawning the holder process fails.
    fn spawn_holder(&self, netns: &Self::Netns) -> io::Result<(Self::Holder, u32)>;
    fn is_holder_alive(&self, netns: &Self::Netns, holder: &Self::Holder, pid: u32) -> bool;
    /// Duplicates a namespace descriptor handle.
    ///
    /// # Errors
    /// Returns an `io::Error` if duplicating the handle fails.
    fn duplicate_netns(&self, netns: &Self::Netns) -> io::Result<Self::Netns>;
    fn close_holder(&self, holder: Self::Holder);
}

pub struct LiveUnsharedInner<Ops: UnsharePlatformOps> {
    pub ops: Arc<Ops>,
    pub netns: Ops::Netns,
    pub holder: Option<Ops::Holder>,
    pub holder_pid: u32,
    pub active_owner_id: u64,
    pub pending_owner_id: Option<u64>,
    pub current_pid_file: Option<PathBuf>,
    pub staged_pid_file: Option<PathBuf>,
    pub retired_pid_files: Vec<PathBuf>,
    pub pending_clear_pid_file: bool,
}

impl<Ops: UnsharePlatformOps> Drop for LiveUnsharedInner<Ops> {
    fn drop(&mut self) {
        if let Some(staged) = self.staged_pid_file.take() {
            remove_pid_file_if_matches(&staged, self.holder_pid);
        }
        if let Some(cur) = self.current_pid_file.take() {
            remove_pid_file_if_matches(&cur, self.holder_pid);
        }
        if let Some(holder) = self.holder.take() {
            self.ops.close_holder(holder);
        }
    }
}

pub type SharedLiveSlot<Ops> = Arc<Mutex<Option<LiveUnsharedInner<Ops>>>>;

pub struct UnsharedRegistryHandle<Ops: UnsharePlatformOps> {
    pub owner_id: u64,
    pub suppress_cleanup: Arc<AtomicBool>,
    pub slots: Mutex<BTreeMap<Box<str>, SharedLiveSlot<Ops>>>,
}

impl<Ops: UnsharePlatformOps> UnsharedRegistryHandle<Ops> {
    #[must_use]
    pub fn new(owner_id: u64) -> Self {
        Self {
            owner_id,
            suppress_cleanup: Arc::new(AtomicBool::new(false)),
            slots: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn insert_slot(&self, tag: Box<str>, slot: SharedLiveSlot<Ops>) {
        self.slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(tag, slot);
    }

    pub fn get_slot(&self, tag: &str) -> Option<SharedLiveSlot<Ops>> {
        self.slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(tag)
            .cloned()
    }

    /// Materializes or adopts a live unshared namespace slot for `tag`.
    ///
    /// # Errors
    /// Returns an `io::Error` if privilege setup, namespace creation, holder spawn, or PID file write fails.
    pub fn materialize_tag(
        &self,
        ops: &Arc<Ops>,
        tag: &str,
        new_pid_file: Option<&Path>,
        prev_handoff: Option<&Self>,
    ) -> io::Result<SharedLiveSlot<Ops>> {
        if let Some(existing_arc) = self.get_slot(tag) {
            let mut guard = existing_arc
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(inner) = guard.as_ref()
                && inner
                    .holder
                    .as_ref()
                    .is_some_and(|h| ops.is_holder_alive(&inner.netns, h, inner.holder_pid))
            {
                drop(guard);
                return Ok(existing_arc);
            }
            *guard = None;
        }

        // Check whether the previous generation holds a live holder for the same tag.
        if let Some(prev) = prev_handoff
            && let Some(prev_arc) = prev.get_slot(tag)
        {
            let mut guard = prev_arc
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(inner) = guard.as_mut()
                && inner
                    .holder
                    .as_ref()
                    .is_some_and(|h| ops.is_holder_alive(&inner.netns, h, inner.holder_pid))
            {
                let pid = inner.holder_pid;
                inner.pending_owner_id = Some(self.owner_id);
                match (inner.current_pid_file.clone(), new_pid_file) {
                    (Some(old_p), Some(new_p)) if old_p == new_p => {
                        if !new_p.exists() {
                            write_pid_file_atomic(new_p, pid)?;
                        }
                        inner.pending_clear_pid_file = false;
                    }
                    (Some(old_p), Some(new_p)) => {
                        write_pid_file_atomic(new_p, pid)?;
                        inner.staged_pid_file = Some(new_p.to_path_buf());
                        inner.retired_pid_files.push(old_p);
                        inner.pending_clear_pid_file = false;
                    }
                    (None, Some(new_p)) => {
                        write_pid_file_atomic(new_p, pid)?;
                        inner.staged_pid_file = Some(new_p.to_path_buf());
                        inner.pending_clear_pid_file = false;
                    }
                    (Some(old_p), None) => {
                        inner.retired_pid_files.push(old_p);
                        inner.pending_clear_pid_file = true;
                    }
                    (None, None) => {
                        inner.pending_clear_pid_file = false;
                    }
                }
                drop(guard);
                self.insert_slot(Box::from(tag), Arc::clone(&prev_arc));
                return Ok(prev_arc);
            }
        }

        ops.prepare_privilege()?;
        let netns = ops.create_netns()?;
        let (holder, pid) = ops.spawn_holder(&netns)?;
        if let Some(pid_path) = new_pid_file
            && let Err(err) = write_pid_file_atomic(pid_path, pid)
        {
            ops.close_holder(holder);
            return Err(err);
        }
        let slot = Arc::new(Mutex::new(Some(LiveUnsharedInner {
            ops: Arc::clone(ops),
            netns,
            holder: Some(holder),
            holder_pid: pid,
            active_owner_id: self.owner_id,
            pending_owner_id: None,
            current_pid_file: new_pid_file.map(Path::to_path_buf),
            staged_pid_file: None,
            retired_pid_files: Vec::new(),
            pending_clear_pid_file: false,
        })));
        self.insert_slot(Box::from(tag), Arc::clone(&slot));
        Ok(slot)
    }

    pub fn commit_adoption(&self, prev_handoff: Option<&Self>, prev_old_stopped: bool) {
        let current_slots: Vec<SharedLiveSlot<Ops>> = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for slot in current_slots {
            let mut guard = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(inner) = guard.as_mut()
                && inner.pending_owner_id == Some(self.owner_id)
            {
                inner.active_owner_id = self.owner_id;
                inner.pending_owner_id = None;
                let pid = inner.holder_pid;
                if let Some(staged) = inner.staged_pid_file.take() {
                    inner.current_pid_file = Some(staged);
                } else if inner.pending_clear_pid_file {
                    inner.current_pid_file = None;
                }
                inner.pending_clear_pid_file = false;
                for old_p in inner.retired_pid_files.drain(..) {
                    remove_pid_file_if_matches(&old_p, pid);
                }
            }
        }
        if let Some(prev) = prev_handoff {
            prev.suppress_cleanup.store(false, Ordering::Release);
            if prev_old_stopped {
                prev.cleanup_owner();
            }
        }
    }

    pub fn cleanup_owner(&self) {
        if self.suppress_cleanup.load(Ordering::Acquire) {
            return;
        }
        let slots: Vec<SharedLiveSlot<Ops>> = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for slot in slots {
            let mut guard = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(inner) = guard.as_mut() {
                if inner.pending_owner_id == Some(self.owner_id) {
                    if let Some(staged) = inner.staged_pid_file.take() {
                        remove_pid_file_if_matches(&staged, inner.holder_pid);
                    }
                    inner.retired_pid_files.clear();
                    inner.pending_clear_pid_file = false;
                    inner.pending_owner_id = None;
                } else if inner.active_owner_id == self.owner_id {
                    *guard = None;
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub struct RealLinuxUnshareOps;

#[cfg(target_os = "linux")]
impl UnsharePlatformOps for RealLinuxUnshareOps {
    type Netns = std::os::fd::OwnedFd;
    type Holder = weneed_network_source::linux::NetnsHolderProcess;

    fn prepare_privilege(&self) -> io::Result<()> {
        let state = weneed_network_source::linux::probe_linux_userns_state()?;
        let need_enter = evaluate_unshare_privilege(UnsharePrivilegeInput::from_linux_state(&state))
            .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
        if need_enter {
            weneed_network_source::linux::enter_unprivileged_userns_main_thread()?;
        }
        Ok(())
    }

    fn create_netns(&self) -> io::Result<Self::Netns> {
        weneed_network_source::linux::create_unshared_netns(true)
    }

    fn spawn_holder(&self, netns: &Self::Netns) -> io::Result<(Self::Holder, u32)> {
        use std::os::fd::AsFd as _;
        let holder = weneed_network_source::linux::spawn_netns_holder_process(netns.as_fd())?;
        let pid = holder.pid();
        Ok((holder, pid))
    }

    fn is_holder_alive(&self, netns: &Self::Netns, holder: &Self::Holder, _pid: u32) -> bool {
        use std::os::fd::AsFd as _;
        weneed_network_source::linux::is_holder_alive_in_netns(holder.pid(), netns.as_fd())
    }

    fn duplicate_netns(&self, netns: &Self::Netns) -> io::Result<Self::Netns> {
        use std::os::fd::AsRawFd as _;
        weneed_network_source::linux::dup_fd_cloexec(netns.as_raw_fd(), 3)
    }

    fn close_holder(&self, mut holder: Self::Holder) {
        holder.terminate();
    }
}

#[cfg(target_os = "linux")]
pub type LinuxLiveRegistry = UnsharedRegistryHandle<RealLinuxUnshareOps>;

#[cfg(not(target_os = "linux"))]
pub struct NoopOps;

#[cfg(not(target_os = "linux"))]
impl UnsharePlatformOps for NoopOps {
    type Netns = ();
    type Holder = ();
    fn prepare_privilege(&self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "unshare is Linux-only"))
    }
    fn create_netns(&self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "unshare is Linux-only"))
    }
    fn spawn_holder(&self, _netns: &()) -> io::Result<((), u32)> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "unshare is Linux-only"))
    }
    fn is_holder_alive(&self, _netns: &(), _holder: &(), _pid: u32) -> bool {
        false
    }
    fn duplicate_netns(&self, _netns: &()) -> io::Result<()> {
        Ok(())
    }
    fn close_holder(&self, _holder: ()) {}
}

#[cfg(not(target_os = "linux"))]
pub type LinuxLiveRegistry = UnsharedRegistryHandle<NoopOps>;

#[derive(Clone)]
pub struct LinuxNetnsHandoffHandle {
    pub registry: Arc<LinuxLiveRegistry>,
}

thread_local! {
    static LINUX_NETNS_HANDOFF_STACK: RefCell<Vec<Option<Arc<LinuxLiveRegistry>>>> =
        const { RefCell::new(Vec::new()) };
}

pub struct LinuxNetnsHandoffGuard {
    pushed: bool,
    prev: Option<Arc<LinuxLiveRegistry>>,
    candidate: Option<Arc<LinuxLiveRegistry>>,
    old_stopped: bool,
    adopted: bool,
}

impl LinuxNetnsHandoffGuard {
    pub fn set_candidate(&mut self, next: Option<LinuxNetnsHandoffHandle>) {
        self.candidate = next.map(|h| h.registry);
    }

    pub fn mark_old_stopped(&mut self) {
        self.old_stopped = true;
    }

    pub fn mark_adopted(&mut self) {
        self.adopted = true;
        if let Some(cand) = &self.candidate {
            cand.commit_adoption(self.prev.as_deref(), self.old_stopped);
        } else if let Some(prev) = &self.prev {
            prev.suppress_cleanup.store(false, Ordering::Release);
            if self.old_stopped {
                prev.cleanup_owner();
            }
        }
    }
}

impl Drop for LinuxNetnsHandoffGuard {
    fn drop(&mut self) {
        if self.pushed {
            let _ = LINUX_NETNS_HANDOFF_STACK.try_with(|s| {
                let _ = s.borrow_mut().pop();
            });
        }
        if !self.adopted
            && let Some(prev) = &self.prev
        {
            prev.suppress_cleanup.store(false, Ordering::Release);
            if self.old_stopped {
                prev.cleanup_owner();
            }
        }
    }
}

#[must_use]
pub fn enter_linux_netns_handoff(
    handle: Option<&LinuxNetnsHandoffHandle>,
) -> LinuxNetnsHandoffGuard {
    let prev = handle.map(|h| {
        h.registry.suppress_cleanup.store(true, Ordering::Release);
        Arc::clone(&h.registry)
    });
    LINUX_NETNS_HANDOFF_STACK.with(|stack| {
        stack.borrow_mut().push(prev.clone());
    });
    LinuxNetnsHandoffGuard {
        pushed: true,
        prev,
        candidate: None,
        old_stopped: false,
        adopted: false,
    }
}

#[must_use]
pub fn current_linux_netns_handoff() -> Option<Arc<LinuxLiveRegistry>> {
    LINUX_NETNS_HANDOFF_STACK
        .try_with(|stack| stack.borrow().last().and_then(Clone::clone))
        .ok()
        .flatten()
}

/// Lifecycle role one runtime component holds over a (possibly shared) netns map
/// (`LinuxNetnsMap` on Linux; any map type in platform-independent tests).
///
/// Exactly one [`NetnsMapLease::Owner`] exists per built map: it is the only party
/// that runs the `unshare`/`pidFile` lifecycle (`materialize_all`, caller-handoff
/// capture) and `cleanup_all`. Components that reuse a map built by another owner —
/// standalone inbounds co-hosted on the Linux TUN runtime — hold a
/// [`NetnsMapLease::Shared`] lease: they resolve namespace handles from the same map
/// but never materialize or clean it, so the map is built once and cleaned once by
/// its owner, after the co-hosted users have been stopped.
pub enum NetnsMapLease<M> {
    Owner(M),
    Shared(M),
}

impl<M> NetnsMapLease<M> {
    /// Reuses `shared` (borrowing its owner's lifecycle) when another owner already
    /// built the map; otherwise builds a new map and becomes its owner.
    ///
    /// # Errors
    /// Propagates any error returned by `build` when constructing a new owned map.
    pub fn acquire<E>(
        shared: Option<M>,
        build: impl FnOnce() -> Result<M, E>,
    ) -> Result<Self, E> {
        match shared {
            Some(map) => Ok(Self::Shared(map)),
            None => build().map(Self::Owner),
        }
    }

    pub const fn map(&self) -> &M {
        match self {
            Self::Owner(map) | Self::Shared(map) => map,
        }
    }

    pub const fn map_mut(&mut self) -> &mut M {
        match self {
            Self::Owner(map) | Self::Shared(map) => map,
        }
    }

    /// The map only when this lease owns its lifecycle.
    pub const fn owned(&self) -> Option<&M> {
        match self {
            Self::Owner(map) => Some(map),
            Self::Shared(_) => None,
        }
    }

    #[cfg(test)]
    pub const fn is_owner(&self) -> bool {
        matches!(self, Self::Owner(_))
    }

    /// Runs a lifecycle step (materialize / cleanup / handoff capture) only for the owner.
    pub fn if_owner<R>(&self, step: impl FnOnce(&M) -> R) -> Option<R> {
        self.owned().map(step)
    }
}

/// Live Linux TUN selection uses registered identities instead of configured names.
#[must_use]
pub fn tun_excluded_ifnames(
    tuns: &[weneed_config_adapter::NativeTunPlan],
    dial_ns: Option<&str>,
) -> Arc<[Box<str>]> {
    #[cfg(target_os = "linux")]
    if current_linux_external_excluded_ifname().is_some_and(|slot| slot.get().is_some()) {
        return Arc::from([]);
    }
    tuns.iter()
        .filter(|tun| !cfg!(target_os = "linux") || tun.netns() == dial_ns)
        .filter_map(|tun| tun.interface_name().map(Box::from))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockUnshareOps {
        next_netns_id: AtomicU64,
        next_pid: AtomicU64,
        alive_pids: Mutex<Vec<u32>>,
        closed_pids: Mutex<Vec<u32>>,
    }

    impl MockUnshareOps {
        fn new() -> Self {
            Self {
                next_netns_id: AtomicU64::new(1),
                next_pid: AtomicU64::new(50_000),
                alive_pids: Mutex::new(Vec::new()),
                closed_pids: Mutex::new(Vec::new()),
            }
        }
    }

    impl UnsharePlatformOps for MockUnshareOps {
        type Netns = u64;
        type Holder = u32;

        fn prepare_privilege(&self) -> io::Result<()> {
            Ok(())
        }

        fn create_netns(&self) -> io::Result<u64> {
            Ok(self.next_netns_id.fetch_add(1, Ordering::Relaxed))
        }

        fn spawn_holder(&self, _netns: &u64) -> io::Result<(u32, u32)> {
            let pid = u32::try_from(self.next_pid.fetch_add(1, Ordering::Relaxed)).unwrap_or(50_000);
            self.alive_pids.lock().unwrap().push(pid);
            Ok((pid, pid))
        }

        fn is_holder_alive(&self, _netns: &u64, _holder: &u32, pid: u32) -> bool {
            self.alive_pids.lock().unwrap().contains(&pid)
        }

        fn duplicate_netns(&self, netns: &u64) -> io::Result<u64> {
            Ok(*netns)
        }

        fn close_holder(&self, holder: u32) {
            self.alive_pids.lock().unwrap().retain(|p| *p != holder);
            self.closed_pids.lock().unwrap().push(holder);
        }
    }

    #[test]
    fn unshare_checks_capabilities_user_namespace_and_thread_count() {
        assert_eq!(
            evaluate_unshare_privilege(UnsharePrivilegeInput {
                capabilities: UnshareCapabilityLevel::CapSysAdmin,
                in_unprivileged_userns: false,
                threads: 8,
            }),
            Ok(false)
        );
        assert_eq!(
            evaluate_unshare_privilege(UnsharePrivilegeInput {
                capabilities: UnshareCapabilityLevel::CompletelyUnprivileged,
                in_unprivileged_userns: true,
                threads: 8,
            }),
            Ok(false)
        );
        assert_eq!(
            evaluate_unshare_privilege(UnsharePrivilegeInput {
                capabilities: UnshareCapabilityLevel::CompletelyUnprivileged,
                in_unprivileged_userns: false,
                threads: 1,
            }),
            Ok(true)
        );
        assert!(
            evaluate_unshare_privilege(UnsharePrivilegeInput {
                capabilities: UnshareCapabilityLevel::PartialWithoutSysAdmin,
                in_unprivileged_userns: false,
                threads: 1,
            })
            .is_err()
        );
        assert!(
            evaluate_unshare_privilege(UnsharePrivilegeInput {
                capabilities: UnshareCapabilityLevel::CompletelyUnprivileged,
                in_unprivileged_userns: false,
                threads: 2,
            })
            .is_err()
        );
        assert!(
            evaluate_unshare_privilege(UnsharePrivilegeInput {
                capabilities: UnshareCapabilityLevel::Other,
                in_unprivileged_userns: false,
                threads: 1,
            })
            .is_err()
        );
    }

    #[test]
    fn reload_reuses_live_holder_migrates_pid_file_and_preserves_on_rollback() {
        let dir = std::env::temp_dir().join(format!("weneed-netns-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pid_a = dir.join("a.pid");
        let pid_b = dir.join("b.pid");

        let ops = Arc::new(MockUnshareOps::new());
        let reg1 = Arc::new(UnsharedRegistryHandle::new(1));
        let slot1 = reg1.materialize_tag(&ops, "iso", Some(&pid_a), None).unwrap();
        let (ns1, pid1) = {
            let g = slot1.lock().unwrap();
            let inner = g.as_ref().unwrap();
            (inner.netns, inner.holder_pid)
        };
        assert_eq!(std::fs::read_to_string(&pid_a).unwrap().trim(), pid1.to_string());

        // Candidate 2 starts with pid_b, then fails and cleans up -> old pid_a & holder preserved!
        let reg_fail = Arc::new(UnsharedRegistryHandle::new(2));
        reg1.suppress_cleanup.store(true, Ordering::Release);
        let slot_fail = reg_fail
            .materialize_tag(&ops, "iso", Some(&pid_b), Some(&reg1))
            .unwrap();
        assert_eq!(slot_fail.lock().unwrap().as_ref().unwrap().netns, ns1);
        assert!(pid_b.exists());
        assert!(pid_a.exists());
        reg_fail.cleanup_owner();
        reg1.suppress_cleanup.store(false, Ordering::Release);
        assert!(!pid_b.exists(), "failed candidate must remove staged pid_b");
        assert!(pid_a.exists(), "failed candidate must preserve old pid_a");

        // Candidate 3 migrates pid_a -> pid_b and commits adoption; old cleanup does not kill holder.
        let reg3 = Arc::new(UnsharedRegistryHandle::new(3));
        reg1.suppress_cleanup.store(true, Ordering::Release);
        let slot3 = reg3
            .materialize_tag(&ops, "iso", Some(&pid_b), Some(&reg1))
            .unwrap();
        assert_eq!(slot3.lock().unwrap().as_ref().unwrap().netns, ns1);
        assert_eq!(slot3.lock().unwrap().as_ref().unwrap().holder_pid, pid1);
        reg3.commit_adoption(Some(&reg1), false);
        assert!(!pid_a.exists(), "successful migration must unlink old pid_a");
        assert_eq!(std::fs::read_to_string(&pid_b).unwrap().trim(), pid1.to_string());

        reg1.cleanup_owner();
        assert!(ops.alive_pids.lock().unwrap().contains(&pid1));

        // Candidate 4 drops pidFile (B -> None) and reuses holder.
        let reg4 = Arc::new(UnsharedRegistryHandle::new(4));
        let slot4 = reg4.materialize_tag(&ops, "iso", None, Some(&reg3)).unwrap();
        assert_eq!(slot4.lock().unwrap().as_ref().unwrap().netns, ns1);
        reg4.commit_adoption(Some(&reg3), true);
        assert!(!pid_b.exists(), "B -> None migration must remove pid_b");
        assert!(ops.alive_pids.lock().unwrap().contains(&pid1));

        // Final shutdown terminates holder.
        reg4.cleanup_owner();
        assert!(ops.closed_pids.lock().unwrap().contains(&pid1));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Platform-independent stand-in for `LinuxNetnsMap`: one `unshare` namespace tag
    /// backed by the real `UnsharedRegistryHandle` holder lifecycle and mock OS ops.
    #[derive(Clone)]
    struct MockNetnsMap {
        ops: Arc<MockUnshareOps>,
        registry: Arc<UnsharedRegistryHandle<MockUnshareOps>>,
        handle_slot: Arc<Mutex<Option<SharedLiveSlot<MockUnshareOps>>>>,
    }

    impl MockNetnsMap {
        fn from_config(
            ops: &Arc<MockUnshareOps>,
            owner_id: u64,
            builds: &AtomicU64,
        ) -> Self {
            builds.fetch_add(1, Ordering::Relaxed);
            Self {
                ops: Arc::clone(ops),
                registry: Arc::new(UnsharedRegistryHandle::new(owner_id)),
                handle_slot: Arc::new(Mutex::new(None)),
            }
        }

        fn materialize_all(&self) -> io::Result<()> {
            let slot = self.registry.materialize_tag(&self.ops, "iso", None, None)?;
            *self.handle_slot.lock().unwrap() = Some(slot);
            Ok(())
        }

        fn cleanup_all(&self) {
            *self.handle_slot.lock().unwrap() = None;
            self.registry.cleanup_owner();
        }
    }

    /// Mirrors the netns steps of one co-hostable raw core: owner-only materialize at
    /// start, then (on shutdown) owner-only cleanup. Returns whether this lease ran them.
    fn run_raw_core_netns_lifecycle(lease: &NetnsMapLease<MockNetnsMap>) -> (bool, bool) {
        let materialized = lease
            .if_owner(MockNetnsMap::materialize_all)
            .transpose()
            .unwrap()
            .is_some();
        let cleaned = lease.if_owner(MockNetnsMap::cleanup_all).is_some();
        (materialized, cleaned)
    }

    #[test]
    fn netns_map_lease_builds_once_and_cleans_once_for_tun_and_cohosted_inbounds() {
        let ops = Arc::new(MockUnshareOps::new());
        let builds = AtomicU64::new(0);

        // Linux TUN runtime builds and owns the map.
        let tun = NetnsMapLease::acquire(None, || {
            Ok::<_, &'static str>(MockNetnsMap::from_config(&ops, 1, &builds))
        })
        .unwrap();
        assert!(tun.is_owner());
        // Co-hosted inbounds are prepared twice (prepare-time dry run and start-time
        // builder); both must reuse the TUN map instead of building their own.
        let shared_from_tun = || Some(tun.map().clone());
        let dry_run = NetnsMapLease::acquire(shared_from_tun(), || {
            Ok::<_, &'static str>(MockNetnsMap::from_config(&ops, 2, &builds))
        })
        .unwrap();
        let cohosted = NetnsMapLease::acquire(shared_from_tun(), || {
            Ok::<_, &'static str>(MockNetnsMap::from_config(&ops, 3, &builds))
        })
        .unwrap();
        assert_eq!(builds.load(Ordering::Relaxed), 1, "map must be built exactly once");
        assert!(!dry_run.is_owner() && !cohosted.is_owner());
        assert!(Arc::ptr_eq(&cohosted.map().registry, &tun.map().registry));
        drop(dry_run);

        // TUN owner start: exactly one unshare holder.
        tun.if_owner(MockNetnsMap::materialize_all).transpose().unwrap();
        assert_eq!(ops.alive_pids.lock().unwrap().len(), 1);
        let holder = ops.alive_pids.lock().unwrap()[0];

        // Co-hosted start + shutdown must neither re-unshare nor clean the shared map.
        assert_eq!(run_raw_core_netns_lifecycle(&cohosted), (false, false));
        assert_eq!(*ops.alive_pids.lock().unwrap(), vec![holder]);
        assert!(ops.closed_pids.lock().unwrap().is_empty());
        assert!(cohosted.map().handle_slot.lock().unwrap().is_some());
        // Co-hosted users stop (and drop) before the owner cleans up.
        drop(cohosted);
        assert_eq!(*ops.alive_pids.lock().unwrap(), vec![holder]);

        // TUN owner shutdown: holder closed exactly once.
        assert!(tun.if_owner(MockNetnsMap::cleanup_all).is_some());
        assert!(ops.alive_pids.lock().unwrap().is_empty());
        assert_eq!(*ops.closed_pids.lock().unwrap(), vec![holder]);
        drop(tun);
        assert_eq!(*ops.closed_pids.lock().unwrap(), vec![holder]);
        assert_eq!(builds.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn netns_map_lease_without_shared_map_keeps_standalone_ownership() {
        let ops = Arc::new(MockUnshareOps::new());
        let builds = AtomicU64::new(0);

        // Standalone (non co-hosted) raw core: owns its own map and lifecycle.
        let standalone = NetnsMapLease::acquire(None, || {
            Ok::<_, &'static str>(MockNetnsMap::from_config(&ops, 7, &builds))
        })
        .unwrap();
        assert!(standalone.is_owner());
        assert_eq!(run_raw_core_netns_lifecycle(&standalone), (true, true));
        assert_eq!(builds.load(Ordering::Relaxed), 1);
        assert_eq!(ops.closed_pids.lock().unwrap().len(), 1);
        assert!(ops.alive_pids.lock().unwrap().is_empty());

        // Build failures propagate and leave no lease behind.
        let failed: Result<NetnsMapLease<MockNetnsMap>, &str> =
            NetnsMapLease::acquire(None, || Err("netns preparation failed"));
        assert!(matches!(failed, Err("netns preparation failed")));

        // A shared lease never invokes the builder.
        let mut shared = NetnsMapLease::acquire(Some(standalone.map().clone()), || {
            Err::<MockNetnsMap, &str>("must not build")
        })
        .unwrap();
        assert!(shared.owned().is_none());
        assert!(Arc::ptr_eq(&shared.map_mut().registry, &standalone.map().registry));
    }
}

#[cfg(target_os = "linux")]
pub struct LinuxNetnsHandle {
    kind: LinuxNetnsHandleKind,
}

#[cfg(target_os = "linux")]
impl std::fmt::Debug for LinuxNetnsHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.kind {
            LinuxNetnsHandleKind::Existing(_) => f.write_str("LinuxNetnsHandle::Existing"),
            LinuxNetnsHandleKind::Unshare { pid_file, .. } => f
                .debug_struct("LinuxNetnsHandle::Unshare")
                .field("pid_file", pid_file)
                .finish_non_exhaustive(),
        }
    }
}

#[cfg(target_os = "linux")]
enum LinuxNetnsHandleKind {
    Existing(std::os::fd::OwnedFd),
    Unshare {
        tag: Box<str>,
        pid_file: Option<Box<str>>,
        ops: Arc<RealLinuxUnshareOps>,
        registry: Arc<LinuxLiveRegistry>,
        handoff_prev: Arc<std::sync::Mutex<Option<Arc<LinuxLiveRegistry>>>>,
        slot: std::sync::Mutex<Option<SharedLiveSlot<RealLinuxUnshareOps>>>,
    },
}

#[cfg(target_os = "linux")]
impl LinuxNetnsHandle {
    /// Opens an existing Linux network namespace file and verifies userns compatibility.
    ///
    /// # Errors
    /// Returns an `io::Error` if opening the netns file or userns verification fails.
    pub fn existing(path: &str) -> std::io::Result<Self> {
        use std::os::fd::AsFd as _;
        let fd = weneed_network_source::linux::open_netns_file(path)?;
        weneed_network_source::linux::verify_netns_compatible_with_current_userns(fd.as_fd())?;
        Ok(Self {
            kind: LinuxNetnsHandleKind::Existing(fd),
        })
    }

    #[must_use]
    pub fn unshare(
        tag: Box<str>,
        pid_file: Option<Box<str>>,
        ops: Arc<RealLinuxUnshareOps>,
        registry: Arc<LinuxLiveRegistry>,
        handoff_prev: Arc<std::sync::Mutex<Option<Arc<LinuxLiveRegistry>>>>,
    ) -> Self {
        Self {
            kind: LinuxNetnsHandleKind::Unshare {
                tag,
                pid_file,
                ops,
                registry,
                handoff_prev,
                slot: std::sync::Mutex::new(None),
            },
        }
    }

    /// Ensures an unshared namespace handle is materialized before running callbacks inside it.
    ///
    /// # Errors
    /// Propagates any `io::Error` from namespace creation, holder spawn, or PID file management.
    pub fn materialize(&self) -> std::io::Result<()> {
        match &self.kind {
            LinuxNetnsHandleKind::Existing(_) => Ok(()),
            LinuxNetnsHandleKind::Unshare {
                tag,
                pid_file,
                ops,
                registry,
                handoff_prev,
                slot,
            } => {
                let mut guard = slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let prev = handoff_prev
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let pid_path = pid_file.as_deref().map(std::path::Path::new);
                let live_slot = registry.materialize_tag(ops, tag, pid_path, prev.as_deref())?;
                *guard = Some(live_slot);
                Ok(())
            }
        }
    }

    /// Runs `f` inside this network namespace.
    ///
    /// # Errors
    /// Returns an `io::Error` if materializing, duplicating, entering the netns, or `f` fails.
    pub fn run<T, F>(&self, f: F) -> std::io::Result<T>
    where
        T: Send,
        F: FnOnce() -> std::io::Result<T> + Send,
    {
        use std::os::fd::{AsFd as _, AsRawFd as _};
        match &self.kind {
            LinuxNetnsHandleKind::Existing(fd) => {
                weneed_network_source::linux::run_in_netns_fd(fd.as_fd(), f)
            }
            LinuxNetnsHandleKind::Unshare { slot, .. } => {
                self.materialize()?;
                let dup = {
                    let guard = slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let shared = guard.as_ref().ok_or_else(|| {
                        std::io::Error::other("unshared Linux netns state missing")
                    })?;
                    let inner_guard = shared
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let inner = inner_guard.as_ref().ok_or_else(|| {
                        std::io::Error::other("unshared Linux netns live slot missing")
                    })?;
                    weneed_network_source::linux::dup_fd_cloexec(inner.netns.as_raw_fd(), 3)?
                };
                weneed_network_source::linux::run_in_netns_fd(dup.as_fd(), f)
            }
        }
    }

    pub fn cleanup(&self) {
        if let LinuxNetnsHandleKind::Unshare { slot, .. } = &self.kind {
            let mut guard = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = None;
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxNetnsMapError(pub &'static str);

#[cfg(target_os = "linux")]
impl std::fmt::Display for LinuxNetnsMapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

#[cfg(target_os = "linux")]
impl std::error::Error for LinuxNetnsMapError {}

#[cfg(target_os = "linux")]
static NEXT_LINUX_NETNS_OWNER_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct LinuxNetnsMap {
    named: std::collections::BTreeMap<Box<str>, Arc<LinuxNetnsHandle>>,
    ad_hoc: Arc<std::sync::Mutex<std::collections::BTreeMap<Box<str>, Arc<LinuxNetnsHandle>>>>,
    registry: Arc<LinuxLiveRegistry>,
    handoff_prev: Arc<std::sync::Mutex<Option<Arc<LinuxLiveRegistry>>>>,
}

#[cfg(target_os = "linux")]
impl Default for LinuxNetnsMap {
    fn default() -> Self {
        let owner_id = NEXT_LINUX_NETNS_OWNER_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self {
            named: std::collections::BTreeMap::new(),
            ad_hoc: Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
            registry: Arc::new(LinuxLiveRegistry::new(owner_id)),
            handoff_prev: Arc::new(std::sync::Mutex::new(current_linux_netns_handoff())),
        }
    }
}

#[cfg(target_os = "linux")]
std::thread_local! {
    static LINUX_NETNS_MAP_SCOPE: std::cell::RefCell<Option<LinuxNetnsMap>> =
        const { std::cell::RefCell::new(None) };
    static LINUX_EXTERNAL_EXCLUDED_IFNAME_SCOPE: std::cell::RefCell<Option<LinuxTunExclusionSlot>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(target_os = "linux")]
pub struct LinuxNetnsMapScopeGuard {
    prev: Option<LinuxNetnsMap>,
}

#[cfg(target_os = "linux")]
impl Drop for LinuxNetnsMapScopeGuard {
    fn drop(&mut self) {
        LINUX_NETNS_MAP_SCOPE.with(|slot| {
            *slot.borrow_mut() = self.prev.take();
        });
    }
}

#[cfg(target_os = "linux")]
#[must_use]
pub fn enter_linux_netns_map_scope(map: &LinuxNetnsMap) -> LinuxNetnsMapScopeGuard {
    let prev = LINUX_NETNS_MAP_SCOPE.with(|slot| slot.borrow_mut().replace(map.clone()));
    LinuxNetnsMapScopeGuard { prev }
}

/// The netns map published by the enclosing [`enter_linux_netns_map_scope`] (the Linux
/// TUN runtime's single map while it prepares its `PreparedTunCore`), sharing its
/// handles, registry and handoff state with the owner.
#[cfg(target_os = "linux")]
#[must_use]
pub fn current_linux_netns_map() -> Option<LinuxNetnsMap> {
    LINUX_NETNS_MAP_SCOPE.with(|slot| slot.borrow().clone())
}

#[cfg(target_os = "linux")]
fn current_linux_netns_id() -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let ns = std::fs::metadata("/proc/thread-self/ns/net").ok()?;
    Some((ns.dev(), ns.ino()))
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct LinuxTunInterfaceId {
    namespace: Option<(u64, u64)>,
    netns: Option<Arc<LinuxNetnsHandle>>,
    index: Option<u32>,
    name: Box<str>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct LinuxTunExclusions(Vec<LinuxTunInterfaceId>);

#[cfg(target_os = "linux")]
impl LinuxTunExclusions {
    pub fn register(&mut self, netns: Option<&Arc<LinuxNetnsHandle>>, name: &str) {
        use weneed_network_source::linux::if_name_to_index;
        let probe = || Ok((current_linux_netns_id(), if_name_to_index(name).ok()));
        let (namespace, index) = netns.map_or_else(probe, |ns| ns.run(probe)).unwrap_or_default();
        self.0.push(LinuxTunInterfaceId {
            namespace,
            netns: netns.cloned(),
            index,
            name: name.into(),
        });
    }

    #[must_use]
    pub fn contains(&self, netns: Option<&Arc<LinuxNetnsHandle>>, index: u32, name: &str) -> bool {
        self.contains_in_namespace(current_linux_netns_id(), netns, index, name)
    }

    pub fn mark_tunnels(
        &self,
        netns: Option<&Arc<LinuxNetnsHandle>>,
        snapshot: &mut weneed_network_source::host_routes::HostRoutingSnapshot,
    ) {
        let ns_id = current_linux_netns_id();
        for iface in &mut snapshot.interfaces {
            iface.is_tunnel |= self.contains_in_namespace(ns_id, netns, iface.index, &iface.name);
        }
    }

    fn contains_in_namespace(
        &self,
        ns_id: Option<(u64, u64)>,
        netns: Option<&Arc<LinuxNetnsHandle>>,
        index: u32,
        name: &str,
    ) -> bool {
        self.0.iter()
            .filter(|tun| match (tun.namespace.zip(ns_id), tun.netns.as_ref().zip(netns)) {
                (Some((a, b)), _) => a == b,
                (None, Some((a, b))) => Arc::ptr_eq(a, b),
                (None, None) => tun.netns.is_none() && netns.is_none(),
            })
            .any(|tun| match (tun.index, index) {
                (Some(id), 1..) => id == index,
                _ => tun.name.as_ref() == name,
            })
    }
}

#[cfg(target_os = "linux")]
pub type LinuxTunExclusionSlot = Arc<std::sync::OnceLock<LinuxTunExclusions>>;

#[cfg(target_os = "linux")]
pub struct LinuxExcludedIfnameScopeGuard {
    prev: Option<LinuxTunExclusionSlot>,
}

#[cfg(target_os = "linux")]
impl Drop for LinuxExcludedIfnameScopeGuard {
    fn drop(&mut self) {
        LINUX_EXTERNAL_EXCLUDED_IFNAME_SCOPE.with(|slot| {
            *slot.borrow_mut() = self.prev.take();
        });
    }
}

#[cfg(target_os = "linux")]
#[must_use]
pub fn enter_linux_external_excluded_ifname_scope(
    slot: &LinuxTunExclusionSlot,
) -> LinuxExcludedIfnameScopeGuard {
    let prev = LINUX_EXTERNAL_EXCLUDED_IFNAME_SCOPE
        .with(|cell| cell.borrow_mut().replace(Arc::clone(slot)));
    LinuxExcludedIfnameScopeGuard { prev }
}

#[cfg(target_os = "linux")]
#[must_use]
pub fn current_linux_external_excluded_ifname() -> Option<LinuxTunExclusionSlot> {
    LINUX_EXTERNAL_EXCLUDED_IFNAME_SCOPE.with(|slot| slot.borrow().clone())
}

/// Resolves `spec` using the active scoped netns map or a freshly constructed one from `config`.
///
/// # Errors
/// Returns [`LinuxNetnsMapError`] if building the map or opening the referenced namespace fails.
#[cfg(target_os = "linux")]
pub fn resolve_linux_netns_for_config(
    config: &weneed_config_adapter::CoreConfigPlan,
    spec: &str,
) -> Result<Arc<LinuxNetnsHandle>, LinuxNetnsMapError> {
    if let Some(scoped) = LINUX_NETNS_MAP_SCOPE.with(|slot| slot.borrow().clone()) {
        return scoped.resolve(spec);
    }
    LinuxNetnsMap::from_config(config)?.resolve(spec)
}

#[cfg(target_os = "linux")]
impl LinuxNetnsMap {
    /// Builds a [`LinuxNetnsMap`] from declared `general.networkNamespaces` entries in `config`.
    ///
    /// # Errors
    /// Returns [`LinuxNetnsMapError`] if any declared existing namespace cannot be opened.
    pub fn from_config(
        config: &weneed_config_adapter::CoreConfigPlan,
    ) -> Result<Self, LinuxNetnsMapError> {
        use weneed_config_adapter::NativeNetworkNamespaceKind;
        let owner_id =
            NEXT_LINUX_NETNS_OWNER_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ops = Arc::new(RealLinuxUnshareOps);
        let registry = Arc::new(LinuxLiveRegistry::new(owner_id));
        let handoff_prev = Arc::new(std::sync::Mutex::new(current_linux_netns_handoff()));
        let mut named = std::collections::BTreeMap::new();
        for ns in config.network_namespaces() {
            let handle = match &ns.kind {
                NativeNetworkNamespaceKind::Existing { path } => {
                    LinuxNetnsHandle::existing(path).map_err(|_| {
                        LinuxNetnsMapError("existing Linux network namespace open failed")
                    })?
                }
                NativeNetworkNamespaceKind::Unshare { pid_file } => LinuxNetnsHandle::unshare(
                    ns.tag.clone(),
                    pid_file.clone(),
                    Arc::clone(&ops),
                    Arc::clone(&registry),
                    Arc::clone(&handoff_prev),
                ),
            };
            named.insert(ns.tag.clone(), Arc::new(handle));
        }
        Ok(Self {
            named,
            ad_hoc: Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
            registry,
            handoff_prev,
        })
    }

    pub fn capture_caller_handoff(&self) {
        if let Some(prev) = current_linux_netns_handoff() {
            *self
                .handoff_prev
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(prev);
        }
    }

    #[must_use]
    pub fn handoff_handle(&self) -> LinuxNetnsHandoffHandle {
        LinuxNetnsHandoffHandle {
            registry: Arc::clone(&self.registry),
        }
    }

    /// Resolves a named or path-based Linux network namespace handle.
    ///
    /// # Errors
    /// Returns [`LinuxNetnsMapError`] if an ad-hoc namespace path cannot be opened.
    pub fn resolve(&self, spec: &str) -> Result<Arc<LinuxNetnsHandle>, LinuxNetnsMapError> {
        if let Some(existing) = self.named.get(spec) {
            return Ok(Arc::clone(existing));
        }
        let mut ad_hoc = self
            .ad_hoc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = ad_hoc.get(spec) {
            return Ok(Arc::clone(existing));
        }
        let path = weneed_config_adapter::resolve_linux_netns_path(spec);
        let handle = LinuxNetnsHandle::existing(&path)
            .map_err(|_| LinuxNetnsMapError("Linux network namespace open failed"))?;
        let arc = Arc::new(handle);
        ad_hoc.insert(Box::from(spec), Arc::clone(&arc));
        Ok(arc)
    }

    /// Materializes all declared namespaces, rolling back previously materialized entries on failure.
    ///
    /// # Errors
    /// Returns an `io::Error` if any namespace fails to materialize.
    pub fn materialize_all(&self) -> std::io::Result<()> {
        for handle in self.named.values() {
            if let Err(err) = handle.materialize() {
                self.cleanup_all();
                return Err(err);
            }
        }
        Ok(())
    }

    pub fn cleanup_all(&self) {
        for handle in self.named.values() {
            handle.cleanup();
        }
        self.registry.cleanup_owner();
    }
}
