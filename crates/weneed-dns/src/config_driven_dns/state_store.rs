// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cell::RefCell;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, TryLockError};
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock, RwLockReadGuard};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use aws_lc_rs::rand;
use weneed_config_adapter::NativeStatePlan;
use weneed_routing_core::IpSet;
use zeroize::Zeroizing;

use super::ConfiguredNetworkSpawnError;

const CACHE_MAGIC: &[u8; 5] = b"WNRS\x01";
const ANCHOR_MAGIC: &[u8; 5] = b"WNRA\x01";
const HMAC_TAG_LEN: usize = 32;
const HMAC_KEY_FILE: &str = "ruleset-hmac.key";
const MAX_URI_BYTES: usize = 16 * 1024;
const MAX_HEADER_VALUE_BYTES: usize = 8 * 1024;
const MAX_ANCHOR_BYTES: usize = 16 * 1024 * 1024;

pub struct StateStore {
    directory: PathBuf,
    // Generations share the profile lock, but never the right to publish selections.
    profile_lock: Arc<File>,
    writer: RwLock<WriterState>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriterState {
    Active,
    Suspended,
    Pending,
    Retired,
}

/// Held through selection persistence and notification, never by packet readers.
#[must_use]
pub struct SelectionPermit<'a> {
    _guard: RwLockReadGuard<'a, WriterState>,
}

impl StateStore {
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// # Errors
    /// Returns an error if this generation cannot commit a selection during or after handoff.
    pub fn begin_selection(&self) -> io::Result<SelectionPermit<'_>> {
        let guard = self.writer.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard != WriterState::Active {
            return Err(io::Error::other("inactive state writer"));
        }
        Ok(SelectionPermit { _guard: guard })
    }

    fn transition(&self, from: WriterState, to: WriterState) -> bool {
        let mut writer = self.writer.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *writer != from {
            return false;
        }
        *writer = to;
        true
    }

    fn pending_successor(&self) -> Arc<Self> {
        Arc::new(Self {
            directory: self.directory.clone(),
            profile_lock: Arc::clone(&self.profile_lock),
            writer: RwLock::new(WriterState::Pending),
        })
    }

    fn is_pending(&self) -> bool {
        *self.writer.read().unwrap_or_else(std::sync::PoisonError::into_inner) == WriterState::Pending
    }

    /// Drain any admitted commits and fence retained control handles on shutdown.
    pub fn retire_selections(&self) {
        *self.writer.write().unwrap_or_else(std::sync::PoisonError::into_inner) = WriterState::Retired;
    }
}

thread_local! {
    static HANDOFF_STACK: RefCell<Vec<Arc<StateStore>>> = const { RefCell::new(Vec::new()) };
}

pub struct StateStoreHandoffGuard {
    stores: Option<(Arc<StateStore>, Arc<StateStore>)>,
    // The thread-local handoff must be popped on the thread that entered it.
    _local: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl StateStoreHandoffGuard {
    fn take_stores(&mut self) -> Option<(Arc<StateStore>, Arc<StateStore>)> {
        let (previous, candidate) = self.stores.take()?;
        // During thread teardown the stack may already be gone. The writer rollback
        // must still run using the two strong references held by this guard.
        let _stack_cleanup = HANDOFF_STACK.try_with(|stack| {
            stack.borrow_mut().retain(|s| !Arc::ptr_eq(s, &candidate));
        });
        Some((previous, candidate))
    }

    /// Fence a failed candidate and give the recovery attempt a fresh writer.
    pub fn discard_candidate(&mut self) {
        if let Some((_, candidate)) = self.stores.as_mut() {
            candidate.retire_selections();
            let replacement = candidate.pending_successor();
            HANDOFF_STACK.with(|stack| {
                for entry in stack.borrow_mut().iter_mut() {
                    if Arc::ptr_eq(entry, candidate) {
                        *entry = Arc::clone(&replacement);
                    }
                }
            });
            *candidate = replacement;
        }
    }

    /// Promote only after the candidate has successfully started.
    ///
    /// # Errors
    /// Fails if the staged writer is no longer pending, leaving rollback active.
    pub fn commit(&mut self) -> io::Result<()> {
        if let Some((_, candidate)) = &self.stores
            && !candidate.transition(WriterState::Pending, WriterState::Active)
        {
            return Err(io::Error::other("state handoff writer is no longer pending"));
        }
        if let Some((previous, _)) = self.take_stores() {
            previous.retire_selections();
        }
        Ok(())
    }
}

impl Drop for StateStoreHandoffGuard {
    fn drop(&mut self) {
        if let Some((previous, candidate)) = self.take_stores() {
            // A failed candidate never gained write access. A stopped predecessor
            // stays retired even if startup failed after a full cutover.
            candidate.transition(WriterState::Pending, WriterState::Retired);
            previous.transition(WriterState::Suspended, WriterState::Active);
        }
    }
}

#[must_use]
pub fn enter_handoff(store: Option<Arc<StateStore>>) -> StateStoreHandoffGuard {
    let stores = store.and_then(|previous| {
        let candidate = previous.pending_successor();
        // Drain old writes before the candidate loads either file. No lock is
        // held across startup, which may need to join the old API runtime.
        if !previous.transition(WriterState::Active, WriterState::Suspended) {
            return None;
        }
        HANDOFF_STACK.with(|stack| stack.borrow_mut().push(Arc::clone(&candidate)));
        Some((previous, candidate))
    });
    StateStoreHandoffGuard { stores, _local: std::marker::PhantomData }
}

/// Reuses the candidate generation's [`StateStore`] on the handoff thread when
/// its canonical profile directory matches, or opens and locks a new store.
///
/// # Errors
/// Returns [`ConfiguredNetworkSpawnError`] if creating, validating, or locking
/// the profile state directory fails.
pub fn open_or_reuse(
    plan: &NativeStatePlan,
) -> Result<Arc<StateStore>, ConfiguredNetworkSpawnError> {
    let digest = digest(&SHA256, plan.profile_id().as_bytes());
    let mut namespace = String::from("profile-");
    append_hex(&mut namespace, digest.as_ref());
    if let Ok(canon_root) = fs::canonicalize(plan.directory()) {
        let candidate = canon_root.join(&namespace);
        let reused = HANDOFF_STACK.with(|stack| {
            stack
                .borrow()
                .iter()
                .rev()
                .find(|store| store.directory() == candidate && store.is_pending())
                .cloned()
        });
        if let Some(store) = reused {
            return Ok(store);
        }
    }
    open(plan).map(Arc::new)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleSetKeyError {
    InsecurePermissions,
    Redirected,
    Io,
}

/// Process-lifetime or persisted 32-byte HMAC-SHA256 key for baseline and cache integrity.
pub struct HmacKey {
    bytes: Zeroizing<[u8; 32]>,
}

impl HmacKey {
    /// Generates a fresh process-local CSPRNG key for stateless (`state.enabled: false`) mode.
    ///
    /// # Errors
    /// Returns [`RuleSetKeyError::Io`] if the operating system CSPRNG fails.
    pub fn ephemeral() -> Result<Self, RuleSetKeyError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rand::fill(bytes.as_mut()).map_err(|_| RuleSetKeyError::Io)?;
        Ok(Self { bytes })
    }

    /// Loads `<state_dir>/ruleset-hmac.key` with strict permission and symlink checks,
    /// or atomically creates a new `0600` random key if absent.
    ///
    /// # Errors
    /// Returns [`RuleSetKeyError::Redirected`] if the key path is a symlink/reparse point
    /// or non-regular file, [`RuleSetKeyError::InsecurePermissions`] if file permissions
    /// are overly broad or creation is denied, or [`RuleSetKeyError::Io`] on I/O or RNG failure.
    pub fn load_or_create(state_dir: &Path) -> Result<Self, RuleSetKeyError> {
        let key_path = state_dir.join(HMAC_KEY_FILE);
        match fs::symlink_metadata(&key_path) {
            Ok(metadata) => {
                if !metadata.is_file() || redirected(&metadata) {
                    return Err(RuleSetKeyError::Redirected);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    if metadata.permissions().mode() & 0o077 != 0 {
                        return Err(RuleSetKeyError::InsecurePermissions);
                    }
                }
                let mut file = OpenOptions::new()
                    .read(true)
                    .open(&key_path)
                    .map_err(|_| RuleSetKeyError::Io)?;
                let mut raw = Zeroizing::new(Vec::with_capacity(32));
                std::io::Read::by_ref(&mut file)
                    .take(64)
                    .read_to_end(&mut raw)
                    .map_err(|_| RuleSetKeyError::Io)?;
                if raw.len() == 32 {
                    let mut bytes = Zeroizing::new([0u8; 32]);
                    bytes.copy_from_slice(&raw);
                    return Ok(Self { bytes });
                }
                // Corrupt/truncated key rotates cleanly to a fresh 0600 key (old cache degrades cleanly).
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(RuleSetKeyError::Io),
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        rand::fill(bytes.as_mut()).map_err(|_| RuleSetKeyError::Io)?;
        write_atomic_file(&key_path, bytes.as_ref(), true).map_err(|err| {
            if err.kind() == io::ErrorKind::PermissionDenied {
                RuleSetKeyError::InsecurePermissions
            } else {
                RuleSetKeyError::Io
            }
        })?;
        Ok(Self { bytes })
    }

    fn signing_key(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, self.bytes.as_ref())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CachedRuleSetRecord {
    pub final_uri: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub path_dns_digest: [u8; 32],
    pub payload: Vec<u8>,
}

#[derive(Debug)]
pub enum CacheReadOutcome {
    Hit(CachedRuleSetRecord),
    Miss,
    CorruptOrTampered,
}

/// Opens and exclusively locks the profile state directory for `plan`.
///
/// # Errors
/// Returns [`ConfiguredNetworkSpawnError::StateDirectory`] if the state directory
/// cannot be created or fails redirect checks, [`ConfiguredNetworkSpawnError::StateBusy`]
/// if another owner holds the lock, or [`ConfiguredNetworkSpawnError::StateLock`] if the
/// lock file fails validation, permissions, or I/O.
pub fn open(plan: &NativeStatePlan) -> Result<StateStore, ConfiguredNetworkSpawnError> {
    let digest = digest(&SHA256, plan.profile_id().as_bytes());
    let mut namespace = String::from("profile-");
    append_hex(&mut namespace, digest.as_ref());
    create_directory(plan.directory())?;
    let root = fs::canonicalize(plan.directory())
        .map_err(|_| ConfiguredNetworkSpawnError::StateDirectory)?;
    let directory = root.join(namespace);
    create_directory(&directory)?;
    let metadata = fs::symlink_metadata(&directory)
        .map_err(|_| ConfiguredNetworkSpawnError::StateDirectory)?;
    if !metadata.is_dir() || redirected(&metadata) {
        return Err(ConfiguredNetworkSpawnError::StateDirectory);
    }
    let lock = directory.join("owner.lock");
    if fs::symlink_metadata(&lock)
        .is_ok_and(|metadata| !metadata.is_file() || redirected(&metadata))
    {
        return Err(ConfiguredNetworkSpawnError::StateLock);
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options
        .open(lock)
        .map_err(|_| ConfiguredNetworkSpawnError::StateLock)?;
    let metadata = file
        .metadata()
        .map_err(|_| ConfiguredNetworkSpawnError::StateLock)?;
    if !metadata.is_file() || redirected(&metadata) {
        return Err(ConfiguredNetworkSpawnError::StateLock);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(ConfiguredNetworkSpawnError::StateLock);
        }
    }
    file.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => ConfiguredNetworkSpawnError::StateBusy,
        TryLockError::Error(_) => ConfiguredNetworkSpawnError::StateLock,
    })?;
    Ok(StateStore {
        directory,
        profile_lock: Arc::new(file),
        writer: RwLock::new(WriterState::Active),
    })
}

#[must_use]
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let sum = digest(&SHA256, bytes);
    let mut out = [0_u8; 32];
    for (dst, &src) in out.iter_mut().zip(sum.as_ref()) {
        *dst = src;
    }
    out
}

/// Computes the deterministic default cache file inside `<state_dir>/rulesets`,
/// verifying canonical containment so it can never escape `state_dir`.
///
/// # Errors
/// Returns an [`io::Error`] if creating or canonicalizing the cache directory fails
/// or if the resolved path escapes `state_dir` or contains parent traversal.
pub fn default_rule_set_cache_path(
    state_dir: &Path,
    canonical_url: &str,
    fetch_identity: &[u8],
) -> io::Result<PathBuf> {
    let mut mac_input = Vec::with_capacity(canonical_url.len() + 1 + fetch_identity.len());
    mac_input.extend_from_slice(canonical_url.as_bytes());
    mac_input.push(0);
    mac_input.extend_from_slice(fetch_identity);
    let hex = hex_encode(&sha256_bytes(&mac_input));
    let sub = state_dir.join("rulesets");
    create_mode_dir(&sub)?;
    let canonical_root = fs::canonicalize(state_dir)?;
    let canonical_sub = fs::canonicalize(&sub)?;
    if !canonical_sub.starts_with(&canonical_root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "rule set cache subdir escaped state directory",
        ));
    }
    let candidate = canonical_sub.join(format!("{hex}.bin"));
    ensure_no_parent_traversal(&candidate)?;
    Ok(candidate)
}

#[must_use]
pub fn read_rule_set_cache(
    hmac_key: &HmacKey,
    path: &Path,
    canonical_url: &str,
    fetch_identity: &[u8],
    max_payload_bytes: u64,
) -> CacheReadOutcome {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return CacheReadOutcome::Miss;
    };
    if !metadata.is_file() || redirected(&metadata) {
        return CacheReadOutcome::CorruptOrTampered;
    }
    let max_file = max_payload_bytes.saturating_add(64 * 1024);
    if metadata.len() > max_file || metadata.len() < (CACHE_MAGIC.len() + HMAC_TAG_LEN) as u64 {
        return CacheReadOutcome::CorruptOrTampered;
    }
    let Ok(mut file) = File::open(path) else {
        return CacheReadOutcome::CorruptOrTampered;
    };
    let mut buf = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    if std::io::Read::by_ref(&mut file)
        .take(max_file.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > max_file
    {
        return CacheReadOutcome::CorruptOrTampered;
    }
    if buf.len() < CACHE_MAGIC.len() + HMAC_TAG_LEN || !buf.starts_with(CACHE_MAGIC) {
        return CacheReadOutcome::CorruptOrTampered;
    }
    let Some(body_len) = buf.len().checked_sub(HMAC_TAG_LEN) else {
        return CacheReadOutcome::CorruptOrTampered;
    };
    let Some((body, mac_tag)) = buf.split_at_checked(body_len) else {
        return CacheReadOutcome::CorruptOrTampered;
    };
    let mac_input = cache_mac_input(canonical_url, fetch_identity, body);
    if hmac::verify(&hmac_key.signing_key(), &mac_input, mac_tag).is_err() {
        return CacheReadOutcome::CorruptOrTampered;
    }
    let Some(mut cur) = body.strip_prefix(CACHE_MAGIC) else {
        return CacheReadOutcome::CorruptOrTampered;
    };
    let Some(final_uri) = take_str(&mut cur, MAX_URI_BYTES) else {
        return CacheReadOutcome::CorruptOrTampered;
    };
    let Some(etag) = take_opt_str(&mut cur, MAX_HEADER_VALUE_BYTES).map(OptStr::into_option) else {
        return CacheReadOutcome::CorruptOrTampered;
    };
    let Some(last_modified) =
        take_opt_str(&mut cur, MAX_HEADER_VALUE_BYTES).map(OptStr::into_option)
    else {
        return CacheReadOutcome::CorruptOrTampered;
    };
    let Some(path_dns_digest) = take_fixed::<32>(&mut cur) else {
        return CacheReadOutcome::CorruptOrTampered;
    };
    let Some(payload_len_bytes) = take_fixed::<8>(&mut cur) else {
        return CacheReadOutcome::CorruptOrTampered;
    };
    let payload_len = u64::from_be_bytes(payload_len_bytes);
    if payload_len > max_payload_bytes || cur.len() as u64 != payload_len {
        return CacheReadOutcome::CorruptOrTampered;
    }
    CacheReadOutcome::Hit(CachedRuleSetRecord {
        final_uri,
        etag,
        last_modified,
        path_dns_digest,
        payload: cur.to_vec(),
    })
}

/// Atomically writes an HMAC-authenticated cached rule-set record to `path`.
///
/// # Errors
/// Returns an [`io::Error`] if `path` is a symlink/non-regular file, any encoded
/// string exceeds `u32::MAX` bytes, or directory creation/atomic file write fails.
pub fn write_rule_set_cache(
    hmac_key: &HmacKey,
    path: &Path,
    canonical_url: &str,
    fetch_identity: &[u8],
    record: &CachedRuleSetRecord,
) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        create_mode_dir(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (!meta.is_file() || redirected(&meta))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to overwrite symlink or non-regular cache file",
        ));
    }
    let mut out = Vec::with_capacity(
        CACHE_MAGIC.len()
            + record.final_uri.len()
            + record.payload.len()
            + 128
            + HMAC_TAG_LEN,
    );
    out.extend_from_slice(CACHE_MAGIC);
    put_str(&mut out, &record.final_uri)?;
    put_opt_str(&mut out, record.etag.as_deref())?;
    put_opt_str(&mut out, record.last_modified.as_deref())?;
    out.extend_from_slice(&record.path_dns_digest);
    out.extend_from_slice(&(record.payload.len() as u64).to_be_bytes());
    out.extend_from_slice(&record.payload);
    let mac_input = cache_mac_input(canonical_url, fetch_identity, &out);
    let tag = hmac::sign(&hmac_key.signing_key(), &mac_input);
    out.extend_from_slice(tag.as_ref());
    write_atomic_file(path, &out, true)
}

/// Reads an HMAC-signed persisted consumer safety baseline, returning `Some(IpSet)` only
/// when MAC validates, `raw_cache_sha256` binds to the current raw cache bytes, and decoded
/// interval hash matches `accepted_canonical_hash`.
#[must_use]
pub fn read_safety_anchor(
    hmac_key: &HmacKey,
    state_dir: &Path,
    ref_identity: &str,
    expected_raw_cache_sha256: &[u8; 32],
) -> Option<IpSet> {
    let path = safety_anchor_path(state_dir, ref_identity);
    let metadata = fs::symlink_metadata(&path).ok()?;
    if !metadata.is_file() || redirected(&metadata) || metadata.len() > MAX_ANCHOR_BYTES as u64 {
        return None;
    }
    let buf = fs::read(&path).ok()?;
    if buf.len() < ANCHOR_MAGIC.len() + HMAC_TAG_LEN || !buf.starts_with(ANCHOR_MAGIC) {
        return None;
    }
    let (body, mac_tag) = buf.split_at_checked(buf.len().checked_sub(HMAC_TAG_LEN)?)?;
    let mac_input = anchor_mac_input(ref_identity, body);
    hmac::verify(&hmac_key.signing_key(), &mac_input, mac_tag).ok()?;

    let mut cur = body.strip_prefix(ANCHOR_MAGIC)?;
    let stored_ref = take_str(&mut cur, MAX_URI_BYTES)?;
    if stored_ref != ref_identity {
        return None;
    }
    let accepted_hash = take_fixed::<32>(&mut cur)?;
    let raw_hash = take_fixed::<32>(&mut cur)?;
    if &raw_hash != expected_raw_cache_sha256 {
        return None;
    }
    let v4_count = usize::try_from(u32::from_be_bytes(take_fixed::<4>(&mut cur)?)).ok()?;
    let mut v4 = Vec::with_capacity(v4_count.min(4096));
    for _ in 0..v4_count {
        let s = u32::from_be_bytes(take_fixed::<4>(&mut cur)?);
        let e = u32::from_be_bytes(take_fixed::<4>(&mut cur)?);
        v4.push((s, e));
    }
    let v6_count = usize::try_from(u32::from_be_bytes(take_fixed::<4>(&mut cur)?)).ok()?;
    if cur.len() != v6_count.checked_mul(32)? {
        return None;
    }
    let mut v6 = Vec::with_capacity(v6_count.min(4096));
    for _ in 0..v6_count {
        let s = u128::from_be_bytes(take_fixed::<16>(&mut cur)?);
        let e = u128::from_be_bytes(take_fixed::<16>(&mut cur)?);
        v6.push((s, e));
    }
    let set = IpSet::from_canonical_ranges(v4, v6);
    (set.canonical_hash() == accepted_hash).then_some(set)
}

/// Persists an HMAC-signed consumer safety anchor for `ref_identity`.
///
/// # Errors
/// Returns an [`io::Error`] if the anchor directory cannot be created, any length
/// field exceeds `u32::MAX`, or the atomic file write fails.
pub fn write_safety_anchor(
    hmac_key: &HmacKey,
    state_dir: &Path,
    ref_identity: &str,
    set: &IpSet,
    raw_cache_sha256: &[u8; 32],
) -> io::Result<()> {
    let dir = state_dir.join("ruleset-anchors");
    create_mode_dir(&dir)?;
    let path = safety_anchor_path(state_dir, ref_identity);
    let mut out = Vec::with_capacity(128 + set.v4_ranges().len() * 8 + set.v6_ranges().len() * 32);
    out.extend_from_slice(ANCHOR_MAGIC);
    put_str(&mut out, ref_identity)?;
    out.extend_from_slice(&set.canonical_hash());
    out.extend_from_slice(raw_cache_sha256);
    let v4_len = u32::try_from(set.v4_ranges().len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPv4 anchor range count exceeds u32",
        )
    })?;
    out.extend_from_slice(&v4_len.to_be_bytes());
    for &(s, e) in set.v4_ranges() {
        out.extend_from_slice(&(u32::try_from(s).unwrap_or(u32::MAX)).to_be_bytes());
        out.extend_from_slice(&(u32::try_from(e).unwrap_or(u32::MAX)).to_be_bytes());
    }
    let v6_len = u32::try_from(set.v6_ranges().len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPv6 anchor range count exceeds u32",
        )
    })?;
    out.extend_from_slice(&v6_len.to_be_bytes());
    for &(s, e) in set.v6_ranges() {
        out.extend_from_slice(&s.to_be_bytes());
        out.extend_from_slice(&e.to_be_bytes());
    }
    let mac_input = anchor_mac_input(ref_identity, &out);
    let tag = hmac::sign(&hmac_key.signing_key(), &mac_input);
    out.extend_from_slice(tag.as_ref());
    write_atomic_file(&path, &out, true)
}

fn safety_anchor_path(state_dir: &Path, ref_identity: &str) -> PathBuf {
    let hex = hex_encode(&sha256_bytes(ref_identity.as_bytes()));
    state_dir.join("ruleset-anchors").join(format!("{hex}.bin"))
}

fn cache_mac_input(canonical_url: &str, fetch_identity: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + canonical_url.len() + fetch_identity.len() + body.len());
    out.extend_from_slice(b"WNRS-CACHE-v1\0");
    out.extend_from_slice(&(canonical_url.len() as u64).to_be_bytes());
    out.extend_from_slice(canonical_url.as_bytes());
    out.extend_from_slice(&(fetch_identity.len() as u64).to_be_bytes());
    out.extend_from_slice(fetch_identity);
    out.extend_from_slice(&(body.len() as u64).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn anchor_mac_input(ref_identity: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + ref_identity.len() + body.len());
    out.extend_from_slice(b"WNRA-ANCHOR-v1\0");
    out.extend_from_slice(&(ref_identity.len() as u64).to_be_bytes());
    out.extend_from_slice(ref_identity.as_bytes());
    out.extend_from_slice(&(body.len() as u64).to_be_bytes());
    out.extend_from_slice(body);
    out
}

enum OptStr {
    Absent,
    Present(String),
}

impl OptStr {
    fn into_option(self) -> Option<String> {
        match self {
            Self::Absent => None,
            Self::Present(value) => Some(value),
        }
    }
}

fn put_str(out: &mut Vec<u8>, s: &str) -> io::Result<()> {
    let len = u32::try_from(s.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "string length exceeds u32"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn put_opt_str(out: &mut Vec<u8>, s: Option<&str>) -> io::Result<()> {
    match s {
        Some(v) => {
            out.push(1);
            put_str(out, v)?;
        }
        None => out.push(0),
    }
    Ok(())
}

fn take_fixed<const N: usize>(cur: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = cur.split_first_chunk::<N>()?;
    *cur = rest;
    Some(*head)
}

fn take_bytes<'a>(cur: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, rest) = cur.split_at_checked(len)?;
    *cur = rest;
    Some(head)
}

fn take_str(cur: &mut &[u8], max: usize) -> Option<String> {
    let len = usize::try_from(u32::from_be_bytes(take_fixed::<4>(cur)?)).ok()?;
    if len > max {
        return None;
    }
    let bytes = take_bytes(cur, len)?;
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

fn take_opt_str(cur: &mut &[u8], max: usize) -> Option<OptStr> {
    let [flag] = take_fixed::<1>(cur)?;
    match flag {
        0 => Some(OptStr::Absent),
        1 => take_str(cur, max).map(OptStr::Present),
        _ => None,
    }
}

const fn hex_nibble(n: u8) -> char {
    match n & 0x0f {
        v @ 0..=9 => (b'0' + v) as char,
        v => (b'a' + (v - 10)) as char,
    }
}

fn append_hex(out: &mut String, bytes: &[u8]) {
    out.reserve(bytes.len() * 2);
    for &byte in bytes {
        out.push(hex_nibble(byte >> 4));
        out.push(hex_nibble(byte));
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    append_hex(&mut s, bytes);
    s
}

fn ensure_no_parent_traversal(path: &Path) -> io::Result<()> {
    for c in path.components() {
        if matches!(c, Component::ParentDir) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains parent traversal",
            ));
        }
    }
    Ok(())
}

/// Atomically writes `bytes` to `path` via a sibling temporary file, syncing before rename.
///
/// # Errors
/// Returns an [`io::Error`] if creating, writing, syncing, or renaming the temporary file fails.
pub fn write_atomic_file(path: &Path, bytes: &[u8], private_mode: bool) -> io::Result<()> {
    replace_file(path, private_mode, |file| file.write_all(bytes))
}

fn replace_file(
    path: &Path,
    private_mode: bool,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ruleset");
    let mut nonce = [0u8; 8];
    rand::fill(&mut nonce).map_err(|_| io::Error::other("state file nonce generation failed"))?;
    let temp = parent.join(format!(".{file_name}.{}.tmp", hex_encode(&nonce)));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if private_mode {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private_mode;
    let mut file = opts.open(&temp)?;
    let staged = write(&mut file).and_then(|()| file.sync_all());
    drop(file);
    // Never unlink the previous value: rename is the sole commit point on every OS.
    let result = staged.and_then(|()| fs::rename(&temp, path));
    if let Err(error) = result {
        if let Err(cleanup) = fs::remove_file(&temp)
            && cleanup.kind() != io::ErrorKind::NotFound
        {
            return Err(io::Error::new(
                error.kind(),
                format!("{error}; temporary state file cleanup failed: {cleanup}"),
            ));
        }
        return Err(error);
    }
    Ok(())
}

fn create_directory(path: &Path) -> Result<(), ConfiguredNetworkSpawnError> {
    create_mode_dir(path).map_err(|_| ConfiguredNetworkSpawnError::StateDirectory)
}

fn create_mode_dir(path: &Path) -> io::Result<()> {
    let mut directory = DirBuilder::new();
    directory.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        directory.mode(0o700);
    }
    directory.create(path)
}

pub(super) fn redirected(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const REPARSE_POINT: u32 = 0x0400;
        metadata.file_attributes() & REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    metadata.file_type().is_symlink()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use weneed_routing_core::IpInterval;

    #[test]
    fn only_the_committed_generation_can_publish_selections() {
        let mut nonce = [0; 8];
        rand::fill(&mut nonce).expect("handoff fixture nonce");
        let dir = std::env::temp_dir().join(format!("state-handoff-{}", hex_encode(&nonce)));
        fs::create_dir(&dir).expect("create isolated profile");
        let active = Arc::new(StateStore {
            directory: dir.clone(),
            profile_lock: Arc::new(File::create_new(dir.join("owner.lock")).expect("fixture lock")),
            writer: RwLock::new(WriterState::Active),
        });
        let candidate = || HANDOFF_STACK.with(|stack| {
            Arc::clone(stack.borrow().last().expect("pending candidate"))
        });
        let handoff = enter_handoff(Some(Arc::clone(&active)));
        let failed = candidate();
        assert!(active.begin_selection().is_err());
        assert!(failed.begin_selection().is_err());
        drop(handoff);
        assert!(active.begin_selection().is_ok());
        assert!(failed.begin_selection().is_err());
        let mut handoff = enter_handoff(Some(Arc::clone(&active)));
        let rejected = candidate();
        rejected.retire_selections();
        assert!(handoff.commit().is_err(), "a retired writer must not be promoted");
        handoff.discard_candidate();
        let next = candidate();
        assert!(!Arc::ptr_eq(&rejected, &next));
        assert!(rejected.begin_selection().is_err());
        assert!(next.begin_selection().is_err(), "recovery writes before publication");
        handoff.commit().expect("a rebuilt writer must be promoted");
        assert!(active.begin_selection().is_err());
        assert!(next.begin_selection().is_ok());
        let cutover = enter_handoff(Some(Arc::clone(&next)));
        next.retire_selections();
        drop(cutover);
        assert!(next.begin_selection().is_err(), "rollback revived a stopped writer");
        assert!(HANDOFF_STACK.with(|stack| stack.borrow().is_empty()));
        drop((active, failed, rejected, next));
        fs::remove_file(dir.join("owner.lock")).expect("release fixture lock");
        fs::remove_dir(dir).expect("remove profile");
    }

    #[test]
    fn atomic_replacement_preserves_previous_value_and_cleans_failed_staging() {
        let mut nonce = [0; 8];
        rand::fill(&mut nonce).expect("test directory nonce");
        let dir = std::env::temp_dir().join(format!("state-replace-{}", hex_encode(&nonce)));
        fs::create_dir(&dir).expect("create isolated state directory");
        let path = dir.join("selection");
        write_atomic_file(&path, b"old", true).expect("seed selection");
        let error = replace_file(&path, true, |file| {
            file.write_all(b"partial")?;
            Err(io::Error::from(io::ErrorKind::WriteZero))
        }).expect_err("injected staging failure");
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert_eq!(fs::read(&path).expect("previous selection"), b"old");
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            let pinned = OpenOptions::new().read(true).share_mode(1).open(&path)
                .expect("deny delete sharing");
            assert!(write_atomic_file(&path, b"blocked", true).is_err());
            drop(pinned);
            assert_eq!(fs::read(&path).expect("previous selection"), b"old");
        }
        write_atomic_file(&path, b"new", true).expect("replace selection");
        assert_eq!(fs::read(&path).expect("replacement selection"), b"new");
        fs::remove_file(&path).expect("remove fixture file");
        fs::create_dir(&path).expect("block rename with directory");
        assert!(write_atomic_file(&path, b"blocked", true).is_err());
        fs::remove_dir(&path).expect("destination directory preserved");
        fs::remove_dir(dir).expect("no temporary files left");
    }

    #[test]
    fn hmac_cache_roundtrip_and_tamper_detection_work() {
        let base = std::env::temp_dir().join(format!("weneed-state-cache-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&base);
        let key = HmacKey::load_or_create(&base).unwrap();
        let cache_path = default_rule_set_cache_path(&base, "https://example.com/a.txt", b"id-1").unwrap();
        let rec = CachedRuleSetRecord {
            final_uri: "https://cdn.example.com/a.txt".to_owned(),
            etag: Some("\"v1\"".to_owned()),
            last_modified: Some("Mon, 01 Jan 2024 00:00:00 GMT".to_owned()),
            path_dns_digest: [7u8; 32],
            payload: b"10.0.0.0/8\n".to_vec(),
        };
        write_rule_set_cache(&key, &cache_path, "https://example.com/a.txt", b"id-1", &rec).unwrap();
        let CacheReadOutcome::Hit(loaded) = read_rule_set_cache(&key, &cache_path, "https://example.com/a.txt", b"id-1", 1024) else {
            panic!("expected cache hit");
        };
        assert_eq!(loaded, rec);

        // Wrong identity misses via MAC check.
        assert!(matches!(
            read_rule_set_cache(&key, &cache_path, "https://example.com/a.txt", b"id-2", 1024),
            CacheReadOutcome::CorruptOrTampered
        ));

        // Corrupt 1 byte inside payload -> tamper detection.
        let mut raw = fs::read(&cache_path).unwrap();
        let mid = raw.len() - 40;
        raw[mid] ^= 0xff;
        fs::write(&cache_path, raw).unwrap();
        assert!(matches!(
            read_rule_set_cache(&key, &cache_path, "https://example.com/a.txt", b"id-1", 1024),
            CacheReadOutcome::CorruptOrTampered
        ));

        // Check that the safety anchor stays bound to its reference.
        let set: IpSet = [IpInterval::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255)),
        )
        .unwrap()]
        .into_iter()
        .collect();
        let raw_sha = sha256_bytes(&rec.payload);
        write_safety_anchor(&key, &base, "deny:exit", &set, &raw_sha).unwrap();
        assert_eq!(read_safety_anchor(&key, &base, "deny:exit", &raw_sha).as_ref(), Some(&set));
        let other_sha = sha256_bytes(b"other");
        assert_eq!(read_safety_anchor(&key, &base, "deny:exit", &other_sha), None);

        let _ = fs::remove_dir_all(&base);
    }
}
