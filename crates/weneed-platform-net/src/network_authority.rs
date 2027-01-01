// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

pub(crate) mod source_families;

use crate::network_causal::{
    NetworkCancellationCause, NetworkCausalEventBuilder, NetworkCausalEventKind,
    NetworkCausalExport, NetworkCausalRecorder, NetworkCausalSummary, NetworkOwnerKind,
    NetworkPathObserver, NetworkTransportOperation,
};

static NEXT_AUTHORITY_ID: AtomicU64 = AtomicU64::new(1);
pub const MAX_CONFIRMED_BINDING_LOSSES: usize = 4096;

use weneed_reality_server_flight::CancellationToken;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PathId(pub u64);

/// Actual interface identity and the observation lifetime which admitted it.
/// A numeric interface index alone is reusable and is never a binding identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkInterfaceIdentity {
    pub interface_index: u32,
    pub luid: u64,
    pub guid: String,
    pub incarnation: u64,
    pub source_epoch: u64,
}

/// A positively observed loss of one previously admitted fixed binding.
/// Other enumeration scopes may remain Unknown: this is not a replacement
/// complete snapshot. The observation watermark also fences older snapshots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfirmedBindingLoss {
    pub interface_identity: NetworkInterfaceIdentity,
    pub local_address: Ipv4Addr,
    pub source_epoch: u64,
    pub observed_sequence: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkPath {
    pub id: PathId,
    pub local_address: Option<IpAddr>,
    pub available: bool,
    additional_local_addresses: Option<Arc<[IpAddr]>>,
    interface_identity: Option<NetworkInterfaceIdentity>,
}

impl NetworkPath {
    #[must_use]
    pub const fn new(id: PathId, local_address: Option<IpAddr>) -> Self {
        Self {
            id,
            local_address,
            available: true,
            additional_local_addresses: None,
            interface_identity: None,
        }
    }

    #[must_use]
    pub const fn with_available(mut self, available: bool) -> Self {
        self.available = available;
        self
    }

    /// Records other usable source addresses on this path. Existing bindings
    /// remain valid while their address is selected or present in this set.
    #[must_use]
    pub fn with_additional_local_addresses(mut self, mut addresses: Vec<IpAddr>) -> Self {
        addresses.retain(|address| Some(*address) != self.local_address);
        addresses.sort_unstable();
        addresses.dedup();
        self.additional_local_addresses = if addresses.is_empty() {
            None
        } else {
            Some(addresses.into())
        };
        self
    }

    #[must_use]
    pub fn additional_local_addresses(&self) -> &[IpAddr] {
        self.additional_local_addresses.as_deref().unwrap_or(&[])
    }

    #[must_use]
    pub fn with_interface_identity(mut self, identity: NetworkInterfaceIdentity) -> Self {
        self.interface_identity = Some(identity);
        self
    }

    #[must_use]
    pub const fn interface_identity(&self) -> Option<&NetworkInterfaceIdentity> {
        self.interface_identity.as_ref()
    }

    /// Retire a known binding while retaining only the current path's continuity.
    pub fn remove_binding_address(&mut self, address: Ipv4Addr) -> bool {
        remove_binding_address(self, address)
    }

    fn retains_binding(&self, binding: &Self) -> bool {
        self.available
            && self.interface_identity == binding.interface_identity
            && binding.local_address.is_none_or(|address| {
                self.local_address == Some(address)
                    || self
                        .additional_local_addresses()
                        .binary_search(&address)
                        .is_ok()
            })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkSourceSnapshot {
    pub source_epoch: u64,
    pub accepted_sequence: u64,
    pub default_ipv4: Option<PathId>,
    pub paths: Vec<NetworkPath>,
    pub resolver_view: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkSourceError {
    Unknown,
    Incomplete,
    Discontinuous,
    Invalid,
}

pub trait NetworkSource: Send + Sync + 'static {
    /// Returns one complete trusted observation without converting errors into empty facts.
    ///
    /// # Errors
    ///
    /// Returns the source's Unknown, Incomplete, Discontinuous, or Invalid state.
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError>;

    /// Whether selection knowledge errors must close new admission while
    /// already established, still-valid bindings remain usable.
    fn selection_knowledge_required(&self) -> bool {
        false
    }

    fn stop(&self) {}
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NetworkUpdateOutcome {
    pub accepted: bool,
    pub selection_changed: bool,
    /// Exact bindings revoked by one atomic negative-fact observation.
    pub confirmed_binding_losses: usize,
    /// Paths affected by disappearance, unavailability, or an admitted source
    /// address becoming unusable. Other bindings on a listed path may survive.
    pub invalidated_paths: Vec<PathId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkAdmissionError {
    StaleCandidate,
    StaleResolverScope,
    NoDefaultPath,
    FixedInterfaceUnavailable,
    FixedSourceAddressUnavailable,
    InvalidSource,
    Stopped,
    Source(NetworkSourceError),
}

impl fmt::Display for NetworkAdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "network admission failed: {self:?}")
    }
}

impl std::error::Error for NetworkAdmissionError {}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ResolverScope {
    authority_id: u64,
    selection_version: u64,
    path_version: u64,
    resolver_version: u64,
}

impl ResolverScope {
    #[must_use]
    pub const fn authority_id(self) -> u64 {
        self.authority_id
    }

    #[must_use]
    pub const fn selection_version(self) -> u64 {
        self.selection_version
    }

    #[must_use]
    pub const fn path_version(self) -> u64 {
        self.path_version
    }

    #[must_use]
    pub const fn resolver_version(self) -> u64 {
        self.resolver_version
    }

    fn matches_establishment(self, current: Self, uses_resolver: bool) -> bool {
        self.authority_id == current.authority_id
            && self.selection_version == current.selection_version
            && self.path_version == current.path_version
            && (!uses_resolver || self.resolver_version == current.resolver_version)
    }
}

#[derive(Clone, Debug)]
pub struct NetworkAuthoritySnapshot {
    pub source_epoch: u64,
    pub accepted_sequence: u64,
    pub selection_version: u64,
    pub path_version: u64,
    pub resolver_version: u64,
    pub selected_path: Option<NetworkPath>,
    pub paths: Vec<NetworkPath>,
    /// A `FollowSystem` source error closes new admission without cancelling
    /// known-valid old leases. Fixed sources retain their legacy behavior.
    pub selection_error: Option<NetworkSourceError>,
    /// Present after a confirmed negative fact and cleared only by a newer
    /// trusted snapshot. Retained resolver/other path facts are not Complete.
    pub last_confirmed_binding_loss: Option<ConfirmedBindingLoss>,
    pub last_confirmed_binding_losses: Vec<ConfirmedBindingLoss>,
    pub active_leases: usize,
    /// True only after stop has fenced new admissions and signalled the
    /// cancellation tokens of all leases registered before the stop began.
    /// New admissions are fenced earlier through the admission watch channel.
    pub stopped: bool,
}

#[derive(Clone, Debug)]
pub struct NetworkCandidate {
    scope: ResolverScope,
    path: NetworkPath,
    requires_resolver_view: bool,
}

impl NetworkCandidate {
    #[must_use]
    pub fn path(&self) -> &NetworkPath {
        &self.path
    }

    #[must_use]
    pub fn scope(&self) -> ResolverScope {
        self.scope
    }
}

#[derive(Default)]
struct LeaseCancellationState {
    first_cause: Option<NetworkCancellationCause>,
    first_signal: Option<u64>,
    #[cfg(feature = "tun-tcp")]
    dropped: bool,
}

/// Retains cancellation metadata only, never a business lease, socket,
/// authority or task. A TUN flow can consume the already-published origin at
/// its actual generic-stop handling point without polling a physical IO half.
#[cfg(feature = "tun-tcp")]
#[derive(Clone)]
pub struct NetworkCancellationProbe {
    cancellation: CancellationToken,
    state: Arc<Mutex<LeaseCancellationState>>,
    observation: NetworkCausalRecorder,
    scope: ResolverScope,
    lease_id: u64,
}

#[cfg(feature = "tun-tcp")]
impl NetworkCancellationProbe {
    pub fn observe_if_signalled(
        &self,
        owner: NetworkOwnerKind,
        consumer_cancellation: &CancellationToken,
    ) -> bool {
        // The caller may hold the consumer token's before-notify lock. Never
        // read that same token through a malformed/self-referential probe.
        if self.cancellation.same_authority(consumer_cancellation)
            || !self.cancellation.is_cancelled()
        {
            return false;
        }
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (Some(cause), Some(signal)) = (state.first_cause, state.first_signal) else {
            return false;
        };
        if state.dropped || cause == NetworkCancellationCause::Unknown || signal == 0 {
            return false;
        }
        let mut event = NetworkCausalEventBuilder::new(
            self.scope.authority_id(),
            NetworkCausalEventKind::OwnerCancellationObserved,
        )
        .lease(self.lease_id, self.scope)
        .cause(cause)
        .related(signal)
        .0;
        event.owner = Some(owner);
        // Drop takes this same short metadata lock before its event. An owner
        // observation therefore cannot be appended after LeaseDropped.
        self.observation.record(event);
        true
    }
}


#[derive(Clone, Copy)]
struct CancellationOrigin {
    cause: NetworkCancellationCause,
    source_epoch: Option<u64>,
    source_sequence: Option<u64>,
    selection_event: u64,
}

struct LeaseCancellation {
    abort: Option<Box<dyn FnOnce() + Send + 'static>>,
    signal_event: u64,
    cause: NetworkCancellationCause,
}

struct LeaseInner {
    id: u64,
    scope: ResolverScope,
    path: NetworkPath,
    requires_resolver_view: bool,
    // A configured UDP source can remain selected as a secondary address.
    udp_source_pinned: bool,
    // Decided under the registry lock. Signalling the token and running
    // physical abort callbacks must remain outside that lock.
    revoked: AtomicBool,
    cancellation: CancellationToken,
    #[cfg(feature = "tun-tcp")]
    cancellation_state: Arc<Mutex<LeaseCancellationState>>,
    #[cfg(not(feature = "tun-tcp"))]
    cancellation_state: Mutex<LeaseCancellationState>,
    abort: Mutex<Option<Box<dyn FnOnce() + Send + 'static>>>,
    authority: Weak<AuthorityInner>,
    released: std::sync::mpsc::Sender<u64>,
    observation: NetworkCausalRecorder,
    #[cfg(any(test, feature = "test-support"))]
    cancellation_probe: Mutex<Option<CancellationTestProbe>>,
}

#[cfg(any(test, feature = "test-support"))]
struct CancellationTestProbe {
    entered: std::sync::mpsc::SyncSender<NetworkCancellationCause>,
    release: std::sync::mpsc::Receiver<()>,
}

impl Drop for LeaseInner {
    fn drop(&mut self) {
        // Never reacquire the registry lock while the last Arc is dropping.
        // The next ordinary begin/commit performs the bounded deferred reaping.
        let _ = self.released.send(self.id);
        #[cfg(feature = "tun-tcp")]
        let _cancellation = {
            let mut cancellation = self
                .cancellation_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cancellation.dropped = true;
            cancellation
        };
        self.observation.record(
            NetworkCausalEventBuilder::new(
                self.scope.authority_id,
                NetworkCausalEventKind::LeaseDropped,
            )
            .lease(self.id, self.scope)
            .0,
        );
    }
}
impl LeaseInner {
    fn cancel(&self, origin: CancellationOrigin) -> LeaseCancellation {
        let cancellation = self
            .cancellation_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(probe) = self
            .cancellation_probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = probe.entered.send(origin.cause);
            let _ = probe.release.recv();
        }
        let signal_event = self
            .cancellation
            .cancel_with_before_notify(|first_effective| {
                let mut cancellation = cancellation;
                if first_effective {
                    cancellation.first_cause = Some(origin.cause);
                } else if cancellation.first_cause.is_none() {
                    // An external token clone already performed the transition,
                    // even when no owner has observed or reported it yet.
                    cancellation.first_cause = Some(NetworkCancellationCause::Unknown);
                }
                let mut signal = NetworkCausalEventBuilder::new(
                    self.scope.authority_id,
                    NetworkCausalEventKind::CancellationSignalled,
                )
                .lease(self.id, self.scope)
                .cause(origin.cause)
                .related(origin.selection_event)
                .0;
                signal.source_epoch = origin.source_epoch;
                signal.source_sequence = origin.source_sequence;
                signal.first_effective = Some(first_effective);
                let sequence = self.observation.record(signal);
                if first_effective {
                    cancellation.first_signal = Some(sequence);
                }
                // Wakers may synchronously re-enter register_abort/late_abort.
                // Publish the identity first, then release this lock before wakeup.
                drop(cancellation);
                sequence
            });
        let abort = self
            .abort
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if abort.is_some() {
            self.observation.record(
                NetworkCausalEventBuilder::new(
                    self.scope.authority_id,
                    NetworkCausalEventKind::AbortTaken,
                )
                .lease(self.id, self.scope)
                .cause(origin.cause)
                .related(signal_event)
                .0,
            );
        }
        LeaseCancellation {
            abort,
            signal_event,
            cause: origin.cause,
        }
    }

    fn observe_cancellation(&self, owner: NetworkOwnerKind) {
        let mut cancellation = self
            .cancellation_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A token clone can be cancelled outside LeaseInner. Preserve that
        // possibility as unknown rather than attributing a later source event.
        let cause = *cancellation
            .first_cause
            .get_or_insert(NetworkCancellationCause::Unknown);
        let mut event = NetworkCausalEventBuilder::new(
            self.scope.authority_id,
            NetworkCausalEventKind::OwnerCancellationObserved,
        )
        .lease(self.id, self.scope)
        .cause(cause)
        .0;
        event.owner = Some(owner);
        event.related_event = cancellation.first_signal.filter(|sequence| *sequence != 0);
        self.observation.record(event);
    }

    fn late_abort(&self, abort: Box<dyn FnOnce() + Send + 'static>) {
        let (cause, signal) = {
            let mut cancellation = self
                .cancellation_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let cause = *cancellation
                .first_cause
                .get_or_insert(NetworkCancellationCause::Unknown);
            (cause, cancellation.first_signal)
        };
        let mut invoked = NetworkCausalEventBuilder::new(
            self.scope.authority_id,
            NetworkCausalEventKind::AbortInvoked,
        )
        .lease(self.id, self.scope)
        .cause(cause)
        .0;
        invoked.related_event = signal.filter(|sequence| *sequence != 0);
        invoked.late_abort = Some(true);
        let invoked = self.observation.record(invoked);
        abort();
        self.observation.record(
            NetworkCausalEventBuilder::new(
                self.scope.authority_id,
                NetworkCausalEventKind::AbortReturned,
            )
            .lease(self.id, self.scope)
            .cause(cause)
            .related(invoked)
            .0,
        );
    }
}

#[derive(Clone)]
pub struct PathLease {
    inner: Arc<LeaseInner>,
}

impl fmt::Debug for PathLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PathLease")
            .field("id", &self.inner.id)
            .field("path", &self.inner.path)
            .field("scope", &self.inner.scope)
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl PathLease {
    #[must_use]
    pub fn path(&self) -> &NetworkPath {
        &self.inner.path
    }

    #[must_use]
    pub fn scope(&self) -> ResolverScope {
        self.inner.scope
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancellation.is_cancelled()
    }

    /// A revoked binding cannot be used again, even if its address reappears
    /// before the cancellation signal arrives. External token clones can
    /// independently cancel a binding without an authority update.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.inner.revoked.load(Ordering::Acquire) || self.is_cancelled()
    }

    /// Stable physical lease identity within this authority instance.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    #[must_use]
    pub fn cancellation_token(&self) -> CancellationToken {
        self.inner.cancellation.clone()
    }

    #[cfg(feature = "tun-tcp")]
    #[must_use]
    pub fn cancellation_probe(&self) -> NetworkCancellationProbe {
        NetworkCancellationProbe {
            cancellation: self.inner.cancellation.clone(),
            state: Arc::clone(&self.inner.cancellation_state),
            observation: self.inner.observation.clone(),
            scope: self.inner.scope,
            lease_id: self.inner.id,
        }
    }

    /// Arms a synchronous test probe triggered when this lease begins cancellation.
    ///
    /// # Panics
    /// Panics if a cancellation probe is already armed on this lease.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn arm_cancellation_probe_for_test(
        &self,
    ) -> (
        std::sync::mpsc::Receiver<NetworkCancellationCause>,
        std::sync::mpsc::SyncSender<()>,
    ) {
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(0);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
        let previous = self
            .inner
            .cancellation_probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(CancellationTestProbe {
                entered: entered_tx,
                release: release_rx,
            });
        assert!(previous.is_none(), "one cancellation probe may be armed");
        (entered_rx, release_tx)
    }

    pub async fn cancelled(&self) {
        self.cancelled_by(NetworkOwnerKind::Unknown).await;
    }

    pub async fn cancelled_by(&self, owner: NetworkOwnerKind) {
        self.inner.cancellation.cancelled().await;
        self.inner.observe_cancellation(owner);
    }

    pub fn observe_cancellation(&self, owner: NetworkOwnerKind) {
        // Selection alone has no signal identity. In particular, do not
        // contend for cancellation_state while a notification is pending.
        if self.is_cancelled() {
            self.inner.observe_cancellation(owner);
        }
    }

    #[must_use]
    pub fn observer(&self, owner: NetworkOwnerKind) -> NetworkPathObserver {
        NetworkPathObserver::new(
            self.inner.observation.clone(),
            self.inner.scope,
            self.inner.id,
            owner,
        )
    }

    pub fn note_transport_error(
        &self,
        owner: NetworkOwnerKind,
        operation: NetworkTransportOperation,
        error: std::io::ErrorKind,
    ) {
        self.observer(owner).transport_error(operation, error);
    }

    /// Registers the single physical abort owner for this lease.
    ///
    /// # Panics
    ///
    /// Panics if a second abort owner is installed on the same lease.
    pub fn register_abort(&self, abort: impl FnOnce() + Send + 'static) {
        let mut slot = self
            .inner
            .abort
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.is_cancelled() {
            drop(slot);
            self.inner.late_abort(Box::new(abort));
        } else {
            assert!(slot.is_none(), "one physical abort owner per path lease");
            *slot = Some(Box::new(abort));
        }
    }
}

#[derive(Default)]
struct AuthorityState {
    source_epoch: u64,
    accepted_sequence: u64,
    resolver_view: u64,
    default_ipv4: Option<PathId>,
    paths: BTreeMap<PathId, NetworkPath>,
    selection_version: u64,
    path_version: u64,
    resolver_version: u64,
    next_lease: u64,
    leases: BTreeMap<u64, Weak<LeaseInner>>,
    stopped: bool,
    lease_signals_complete: bool,
    follow_system: bool,
    selection_error: Option<NetworkSourceError>,
    last_confirmed_binding_loss: Option<ConfirmedBindingLoss>,
    last_confirmed_binding_losses: Vec<ConfirmedBindingLoss>,
}

struct AuthorityAdmission {
    scope: ResolverScope,
    stopped: bool,
    source_error: Option<NetworkSourceError>,
    selected: Option<NetworkPath>,
}

impl AuthorityAdmission {
    // Candidates always originate on the selected path. Keep its binding and
    // generation in one published value, never on separate observation clocks.
    fn capture(id: u64, state: &AuthorityState) -> Self {
        Self {
            scope: scope_locked(id, state),
            stopped: state.stopped,
            source_error: state.selection_error,
            selected: state.default_ipv4.and_then(|key| state.paths.get(&key)).cloned(),
        }
    }
}

struct AuthorityInner {
    id: u64,
    state: Mutex<AuthorityState>,
    admission: tokio::sync::watch::Sender<AuthorityAdmission>,
    network_change: tokio::sync::watch::Sender<u64>,
    release_sender: std::sync::mpsc::Sender<u64>,
    release_receiver: Mutex<std::sync::mpsc::Receiver<u64>>,
    source: Option<Arc<dyn NetworkSource>>,
    observation: NetworkCausalRecorder,
    #[cfg(test)]
    weak_upgrade_probe: Mutex<Option<WeakUpgradeTestProbe>>,
}

#[cfg(test)]
struct WeakUpgradeTestProbe {
    upgraded: std::sync::mpsc::SyncSender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

#[derive(Clone)]
pub struct NetworkAuthority {
    inner: Arc<AuthorityInner>,
}

impl fmt::Debug for NetworkAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NetworkAuthority")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl Default for NetworkAuthority {
    fn default() -> Self {
        let path = NetworkPath::new(PathId(1), None);
        let paths = BTreeMap::from([(PathId(1), path)]);
        Self::from_validated_parts(1, 1, 1, Some(PathId(1)), paths, None)
    }
}

impl NetworkAuthority {
    /// Creates an instance authority from a normalized network source.
    ///
    /// # Errors
    ///
    /// Rejects a missing default path, duplicate path identity, or an explicitly
    /// unavailable default before exposing the authority to any connector.
    pub fn from_source<S>(source: Arc<S>) -> Result<Self, NetworkAdmissionError>
    where
        S: NetworkSource,
    {
        let snapshot = source.snapshot().map_err(NetworkAdmissionError::Source)?;
        Self::from_parts(snapshot, Some(source))
    }

    /// # Errors
    ///
    /// Returns the normalized source validation failure without network I/O.
    pub fn from_snapshot(snapshot: NetworkSourceSnapshot) -> Result<Self, NetworkAdmissionError> {
        Self::from_parts(snapshot, None)
    }

    fn from_parts(
        snapshot: NetworkSourceSnapshot,
        source: Option<Arc<dyn NetworkSource>>,
    ) -> Result<Self, NetworkAdmissionError> {
        let NetworkSourceSnapshot {
            source_epoch,
            accepted_sequence,
            resolver_view,
            default_ipv4,
            paths,
        } = snapshot;
        let paths = normalize_paths(paths, default_ipv4)?;
        Ok(Self::from_validated_parts(
            source_epoch,
            accepted_sequence,
            resolver_view,
            default_ipv4,
            paths,
            source,
        ))
    }

    fn from_validated_parts(
        source_epoch: u64,
        accepted_sequence: u64,
        resolver_view: u64,
        default_ipv4: Option<PathId>,
        paths: BTreeMap<PathId, NetworkPath>,
        source: Option<Arc<dyn NetworkSource>>,
    ) -> Self {
        let follow_system = source
            .as_ref()
            .is_some_and(|source| source.selection_knowledge_required());
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let id = NEXT_AUTHORITY_ID.fetch_add(1, Ordering::Relaxed);
        let state = AuthorityState {
            source_epoch,
            accepted_sequence,
            resolver_view,
            default_ipv4,
            paths,
            follow_system,
            selection_version: 1,
            path_version: 1,
            resolver_version: 1,
            ..AuthorityState::default()
        };
        let (admission, _) = tokio::sync::watch::channel(AuthorityAdmission::capture(id, &state));
        let (network_change, _) = tokio::sync::watch::channel(0u64);
        Self {
            inner: Arc::new(AuthorityInner {
                id,
                admission,
                network_change,
                state: Mutex::new(state),
                release_sender,
                release_receiver: Mutex::new(release_receiver),
                source,
                observation: NetworkCausalRecorder::new(id),
                #[cfg(test)]
                weak_upgrade_probe: Mutex::new(None),
            }),
        }
    }

    /// Arms a synchronous test probe triggered after weak lease upgrades during revocation.
    ///
    /// # Panics
    /// Panics if a weak-upgrade probe is already armed on this authority.
    #[cfg(test)]
    #[must_use]
    pub fn arm_weak_upgrade_probe_for_test(
        &self,
    ) -> (
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::SyncSender<()>,
    ) {
        let (upgraded_tx, upgraded_rx) = std::sync::mpsc::sync_channel(0);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
        let previous =
            self.inner
                .weak_upgrade_probe
                .lock()
                .unwrap()
                .replace(WeakUpgradeTestProbe {
                    upgraded: upgraded_tx,
                    release: release_rx,
                });
        assert!(previous.is_none(), "one weak upgrade probe may be armed");
        (upgraded_rx, release_tx)
    }
    /// Pulls the latest normalized network observation. Sequence and epoch checks
    /// make a late source callback unable to overwrite a newer committed view.
    ///
    /// # Errors
    ///
    /// Returns source validation or stopped-state failures. Duplicate and old
    /// observations are non-error outcomes with `accepted == false`.
    pub fn refresh_from_source(&self) -> Result<NetworkUpdateOutcome, NetworkAdmissionError> {
        let Some(source) = &self.inner.source else {
            return Ok(NetworkUpdateOutcome::default());
        };
        match source.snapshot() {
            Ok(snapshot) => self.apply_snapshot(snapshot),
            Err(error) => {
                self.note_source_error(error)?;
                Err(NetworkAdmissionError::Source(error))
            }
        }
    }

    pub fn set_selection_knowledge_required(&self, required: bool) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.follow_system = required;
    }

    /// Closes `FollowSystem` new admission at the actual last-admission gates.
    /// Invalid source input does not alter knowledge; fixed mode is unchanged.
    ///
    /// # Errors
    /// Returns `Stopped` after the authority has stopped.
    pub fn note_source_error(
        &self,
        error: NetworkSourceError,
    ) -> Result<(), NetworkAdmissionError> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.stopped {
            return Err(NetworkAdmissionError::Stopped);
        }
        if !state.follow_system || error == NetworkSourceError::Invalid {
            return Ok(());
        }
        if state.selection_error != Some(error) {
            state.selection_error = Some(error);
            self.publish_admission(&state);
        }
        Ok(())
    }

    fn check_new_admission_locked(state: &AuthorityState) -> Result<(), NetworkAdmissionError> {
        if state.stopped {
            return Err(NetworkAdmissionError::Stopped);
        }
        if let Some(error) = state.selection_error {
            return Err(NetworkAdmissionError::Source(error));
        }
        Ok(())
    }

    /// Atomically reconciles one source view and invalidates leases whose path
    /// or bound source address became unavailable. A default A-to-B transition
    /// retains an already committed A resource while its binding remains usable.
    ///
    /// # Errors
    ///
    /// Returns an invalid source or stopped-state error without changing state.
    #[allow(
        clippy::too_many_lines,
        reason = "Source acceptance, atomic lease selection and observation share one registry lock"
    )]
    pub fn apply_snapshot(
        &self,
        snapshot: NetworkSourceSnapshot,
    ) -> Result<NetworkUpdateOutcome, NetworkAdmissionError> {
        let NetworkSourceSnapshot {
            source_epoch,
            accepted_sequence,
            resolver_view,
            default_ipv4,
            paths,
        } = snapshot;
        let paths = normalize_paths(paths, default_ipv4)?;
        let (outcome, invalidated, upgraded) = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.stopped {
                return Err(NetworkAdmissionError::Stopped);
            }
            if source_epoch < state.source_epoch
                || source_epoch == state.source_epoch
                    && accepted_sequence <= state.accepted_sequence
            {
                return Ok(NetworkUpdateOutcome::default());
            }
            let selection_changed = default_ipv4 != state.default_ipv4;
            let selected_before = state
                .default_ipv4
                .and_then(|id| state.paths.get(&id))
                .cloned();
            let selected_after = default_ipv4.and_then(|id| paths.get(&id)).cloned();
            let selected_path_changed =
                selected_admission_changed(selected_before.as_ref(), selected_after.as_ref());
            let admission_restored = state.selection_error.is_some();
            let resolver_changed = resolver_view != state.resolver_view;
            let mut invalid_ids = state
                .paths
                .keys()
                .filter(|id| paths.get(id).is_none_or(|path| !path.available))
                .copied()
                .collect::<BTreeSet<_>>();
            state.leases.retain(|_, lease| lease.strong_count() != 0);
            let upgraded = state
                .leases
                .values()
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>();
            #[cfg(test)]
            if !upgraded.is_empty()
                && let Some(probe) = self
                    .inner
                    .weak_upgrade_probe
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_ref()
            {
                let _ = probe.upgraded.send(());
                let _ = probe.release.recv();
            }
            let invalidated = upgraded
                .iter()
                .filter(|lease| {
                    paths
                        .get(&lease.path.id)
                        .is_none_or(|path| !path.retains_binding(&lease.path))
                })
                .cloned()
                .collect::<Vec<_>>();
            invalid_ids.extend(invalidated.iter().map(|lease| lease.path.id));
            let invalidated_paths = invalid_ids.into_iter().collect::<Vec<_>>();
            let topology_changed = selection_changed
                || selected_path_changed
                || resolver_changed
                || admission_restored
                || paths != state.paths;
            state.source_epoch = source_epoch;
            state.accepted_sequence = accepted_sequence;
            state.resolver_view = resolver_view;
            state.default_ipv4 = default_ipv4;
            state.paths = paths;
            state.selection_error = None;
            state.last_confirmed_binding_loss = None;
            state.last_confirmed_binding_losses.clear();
            state.selection_version += u64::from(selection_changed);
            state.path_version += u64::from(selected_path_changed);
            state.resolver_version += u64::from(resolver_changed);
            if selected_path_changed || resolver_changed || admission_restored {
                self.publish_admission(&state);
            }
            if topology_changed {
                self.inner
                    .network_change
                    .send_modify(|seq| *seq = seq.wrapping_add(1));
            }
            let mut accepted = NetworkCausalEventBuilder::new(
                self.inner.id,
                NetworkCausalEventKind::SourceAccepted,
            )
            .source(source_epoch, accepted_sequence)
            .0;
            accepted.invalidated_paths.clone_from(&invalidated_paths);
            accepted.confirmed_losses = Some(0);
            let accepted = self.inner.observation.record(accepted);
            let invalidated = select_leases_for_cancellation(
                &self.inner.observation,
                invalidated,
                NetworkCancellationCause::SourceSnapshot,
                source_epoch,
                accepted_sequence,
                accepted,
            );
            (
                NetworkUpdateOutcome {
                    accepted: true,
                    selection_changed,
                    confirmed_binding_losses: 0,
                    invalidated_paths,
                },
                invalidated,
                upgraded,
            )
        };
        cancel_leases(invalidated);
        drop(upgraded);
        Ok(outcome)
    }

    /// Revoke one fixed binding through the same atomic batch contract used
    /// by `FollowSystem` observations.
    ///
    /// # Errors
    /// Returns invalid negative facts or a stopped authority.
    pub fn revoke_confirmed_binding(
        &self,
        loss: ConfirmedBindingLoss,
    ) -> Result<NetworkUpdateOutcome, NetworkAdmissionError> {
        self.revoke_confirmed_bindings(vec![loss])
    }

    /// Atomically revoke every exact binding proven unusable at one source
    /// epoch/sequence. Unrelated paths and other usable addresses survive.
    ///
    /// # Errors
    /// Returns inconsistent watermarks, malformed facts or a stopped authority.
    #[allow(
        clippy::too_many_lines,
        reason = "Atomic same-watermark validation, path reconciliation and lease cancellation must share one lock"
    )]
    pub fn revoke_confirmed_bindings(
        &self,
        losses: Vec<ConfirmedBindingLoss>,
    ) -> Result<NetworkUpdateOutcome, NetworkAdmissionError> {
        let Some(first) = losses.first().cloned() else {
            return Ok(NetworkUpdateOutcome::default());
        };
        if losses.len() > MAX_CONFIRMED_BINDING_LOSSES {
            return Err(NetworkAdmissionError::InvalidSource);
        }
        let mut unique = BTreeSet::new();
        for loss in &losses {
            if loss.source_epoch == 0
                || loss.observed_sequence == 0
                || loss.source_epoch != first.source_epoch
                || loss.observed_sequence != first.observed_sequence
                || loss.interface_identity.luid == 0
                || loss.interface_identity.source_epoch > loss.source_epoch
                || loss.local_address.is_unspecified()
                || loss.local_address.is_multicast()
                || loss.local_address.is_broadcast()
                || !unique.insert((loss.interface_identity.luid, loss.local_address))
            {
                return Err(NetworkAdmissionError::InvalidSource);
            }
        }
        let (outcome, invalidated, upgraded) = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.stopped {
                return Err(NetworkAdmissionError::Stopped);
            }
            if first.source_epoch < state.source_epoch
                || first.source_epoch == state.source_epoch
                    && first.observed_sequence <= state.accepted_sequence
            {
                return Ok(NetworkUpdateOutcome::default());
            }
            let selected_before = state
                .default_ipv4
                .and_then(|id| state.paths.get(&id))
                .cloned();
            let previous_default = state.default_ipv4;
            let mut accepted_losses = Vec::new();
            let mut invalidated_paths = BTreeSet::new();
            for loss in losses {
                let id = PathId(loss.interface_identity.luid);
                let Some(path) = state.paths.get_mut(&id).filter(|path| {
                    path.interface_identity() == Some(&loss.interface_identity)
                        && path_has_binding_address(path, loss.local_address)
                }) else {
                    continue;
                };
                if remove_binding_address(path, loss.local_address) {
                    invalidated_paths.insert(id);
                    accepted_losses.push(loss);
                }
            }
            if accepted_losses.is_empty() {
                return Ok(NetworkUpdateOutcome::default());
            }
            if state
                .default_ipv4
                .is_some_and(|id| state.paths.get(&id).is_none_or(|path| !path.available))
            {
                state.default_ipv4 = None;
            }
            let selected_after = state
                .default_ipv4
                .and_then(|id| state.paths.get(&id))
                .cloned();
            let selected_path_changed =
                selected_admission_changed(selected_before.as_ref(), selected_after.as_ref());
            let selection_changed = previous_default != state.default_ipv4;
            state.source_epoch = first.source_epoch;
            state.accepted_sequence = first.observed_sequence;
            state.selection_version += u64::from(selection_changed);
            state.path_version += u64::from(selected_path_changed);
            self.reap_released_locked(&mut state);
            state.leases.retain(|_, lease| lease.strong_count() != 0);
            let upgraded = state
                .leases
                .values()
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>();
            let invalidated = upgraded
                .iter()
                .filter(|lease| {
                    accepted_losses.iter().any(|loss| {
                        lease.path.id.0 == loss.interface_identity.luid
                            && lease.path.interface_identity() == Some(&loss.interface_identity)
                            && lease.path.local_address == Some(loss.local_address.into())
                    })
                })
                .cloned()
                .collect::<Vec<_>>();
            invalidated_paths.extend(invalidated.iter().map(|lease| lease.path.id));
            let confirmed_binding_losses = accepted_losses.len();
            state.last_confirmed_binding_loss = accepted_losses.last().cloned();
            state.last_confirmed_binding_losses = accepted_losses;
            if selected_path_changed {
                self.publish_admission(&state);
                self.inner
                    .network_change
                    .send_modify(|seq| *seq = seq.wrapping_add(1));
            }
            let invalidated_paths = invalidated_paths.into_iter().collect::<Vec<_>>();
            let mut accepted = NetworkCausalEventBuilder::new(
                self.inner.id,
                NetworkCausalEventKind::SourceAccepted,
            )
            .source(first.source_epoch, first.observed_sequence)
            .0;
            accepted.invalidated_paths.clone_from(&invalidated_paths);
            accepted.confirmed_losses = Some(confirmed_binding_losses);
            let accepted = self.inner.observation.record(accepted);
            let invalidated = select_leases_for_cancellation(
                &self.inner.observation,
                invalidated,
                NetworkCancellationCause::ConfirmedNegativeFact,
                first.source_epoch,
                first.observed_sequence,
                accepted,
            );
            (
                NetworkUpdateOutcome {
                    accepted: true,
                    selection_changed,
                    confirmed_binding_losses,
                    invalidated_paths,
                },
                invalidated,
                upgraded,
            )
        };
        cancel_leases(invalidated);
        drop(upgraded);
        Ok(outcome)
    }

    fn reap_released_locked(&self, state: &mut AuthorityState) {
        let released = self
            .inner
            .release_receiver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .try_iter()
            .collect::<Vec<_>>();
        for id in released {
            state.leases.remove(&id);
        }
    }
    /// # Errors
    ///
    /// Returns `Stopped` or `NoDefaultPath` without creating a candidate.
    pub fn begin_candidate(&self) -> Result<NetworkCandidate, NetworkAdmissionError> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.reap_released_locked(&mut state);
        Self::begin_candidate_locked(self.inner.id, &state)
    }

    /// Begins a candidate while optionally requiring an exact expected [`ResolverScope`].
    ///
    /// # Errors
    /// Returns [`NetworkAdmissionError`] if the scope is stale, the authority is stopped,
    /// or no default path is available.
    pub fn begin_candidate_scoped(
        &self,
        expected: Option<ResolverScope>,
    ) -> Result<NetworkCandidate, NetworkAdmissionError> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.reap_released_locked(&mut state);
        if expected.is_some_and(|scope| scope != scope_locked(self.inner.id, &state)) {
            return Err(NetworkAdmissionError::StaleResolverScope);
        }
        Self::begin_candidate_locked(self.inner.id, &state)
    }

    /// Begins a server-side UDP candidate that only binds to resolver view when `scope` is supplied.
    ///
    /// # Errors
    /// Returns [`NetworkAdmissionError`] if scoped admission fails.
    #[cfg(any(
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "quic",
        feature = "transport-xhttp"
    ))]
    pub fn begin_server_udp_candidate(
        &self,
        scope: Option<ResolverScope>,
    ) -> Result<NetworkCandidate, NetworkAdmissionError> {
        let mut candidate = self.begin_candidate_scoped(scope)?;
        // A literal UDP target can keep establishing across a DNS-only change.
        // Selection changes and binding loss still invalidate establishment.
        candidate.requires_resolver_view = scope.is_some();
        Ok(candidate)
    }

    fn begin_candidate_locked(
        authority_id: u64,
        state: &AuthorityState,
    ) -> Result<NetworkCandidate, NetworkAdmissionError> {
        Self::check_new_admission_locked(state)?;
        let default = state
            .default_ipv4
            .ok_or(NetworkAdmissionError::NoDefaultPath)?;
        let path = state
            .paths
            .get(&default)
            .filter(|path| path.available)
            .cloned()
            .ok_or(NetworkAdmissionError::NoDefaultPath)?;
        Ok(NetworkCandidate {
            scope: scope_locked(authority_id, state),
            path,
            requires_resolver_view: true,
        })
    }

    /// Commits a candidate to the instance lease registry before socket policy
    /// runs. A later update can therefore find and manage the physical resource.
    ///
    /// # Errors
    ///
    /// Rejects an update-before-commit candidate or a stopped authority.
    pub fn commit_candidate(
        &self,
        candidate: NetworkCandidate,
    ) -> Result<PathLease, NetworkAdmissionError> {
        self.commit_binding(candidate, false)
    }

    fn commit_binding(
        &self,
        candidate: NetworkCandidate,
        udp_source_pinned: bool,
    ) -> Result<PathLease, NetworkAdmissionError> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.reap_released_locked(&mut state);
        Self::check_new_admission_locked(&state)?;
        if !candidate.scope.matches_establishment(
            scope_locked(self.inner.id, &state),
            candidate.requires_resolver_view,
        ) {
            return Err(NetworkAdmissionError::StaleCandidate);
        }
        state.next_lease = state
            .next_lease
            .checked_add(1)
            .ok_or(NetworkAdmissionError::InvalidSource)?;
        let id = state.next_lease;
        let lease = PathLease {
            inner: Arc::new(LeaseInner {
                id,
                scope: candidate.scope,
                path: candidate.path,
                requires_resolver_view: candidate.requires_resolver_view,
                udp_source_pinned,
                revoked: AtomicBool::new(false),
                cancellation: CancellationToken::new(),
                #[cfg(feature = "tun-tcp")]
                cancellation_state: Arc::new(Mutex::new(LeaseCancellationState::default())),
                #[cfg(not(feature = "tun-tcp"))]
                cancellation_state: Mutex::new(LeaseCancellationState::default()),
                abort: Mutex::new(None),
                authority: Arc::downgrade(&self.inner),
                released: self.inner.release_sender.clone(),
                observation: self.inner.observation.clone(),
                #[cfg(any(test, feature = "test-support"))]
                cancellation_probe: Mutex::new(None),
            }),
        };
        state.leases.insert(id, Arc::downgrade(&lease.inner));
        let mut committed =
            NetworkCausalEventBuilder::new(self.inner.id, NetworkCausalEventKind::LeaseCommitted)
                .lease(id, candidate.scope)
                .0;
        committed.path = Some(lease.inner.path.clone());
        self.inner.observation.record(committed);
        Ok(lease)
    }

    fn publish_admission(&self, state: &AuthorityState) {
        self.inner
            .admission
            .send_replace(AuthorityAdmission::capture(self.inner.id, state));
    }

    /// Checks a completed handshake against the selection published by the
    /// last update. A deferred connect can complete inside an admitted poll
    /// which already holds the registry lock. Never reacquire it here.
    ///
    /// # Errors
    ///
    /// Rejects stale or stopped resources; the caller must drop their IO.
    pub fn publish_candidate(&self, lease: &PathLease) -> Result<(), NetworkAdmissionError> {
        let current = self.inner.admission.borrow();
        if current.stopped {
            return Err(NetworkAdmissionError::Stopped);
        }
        if let Some(error) = current.source_error {
            return Err(NetworkAdmissionError::Source(error));
        }
        self.check_candidate(
            lease,
            current.scope,
            current.selected.as_ref(),
            NetworkAdmissionError::StaleCandidate,
        )
    }

    /// New `FollowDefault` work has a stronger contract than an existing stream:
    /// an old parent remains alive for its current streams but cannot admit more.
    ///
    /// # Errors
    ///
    /// Rejects stale parents, invalidated paths and stopped authorities.
    pub fn admit_follow_default(&self, lease: &PathLease) -> Result<(), NetworkAdmissionError> {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.check_current_locked(&state, lease, NetworkAdmissionError::StaleCandidate)
    }

    /// Subscribes to monotonic OS network topology change notifications (interface up/down,
    /// local IP change, default route switch, or resolver view update) for event-driven
    /// health-check recovery.
    #[must_use]
    pub fn subscribe_network_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.inner.network_change.subscribe()
    }

    /// Waits without taking the authority or pool lock. The initial borrowed
    /// value closes the subscribe/check race; sequence-only refreshes do not
    /// invalidate the expected scope.
    #[cfg(any(
        feature = "transport-grpc",
        feature = "quic"
    ))]
    pub async fn wait_for_scope_invalidation(&self, expected: ResolverScope) {
        let mut receiver = self.inner.admission.subscribe();
        loop {
            {
                let current = receiver.borrow_and_update();
                if current.stopped || current.source_error.is_some() || current.scope != expected {
                    return;
                }
            }
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }

    /// Holds the network admission lock across a nonblocking final H2 send gate.
    ///
    /// # Errors
    /// Returns [`NetworkAdmissionError`] if admission is stopped, the resolver scope is stale,
    /// or the path lease is no longer current.
    #[cfg(feature = "transport-grpc")]
    pub fn with_follow_default_admission<T>(
        &self,
        lease: &PathLease,
        expected: Option<ResolverScope>,
        operation: impl FnOnce() -> T,
    ) -> Result<T, NetworkAdmissionError> {
        self.with_establishment_admission(Some(lease), expected, operation)
    }

    /// A request's route-DNS view and its physical candidate are independent
    /// dependencies. Check both under the same lock as a nonblocking IO/send
    /// step; callers never hold this guard over an await or nested admission.
    ///
    /// # Errors
    /// Returns [`NetworkAdmissionError`] if admission is unavailable, the resolver scope is stale,
    /// or the optional lease is no longer current.
    pub fn with_establishment_admission<T>(
        &self,
        lease: Option<&PathLease>,
        expected: Option<ResolverScope>,
        operation: impl FnOnce() -> T,
    ) -> Result<T, NetworkAdmissionError> {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::check_new_admission_locked(&state)?;
        if expected.is_some_and(|scope| scope != scope_locked(self.inner.id, &state)) {
            return Err(NetworkAdmissionError::StaleResolverScope);
        }
        if let Some(lease) = lease {
            self.check_current_locked(&state, lease, NetworkAdmissionError::StaleCandidate)?;
        }
        Ok(operation())
    }

    /// Publish a local host resource while the owning authority is still running.
    /// This serializes the final in-memory transition with stop. The callback
    /// must not block or re-enter the authority.
    ///
    /// A host may start without a usable route. Outbound connections must
    /// still pass their own path, resolver and source checks.
    ///
    /// # Errors
    /// Returns [`NetworkAdmissionError::Stopped`] once shutdown has begun.
    pub fn with_local_publication<T>(
        &self,
        publish: impl FnOnce() -> T,
    ) -> Result<T, NetworkAdmissionError> {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.stopped {
            return Err(NetworkAdmissionError::Stopped);
        }
        Ok(publish())
    }

    /// Serialize one nonblocking IO step of an established path-bound resource.
    /// A valid old binding survives a change in the selected default path.
    ///
    /// # Errors
    /// Returns [`NetworkAdmissionError::Stopped`] or [`NetworkAdmissionError::StaleCandidate`]
    /// if the authority has stopped or the bound lease is no longer valid.
    pub fn with_path_lease_admission<T>(
        &self,
        lease: &PathLease,
        operation: impl FnOnce() -> T,
    ) -> Result<T, NetworkAdmissionError> {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.stopped {
            return Err(NetworkAdmissionError::Stopped);
        }
        if !Weak::ptr_eq(&lease.inner.authority, &Arc::downgrade(&self.inner))
            || lease.is_revoked()
            || !state
                .paths
                .get(&lease.path().id)
                .is_some_and(|path| path.retains_binding(lease.path()))
        {
            return Err(NetworkAdmissionError::StaleCandidate);
        }
        Ok(operation())
    }

    fn check_current_locked(
        &self,
        state: &AuthorityState,
        lease: &PathLease,
        stale_error: NetworkAdmissionError,
    ) -> Result<(), NetworkAdmissionError> {
        Self::check_new_admission_locked(state)?;
        self.check_candidate(
            lease,
            scope_locked(self.inner.id, state),
            state.paths.get(&lease.path().id),
            stale_error,
        )
    }

    fn check_candidate(
        &self,
        lease: &PathLease,
        scope: ResolverScope,
        path: Option<&NetworkPath>,
        stale_error: NetworkAdmissionError,
    ) -> Result<(), NetworkAdmissionError> {
        if !Weak::ptr_eq(&lease.inner.authority, &Arc::downgrade(&self.inner)) {
            return Err(stale_error);
        }
        if lease.is_revoked()
            || !lease.scope().matches_establishment(scope, lease.inner.requires_resolver_view)
        {
            return Err(stale_error);
        }
        if !path.is_some_and(|path| path.id == lease.path().id && path.retains_binding(lease.path())) {
            return Err(stale_error);
        }
        Ok(())
    }

    #[must_use]
    pub fn resolver_scope(&self) -> ResolverScope {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        scope_locked(self.inner.id, &state)
    }

    /// Publishes a resolved value only while the captured DNS/path view remains
    /// current. No resolved address is cached by the authority itself.
    ///
    /// # Errors
    ///
    /// Rejects late answers from an old scope or any answer after stop.
    pub fn publish_resolution<T>(
        &self,
        scope: ResolverScope,
        value: T,
    ) -> Result<T, NetworkAdmissionError> {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::check_new_admission_locked(&state)?;
        if scope.authority_id() != self.inner.id || scope != scope_locked(self.inner.id, &state) {
            return Err(NetworkAdmissionError::StaleResolverScope);
        }
        Ok(value)
    }

    #[cfg(test)]
    pub fn registry_entries_without_reaping_for_test(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .leases
            .len()
    }
    #[must_use]
    pub fn network_causal_summary(&self) -> NetworkCausalSummary {
        self.inner.observation.summary()
    }

    /// Exports at most `limit` events after the caller's monotonic cursor.
    /// A gap returns no events and is never silently repaired by skipping.
    #[must_use]
    pub fn network_causal_events(&self, after: u64, limit: usize) -> NetworkCausalExport {
        self.inner.observation.export(after, limit)
    }

    #[must_use]
    pub fn snapshot(&self) -> NetworkAuthoritySnapshot {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.leases.retain(|_, lease| lease.strong_count() != 0);
        NetworkAuthoritySnapshot {
            source_epoch: state.source_epoch,
            accepted_sequence: state.accepted_sequence,
            selection_version: state.selection_version,
            path_version: state.path_version,
            resolver_version: state.resolver_version,
            selected_path: state
                .default_ipv4
                .and_then(|id| state.paths.get(&id))
                .cloned(),
            paths: state.paths.values().cloned().collect(),
            selection_error: state.selection_error,
            last_confirmed_binding_loss: state.last_confirmed_binding_loss.clone(),
            last_confirmed_binding_losses: state.last_confirmed_binding_losses.clone(),
            active_leases: state.leases.len(),
            stopped: state.stopped && state.lease_signals_complete,
        }
    }

    pub fn stop(&self) {
        let leases = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.stopped {
                return;
            }
            state.stopped = true;
            self.inner.observation.mark_stopped();
            self.publish_admission(&state);
            state.leases.retain(|_, lease| lease.strong_count() != 0);
            let stopped = self.inner.observation.record(
                NetworkCausalEventBuilder::new(
                    self.inner.id,
                    NetworkCausalEventKind::AuthorityStopped,
                )
                .cause(NetworkCancellationCause::ScopeStop)
                .source(state.source_epoch, state.accepted_sequence)
                .0,
            );
            select_leases_for_cancellation(
                &self.inner.observation,
                state.leases.values().filter_map(Weak::upgrade).collect(),
                NetworkCancellationCause::ScopeStop,
                state.source_epoch,
                state.accepted_sequence,
                stopped,
            )
        };
        let pending = signal_lease_cancellations(leases);
        {
            // Publish snapshot completion only after every lease cancellation
            // token is signalled, and before user abort callbacks run so an
            // abort callback can safely query snapshot() without deadlocking.
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.lease_signals_complete = true;
        }
        run_lease_aborts(pending);
        if let Some(source) = &self.inner.source {
            source.stop();
        }
    }
}

impl Drop for AuthorityInner {
    fn drop(&mut self) {
        let state = self
            .state
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stop_source = !state.stopped;
        state.stopped = true;
        self.observation.mark_stopped();
        self.observation.mark_drop_started();
        let stopped = self.observation.record(
            NetworkCausalEventBuilder::new(self.id, NetworkCausalEventKind::AuthorityStopped)
                .cause(NetworkCancellationCause::AuthorityDrop)
                .source(state.source_epoch, state.accepted_sequence)
                .0,
        );
        let leases = select_leases_for_cancellation(
            &self.observation,
            state.leases.values().filter_map(Weak::upgrade).collect(),
            NetworkCancellationCause::AuthorityDrop,
            state.source_epoch,
            state.accepted_sequence,
            stopped,
        );
        cancel_leases(leases);
        if stop_source && let Some(source) = &self.source {
            source.stop();
        }
    }
}

fn scope_locked(authority_id: u64, state: &AuthorityState) -> ResolverScope {
    ResolverScope {
        authority_id,
        selection_version: state.selection_version,
        path_version: state.path_version,
        resolver_version: state.resolver_version,
    }
}

fn normalize_paths(
    raw_paths: Vec<NetworkPath>,
    default_ipv4: Option<PathId>,
) -> Result<BTreeMap<PathId, NetworkPath>, NetworkAdmissionError> {
    let mut paths = BTreeMap::new();
    for path in raw_paths {
        if paths.insert(path.id, path).is_some() {
            return Err(NetworkAdmissionError::InvalidSource);
        }
    }
    if default_ipv4.is_some_and(|default| paths.get(&default).is_none_or(|path| !path.available)) {
        return Err(NetworkAdmissionError::InvalidSource);
    }
    Ok(paths)
}

fn path_has_binding_address(path: &NetworkPath, address: Ipv4Addr) -> bool {
    let address = IpAddr::V4(address);
    path.local_address == Some(address) || path.additional_local_addresses().contains(&address)
}

fn remove_binding_address(path: &mut NetworkPath, address: Ipv4Addr) -> bool {
    let address = IpAddr::V4(address);
    if path.local_address == Some(address) {
        let mut remaining = path.additional_local_addresses().to_vec();
        if let Some(next) = remaining.first().copied() {
            path.local_address = Some(next);
            remaining.remove(0);
        } else {
            path.local_address = None;
            path.available = false;
        }
        path.additional_local_addresses = (!remaining.is_empty()).then(|| remaining.into());
        true
    } else if path.additional_local_addresses().contains(&address) {
        let mut remaining = path.additional_local_addresses().to_vec();
        remaining.retain(|candidate| *candidate != address);
        path.additional_local_addresses = (!remaining.is_empty()).then(|| remaining.into());
        true
    } else {
        false
    }
}

fn selected_admission_changed(before: Option<&NetworkPath>, after: Option<&NetworkPath>) -> bool {
    match (before, after) {
        (Some(before), Some(after)) => {
            before.id != after.id
                || before.local_address != after.local_address
                || before.available != after.available
                || before.interface_identity() != after.interface_identity()
        }
        (None, None) => false,
        _ => true,
    }
}

fn select_leases_for_cancellation(
    recorder: &NetworkCausalRecorder,
    leases: Vec<Arc<LeaseInner>>,
    cause: NetworkCancellationCause,
    source_epoch: u64,
    source_sequence: u64,
    accepted_event: u64,
) -> Vec<(Arc<LeaseInner>, CancellationOrigin)> {
    leases
        .into_iter()
        .map(|lease| {
            lease.revoked.store(true, Ordering::Release);
            let selected = recorder.record(
                NetworkCausalEventBuilder::new(
                    recorder.authority_id(),
                    NetworkCausalEventKind::LeaseSelectedForCancellation,
                )
                .lease(lease.id, lease.scope)
                .cause(cause)
                .source(source_epoch, source_sequence)
                .related(accepted_event)
                .0,
            );
            (
                lease,
                CancellationOrigin {
                    cause,
                    source_epoch: Some(source_epoch),
                    source_sequence: Some(source_sequence),
                    selection_event: selected,
                },
            )
        })
        .collect()
}

struct PendingLeaseAbort {
    observation: NetworkCausalRecorder,
    scope: ResolverScope,
    lease_id: u64,
    cancellation: LeaseCancellation,
}

fn cancel_leases(leases: Vec<(Arc<LeaseInner>, CancellationOrigin)>) {
    let pending = signal_lease_cancellations(leases);
    run_lease_aborts(pending);
}

fn signal_lease_cancellations(
    leases: Vec<(Arc<LeaseInner>, CancellationOrigin)>,
) -> Vec<PendingLeaseAbort> {
    leases
        .into_iter()
        .map(|(lease, origin)| {
            let cancellation = lease.cancel(origin);
            // Retain log-only context, not an additional business lease Arc,
            // while invoking callbacks. Preserve the pre-observation lifetime.
            PendingLeaseAbort {
                observation: lease.observation.clone(),
                scope: lease.scope,
                lease_id: lease.id,
                cancellation,
            }
        })
        .collect()
}

fn run_lease_aborts(pending: Vec<PendingLeaseAbort>) {
    for PendingLeaseAbort {
        observation,
        scope,
        lease_id,
        cancellation,
    } in pending
    {
        let LeaseCancellation {
            abort,
            signal_event,
            cause,
        } = cancellation;
        if let Some(abort) = abort {
            let invoked = observation.record(
                NetworkCausalEventBuilder::new(
                    scope.authority_id,
                    NetworkCausalEventKind::AbortInvoked,
                )
                .lease(lease_id, scope)
                .cause(cause)
                .related(signal_event)
                .0,
            );
            abort();
            observation.record(
                NetworkCausalEventBuilder::new(
                    scope.authority_id,
                    NetworkCausalEventKind::AbortReturned,
                )
                .lease(lease_id, scope)
                .cause(cause)
                .related(invoked)
                .0,
            );
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl NetworkAuthority {
    #[must_use]
    pub fn test_active_lease_ids(&self) -> BTreeSet<u64> {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .leases
            .iter()
            .filter_map(|(id, lease)| lease.upgrade().map(|_| *id))
            .collect()
    }

    #[must_use]
    pub fn test_lease_cancellation_token(&self, id: u64) -> Option<CancellationToken> {
        self.test_path_lease(id).map(|lease| lease.cancellation_token())
    }

    #[must_use]
    pub fn test_path_lease(&self, id: u64) -> Option<PathLease> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .leases
            .get(&id)
            .and_then(Weak::upgrade)
            .map(|inner| PathLease { inner })
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/network_authority_tests.rs"]
mod tests;
