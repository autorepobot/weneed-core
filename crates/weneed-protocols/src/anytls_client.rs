// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Async `AnyTLS` client pooling, physical session ownership and frame dispatch.
use std::collections::BTreeMap;
use std::io;
#[cfg(test)]
use std::pin::Pin;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use weneed_reality_server_flight::CancellationToken;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use weneed_anytls_session::{
    Command, FRAME_HEADER_LEN, FrameHeader, MAX_DATA_LEN, PaddingScheme, ServerSettings, Settings,
    SystemRandom, TargetAddress, authentication, encode_frame, encode_frames_with_max_payload,
};
use zeroize::Zeroizing;

use crate::anytls_stream::{AnyTlsStreamControl, AnyTlsUploadReady};
use crate::native_socks_transport::NativeFuture;
use crate::vless_raw_io::{EstablishmentAdmission, observed};
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind, VlessRawIoSnapshot,
    VlessRawPhase as Phase,
};

mod first_borrow;
mod idle_drain;
mod ingress;
mod lifetime;
use first_borrow::{Candidate, Origin};
pub use idle_drain::IdleDrain;
use lifetime::{PhysicalOwner, SessionNetwork};

const COMMAND_CAPACITY: usize = 64;
const CONTROL_CAPACITY: usize = 64;
// A physical session has one borrower. A submitted Close can race a
// reader-side rejection or owner drop, which share a single FIN claim.
const CLOSE_RESERVE: usize = 2;
const INBOUND_CAPACITY: usize = 32;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

pub trait AnyTlsIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> AnyTlsIo for T where T: AsyncRead + AsyncWrite + Unpin + Send {}
type BoxAnyTlsIo = Box<dyn AnyTlsIo>;

#[derive(Clone)]
pub struct AnyTlsSessionNetwork {
    authority: crate::NetworkAuthority,
    lease: crate::PathLease,
}

pub struct AnyTlsConnection {
    io: BoxAnyTlsIo,
    admission: Option<EstablishmentAdmission>,
    network_lease_id: Option<u64>,
    network: Option<AnyTlsSessionNetwork>,
    tls_auth_gen: Option<(Arc<AtomicU64>, u64)>,
    client_cert_gen: Option<(Arc<AtomicU64>, u64)>,
    cert_not_after_unix_secs: Option<i64>,
    effective_max_plaintext: Option<usize>,
}

impl AnyTlsConnection {
    #[must_use]
    pub fn new(
        io: BoxAnyTlsIo,
        admission: Option<EstablishmentAdmission>,
        network_lease_id: Option<u64>,
    ) -> Self {
        Self {
            io,
            admission,
            network_lease_id,
            network: None,
            tls_auth_gen: None,
            client_cert_gen: None,
            cert_not_after_unix_secs: None,
            effective_max_plaintext: None,
        }
    }

    #[must_use]
    pub fn new_with_network(
        io: BoxAnyTlsIo,
        admission: Option<EstablishmentAdmission>,
        authority: crate::NetworkAuthority,
        lease: crate::PathLease,
    ) -> Self {
        let network_lease_id = Some(lease.id());
        Self {
            io,
            admission,
            network_lease_id,
            network: Some(AnyTlsSessionNetwork { authority, lease }),
            tls_auth_gen: None,
            client_cert_gen: None,
            cert_not_after_unix_secs: None,
            effective_max_plaintext: None,
        }
    }

    #[must_use]
    pub const fn with_effective_max_plaintext(mut self, limit: Option<usize>) -> Self {
        self.effective_max_plaintext = limit;
        self
    }

    #[must_use]
    pub fn with_tls_meta(
        mut self,
        tls_auth_gen: Option<(Arc<AtomicU64>, u64)>,
        client_cert_gen: Option<(Arc<AtomicU64>, u64)>,
        cert_not_after_unix_secs: Option<i64>,
    ) -> Self {
        self.tls_auth_gen = tls_auth_gen;
        self.client_cert_gen = client_cert_gen;
        self.cert_not_after_unix_secs = cert_not_after_unix_secs;
        self
    }
}

pub type AnyTlsConnector = Arc<
    dyn Fn(
            Instant,
            CancellationToken,
            Arc<RawSessionFacts>,
            Option<crate::ResolverScope>,
        ) -> NativeFuture<'static, Result<AnyTlsConnection, VlessRawFailure>>
        + Send
        + Sync,
>;

pub struct AnyTlsClientOptions {
    pub scheme: Arc<PaddingScheme>,
    pub accept_server_padding_update: bool,
    pub client_metadata: Vec<(Box<str>, Box<str>)>,
    pub pool_enabled: bool,
    pub idle_check_interval: Duration,
    pub idle_timeout: Duration,
    pub min_idle: usize,
    pub max_idle: Option<usize>,
    pub ntp_clock: Option<Arc<weneed_platform_net::ntp_clock::NtpClock>>,
}

#[derive(Clone)]
pub struct AnyTlsClient {
    inner: Arc<AnyTlsClientInner>,
}

struct AnyTlsClientInner {
    connector: AnyTlsConnector,
    counters: Arc<RawCounters>,
    password: Zeroizing<Vec<u8>>,
    padding: Arc<RwLock<Arc<PaddingScheme>>>,
    accept_server_padding_update: bool,
    client_metadata: Box<[(Box<str>, Box<str>)]>,
    pool_enabled: bool,
    sessions: Mutex<BTreeMap<u64, Arc<AnyTlsSessionInner>>>,
    next_session: AtomicU64,
    physical_io_joined: AtomicU64,
    task_panics: AtomicU64,
    task_cancellations: AtomicU64,
    idle_shutdown_failures: AtomicU64,
    draining: AtomicBool,
    closing: CancellationToken,
    idle_check_interval: Duration,
    idle_timeout: Duration,
    min_idle: usize,
    max_idle: Option<usize>,
    ntp_clock: Mutex<Option<Arc<weneed_platform_net::ntp_clock::NtpClock>>>,
    idle_task: Mutex<Option<JoinHandle<()>>>,
    // Each admitted operation owns a receiver until its resources are released.
    work: watch::Sender<()>,
    #[cfg(test)]
    retiring_probe: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    #[cfg(test)]
    publish_probe: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
}

/// Detached observations of one physical connection in an `AnyTLS` pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnyTlsSessionSnapshot {
    pub session_id: u64,
    pub lease_id: Option<u64>,
    pub scope: Option<crate::ResolverScope>,
    pub stream_id: Option<u32>,
    pub active_streams: usize,
    pub accepting_new: bool,
    pub closing: bool,
}

/// Per-outbound pool state. The snapshot retains no streams, sockets or leases.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnyTlsPoolSnapshot {
    pub outbound_index: usize,
    pub physical_started: u64,
    pub physical_io_joined: u64,
    pub task_panics: u64,
    pub task_cancellations: u64,
    pub idle_shutdown_failures: u64,
    pub idle_worker_running: bool,
    pub sessions: Vec<AnyTlsSessionSnapshot>,
}

impl AnyTlsPoolSnapshot {
    /// No live sessions remain and every physical owner finished successfully.
    #[must_use]
    pub fn clean(&self) -> bool {
        self.sessions.is_empty()
            && !self.idle_worker_running
            && self.physical_started == self.physical_io_joined
            && self.task_panics == 0
            && self.task_cancellations == 0
            && self.idle_shutdown_failures == 0
    }
}

pub struct AnyTlsPoolObserver(Weak<AnyTlsClientInner>);

impl AnyTlsPoolObserver {
    #[must_use]
    pub fn snapshot(&self, outbound_index: usize) -> Option<AnyTlsPoolSnapshot> {
        Some(self.0.upgrade()?.snapshot(outbound_index))
    }
}

impl AnyTlsClientInner {
    fn snapshot(&self, outbound_index: usize) -> AnyTlsPoolSnapshot {
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idle_worker_running = self
            .idle_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|task| !task.is_finished());
        AnyTlsPoolSnapshot {
            outbound_index,
            physical_started: self.next_session.load(Ordering::Acquire),
            physical_io_joined: self.physical_io_joined.load(Ordering::Acquire),
            task_panics: self.task_panics.load(Ordering::Acquire),
            task_cancellations: self.task_cancellations.load(Ordering::Acquire),
            idle_shutdown_failures: self.idle_shutdown_failures.load(Ordering::Acquire),
            idle_worker_running,
            sessions: sessions
                .values()
                .map(|session| session.snapshot())
                .collect(),
        }
    }

    fn record_join_failure(&self, error: &tokio::task::JoinError) {
        let counter = if error.is_panic() {
            &self.task_panics
        } else {
            &self.task_cancellations
        };
        counter.fetch_add(1, Ordering::Release);
    }

    fn latest_session(
        &self,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Option<Arc<AnyTlsSessionInner>> {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .rev()
            .find(|session| session.admits_new(expected_scope))
            .cloned()
    }

    fn remove_session(&self, seq: u64) {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&seq);
    }

    fn scheme(&self) -> Arc<PaddingScheme> {
        Arc::clone(
            &self
                .padding
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    fn update_padding(&self, updated: PaddingScheme) {
        *self
            .padding
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(updated);
    }

    fn now_unix_secs(&self) -> i64 {
        let clock = self
            .ntp_clock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(clock) = clock {
            clock.now_unix_ms().div_euclid(1000)
        } else {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        }
    }

    fn cleanup_idle(&self) {
        let now = Instant::now();
        let now_unix = self.now_unix_secs();
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .rev()
            .cloned()
            .collect::<Vec<_>>();
        // Only sessions actually kept idle count toward `min_idle` and `max_idle`.
        // Each decision is committed under the session lock it was evaluated in, so an
        // expired or concurrently borrowed session never consumes the retention budget.
        let mut retention = IdleRetention {
            retained: 0,
            min_idle: self.min_idle,
            max_idle: self.max_idle,
        };
        let mut close = Vec::new();
        for session in sessions {
            if session.is_stale_or_expired(now_unix) {
                session.reject_new();
                if session.claim_idle_close() {
                    close.push(session);
                }
                continue;
            }
            if session.is_rejected_idle() {
                if session.claim_idle_close() {
                    close.push(session);
                }
                continue;
            }
            match session.idle_action(now, self.idle_timeout, retention) {
                SessionIdleAction::Skip => {}
                SessionIdleAction::Retain => retention.retained += 1,
                SessionIdleAction::Close => close.push(session),
            }
        }
        for session in close {
            session.poison(Phase::Shutdown, Kind::Cancelled);
        }
    }

    fn shutdown(&self) -> Vec<Arc<AnyTlsSessionInner>> {
        let sessions = {
            let sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.closing.cancel();
            sessions.values().cloned().collect::<Vec<_>>()
        };
        for session in &sessions {
            session.poison(Phase::Shutdown, Kind::Cancelled);
        }
        sessions
    }
}

impl Drop for AnyTlsClientInner {
    fn drop(&mut self) {
        self.closing.cancel();
        for session in self
            .sessions
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
        {
            session.poison(Phase::Shutdown, Kind::Cancelled);
        }
    }
}

impl AnyTlsClient {
    /// Creates an `AnyTLS` client using the built-in default padding scheme.
    ///
    /// # Panics
    /// Panics if the built-in default `AnyTLS` padding scheme fails to parse.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn new(
        connector: AnyTlsConnector,
        counters: Arc<RawCounters>,
        password: &[u8],
        idle_check_interval: Duration,
        idle_timeout: Duration,
        min_idle: usize,
    ) -> Self {
        let scheme =
            Arc::new(PaddingScheme::default_scheme().expect("the built-in AnyTLS scheme is valid"));
        Self::new_with_options(
            connector,
            counters,
            password,
            AnyTlsClientOptions {
                scheme,
                accept_server_padding_update: true,
                client_metadata: Vec::new(),
                pool_enabled: true,
                idle_check_interval,
                idle_timeout,
                min_idle,
                max_idle: None,
                ntp_clock: None,
            },
        )
    }

    pub fn new_with_options(
        connector: AnyTlsConnector,
        counters: Arc<RawCounters>,
        password: &[u8],
        options: AnyTlsClientOptions,
    ) -> Self {
        Self {
            inner: Arc::new(AnyTlsClientInner {
                connector,
                counters,
                password: Zeroizing::new(password.to_vec()),
                padding: Arc::new(RwLock::new(options.scheme)),
                accept_server_padding_update: options.accept_server_padding_update,
                client_metadata: options.client_metadata.into_boxed_slice(),
                pool_enabled: options.pool_enabled,
                sessions: Mutex::new(BTreeMap::new()),
                next_session: AtomicU64::new(0),
                physical_io_joined: AtomicU64::new(0),
                task_panics: AtomicU64::new(0),
                task_cancellations: AtomicU64::new(0),
                idle_shutdown_failures: AtomicU64::new(0),
                draining: AtomicBool::new(false),
                closing: CancellationToken::new(),
                idle_check_interval: options.idle_check_interval,
                idle_timeout: options.idle_timeout,
                min_idle: options.min_idle,
                max_idle: options.max_idle,
                ntp_clock: Mutex::new(options.ntp_clock),
                idle_task: Mutex::new(None),
                work: watch::Sender::new(()),
                #[cfg(test)]
                retiring_probe: Mutex::new(None),
                #[cfg(test)]
                publish_probe: Mutex::new(None),
            }),
        }
    }

    pub fn set_ntp_clock(&self, clock: Option<Arc<weneed_platform_net::ntp_clock::NtpClock>>) {
        *self
            .inner
            .ntp_clock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = clock;
    }

    #[cfg(test)]
    pub(crate) fn current_now_unix_secs_for_test(&self) -> i64 {
        self.inner.now_unix_secs()
    }

    #[must_use]
    pub fn observer(&self) -> AnyTlsPoolObserver {
        AnyTlsPoolObserver(Arc::downgrade(&self.inner))
    }

    fn start_idle_cleanup(&self) {
        let mut task = self
            .inner
            .idle_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.inner.closing.is_cancelled() || task.is_some() {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        let ticket = self.inner.work.subscribe();
        *task = Some(tokio::spawn(async move {
            idle_cleanup_loop(weak).await;
            drop(ticket);
        }));
    }

    /// Opens a new logical `AnyTLS` stream to `target`.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] on cancellation, deadline expiry, transport failure, or protocol error.
    pub async fn open(
        &self,
        target: TargetAddress,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<AnyTlsUploadReady, VlessRawFailure> {
        self.open_with_initial_payload(target, &[], deadline, cancel, facts, expected_scope)
            .await
    }

    /// Opens a new logical `AnyTLS` stream to `target` with an optional initial payload.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] on cancellation, deadline expiry, transport failure, or protocol error.
    pub async fn open_with_initial_payload(
        &self,
        target: TargetAddress,
        initial_payload: &[u8],
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<AnyTlsUploadReady, VlessRawFailure> {
        let err_facts = Arc::clone(&facts);
        async move {
            if self.inner.closing.is_cancelled() {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
            }
            self.start_idle_cleanup();
            loop {
                let candidate = match self.inner.latest_session(expected_scope) {
                    Some(session) => Candidate::reuse(session),
                    None => {
                        self.create_session(deadline, cancel, &facts, expected_scope)
                            .await?
                    }
                };
                match candidate
                    .session()
                    .open_with_payload(
                        target.clone(),
                        initial_payload.to_vec(),
                        deadline,
                        cancel,
                        Arc::clone(&facts),
                        expected_scope,
                        candidate.origin(),
                    )
                    .await
                {
                    Ok(ready) => return Ok(ready),
                    Err(SessionOpenError::ScopeMismatch | SessionOpenError::Unavailable) => {
                        if cancel.is_cancelled() {
                            return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
                        }
                        if Instant::now() >= deadline {
                            return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
                        }
                    }
                    Err(SessionOpenError::Failure(failure)) => return Err(failure),
                }
            }
        }
        .await
        .map_err(|failure| crate::vless_raw_state::record_protocol_failure(&err_facts, failure, "anytls"))
    }

    #[allow(
        clippy::too_many_lines,
        reason = "physical connect, pkt0 authentication and task publication form one transaction"
    )]
    async fn create_session(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<Candidate, VlessRawFailure> {
        // The connector may acquire a lease synchronously, before its first poll.
        // Serialize admission with the shutdown snapshot, never across await.
        let ticket = {
            let _sessions = self.inner.sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.inner.closing.is_cancelled() {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
            }
            self.inner.work.subscribe()
        };
        let connector = Arc::clone(&self.inner.connector);
        let connect = connector(deadline, cancel.clone(), Arc::clone(facts), expected_scope);
        tokio::pin!(connect);
        let mut connection = tokio::select! {
            biased;
            () = self.inner.closing.cancelled() => {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
            }
            () = cancel.cancelled() => {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
            }
            () = tokio::time::sleep_until(deadline.into()) => {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
            }
            result = &mut connect => result?,
        };
        let scheme = self.inner.scheme();
        let padding_len = scheme
            .padding0_len(&mut SystemRandom::new())
            .map_err(|_| VlessRawFailure::new(Phase::Authentication, Kind::Internal))?;
        let authentication = authentication(&self.inner.password, &vec![0; padding_len])
            .map_err(|_| VlessRawFailure::new(Phase::Authentication, Kind::Internal))?;
        let write = async {
            observed(
                connection.io.write_all(&authentication),
                &self.inner.counters.writes,
            )
            .await?;
            observed(connection.io.flush(), &self.inner.counters.writes).await
        };
        let authenticated = tokio::select! {
            biased;
            () = self.inner.closing.cancelled() => {
                return Err(VlessRawFailure::new(Phase::Authentication, Kind::Cancelled));
            }
            () = cancel.cancelled() => {
                return Err(VlessRawFailure::new(Phase::Authentication, Kind::Cancelled));
            }
            () = tokio::time::sleep_until(deadline.into()) => {
                return Err(VlessRawFailure::new(Phase::Authentication, Kind::Deadline));
            }
            result = write => result,
        };
        if let Err(error) = authenticated {
            return Err(
                if facts.snapshot().security == Some(crate::VlessRawSecurity::Tls) {
                    VlessRawFailure::tls(Phase::Authentication, &error)
                } else {
                    VlessRawFailure::io(Phase::Authentication, &error)
                },
            );
        }

        #[cfg(test)]
        let publish_probe = self
            .inner
            .publish_probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        #[cfg(test)]
        if let Some((entered, release)) = publish_probe {
            entered.notify_one();
            release.notified().await;
        }

        // Publish the handle and session in one synchronous transaction.
        let mut sessions = self.inner.sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.inner.closing.is_cancelled() {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
        }
        let seq = self
            .inner
            .next_session
            .try_update(Ordering::AcqRel, Ordering::Acquire, |seq| {
                seq.checked_add(1)
            })
            .map(|seq| seq + 1)
            .map_err(|_| VlessRawFailure::new(Phase::Connect, Kind::Internal))?;
        let (commands, receiver) = mpsc::channel(COMMAND_CAPACITY);
        let (controls, control_receiver) = mpsc::channel(CONTROL_CAPACITY);
        let session = Arc::new(AnyTlsSessionInner {
            seq,
            commands,
            controls,
            streams: Mutex::new(BTreeMap::new()),
            state: Mutex::new(SessionState {
                active: 0,
                borrowed: None,
                idle_since: None,
                idle_close: IdleClose::FirstBorrow,
                closing: false,
                // A one-shot connection also needs its initial admission.
                // Pool policy is applied at the first full release.
                accepting_new: true,
            }),
            next_stream: AtomicU32::new(0),
            closed: CancellationToken::new(),
            reason: Mutex::new(None),
            peer_version: AtomicU8::new(1),
            parent: facts.snapshot(),
            network_lease_id: connection.network_lease_id,
            network: SessionNetwork::new(connection.network),
            tls_auth_gen: connection.tls_auth_gen,
            client_cert_gen: connection.client_cert_gen,
            cert_not_after_unix_secs: connection.cert_not_after_unix_secs,
            psh_max_payload: connection
                .effective_max_plaintext
                .map(|limit| limit.saturating_sub(FRAME_HEADER_LEN).clamp(1, MAX_DATA_LEN)),
            counters: Arc::clone(&self.inner.counters),
            padding: Arc::clone(&self.inner.padding),
            client: Arc::downgrade(&self.inner),
            task: Mutex::new(None),
            #[cfg(test)]
            writer_probe: Mutex::new(None),
        });
        let (reader, writer) = tokio::io::split(connection.io);
        let owner = PhysicalOwner::new(Arc::clone(&session), ticket.clone());
        let task = tokio::spawn(supervise_session(
            owner, reader, writer, receiver, control_receiver, connection.admission,
        ));
        *session.task.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task);
        sessions.insert(seq, Arc::clone(&session));
        Ok(Candidate::created(session))
    }

    pub async fn shutdown(&self) {
        let sessions = self.inner.shutdown();
        let idle_task = self
            .inner
            .idle_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(task) = idle_task
            && let Err(error) = task.await
        {
            self.inner.record_join_failure(&error);
        }
        for session in sessions {
            session.join().await;
        }
        // Includes pending connections, naturally removed sessions and workers
        // whose handles were already taken by a concurrent shutdown caller.
        self.inner.work.closed().await;
    }
}

async fn idle_cleanup_loop(client: Weak<AnyTlsClientInner>) {
    loop {
        let Some(owner) = client.upgrade() else {
            return;
        };
        let closing = owner.closing.clone();
        let interval = owner.idle_check_interval;
        drop(owner);
        tokio::select! {
            biased;
            () = closing.cancelled() => return,
            () = tokio::time::sleep(interval) => {}
        }
        let Some(owner) = client.upgrade() else {
            return;
        };
        owner.cleanup_idle();
    }
}

enum SessionCommand {
    Open {
        sid: u32,
        target: Vec<u8>,
        initial_payload: Vec<u8>,
        response: oneshot::Sender<Result<(), VlessRawFailure>>,
    },
    Write {
        sid: u32,
        data: Vec<u8>,
        response: oneshot::Sender<Result<(), VlessRawFailure>>,
    },
}

pub(crate) enum UploadFin {
    Flushed(Instant),
    Retired,
}

enum ControlCommand {
    Close {
        sid: u32,
        keep_receiving: bool,
        response: oneshot::Sender<Result<UploadFin, VlessRawFailure>>,
    },
    Fin {
        sid: u32,
        control: Arc<AnyTlsStreamControl>,
    },
    HeartResponse {
        sid: u32,
    },
}

struct StreamSlot {
    control: Arc<AnyTlsStreamControl>,
    inbound: mpsc::Sender<Vec<u8>>,
    synack: Option<oneshot::Sender<Result<(), VlessRawFailure>>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum IdleClose {
    FirstBorrow,
    AwaitingReturn,
    Eligible,
    Claimed,
}

struct SessionState {
    active: usize,
    borrowed: Option<u32>,
    idle_since: Option<Instant>,
    idle_close: IdleClose,
    closing: bool,
    accepting_new: bool,
}

#[derive(Clone, Copy)]
enum SessionRelease {
    Stream,
    Borrow(u32),
}

enum SessionIdleAction {
    Skip,
    Retain,
    Close,
}

/// Idle pool retention budget accumulated across one newest-first sweep.
#[derive(Clone, Copy)]
struct IdleRetention {
    /// Idle sessions already kept by this sweep.
    retained: usize,
    min_idle: usize,
    max_idle: Option<usize>,
}

enum SessionOpenError {
    ScopeMismatch,
    Unavailable,
    Failure(VlessRawFailure),
}

enum OpenPhaseOutcome {
    Ok,
    Abandoned(VlessRawFailure),
    Failed(VlessRawFailure),
}

impl From<VlessRawFailure> for SessionOpenError {
    fn from(failure: VlessRawFailure) -> Self {
        Self::Failure(failure)
    }
}

pub struct AnyTlsSessionInner {
    seq: u64,
    commands: mpsc::Sender<SessionCommand>,
    controls: mpsc::Sender<ControlCommand>,
    streams: Mutex<BTreeMap<u32, StreamSlot>>,
    state: Mutex<SessionState>,
    next_stream: AtomicU32,
    closed: CancellationToken,
    reason: Mutex<Option<VlessRawFailure>>,
    peer_version: AtomicU8,
    parent: VlessRawIoSnapshot,
    network_lease_id: Option<u64>,
    network: SessionNetwork,
    tls_auth_gen: Option<(Arc<AtomicU64>, u64)>,
    client_cert_gen: Option<(Arc<AtomicU64>, u64)>,
    cert_not_after_unix_secs: Option<i64>,
    psh_max_payload: Option<usize>,
    counters: Arc<RawCounters>,
    padding: Arc<RwLock<Arc<PaddingScheme>>>,
    client: Weak<AnyTlsClientInner>,
    task: Mutex<Option<JoinHandle<()>>>,
    #[cfg(test)]
    writer_probe: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
}

impl AnyTlsSessionInner {
    fn snapshot(&self) -> AnyTlsSessionSnapshot {
        let state = self.state();
        AnyTlsSessionSnapshot {
            session_id: self.seq,
            lease_id: self.network_lease_id,
            scope: self.network.scope(),
            stream_id: state.borrowed,
            active_streams: state.active,
            accepting_new: state.accepting_new && state.idle(),
            closing: state.closing,
        }
    }

    fn record_join_result(&self, result: Result<(), tokio::task::JoinError>) {
        if let Err(error) = result
            && let Some(client) = self.client.upgrade()
        {
            client.record_join_failure(&error);
        }
    }

    pub const fn seq(&self) -> u64 {
        self.seq
    }

    #[must_use]
    pub const fn psh_max_payload(&self) -> Option<usize> {
        self.psh_max_payload
    }

    pub fn is_closed(&self) -> bool {
        self.closed.is_cancelled()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, SessionState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn with_scope<T>(
        &self,
        expected: Option<crate::ResolverScope>,
        operation: impl FnOnce() -> T,
    ) -> Result<T, crate::NetworkAdmissionError> {
        self.network.with_scope(expected, operation)
    }

    fn scope_result<T>(
        &self,
        result: Result<T, crate::NetworkAdmissionError>,
    ) -> Result<T, SessionOpenError> {
        match result {
            Ok(value) => Ok(value),
            Err(
                crate::NetworkAdmissionError::StaleCandidate
                | crate::NetworkAdmissionError::StaleResolverScope,
            ) => {
                self.reject_new();
                Err(SessionOpenError::ScopeMismatch)
            }
            Err(error) => Err(SessionOpenError::Failure(VlessRawFailure::new(
                Phase::Connect,
                Kind::Platform(crate::PlatformNetworkError::NetworkAdmission(error)),
            ))),
        }
    }

    fn is_stale_or_expired(&self, now_unix_secs: i64) -> bool {
        if let Some((watch, snap)) = &self.tls_auth_gen
            && watch.load(Ordering::Acquire) != *snap
        {
            return true;
        }
        if let Some((watch, snap)) = &self.client_cert_gen
            && watch.load(Ordering::Acquire) != *snap
        {
            return true;
        }
        if let Some(not_after) = self.cert_not_after_unix_secs
            && now_unix_secs >= not_after
        {
            return true;
        }
        false
    }

    fn is_rejected_idle(&self) -> bool {
        let state = self.state();
        state.idle() && !state.accepting_new
    }

    fn claim_idle_close(&self) -> bool {
        self.state().claim_idle_close()
    }

    fn admits_new(&self, expected: Option<crate::ResolverScope>) -> bool {
        let now_unix = self.client.upgrade().map_or_else(
            || {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            },
            |client| client.now_unix_secs(),
        );
        if self.is_stale_or_expired(now_unix) {
            return false;
        }
        if self.with_scope(expected, || ()).is_err() {
            return false;
        }
        let state = self.state();
        state.idle() && state.accepting_new
    }

    fn reject_new(&self) {
        self.state().accepting_new = false;
    }

    fn idle_action(
        &self,
        now: Instant,
        timeout: Duration,
        retention: IdleRetention,
    ) -> SessionIdleAction {
        let mut state = self.state();
        if !state.idle() || !state.accepting_new {
            return SessionIdleAction::Skip;
        }
        // `max_idle` takes precedence over the `min_idle` reserve.
        let close = if retention
            .max_idle
            .is_some_and(|max| retention.retained >= max)
        {
            true
        } else if retention.retained < retention.min_idle {
            false
        } else {
            state.idle_since.is_none_or(|since| {
                timeout.is_zero() || now.saturating_duration_since(since) >= timeout
            })
        };
        if close && state.claim_idle_close() {
            SessionIdleAction::Close
        } else {
            SessionIdleAction::Retain
        }
    }

    pub fn stream_closed(&self) {
        self.release(SessionRelease::Stream);
    }

    pub fn release_borrow(&self, sid: u32) {
        self.release(SessionRelease::Borrow(sid));
    }

    fn release(&self, event: SessionRelease) {
        // Either the logical stream or the exclusive borrow can finish last.
        // Commit the idle transition once, under the same lock as admission.
        let client = self.client.upgrade();
        let close_now = {
            let mut state = self.state();
            match event {
                SessionRelease::Stream => {
                    let Some(active) = state.active.checked_sub(1) else {
                        return;
                    };
                    state.active = active;
                }
                SessionRelease::Borrow(sid) => {
                    if state.borrowed != Some(sid) {
                        return;
                    }
                    state.borrowed = None;
                }
            }
            if state.active != 0
                || state.borrowed.is_some()
                || state.closing
            {
                return;
            }
            state.idle_since = Some(Instant::now());
            state.idle_close = IdleClose::Eligible;
            let close = !state.accepting_new
                || client
                    .as_ref()
                    .is_none_or(|pool| {
                        !pool.pool_enabled
                            || pool.draining.load(Ordering::Acquire)
                            || self.is_stale_or_expired(pool.now_unix_secs())
                    });
            close && state.claim_idle_close()
        };
        // The borrow is returned only after the wire operation and its caller
        // have retired. No queued control or maintenance tick is needed here.
        if close_now {
            self.poison(Phase::Shutdown, Kind::Cancelled);
        } else if let Some(pool) = client.filter(|pool| pool.max_idle.is_some()) {
            pool.cleanup_idle();
        }
    }

    #[cfg(test)]
    fn active_count(&self) -> usize {
        self.state().active
    }

    #[cfg(test)]
    fn slot_count(&self) -> usize {
        self.streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    fn scheme(&self) -> Arc<PaddingScheme> {
        Arc::clone(
            &self
                .padding
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    pub(crate) fn terminal_failure(&self) -> Option<VlessRawFailure> {
        self.is_closed().then(|| self.failure(Phase::Shutdown))
    }

    fn failure(&self, phase: Phase) -> VlessRawFailure {
        self.reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unwrap_or_else(|| VlessRawFailure::new(phase, Kind::Cancelled))
    }

    fn fail(&self, failure: VlessRawFailure) {
        {
            let mut state = self.state();
            state.closing = true;
            state.accepting_new = false;
        }
        let mut reason = self
            .reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if reason.is_none() {
            *reason = Some(failure);
        }
        drop(reason);
        self.closed.cancel();
    }

    pub fn poison(&self, phase: Phase, kind: Kind) {
        self.fail(VlessRawFailure::new(phase, kind));
    }

    pub fn abort_borrower(&self, sid: u32) {
        {
            let mut state = self.state();
            if state.borrowed != Some(sid) {
                return;
            }
            // Serialize the ownership check with pool admission. The old
            // caller may race the final FIN retirement after close_session.
            state.closing = true;
            state.accepting_new = false;
        }
        self.poison(Phase::Write, Kind::Cancelled);
    }

    fn io_failure(&self, phase: Phase, error: &io::Error) -> VlessRawFailure {
        if self.parent.security == Some(crate::VlessRawSecurity::Tls) {
            VlessRawFailure::tls(phase, error)
        } else {
            VlessRawFailure::io(phase, error)
        }
    }

    fn copy_parent_facts(&self, facts: &RawSessionFacts) {
        let parent = &self.parent;
        facts.update(|state| {
            state.security = parent.security;
            state.tcp_or_tls_ready_at = parent.tcp_or_tls_ready_at;
            state.authenticated_at = parent.authenticated_at;
            state.tcp_connected_at = parent.tcp_connected_at;
            state.tls_handshake_started_at = parent.tls_handshake_started_at;
            state.tls_handshake_completed_at = parent.tls_handshake_completed_at;
            state.negotiated_tls_version = parent.negotiated_tls_version;
            state
                .negotiated_alpn_escaped
                .clone_from(&parent.negotiated_alpn_escaped);
        });
    }

    fn reserve_stream(
        &self,
        sid: u32,
        slot: StreamSlot,
        expected_scope: Option<crate::ResolverScope>,
        origin: Origin,
    ) -> Result<(), SessionOpenError> {
        let reserved = self.with_scope(expected_scope, || {
            let mut state = self.state();
            if state.idle_close == IdleClose::Claimed {
                return Err(SessionOpenError::ScopeMismatch);
            }
            if state.closing {
                return Err(SessionOpenError::Failure(self.failure(Phase::Connect)));
            }
            state.check_borrow(origin)?;
            let Some(active) = state.active.checked_add(1) else {
                return Err(SessionOpenError::Failure(VlessRawFailure::new(
                    Phase::Connect,
                    Kind::Internal,
                )));
            };
            state.active = active;
            state.borrowed = Some(sid);
            state.idle_close = IdleClose::AwaitingReturn;
            state.idle_since = None;
            slot.control.mark_borrowed();
            let previous = self
                .streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(sid, slot);
            debug_assert!(previous.is_none(), "AnyTLS stream IDs are monotonic");
            Ok(())
        });
        self.scope_result(reserved)?
    }

    fn enqueue_open(
        &self,
        command: SessionCommand,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<(), SessionOpenError> {
        let enqueued = self.with_scope(expected_scope, || {
            let state = self.state();
            if state.idle_close == IdleClose::Claimed {
                return Err(SessionOpenError::ScopeMismatch);
            }
            if state.closing {
                return Err(SessionOpenError::Failure(
                    self.failure(Phase::RequestHeader),
                ));
            }
            if !state.accepting_new {
                return Err(SessionOpenError::ScopeMismatch);
            }
            self.commands.try_send(command).map_err(|error| {
                let failure = match error {
                    mpsc::error::TrySendError::Full(_) => VlessRawFailure::new(
                        Phase::RequestHeader,
                        Kind::Io(io::ErrorKind::WouldBlock),
                    ),
                    mpsc::error::TrySendError::Closed(_) => self.failure(Phase::RequestHeader),
                };
                SessionOpenError::Failure(failure)
            })
        });
        self.scope_result(enqueued)?
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one linear open transaction preserves enqueue, write and SYNACK uncertainty boundaries"
    )]
    #[cfg(test)]
    async fn open(
        self: &Arc<Self>,
        target: TargetAddress,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<AnyTlsUploadReady, SessionOpenError> {
        self.open_with_payload(
            target,
            Vec::new(),
            deadline,
            cancel,
            facts,
            expected_scope,
            Origin::Idle,
        )
        .await
    }

    async fn await_open_phase(
        &self,
        phase: Phase,
        deadline: Instant,
        cancel: &CancellationToken,
        rx: oneshot::Receiver<Result<(), VlessRawFailure>>,
    ) -> OpenPhaseOutcome {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                OpenPhaseOutcome::Abandoned(VlessRawFailure::new(phase, Kind::Cancelled))
            }
            () = tokio::time::sleep_until(deadline.into()) => {
                OpenPhaseOutcome::Abandoned(VlessRawFailure::new(phase, Kind::Deadline))
            }
            result = rx => match result {
                Ok(Ok(())) => OpenPhaseOutcome::Ok,
                Ok(Err(failure)) => OpenPhaseOutcome::Failed(failure),
                Err(_) => OpenPhaseOutcome::Failed(self.failure(phase)),
            }
        }
    }

    fn check_open_ready(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
        origin: Origin,
    ) -> Result<(), SessionOpenError> {
        self.scope_result(self.with_scope(expected_scope, || ()))?;
        {
            let state = self.state();
            if state.idle_close == IdleClose::Claimed {
                return Err(SessionOpenError::ScopeMismatch);
            }
            if state.closing || self.is_closed() {
                return Err(SessionOpenError::Failure(self.failure(Phase::Connect)));
            }
            state.check_borrow(origin)?;
        }
        if cancel.is_cancelled() {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled).into());
        }
        if Instant::now() >= deadline {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline).into());
        }
        Ok(())
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "The session-open transaction includes its first-borrow origin"
    )]
    #[allow(
        clippy::too_many_lines,
        reason = "Coordinates idle pool admission, fresh session dial, padding/SYN framing, and cancellation"
    )]
    async fn open_with_payload(
        self: &Arc<Self>,
        target: TargetAddress,
        initial_payload: Vec<u8>,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
        origin: Origin,
    ) -> Result<AnyTlsUploadReady, SessionOpenError> {
        self.check_open_ready(deadline, cancel, expected_scope, origin)?;
        let target = target
            .encode()
            .map_err(|_| VlessRawFailure::new(Phase::RequestHeader, Kind::Internal))?;
        let sid = self
            .next_stream
            .try_update(Ordering::AcqRel, Ordering::Acquire, |sid| {
                sid.checked_add(1)
            })
            .map(|sid| sid + 1)
            .map_err(|_| VlessRawFailure::new(Phase::RequestHeader, Kind::Internal))?;
        let wait_for_synack = sid > 1 && self.peer_version.load(Ordering::Acquire) >= 2;
        self.copy_parent_facts(&facts);
        let control = Arc::new(AnyTlsStreamControl::new(
            sid,
            Arc::clone(self),
            Arc::clone(&facts),
            Arc::clone(&self.counters),
        ));
        let (inbound_sender, inbound) = mpsc::channel(INBOUND_CAPACITY);
        let (opened_sender, opened) = oneshot::channel();
        let (synack_sender, synack) = oneshot::channel();
        self.reserve_stream(
            sid,
            StreamSlot {
                control: Arc::clone(&control),
                inbound: inbound_sender,
                synack: Some(synack_sender),
            },
            expected_scope,
            origin,
        )?;
        let mut reservation = OpenReservation {
            control: Arc::clone(&control),
            transferred: false,
        };
        let target_len = target.len();
        let command = SessionCommand::Open {
            sid,
            target,
            initial_payload,
            response: opened_sender,
        };
        if let Err(error) = self.enqueue_open(command, expected_scope) {
            // Nothing was submitted to the writer; this reservation has no
            // outstanding wire operation that could affect a later borrower.
            control.wire_retired();
            match error {
                error @ (SessionOpenError::ScopeMismatch | SessionOpenError::Unavailable) => {
                    self.remove_stream(sid, false, None);
                    return Err(error);
                }
                SessionOpenError::Failure(failure) => {
                    self.remove_stream(sid, false, Some(failure));
                    return Err(SessionOpenError::Failure(facts.fail(failure)));
                }
            }
        }
        facts.update(|state| {
            state.carrier_write_observed = true;
            state.request_header_uncertain_bytes = Some(target_len);
        });
        let mut guard = SendGuard::new(self, &facts, false);
        match self
            .await_open_phase(Phase::RequestHeader, deadline, cancel, opened)
            .await
        {
            OpenPhaseOutcome::Ok => {}
            OpenPhaseOutcome::Abandoned(failure) => {
                self.remove_stream(sid, false, Some(failure));
                return Err(SessionOpenError::Failure(facts.fail(failure)));
            }
            OpenPhaseOutcome::Failed(failure) => {
                guard.complete();
                self.remove_stream(sid, false, Some(failure));
                return Err(SessionOpenError::Failure(facts.fail(failure)));
            }
        }
        facts.update(|state| {
            state.request_header_accepted_bytes =
                state.request_header_uncertain_bytes.take().unwrap_or(0);
            state.request_submitted_at = Some(Instant::now());
        });
        if wait_for_synack {
            match self
                .await_open_phase(Phase::ResponseHeader, deadline, cancel, synack)
                .await
            {
                OpenPhaseOutcome::Ok => {}
                OpenPhaseOutcome::Abandoned(failure) => {
                    self.remove_stream(sid, false, Some(failure));
                    return Err(SessionOpenError::Failure(facts.fail(failure)));
                }
                OpenPhaseOutcome::Failed(failure) => {
                    guard.complete();
                    // The SYNACK error owner has already queued the one local FIN.
                    return Err(SessionOpenError::Failure(facts.fail(failure)));
                }
            }
            facts.update(|state| state.response_validated_at = Some(Instant::now()));
        }
        guard.complete();
        reservation.transferred = true;
        Ok(AnyTlsUploadReady::new(
            control,
            inbound,
            self.network_lease_id,
        ))
    }

    /// Writes payload bytes to logical stream `sid`.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if the session is closed, cancelled, or the write fails.
    pub async fn write_stream(
        self: &Arc<Self>,
        sid: u32,
        data: Vec<u8>,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<(), VlessRawFailure> {
        let (response, received) = oneshot::channel();
        let send = self.commands.send(SessionCommand::Write {
            sid,
            data,
            response,
        });
        tokio::pin!(send);
        let enqueue_result = tokio::select! {
            biased;
            () = self.closed.cancelled() => Err(self.failure(Phase::Write)),
            () = facts.cancellation.cancelled() => {
                Err(VlessRawFailure::new(Phase::Write, Kind::Cancelled))
            }
            result = &mut send => result.map_err(|_| self.failure(Phase::Write)),
        };
        enqueue_result?;
        let mut guard = SendGuard::new(self, facts, true);
        let result = match received.await {
            Ok(result) => result,
            Err(_) => Err(self.failure(Phase::Write)),
        };
        guard.complete();
        result
    }

    /// Sends a FIN frame for logical stream `sid`.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if the session is closed or writing the FIN fails.
    pub(crate) async fn close_stream(
        self: &Arc<Self>,
        sid: u32,
        keep_receiving: bool,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<UploadFin, VlessRawFailure> {
        let (response, received) = oneshot::channel();
        let send = self.controls.send(ControlCommand::Close { sid, keep_receiving, response });
        tokio::pin!(send);
        let enqueue_result = tokio::select! {
            biased;
            () = self.closed.cancelled() => Err(self.failure(Phase::Shutdown)),
            result = &mut send => result.map_err(|_| self.failure(Phase::Shutdown)),
        };
        enqueue_result?;
        let mut guard = SendGuard::new(self, facts, false);
        let result = match received.await {
            Ok(result) => result,
            Err(_) => Err(self.failure(Phase::Shutdown)),
        };
        guard.complete();
        result
    }

    fn stream_control(&self, sid: u32) -> Option<Arc<AnyTlsStreamControl>> {
        self.streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&sid)
            .map(|slot| Arc::clone(&slot.control))
    }

    fn inbound(&self, sid: u32) -> Option<mpsc::Sender<Vec<u8>>> {
        self.streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&sid)
            .map(|slot| slot.inbound.clone())
    }

    fn take_synack(&self, sid: u32) -> Option<oneshot::Sender<Result<(), VlessRawFailure>>> {
        self.streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&sid)
            .and_then(|slot| slot.synack.take())
    }

    fn take_slot(&self, sid: u32) -> Option<StreamSlot> {
        self.streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&sid)
    }

    fn remove_stream(&self, sid: u32, remote_fin: bool, failure: Option<VlessRawFailure>) {
        if let Some(slot) = self.take_slot(sid) {
            if let Some(failure) = failure {
                slot.control.facts.fail(failure);
            }
            slot.control
                .terminate(remote_fin, failure.map(failure_kind));
        }
    }

    fn try_queue_fin(
        &self,
        sid: u32,
        control: Arc<AnyTlsStreamControl>,
    ) -> Result<(), VlessRawFailure> {
        self.controls
            .try_send(ControlCommand::Fin { sid, control })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => {
                    VlessRawFailure::new(Phase::Shutdown, Kind::Io(io::ErrorKind::WouldBlock))
                }
                mpsc::error::TrySendError::Closed(_) => self.failure(Phase::Shutdown),
            })
    }

    pub fn drop_stream(&self, sid: u32) {
        let Some(slot) = self.take_slot(sid) else {
            return;
        };
        let send_fin =
            !self.is_closed() && !slot.control.remote_closed() && slot.control.try_mark_fin();
        slot.control
            .terminate(false, Some(io::ErrorKind::BrokenPipe));
        if send_fin && let Err(failure) = self.try_queue_fin(sid, Arc::clone(&slot.control)) {
            self.fail(failure);
        }
    }

    fn slow_stream(&self, sid: u32) -> Result<(), VlessRawFailure> {
        let Some(control) = self.stream_control(sid) else {
            return Ok(());
        };
        let failure = VlessRawFailure::new(Phase::Read, Kind::Io(io::ErrorKind::WouldBlock));
        self.remove_stream(sid, false, Some(failure));
        if !control.remote_closed() && control.try_mark_fin() {
            self.try_queue_fin(sid, Arc::clone(&control))?;
        }
        Ok(())
    }

    fn synack_error(&self, sid: u32, failure: VlessRawFailure) -> Result<(), VlessRawFailure> {
        let Some(slot) = self.take_slot(sid) else {
            return Ok(());
        };
        let control = slot.control;
        control.facts.fail(failure);
        control.terminate(false, Some(failure_kind(failure)));
        if let Some(waiter) = slot.synack {
            // First streams and cancelled openers have no waiting receiver.
            let _undelivered = waiter.send(Err(failure)).err();
        }
        if control.try_mark_fin() {
            self.try_queue_fin(sid, control)?;
        }
        Ok(())
    }

    fn close_all(&self, failure: VlessRawFailure) {
        let slots = {
            let mut streams = self
                .streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *streams)
        };
        for (_, mut slot) in slots {
            if let Some(synack) = slot.synack.take() {
                let _ = synack.send(Err(failure));
            }
            slot.control.facts.fail(failure);
            slot.control
                .facts
                .update(|state| state.transport_dropped_at = Some(Instant::now()));
            slot.control.terminate(false, Some(failure_kind(failure)));
        }
    }

    async fn join(&self) {
        let task = self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            self.record_join_result(task.await);
        }
    }
}

struct OpenReservation {
    control: Arc<AnyTlsStreamControl>,
    transferred: bool,
}

impl Drop for OpenReservation {
    fn drop(&mut self) {
        if !self.transferred {
            self.control.owner_retired();
        }
    }
}

struct SendGuard {
    session: Arc<AnyTlsSessionInner>,
    facts: Arc<RawSessionFacts>,
    armed: bool,
    payload: bool,
}

impl SendGuard {
    fn new(session: &Arc<AnyTlsSessionInner>, facts: &Arc<RawSessionFacts>, payload: bool) -> Self {
        Self {
            session: Arc::clone(session),
            facts: Arc::clone(facts),
            armed: true,
            payload,
        }
    }

    fn complete(&mut self) {
        self.armed = false;
    }
}

impl Drop for SendGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.facts.update(|state| {
            state.write_wait_abandoned_at = Some(Instant::now());
            if self.payload && state.payload_write_uncertain_bytes.is_none() {
                state.payload_write_uncertain_bytes = Some(0);
            }
        });
        self.session.poison(Phase::Write, Kind::Cancelled);
    }
}

fn failure_kind(failure: VlessRawFailure) -> io::ErrorKind {
    match failure.kind {
        Kind::Cancelled | Kind::Platform(crate::PlatformNetworkError::Cancelled) => {
            io::ErrorKind::Interrupted
        }
        Kind::Deadline | Kind::Platform(crate::PlatformNetworkError::DeadlineExceeded) => {
            io::ErrorKind::TimedOut
        }
        Kind::Io(kind) => kind,
        _ => io::ErrorKind::ConnectionAborted,
    }
}

#[must_use]
pub fn io_error(failure: VlessRawFailure) -> io::Error {
    io::Error::new(failure_kind(failure), failure)
}

struct ReceivedFrame {
    header: Option<FrameHeader>,
    payload: Vec<u8>,
}

async fn supervise_session(
    owner: Arc<PhysicalOwner>,
    reader: ReadHalf<BoxAnyTlsIo>,
    writer: WriteHalf<BoxAnyTlsIo>,
    commands: mpsc::Receiver<SessionCommand>,
    controls: mpsc::Receiver<ControlCommand>,
    admission: Option<EstablishmentAdmission>,
) {
    let session = owner.session();
    let _stop_workers = lifetime::StopWorkers(session.closed.clone());
    let mut read_task = tokio::spawn(Arc::clone(&owner).run(run_reader(Arc::clone(session), reader)));
    let mut write_task = tokio::spawn(Arc::clone(&owner).run(run_writer(
        Arc::clone(session),
        writer,
        commands,
        controls,
        admission,
    )));
    let (read_consumed, write_consumed) = tokio::select! {
        biased;
        () = session.closed.cancelled() => (false, false),
        result = &mut read_task => {
            session.record_join_result(result);
            session.poison(Phase::Read, Kind::Internal);
            (true, false)
        },
        result = &mut write_task => {
            session.record_join_result(result);
            session.poison(Phase::Write, Kind::Internal);
            (false, true)
        },
    };
    session.closed.cancel();
    if !read_consumed {
        session.record_join_result(read_task.await);
    }
    if !write_consumed {
        session.record_join_result(write_task.await);
    }
    session.close_all(session.failure(Phase::Read));
    if let Some(client) = session.client.upgrade() {
        client.physical_io_joined.fetch_add(1, Ordering::Release);
        client.remove_session(session.seq);
    }
    #[cfg(test)]
    if let Some(client) = session.client.upgrade() {
        let probe = client.retiring_probe.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if let Some((entered, release)) = probe {
            entered.notify_one();
            release.notified().await;
        }
    }
    // Only joiners take the handle. A completed future releases its references
    // even when a logical stream still retains the session.
    drop(owner);
}

async fn run_reader(session: Arc<AnyTlsSessionInner>, mut reader: ReadHalf<BoxAnyTlsIo>) {
    loop {
        let received = tokio::select! {
            biased;
            () = session.closed.cancelled() => return,
            received = read_frame(&mut reader, &session) => received,
        };
        let received = match received {
            Ok(received) => received,
            Err(failure) => {
                session.fail(failure);
                return;
            }
        };
        let Some(header) = received.header else {
            // Unknown commands have already had their complete payload consumed.
            continue;
        };
        if let Err(failure) = dispatch_frame(&session, header, received.payload).await {
            session.fail(failure);
            return;
        }
    }
}

async fn read_frame(
    reader: &mut ReadHalf<BoxAnyTlsIo>,
    session: &AnyTlsSessionInner,
) -> Result<ReceivedFrame, VlessRawFailure> {
    let mut raw = [0u8; FRAME_HEADER_LEN];
    observed(reader.read_exact(&mut raw), &session.counters.reads)
        .await
        .map_err(|error| session.io_failure(Phase::Read, &error))?;
    let command = Command::try_from(raw[0]).ok();
    let data_len = usize::from(u16::from_be_bytes([raw[5], raw[6]]));
    let mut payload = vec![0u8; data_len];
    observed(reader.read_exact(&mut payload), &session.counters.reads)
        .await
        .map_err(|error| session.io_failure(Phase::Read, &error))?;
    let header = match command {
        Some(_) => Some(
            FrameHeader::decode(&raw)
                .map_err(|_| VlessRawFailure::new(Phase::Read, Kind::Internal))?,
        ),
        None => None,
    };
    Ok(ReceivedFrame { header, payload })
}

async fn dispatch_frame(
    session: &Arc<AnyTlsSessionInner>,
    header: FrameHeader,
    payload: Vec<u8>,
) -> Result<(), VlessRawFailure> {
    let sid = header.stream_id;
    match header.command {
        Command::Waste | Command::HeartResponse | Command::Settings | Command::Syn => {}
        Command::Psh => {
            ingress::deliver(session, sid, payload).await?;
        }
        Command::Fin => session.remove_stream(sid, true, None),
        Command::Alert => {
            return Err(VlessRawFailure::new(
                Phase::Read,
                Kind::Io(io::ErrorKind::ConnectionAborted),
            ));
        }
        Command::UpdatePaddingScheme => {
            if let Some(client) = session.client.upgrade()
                && client.accept_server_padding_update
            {
                match PaddingScheme::from_wire_update(&payload) {
                    Ok(updated) => client.update_padding(updated),
                    Err(err) => {
                        eprintln!(
                            "warning: ignoring invalid AnyTLS UpdatePaddingScheme: {err}"
                        );
                    }
                }
            }
        }
        Command::SynAck => {
            if payload.is_empty() {
                if let Some(waiter) = session.take_synack(sid) {
                    let _ = waiter.send(Ok(()));
                }
            } else {
                let failure = VlessRawFailure::new(
                    Phase::ResponseHeader,
                    Kind::Io(io::ErrorKind::ConnectionRefused),
                );
                session.synack_error(sid, failure)?;
            }
        }
        Command::HeartRequest => {
            // Never park the only frame reader behind a blocked writer.
            // This reader is the sole heartbeat producer. Other producers
            // can consume their reserved slots between this check and send.
            if session.controls.is_closed() {
                return Err(session.failure(Phase::Write));
            }
            if session.controls.capacity() <= CLOSE_RESERVE {
                return Ok(());
            }
            match session.controls.try_reserve() {
                Ok(permit) => {
                    permit.send(ControlCommand::HeartResponse { sid });
                }
                Err(mpsc::error::TrySendError::Full(())) => {}
                Err(mpsc::error::TrySendError::Closed(())) => {
                    return Err(session.failure(Phase::Write));
                }
            }
        }
        Command::ServerSettings => {
            let settings = ServerSettings::decode(&payload)
                .map_err(|_| VlessRawFailure::new(Phase::ResponseHeader, Kind::ProtocolVersion))?;
            session
                .peer_version
                .store(settings.version, Ordering::Release);
        }
    }
    Ok(())
}

enum WriterEvent {
    Command(Option<SessionCommand>),
    Control(Option<ControlCommand>),
}

async fn run_writer(
    session: Arc<AnyTlsSessionInner>,
    writer: WriteHalf<BoxAnyTlsIo>,
    mut commands: mpsc::Receiver<SessionCommand>,
    mut controls: mpsc::Receiver<ControlCommand>,
    admission: Option<EstablishmentAdmission>,
) {
    let mut owner = WriterOwner {
        session: Arc::clone(&session),
        writer,
        packet: 0,
        settings_sent: false,
        admission,
    };
    loop {
        let event = tokio::select! {
            biased;
            () = session.closed.cancelled() => {
                owner.retire_idle().await;
                return;
            }
            control = controls.recv() => WriterEvent::Control(control),
            command = commands.recv() => WriterEvent::Command(command),
        };
        let failure = match event {
            WriterEvent::Control(Some(ControlCommand::Close { sid, keep_receiving, response })) => {
                let result = owner.close(sid, keep_receiving).await;
                if let Err(failure) = result {
                    // Publish the physical cause before waking the borrower.
                    session.fail(failure);
                    let _undelivered = response.send(Err(session.failure(Phase::Shutdown))).err();
                    return;
                }
                let _undelivered = response.send(result).err();
                None
            }
            WriterEvent::Control(Some(ControlCommand::Fin { sid, control })) => {
                let result = owner.fin(sid).await;
                if result.is_ok() {
                    control.wire_retired();
                }
                result.err()
            }
            WriterEvent::Control(Some(ControlCommand::HeartResponse { sid })) => {
                owner.heart_response(sid).await.err()
            }
            WriterEvent::Command(Some(SessionCommand::Open {
                sid,
                target,
                initial_payload,
                response,
            })) => {
                let result = owner.open(sid, &target, &initial_payload).await;
                let failure = result.as_ref().err().copied();
                let _ = response.send(result);
                failure
            }
            WriterEvent::Command(Some(SessionCommand::Write {
                sid,
                data,
                response,
            })) => {
                #[cfg(test)]
                let writer_probe = session
                    .writer_probe
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                #[cfg(test)]
                if let Some((entered, release)) = writer_probe {
                    entered.notify_one();
                    release.notified().await;
                }
                let Some(control) = session
                    .stream_control(sid)
                    .filter(|control| !control.is_closed())
                else {
                    // This queued write has performed no IO. A remote FIN or
                    // local retirement must not poison a later idle borrower.
                    let _ = response.send(Err(VlessRawFailure::new(
                        Phase::Write,
                        Kind::Io(io::ErrorKind::BrokenPipe),
                    )));
                    continue;
                };
                let _ = control;
                let result = owner.write_data(sid, &data).await;
                let failure = result.as_ref().err().copied();
                let _ = response.send(result);
                failure
            }
            WriterEvent::Command(None) | WriterEvent::Control(None) => {
                session.poison(Phase::Write, Kind::Cancelled);
                return;
            }
        };
        if let Some(failure) = failure {
            session.fail(failure);
            return;
        }
    }
}

struct WriterOwner {
    session: Arc<AnyTlsSessionInner>,
    writer: WriteHalf<BoxAnyTlsIo>,
    packet: u64,
    settings_sent: bool,
    admission: Option<EstablishmentAdmission>,
}

impl WriterOwner {
    async fn open(
        &mut self,
        sid: u32,
        target: &[u8],
        initial_payload: &[u8],
    ) -> Result<(), VlessRawFailure> {
        let mut encoded = Vec::new();
        if !self.settings_sent {
            let client_meta = self.session.client.upgrade();
            let client_name = client_meta
                .as_ref()
                .and_then(|c| {
                    c.client_metadata
                        .iter()
                        .find(|(k, _)| k.as_ref() == "client")
                        .map(|(_, v)| v.as_ref())
                })
                .unwrap_or("");
            let settings = Settings::new(client_name, self.session.scheme().as_ref())
                .and_then(|settings| settings.encode())
                .map_err(|_| VlessRawFailure::new(Phase::RequestHeader, Kind::Internal))?;
            let mut settings_wire = settings;
            if let Some(c) = client_meta {
                for (k, v) in &*c.client_metadata {
                    if !matches!(k.as_ref(), "v" | "client" | "padding-md5") {
                        settings_wire.push(b'\n');
                        settings_wire.extend_from_slice(k.as_bytes());
                        settings_wire.push(b'=');
                        settings_wire.extend_from_slice(v.as_bytes());
                    }
                }
            }
            encoded.extend_from_slice(
                &encode_frame(Command::Settings, 0, &settings_wire)
                    .map_err(|_| VlessRawFailure::new(Phase::RequestHeader, Kind::Internal))?,
            );
        }
        encoded.extend_from_slice(
            &encode_frame(Command::Syn, sid, &[])
                .map_err(|_| VlessRawFailure::new(Phase::RequestHeader, Kind::Internal))?,
        );
        let max_payload = self.session.psh_max_payload.unwrap_or(MAX_DATA_LEN);
        for frame in encode_frames_with_max_payload(Command::Psh, sid, target, max_payload) {
            encoded.extend_from_slice(&frame);
        }
        if !initial_payload.is_empty() {
            for frame in
                encode_frames_with_max_payload(Command::Psh, sid, initial_payload, max_payload)
            {
                encoded.extend_from_slice(&frame);
            }
        }
        self.write_conn(&encoded).await?;
        self.settings_sent = true;
        if let Some(admission) = self.admission.take() {
            admission.commit().map_err(|error| {
                VlessRawFailure::new(
                    Phase::RequestHeader,
                    Kind::Platform(crate::PlatformNetworkError::NetworkAdmission(error)),
                )
            })?;
        }
        Ok(())
    }

    async fn write_data(&mut self, sid: u32, data: &[u8]) -> Result<(), VlessRawFailure> {
        let max_payload = self.session.psh_max_payload.unwrap_or(MAX_DATA_LEN);
        let frames = encode_frames_with_max_payload(Command::Psh, sid, data, max_payload);
        let capacity = frames.iter().map(Vec::len).sum();
        let mut encoded = Vec::with_capacity(capacity);
        for frame in frames {
            encoded.extend_from_slice(&frame);
        }
        self.write_conn(&encoded).await
    }

    async fn close(&mut self, sid: u32, keep_receiving: bool) -> Result<UploadFin, VlessRawFailure> {
        // Claim FIN under the same lock as remote removal. A queued Close
        // owns no bytes if the reader retired this slot first.
        let (control, claimed) = {
            let slots = self.session.streams.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(slot) = slots.get(&sid) else {
                return Ok(UploadFin::Retired);
            };
            if slot.control.is_closed() {
                return Ok(UploadFin::Retired);
            }
            (Arc::clone(&slot.control), slot.control.try_mark_fin())
        };
        if !claimed {
            return control.facts.inspect_io(|state| state.write_shutdown_at)
                .map(UploadFin::Flushed)
                .ok_or_else(|| VlessRawFailure::new(Phase::Shutdown, Kind::Internal));
        }
        self.fin(sid).await?;
        let at = Instant::now();
        control.facts.update(|state| {
            state.write_shutdown_at.get_or_insert(at);
        });
        control.wire_retired();
        if !keep_receiving {
            self.session.remove_stream(sid, false, None);
        }
        Ok(UploadFin::Flushed(at))
    }

    async fn fin(&mut self, sid: u32) -> Result<(), VlessRawFailure> {
        let frame = encode_frame(Command::Fin, sid, &[])
            .map_err(|_| VlessRawFailure::new(Phase::Shutdown, Kind::Internal))?;
        self.write_conn(&frame).await
    }

    async fn heart_response(&mut self, sid: u32) -> Result<(), VlessRawFailure> {
        let frame = encode_frame(Command::HeartResponse, sid, &[])
            .map_err(|_| VlessRawFailure::new(Phase::Write, Kind::Internal))?;
        self.write_conn(&frame).await
    }

    async fn write_conn(&mut self, encoded: &[u8]) -> Result<(), VlessRawFailure> {
        self.packet = self
            .packet
            .checked_add(1)
            .ok_or_else(|| VlessRawFailure::new(Phase::Write, Kind::Internal))?;
        let chunks = self
            .session
            .scheme()
            .tls_plaintext_chunks(self.packet, encoded, &mut SystemRandom::new())
            .map_err(|_| VlessRawFailure::new(Phase::Write, Kind::Internal))?;
        for chunk in chunks {
            let write = async {
                observed(self.writer.write_all(&chunk), &self.session.counters.writes).await?;
                observed(self.writer.flush(), &self.session.counters.writes).await
            };
            let result = tokio::select! {
                biased;
                () = self.session.closed.cancelled() => {
                    return Err(VlessRawFailure::new(Phase::Write, Kind::Cancelled));
                }
                result = tokio::time::timeout(WRITE_TIMEOUT, write) => {
                    result.map_err(|_| VlessRawFailure::new(Phase::Write, Kind::Deadline))?
                }
            };
            if let Err(error) = result {
                return Err(self.session.io_failure(Phase::Write, &error));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod idle_drain_tests;

#[cfg(test)]
#[path = "unit_tests/inline/anytls_client_tests.rs"]
mod tests;
