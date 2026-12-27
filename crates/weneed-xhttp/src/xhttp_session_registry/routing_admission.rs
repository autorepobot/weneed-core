// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::io_adapters::packet_up_error_is_terminal;
use crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext;
use super::policy_types::{RegistryInner, RegistryState, SessionAdmissionError};
use super::{
    Arc, CancellationToken, Handle, HashMap, ListenerByteBudget, Mutex, PacketUpAccept,
    SocketAddr, XhttpH2ApplicationPolicy, XhttpSessionRegistry, XhttpSessionRegistryError,
    XhttpSessionRegistryPolicy,
};

impl XhttpSessionRegistry {
    /// Creates a registry with guarded internal defaults.
    ///
    /// # Errors
    ///
    /// Returns an error when called outside a Tokio runtime.
    pub fn spawn(cancellation: CancellationToken) -> Result<Self, XhttpSessionRegistryError> {
        Self::spawn_with_application_policy(
            cancellation,
            XhttpSessionRegistryPolicy::default(),
            XhttpH2ApplicationPolicy::default(),
        )
    }

    /// Creates a registry with explicit internal registry and application policies.
    ///
    /// # Errors
    ///
    /// Returns an error when called outside a Tokio runtime.
    pub fn spawn_with_application_policy(
        cancellation: CancellationToken,
        registry_policy: XhttpSessionRegistryPolicy,
        application_policy: XhttpH2ApplicationPolicy,
    ) -> Result<Self, XhttpSessionRegistryError> {
        let runtime =
            Handle::try_current().map_err(|_| XhttpSessionRegistryError::NoTokioRuntime)?;
        Ok(Self::spawn_on_runtime(
            runtime,
            cancellation,
            registry_policy,
            application_policy,
        ))
    }

    #[must_use]
    pub fn spawn_on_runtime(
        runtime: Handle,
        cancellation: CancellationToken,
        registry_policy: XhttpSessionRegistryPolicy,
        application_policy: XhttpH2ApplicationPolicy,
    ) -> Self {
        let listener_budget = registry_policy
            .max_buffered_bytes()
            .map(ListenerByteBudget::new);
        Self {
            inner: Arc::new(RegistryInner {
                runtime,
                stop: CancellationToken::new(),
                cancellation,
                registry_policy,
                application_policy,
                listener_budget,
                registry: Mutex::new(RegistryState {
                    recent: super::recent::Recent::default(),
                    closed: false,
                    pending_sessions: 0,
                    sessions: HashMap::new(),
                    retired_tombstones: None,
                    latest_auth_gen: 0,
                }),
            }),
        }
    }

    /// Admits one packet-up POST into the identity-bound application stream.
    ///
    /// # Errors
    ///
    /// Returns session identity/capacity or bounded upload failures.
    pub async fn admit_packet_up(
        &self,
        session_id: &str,
        sequence: u64,
        payload: Vec<u8>,
    ) -> Result<PacketUpAccept, XhttpSessionRegistryError> {
        self.admit_packet_up_from(session_id, sequence, payload, None)
            .await
    }

    /// # Errors
    ///
    /// Returns `XhttpSessionRegistryError` if validation, state transition, or admission fails.
    pub async fn admit_packet_up_from(
        &self,
        session_id: &str,
        sequence: u64,
        payload: Vec<u8>,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAccept, XhttpSessionRegistryError> {
        self.admit_packet_up_with_wait(session_id, sequence, payload, None, peer)
            .await
    }

    /// H1 admission with request-scoped capacity waiting when immediate overflow rejection is off.
    ///
    /// # Errors
    ///
    /// Returns `XhttpSessionRegistryError` if validation, state transition, or admission fails.
    pub async fn admit_packet_up_h1(
        &self,
        session_id: &str,
        sequence: u64,
        payload: Vec<u8>,
        context: crate::xhttp_h1_packet_backpressure::H1PacketAdmissionContext<'_>,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAccept, XhttpSessionRegistryError> {
        self.admit_packet_up_with_wait(
            session_id,
            sequence,
            payload,
            Some(crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext::H1(context)),
            peer,
        )
        .await
    }

    /// H2 admission with request-scoped capacity waiting when immediate overflow rejection is off.
    ///
    /// # Errors
    ///
    /// Returns `XhttpSessionRegistryError` if validation, state transition, or admission fails.
    pub async fn admit_packet_up_h2(
        &self,
        session_id: &str,
        sequence: u64,
        payload: Vec<u8>,
        context: crate::xhttp_h2_packet_backpressure::H2PacketAdmissionContext<'_>,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAccept, XhttpSessionRegistryError> {
        self.admit_packet_up_with_wait(
            session_id,
            sequence,
            payload,
            Some(crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext::H2(context)),
            peer,
        )
        .await
    }

    pub(super) async fn admit_packet_up_with_wait(
        &self,
        session_id: &str,
        sequence: u64,
        payload: Vec<u8>,
        wait_for_capacity: Option<
            crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext<'_>,
        >,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAccept, XhttpSessionRegistryError> {
        self.admit_for_response(session_id, sequence, payload, wait_for_capacity, peer)
            .await
            .map(|post| post.accepted)
    }

    pub(crate) async fn admit_for_response(
        &self,
        session_id: &str,
        sequence: u64,
        payload: Vec<u8>,
        wait_for_capacity: Option<
            crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext<'_>,
        >,
        peer: Option<SocketAddr>,
    ) -> Result<crate::xhttp_packet_up_server::AdmittedPacket, XhttpSessionRegistryError> {
        if !self.session_id_is_admissible(session_id) {
            return Err(XhttpSessionRegistryError::InvalidSessionId);
        }
        let immediate = self.inner.registry_policy.reject_buffer_overflow_immediately();
        let authority = wait_for_capacity.map(PacketAdmissionWaitContext::authority);
        let session = match self.get_or_create_for_request(session_id, authority) {
            Ok(session) => session,
            Err(SessionAdmissionError::AuthForbidden) => {
                return Err(XhttpSessionRegistryError::ClientAuthForbidden);
            }
            Err(SessionAdmissionError::Closed) => {
                return Err(XhttpSessionRegistryError::ApplicationClosed);
            }
            Err(SessionAdmissionError::Capacity) => {
                return Err(XhttpSessionRegistryError::SessionCapacityExceeded);
            }
            Err(SessionAdmissionError::ApplicationPolicy(error)) => return Err(error.into()),
            Err(SessionAdmissionError::PacketUp(error)) => return Err(error.into()),
        };

        let admission = match wait_for_capacity {
            Some(PacketAdmissionWaitContext::H1(context)) if !immediate => {
                session.admit_packet_when_ready(sequence, payload, context, peer).await
            }
            Some(PacketAdmissionWaitContext::H2(context)) if !immediate => {
                session.admit_packet_when_ready_h2(sequence, payload, context, peer).await
            }
            // Rejecting excess capacity immediately does not bypass the
            // caller's lifetime at the session and packet locks.
            _ => session.admit_packet_with_authority(sequence, &mut Some(payload), authority, peer)
                .and_then(|outcome| outcome.ok_or(XhttpSessionRegistryError::ApplicationClosed)),
        };
        match admission {
            Ok(mut accepted) => {
                // Queue-based handlers already wait at admission and can be
                // driven by the same task that owns the application reader.
                // They must never also wait on an HTTP success response.
                if !immediate {
                    accepted.turn = None;
                }
                Ok(accepted)
            }
            Err(error) => {
                if matches!(
                    &error,
                    XhttpSessionRegistryError::PacketUp(packet_error)
                        if packet_up_error_is_terminal(packet_error)
                ) {
                    session.legacy_control.mark_error_termination();
                    session.close_application();
                    self.remove_if_same(session_id, &session);
                }
                Err(error)
            }
        }
    }
}
