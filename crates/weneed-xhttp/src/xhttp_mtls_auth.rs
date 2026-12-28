// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! mTLS request authentication context, bounded drain helpers, and independent bounded FIFO
//! retired `sessionId` tombstone table for XHTTP (`serverClientAuthGen` and mTLS principal identity).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use weneed_tls_certs::tls_client_auth::{
    ClientAuthStatus, ClientCertificateAdmission, ClientPrincipalIdentity, mtls_drain_timeout,
};

pub(crate) mod watch;

/// Default independent upper bound on retired `sessionId` tombstones.
/// Does NOT consume `maxPendingSessions`, `maxSessions`, `maxStreams`, or `maxBufferedBytes`.
pub const DEFAULT_MAX_RETIRED_SESSION_TOMBSTONES: usize = 16_384;

/// Computes the spec-mandated tombstone retention window:
/// `max(minNonZero(connIdleTimeoutSecs, 30s), pendingTimeoutSecs)`.
#[must_use]
pub fn retired_tombstone_ttl(
    conn_idle_timeout: Option<Duration>,
    pending_timeout: Duration,
) -> Duration {
    mtls_drain_timeout(conn_idle_timeout).max(pending_timeout)
}

/// Per-request mTLS authentication context carried across XHTTP H1/H2/H3 admission and
/// packet-up, stream-up, and stream-down session lookups.
#[derive(Clone)]
pub struct XhttpMtlsRequestAuth {
    /// Listener `serverClientAuthGen` observed when this physical TLS/QUIC connection completed handshake.
    pub conn_auth_gen: u64,
    /// Shared atomic handle tracking the listener's live `serverClientAuthGen`.
    pub current_auth_gen: Option<Arc<AtomicU64>>,
    /// Conservative mTLS principal (`(leaf_sha256, scope_id)`) ONLY when `clientAuth.verify == true`
    /// and a peer client certificate was presented and verified.
    pub verified_principal: Option<ClientPrincipalIdentity>,
    /// Underlying live mTLS admission for expiry / explicit revocation checks.
    pub admission: Option<ClientCertificateAdmission>,
    /// True ONLY when this request already passed pre-rotation admission at `conn_auth_gen` and
    /// holds a one-time in-flight delivery permit to finish enqueuing into its already-open slot.
    pub inflight_admitted: bool,
    /// Whether this listener has `clientAuth` configured at all.
    pub has_client_auth_policy: bool,
}

impl XhttpMtlsRequestAuth {
    #[must_use]
    pub fn from_admission(admission: &ClientCertificateAdmission) -> Self {
        Self {
            conn_auth_gen: admission.admitted_auth_gen(),
            current_auth_gen: admission.current_auth_gen_handle(),
            verified_principal: admission.verified_principal(),
            admission: Some(admission.clone()),
            inflight_admitted: false,
            has_client_auth_policy: admission.has_client_auth_policy(),
        }
    }

    /// Constructs a deterministic mTLS request context backed by a shared generation atomic.
    /// Useful for unit and integration testing of generation rotation, principal-first checks,
    /// and tombstone eviction without spinning up full X.509 fixtures.
    #[must_use]
    pub fn synthetic(
        conn_auth_gen: u64,
        current_auth_gen: Arc<AtomicU64>,
        verified_principal: Option<ClientPrincipalIdentity>,
    ) -> Self {
        Self {
            conn_auth_gen,
            current_auth_gen: Some(current_auth_gen),
            verified_principal,
            admission: None,
            inflight_admitted: false,
            has_client_auth_policy: true,
        }
    }

    #[must_use]
    pub fn with_inflight_permit(mut self) -> Self {
        self.inflight_admitted = true;
        self
    }

    #[must_use]
    pub fn current_gen(&self) -> u64 {
        self.current_auth_gen
            .as_ref()
            .map_or(self.conn_auth_gen, |gen_atomic| {
                gen_atomic.load(Ordering::Acquire)
            })
    }

    #[must_use]
    pub fn is_stale_generation(&self) -> bool {
        self.conn_auth_gen != self.current_gen()
    }

    #[must_use]
    pub fn is_explicitly_revoked(&self) -> bool {
        self.admission
            .as_ref()
            .is_some_and(ClientCertificateAdmission::is_explicitly_revoked)
    }

    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.admission
            .as_ref()
            .is_some_and(ClientCertificateAdmission::is_expired)
    }

    #[must_use]
    pub fn allows_new_request(&self) -> bool {
        if self.is_stale_generation() {
            return false;
        }
        self.admission
            .as_ref()
            .is_none_or(|adm| adm.status() == ClientAuthStatus::Valid)
    }
}

tokio::task_local! {
    static CURRENT_XHTTP_MTLS_AUTH: XhttpMtlsRequestAuth;
}

/// Runs `fut` with `auth` bound as the active XHTTP request mTLS context.
pub async fn scope_xhttp_mtls_auth<F: Future>(auth: XhttpMtlsRequestAuth, fut: F) -> F::Output {
    CURRENT_XHTTP_MTLS_AUTH.scope(auth, fut).await
}

/// Returns the active XHTTP request mTLS context when running inside `scope_xhttp_mtls_auth`.
#[must_use]
pub fn current_xhttp_mtls_auth() -> Option<XhttpMtlsRequestAuth> {
    CURRENT_XHTTP_MTLS_AUTH.try_with(Clone::clone).ok()
}

/// Compact fixed-size retired `sessionId` tombstone record (never stores raw `sessionId`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetiredSessionRecord {
    pub retired_auth_gen: u64,
    pub principal: Option<ClientPrincipalIdentity>,
    pub expires_at: Instant,
}

/// Independent bounded FIFO tombstone table populated ONLY when an old-generation session
/// (`slot_auth_gen < current_auth_gen`) closes after a `serverClientAuthGen` rotation.
///
/// When no auth rotation occurs, callers keep `Option<RetiredSessionTombstones> = None` so
/// steady-state memory usage is strictly 0 bytes.
#[derive(Debug)]
pub struct RetiredSessionTombstones {
    max_entries: usize,
    order: VecDeque<[u8; 32]>,
    entries: HashMap<[u8; 32], RetiredSessionRecord>,
}

impl RetiredSessionTombstones {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    #[must_use]
    pub fn session_id_digest(session_id: &str) -> [u8; 32] {
        weneed_stream_transport::hooks::sha256_bytes(session_id.as_bytes())
    }

    /// Inserts a retired `sessionId` digest with bounded FIFO eviction (pruning expired items first).
    pub fn insert(&mut self, session_id: &str, record: RetiredSessionRecord, now: Instant) {
        let key = Self::session_id_digest(session_id);
        if let std::collections::hash_map::Entry::Occupied(mut occupied) = self.entries.entry(key) {
            occupied.insert(record);
            return;
        }
        if self.entries.len() >= self.max_entries {
            self.prune_expired(now);
        }
        while self.entries.len() >= self.max_entries {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(key, record);
        self.order.push_back(key);
    }

    /// Looks up a live (non-expired) tombstone for `session_id`, lazily pruning if expired.
    pub fn lookup_active(&mut self, session_id: &str, now: Instant) -> Option<RetiredSessionRecord> {
        let key = Self::session_id_digest(session_id);
        let record = self.entries.get(&key).copied()?;
        if record.expires_at <= now {
            self.entries.remove(&key);
            // Keep lazy expiry coherent with FIFO eviction and later reinsertion of the same key.
            self.order.retain(|ordered| *ordered != key);
            return None;
        }
        Some(record)
    }

    pub fn prune_expired(&mut self, now: Instant) {
        self.entries.retain(|_, rec| rec.expires_at > now);
        self.order.retain(|key| self.entries.contains_key(key));
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroUsize;

    use weneed_reality_server_flight::CancellationToken;
    use weneed_transport_core::PacketInboxLimits;

    use crate::xhttp_session_registry::{
        XhttpH2ApplicationPolicy, XhttpSessionRegistry, XhttpSessionRegistryError,
        XhttpSessionRegistryPolicy,
    };

    fn principal(byte: u8, scope_id: u64) -> ClientPrincipalIdentity {
        ClientPrincipalIdentity {
            leaf_sha256: [byte; 32],
            scope_id,
        }
    }

    fn make_registry(
        max_sessions: usize,
        max_tombstones: usize,
        ttl: Duration,
    ) -> XhttpSessionRegistry {
        let reg_policy = XhttpSessionRegistryPolicy::new(
            NonZeroUsize::new(max_sessions).unwrap(),
            NonZeroUsize::new(128).unwrap(),
        )
        .with_max_retired_tombstones(max_tombstones)
        .with_tombstone_ttl(ttl);
        let app_policy = XhttpH2ApplicationPolicy::new(
            PacketInboxLimits::from_bounds(16, 4096).unwrap(),
            Duration::from_secs(10),
        )
        .unwrap();
        XhttpSessionRegistry::spawn_with_application_policy(
            CancellationToken::new(),
            reg_policy,
            app_policy,
        )
        .unwrap()
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "End-to-end mTLS generation rotation, principal-first isolation, and FIFO tombstone lifecycle test"
    )]
    fn xhttp_mtls_zero_tombstone_alloc_same_gen_and_principal_first_isolation_and_fifo() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let registry = make_registry(2, 2, Duration::from_secs(30));
            let gen_counter = Arc::new(AtomicU64::new(1));
            let p_a = Some(principal(0xAA, 1));
            let p_b = Some(principal(0xBB, 1));

            let auth_a_g1 = XhttpMtlsRequestAuth::synthetic(1, Arc::clone(&gen_counter), p_a);
            let peer_b_g1 = XhttpMtlsRequestAuth::synthetic(1, Arc::clone(&gen_counter), p_b);
            let auth_nocert_g1 =
                XhttpMtlsRequestAuth::synthetic(1, Arc::clone(&gen_counter), None);

            // 1. Normal same-gen lifecycle allocates ZERO tombstones.
            let binding = scope_xhttp_mtls_auth(auth_a_g1.clone(), async {
                registry.claim_legacy_application("same-gen-ok").unwrap()
            })
            .await;
            assert!(!registry.tombstones_allocated());
            // Same-gen cross-principal or no-cert request is rejected with 403 WITHOUT killing slot.
            let err_b = scope_xhttp_mtls_auth(peer_b_g1.clone(), async {
                registry
                    .admit_packet_up("same-gen-ok", 0, b"bad".to_vec())
                    .await
            })
            .await;
            assert!(matches!(
                err_b,
                Err(XhttpSessionRegistryError::ClientAuthForbidden)
            ));
            let err_nocert = scope_xhttp_mtls_auth(auth_nocert_g1.clone(), async {
                registry
                    .admit_packet_up("same-gen-ok", 0, b"bad".to_vec())
                    .await
            })
            .await;
            assert!(matches!(
                err_nocert,
                Err(XhttpSessionRegistryError::ClientAuthForbidden)
            ));
            // Original owner A still succeeds on same generation!
            scope_xhttp_mtls_auth(auth_a_g1.clone(), async {
                registry
                    .admit_packet_up("same-gen-ok", 0, b"good".to_vec())
                    .await
                    .unwrap()
            })
            .await;
            // Closing normal same-gen session STILL leaves tombstones unallocated (0 bytes!).
            binding.lease.cancel();
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(!registry.tombstones_allocated());
            assert_eq!(registry.tombstone_count(), 0);

            // 2. Auth generation rotation (G1 -> G2) + principal-first draining protection + tombstone.
            let draining_binding = scope_xhttp_mtls_auth(auth_a_g1.clone(), async {
                registry.claim_legacy_application("rot-sid").unwrap()
            })
            .await;

            // Rotate serverClientAuthGen: 1 -> 2!
            gen_counter.store(2, Ordering::Release);

            // 2a. Stale gen-1 new request (no in-flight permit) MUST be rejected with 403.
            let stale_new = scope_xhttp_mtls_auth(auth_a_g1.clone(), async {
                registry
                    .admit_packet_up("rot-sid", 0, b"stale-new".to_vec())
                    .await
            })
            .await;
            assert!(matches!(
                stale_new,
                Err(XhttpSessionRegistryError::ClientAuthForbidden)
            ));

            // 2b. Different principal B on new gen-2 hitting draining slot gets 403 WITHOUT killing slot!
            let peer_b_g2 = XhttpMtlsRequestAuth::synthetic(2, Arc::clone(&gen_counter), p_b);
            let cross_p_g2 = scope_xhttp_mtls_auth(peer_b_g2.clone(), async {
                registry
                    .admit_packet_up("rot-sid", 0, b"hijack".to_vec())
                    .await
            })
            .await;
            assert!(matches!(
                cross_p_g2,
                Err(XhttpSessionRegistryError::ClientAuthForbidden)
            ));
            assert!(!draining_binding.control.is_cancelled());

            // 2c. Pre-rotation in-flight request from owner A (with one-time permit) CAN finish delivery!
            let inflight_a_g1 = auth_a_g1.clone().with_inflight_permit();
            scope_xhttp_mtls_auth(inflight_a_g1, async {
                registry
                    .admit_packet_up("rot-sid", 0, b"inflight-ok".to_vec())
                    .await
                    .unwrap()
            })
            .await;

            // 2d. Same principal A on new gen-2 hitting its own old-gen slot -> 403 AND atomically retires slot into tombstones!
            let auth_a_g2 = XhttpMtlsRequestAuth::synthetic(2, Arc::clone(&gen_counter), p_a);
            let same_p_g2 = scope_xhttp_mtls_auth(auth_a_g2.clone(), async {
                registry
                    .admit_packet_up("rot-sid", 1, b"cross-gen".to_vec())
                    .await
            })
            .await;
            assert!(matches!(
                same_p_g2,
                Err(XhttpSessionRegistryError::ClientAuthForbidden)
            ));
            assert!(draining_binding.control.is_cancelled());
            assert!(registry.tombstones_allocated());
            assert_eq!(registry.tombstone_count(), 1);

            // 2e. Resurrection attempt for retired "rot-sid" on gen-2 MUST be blocked with 403!
            let resurrect = scope_xhttp_mtls_auth(auth_a_g2.clone(), async {
                registry.claim_legacy_application("rot-sid")
            })
            .await;
            assert!(matches!(
                resurrect,
                Err(XhttpSessionRegistryError::ClientAuthForbidden)
            ));

            // 3. Tombstones MUST NOT consume business max_sessions (max_sessions == 2 -> both slots usable!).
            let s_g2_1 = scope_xhttp_mtls_auth(auth_a_g2.clone(), async {
                registry.claim_legacy_application("new-g2-1").unwrap()
            })
            .await;
            let s_g2_2 = scope_xhttp_mtls_auth(auth_a_g2.clone(), async {
                registry.claim_legacy_application("new-g2-2").unwrap()
            })
            .await;
            // Rotate gen 2 -> 3 and retire both -> total 3 retirements into max_tombstones = 2 -> FIFO evicts "rot-sid"!
            gen_counter.store(3, Ordering::Release);
            s_g2_1.lease.cancel();
            s_g2_2.lease.cancel();
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(registry.tombstone_count(), 2);

            let auth_a_g3 = XhttpMtlsRequestAuth::synthetic(3, Arc::clone(&gen_counter), p_a);
            // "new-g2-1" and "new-g2-2" are still tombstoned -> 403.
            assert!(matches!(
                scope_xhttp_mtls_auth(auth_a_g3.clone(), async {
                    registry.claim_legacy_application("new-g2-1")
                })
                .await,
                Err(XhttpSessionRegistryError::ClientAuthForbidden)
            ));
            assert!(matches!(
                scope_xhttp_mtls_auth(auth_a_g3.clone(), async {
                    registry.claim_legacy_application("new-g2-2")
                })
                .await,
                Err(XhttpSessionRegistryError::ClientAuthForbidden)
            ));
            // Oldest tombstone "rot-sid" was evicted FIFO -> can now be created cleanly on gen 3.
            let _reborn = scope_xhttp_mtls_auth(auth_a_g3, async {
                registry.claim_legacy_application("rot-sid").unwrap()
            })
            .await;
        });
    }

    #[test]
    fn expired_tombstone_lookups_remove_stale_fifo_entries() {
        let now = Instant::now();
        let mut table = RetiredSessionTombstones::new(1_024);
        let record = |expires_at| RetiredSessionRecord {
            retired_auth_gen: 1,
            principal: None,
            expires_at,
        };
        table.insert("live", record(now + Duration::from_secs(60)), now);
        for index in 0..512 {
            let key = format!("expired-{index}");
            table.insert(&key, record(now), now);
            assert_eq!(table.lookup_active(&key, now), None);
        }
        assert_eq!(table.len(), 1);
        assert_eq!(table.order.len(), 1, "expired lookups left stale FIFO entries");
        assert_eq!(table.order.front(), Some(&RetiredSessionTombstones::session_id_digest("live")));
        assert!(table.lookup_active("live", now).is_some());
    }

    #[test]
    fn retired_tombstone_ttl_respects_spec_formula() {
        assert_eq!(
            retired_tombstone_ttl(None, Duration::from_secs(30)),
            Duration::from_secs(30)
        );
        assert_eq!(
            retired_tombstone_ttl(Some(Duration::from_secs(10)), Duration::from_secs(45)),
            Duration::from_secs(45)
        );
        assert_eq!(
            retired_tombstone_ttl(Some(Duration::from_secs(300)), Duration::from_secs(10)),
            Duration::from_secs(30)
        );
    }
}
