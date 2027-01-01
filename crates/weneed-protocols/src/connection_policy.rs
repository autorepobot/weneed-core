// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_config_adapter::{
    MergedSessionPolicy, NativeAccountControl, NativeConnectionPolicyPlan, NativeIpLimitAction,
    NativePolicyValues, NativeRateLimitPlan,
};
use weneed_reality_server_flight::CancellationToken;

use weneed_platform_net::ntp_clock::NtpClock;

/// Result of attempting to admit a proxy connection / UDP session under `general.connectionPolicy`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyRejectReason {
    AccountDisabledOrExpired,
    MaxUserConnectionsExceeded,
    IpLimitExceeded,
}

/// Enforces that accounts with `ipLimit > 0` reject sessions lacking a verified client IP.
#[must_use]
pub fn check_ip_limit_client_ip(
    client_ip: Option<IpAddr>,
    policy_guard: Option<&AdmittedPolicySession>,
) -> bool {
    !(client_ip.is_none() && policy_guard.is_some_and(|g| g.values().ip_limit.max_ips > 0))
}

/// Default UDP session idle timeout per Native JSON spec (`general.connectionPolicy.udpIdleTimeoutSecs`).
pub const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Sleeps until `deadline` when `Some`, or pends forever when unlimited (`None`).
pub async fn sleep_until_optional(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Reason a UDP datagram was dropped immediately without refreshing NAT idle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpRateDrop {
    ExceedsBurst,
    BucketExhausted,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PolicyIpKey {
    V4(Ipv4Addr),
    V6Prefix(u128, u8),
}

/// Normalize client IP for `ipLimit`: unwrap `::ffff:a.b.c.d` first, then apply `ipv6PrefixLen`.
#[must_use]
pub fn normalize_policy_ip(ip: IpAddr, ipv6_prefix_len: u8) -> PolicyIpKey {
    match ip.to_canonical() {
        IpAddr::V4(v4) => PolicyIpKey::V4(v4),
        IpAddr::V6(v6) => {
            let prefix = ipv6_prefix_len.clamp(1, 128);
            let bits = u128::from_be_bytes(v6.octets());
            let mask = if prefix == 128 {
                u128::MAX
            } else {
                !0_u128 << (128 - prefix)
            };
            PolicyIpKey::V6Prefix(bits & mask, prefix)
        }
    }
}

/// Returned when stream rate-limit pacing is interrupted by cancellation or session expiry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateLimitCancelled;

impl std::fmt::Display for RateLimitCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("rate-limit pacing cancelled")
    }
}

impl std::error::Error for RateLimitCancelled {}

const TOKEN_NANOS_PER_BYTE: u128 = 1_000_000_000;

#[derive(Debug)]
struct TokenBucket {
    rate_bytes_per_sec: u64,
    burst_bytes: u64,
    tokens_nanos: u128,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        let effective_burst = if rate_bytes_per_sec == 0 {
            0
        } else if burst_bytes == 0 {
            rate_bytes_per_sec
        } else {
            burst_bytes
        };
        Self {
            rate_bytes_per_sec,
            burst_bytes: effective_burst,
            tokens_nanos: u128::from(effective_burst).saturating_mul(TOKEN_NANOS_PER_BYTE),
            last_refill: Instant::now(),
        }
    }

    fn update_params(&mut self, rate_bytes_per_sec: u64, burst_bytes: u64) {
        let effective_burst = if rate_bytes_per_sec == 0 {
            0
        } else if burst_bytes == 0 {
            rate_bytes_per_sec
        } else {
            burst_bytes
        };
        if self.rate_bytes_per_sec != rate_bytes_per_sec || self.burst_bytes != effective_burst {
            self.rate_bytes_per_sec = rate_bytes_per_sec;
            self.burst_bytes = effective_burst;
            let max_tokens = u128::from(effective_burst).saturating_mul(TOKEN_NANOS_PER_BYTE);
            self.tokens_nanos = self.tokens_nanos.min(max_tokens);
        }
    }

    fn refill(&mut self, now: Instant) {
        if self.rate_bytes_per_sec == 0 {
            return;
        }
        let elapsed_ns = now.saturating_duration_since(self.last_refill).as_nanos();
        self.last_refill = now;
        if elapsed_ns > 0 {
            let added = elapsed_ns.saturating_mul(u128::from(self.rate_bytes_per_sec));
            let max_tokens = u128::from(self.burst_bytes).saturating_mul(TOKEN_NANOS_PER_BYTE);
            self.tokens_nanos = self.tokens_nanos.saturating_add(added).min(max_tokens);
        }
    }

    fn take_up_to(&mut self, wanted: usize, now: Instant) -> Result<usize, Duration> {
        if self.rate_bytes_per_sec == 0 || wanted == 0 {
            return Ok(wanted);
        }
        self.refill(now);
        let cap = usize::try_from(self.burst_bytes.max(1))
            .unwrap_or(usize::MAX)
            .min(wanted);
        let available_bytes = self.tokens_nanos / TOKEN_NANOS_PER_BYTE;
        if available_bytes >= 1 {
            let take = usize::try_from(available_bytes)
                .unwrap_or(usize::MAX)
                .min(cap)
                .max(1);
            let cost = u128::try_from(take)
                .unwrap_or(u128::MAX)
                .saturating_mul(TOKEN_NANOS_PER_BYTE);
            self.tokens_nanos = self.tokens_nanos.saturating_sub(cost);
            return Ok(take);
        }
        let deficit_nanos = TOKEN_NANOS_PER_BYTE.saturating_sub(self.tokens_nanos);
        let wait_ns = deficit_nanos
            .div_ceil(u128::from(self.rate_bytes_per_sec))
            .clamp(1_000_000, 1_000_000_000);
        Err(Duration::from_nanos(
            u64::try_from(wait_ns).unwrap_or(1_000_000_000),
        ))
    }

    fn try_take_udp_datagram(&mut self, payload_len: usize, now: Instant) -> Result<(), UdpRateDrop> {
        if self.rate_bytes_per_sec == 0 {
            return Ok(());
        }
        if (payload_len as u64) > self.burst_bytes {
            return Err(UdpRateDrop::ExceedsBurst);
        }
        self.refill(now);
        let cost = u128::try_from(payload_len)
            .unwrap_or(u128::MAX)
            .saturating_mul(TOKEN_NANOS_PER_BYTE);
        if self.tokens_nanos >= cost {
            self.tokens_nanos = self.tokens_nanos.saturating_sub(cost);
            Ok(())
        } else {
            Err(UdpRateDrop::BucketExhausted)
        }
    }
}

/// Shared upload/download token buckets for one account (or one unauthenticated session).
#[derive(Debug)]
pub struct PolicyRateLimiter {
    upload: Mutex<TokenBucket>,
    download: Mutex<TokenBucket>,
}

impl PolicyRateLimiter {
    #[must_use]
    pub fn new(plan: NativeRateLimitPlan) -> Self {
        Self {
            upload: Mutex::new(TokenBucket::new(
                plan.upload_bytes_per_sec,
                plan.upload_burst_bytes,
            )),
            download: Mutex::new(TokenBucket::new(
                plan.download_bytes_per_sec,
                plan.download_burst_bytes,
            )),
        }
    }

    pub fn update(&self, plan: NativeRateLimitPlan) {
        self.upload
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .update_params(plan.upload_bytes_per_sec, plan.upload_burst_bytes);
        self.download
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .update_params(plan.download_bytes_per_sec, plan.download_burst_bytes);
    }

    #[must_use]
    pub fn has_upload_limit(&self) -> bool {
        self.upload
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rate_bytes_per_sec
            > 0
    }

    #[must_use]
    pub fn has_download_limit(&self) -> bool {
        self.download
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rate_bytes_per_sec
            > 0
    }

    /// Consume stream upload tokens, pacing smoothly in bounded steps until all bytes are accounted for.
    ///
    /// # Errors
    ///
    /// Returns [`RateLimitCancelled`] if `cancel` is triggered before all bytes are consumed.
    pub async fn consume_upload_bytes(
        &self,
        mut bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<(), RateLimitCancelled> {
        while bytes > 0 {
            if cancel.is_cancelled() {
                return Err(RateLimitCancelled);
            }
            let step = self
                .upload
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take_up_to(bytes, Instant::now());
            match step {
                Ok(taken) => bytes = bytes.saturating_sub(taken),
                Err(wait) => {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return Err(RateLimitCancelled),
                        () = tokio::time::sleep(wait) => {}
                    }
                }
            }
        }
        Ok(())
    }

    /// Consume stream download tokens, pacing smoothly until all bytes are accounted for.
    ///
    /// # Errors
    ///
    /// Returns [`RateLimitCancelled`] if `cancel` is triggered before all bytes are consumed.
    pub async fn consume_download_bytes(
        &self,
        mut bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<(), RateLimitCancelled> {
        while bytes > 0 {
            if cancel.is_cancelled() {
                return Err(RateLimitCancelled);
            }
            let step = self
                .download
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take_up_to(bytes, Instant::now());
            match step {
                Ok(taken) => bytes = bytes.saturating_sub(taken),
                Err(wait) => {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return Err(RateLimitCancelled),
                        () = tokio::time::sleep(wait) => {}
                    }
                }
            }
        }
        Ok(())
    }

    /// UDP upload rate check: never waits and immediately drops oversized payloads.
    ///
    /// # Errors
    ///
    /// Returns [`UdpRateDrop`] if the datagram exceeds burst or exhausts the bucket.
    pub fn try_consume_udp_upload(&self, payload_len: usize) -> Result<(), UdpRateDrop> {
        self.upload
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .try_take_udp_datagram(payload_len, Instant::now())
    }

    /// UDP download rate check: never waits and immediately drops oversized payloads.
    ///
    /// # Errors
    ///
    /// Returns [`UdpRateDrop`] if the datagram exceeds burst or exhausts the bucket.
    pub fn try_consume_udp_download(&self, payload_len: usize) -> Result<(), UdpRateDrop> {
        self.download
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .try_take_udp_datagram(payload_len, Instant::now())
    }


}

#[derive(Debug)]
struct ActiveSessionSlot {
    cancel: CancellationToken,
    counts_toward_connection_limit: bool,
    parent_session_id: Option<u64>,
}

#[derive(Debug)]
struct IpSlot {
    active_ids: Vec<u64>,
    last_active: Instant,
    disconnected_at: Option<Instant>,
    seq: u64,
}

#[derive(Debug)]
struct AccountRuntime {
    sessions: BTreeMap<u64, ActiveSessionSlot>,
    counted_sessions: usize,
    ips: BTreeMap<PolicyIpKey, IpSlot>,
    grace_secs: u64,
    rate_limiter: Arc<PolicyRateLimiter>,
}

impl AccountRuntime {
    fn new(values: &NativePolicyValues) -> Self {
        Self {
            sessions: BTreeMap::new(),
            counted_sessions: 0,
            ips: BTreeMap::new(),
            grace_secs: values.ip_limit.grace_secs,
            rate_limiter: Arc::new(PolicyRateLimiter::new(values.rate_limit)),
        }
    }

    fn insert_session(&mut self, session_id: u64, slot: ActiveSessionSlot) {
        if slot.counts_toward_connection_limit {
            self.counted_sessions += 1;
        }
        if let Some(prev) = self.sessions.insert(session_id, slot)
            && prev.counts_toward_connection_limit
        {
            self.counted_sessions = self.counted_sessions.saturating_sub(1);
        }
    }

    fn remove_session(&mut self, session_id: u64) -> Option<ActiveSessionSlot> {
        let removed = self.sessions.remove(&session_id)?;
        if removed.counts_toward_connection_limit {
            self.counted_sessions = self.counted_sessions.saturating_sub(1);
        }
        Some(removed)
    }

    fn release_connection_slot(&mut self, session_id: u64) {
        if let Some(slot) = self.sessions.get_mut(&session_id)
            && slot.counts_toward_connection_limit
        {
            slot.counts_toward_connection_limit = false;
            self.counted_sessions = self.counted_sessions.saturating_sub(1);
        }
    }

    fn evict_ip_slot(
        &mut self,
        evict_k: &PolicyIpKey,
        preserve_id: Option<u64>,
        pending: &mut PendingEvictions,
        peer_limit: Option<usize>,
    ) -> Result<(), PolicyRejectReason> {
        let Some(evicted) = self.ips.get(evict_k) else {
            return Ok(());
        };
        let mut dead_ids: Vec<u64> = evicted
            .active_ids
            .iter()
            .copied()
            .filter(|id| Some(*id) != preserve_id)
            .collect();
        if !dead_ids.is_empty() {
            let child_ids: Vec<u64> = self
                .sessions
                .iter()
                .filter_map(|(&sid, slot)| {
                    (Some(sid) != preserve_id
                        && slot
                            .parent_session_id
                            .is_some_and(|pid| dead_ids.contains(&pid)))
                    .then_some(sid)
                })
                .collect();
            dead_ids.extend(child_ids);
        }
        // A peer can switch to a stricter profile while old flows are active.
        // Do not evict them if the incoming flow still cannot get a policy slot.
        if let Some(limit) = peer_limit
            && limit > 0
            && self.counted_sessions >= limit
        {
            let released = dead_ids.iter()
                .filter_map(|id| self.sessions.get(id))
                .filter(|slot| slot.counts_toward_connection_limit)
                .count();
            if self.counted_sessions.saturating_sub(released) >= limit {
                return Err(PolicyRejectReason::MaxUserConnectionsExceeded);
            }
        }
        self.ips.remove(evict_k);
        for dead_id in dead_ids {
            if let Some(slot) = self.remove_session(dead_id) {
                pending.0.push(slot.cancel);
            }
        }
        Ok(())
    }

    fn prune_expired_grace(&mut self, now: Instant) {
        let grace = Duration::from_secs(self.grace_secs);
        self.ips.retain(|_, slot| {
            !slot.active_ids.is_empty()
                || slot
                    .disconnected_at
                    .is_some_and(|t| now.saturating_duration_since(t) < grace)
        });
    }
}

type AccountMapKey = (Box<str>, Box<str>);

/// The caller owns the outermost admission lock. Return every guard to its
/// owner before a retired flow can run its wake callback on this thread.
#[derive(Default)]
pub(crate) struct PendingEvictions(Vec<CancellationToken>);

impl PendingEvictions {
    pub(crate) fn defer<T>(update: impl FnOnce(&mut Self) -> T) -> T {
        let mut pending = Self::default();
        let result = update(&mut pending);
        pending.notify();
        result
    }

    fn notify(self) {
        for token in self.0 {
            token.cancel();
        }
    }
}

#[cfg_attr(not(feature = "experimental-vless-raw-async"), derive(Clone, Copy))]
enum SessionKind {
    Connection,
    Carrier,
    #[cfg(feature = "experimental-vless-raw-async")]
    Peer(CancellationToken),
}

/// Shared runtime enforcer for `general.connectionPolicy` limits, validity, and timeouts.
pub struct PolicyEnforcer {
    plan: Arc<NativeConnectionPolicyPlan>,
    clock: Arc<NtpClock>,
    next_id: AtomicU64,
    accounts: Mutex<BTreeMap<AccountMapKey, AccountRuntime>>,
}

impl PolicyEnforcer {
    #[must_use]
    pub fn new(plan: NativeConnectionPolicyPlan, clock: Arc<NtpClock>) -> Self {
        Self {
            plan: Arc::new(plan),
            clock,
            next_id: AtomicU64::new(1),
            accounts: Mutex::new(BTreeMap::new()),
        }
    }

    #[must_use]
    pub fn plan(&self) -> &NativeConnectionPolicyPlan {
        &self.plan
    }

    #[cfg(all(test, feature = "experimental-vless-raw-async"))]
    pub(crate) fn peer_table_available(&self) -> bool {
        self.accounts.try_lock().is_ok()
    }

    #[cfg(all(test, feature = "experimental-vless-raw-async"))]
    pub(crate) fn peer_registrations(&self, tag: &str, account_id: &str) -> usize {
        self.accounts.lock().expect("policy state")
            .get(&(tag.into(), account_id.into()))
            .map_or(0, |account| account.sessions.len())
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<NtpClock> {
        &self.clock
    }

    /// Forcibly cancels all currently admitted policy sessions for `(inbound_tag, account_id)`,
    /// transitioning their active IP slots into disconnected grace state and returning kicked count.
    #[must_use]
    pub fn kick_account(&self, inbound_tag: &str, account_id: &str) -> usize {
        let tokens = self.take_account_cancellations(inbound_tag, account_id);
        let count = tokens.len();
        for token in tokens {
            token.cancel();
        }
        count
    }

    /// Transfer the existing session table without allocating a second list.
    /// Callers release their admission locks before waking the affected flows.
    pub(crate) fn take_account_cancellations(
        &self,
        inbound_tag: &str,
        account_id: &str,
    ) -> impl ExactSizeIterator<Item = CancellationToken> + use<> {
        let key: (Box<str>, Box<str>) = (inbound_tag.into(), account_id.into());
        let now = Instant::now();
        let mut map = self.accounts.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let sessions = if let Some(acct) = map.get_mut(&key) {
            let sessions = std::mem::take(&mut acct.sessions);
            acct.counted_sessions = 0;
            for slot in acct.ips.values_mut() {
                if !slot.active_ids.is_empty() {
                    slot.active_ids.clear();
                    slot.disconnected_at = Some(now);
                }
            }
            acct.prune_expired_grace(now);
            sessions
        } else {
            BTreeMap::new()
        };
        sessions.into_values().map(|slot| slot.cancel)
    }

    /// Effective inbound baseline policy values (`users[].policy` > `inbound.policy` > global).
    #[must_use]
    pub fn inbound_values(
        &self,
        inbound_policy: Option<&str>,
        user_policy: Option<&str>,
    ) -> &NativePolicyValues {
        self.plan.inbound_values(inbound_policy, user_policy)
    }

    #[must_use]
    pub fn merge_session_policy(
        &self,
        inbound_policy: Option<&str>,
        user_policy: Option<&str>,
        outbound_policy: Option<&str>,
    ) -> MergedSessionPolicy {
        self.plan
            .merge_session_policy(inbound_policy, user_policy, outbound_policy)
    }

    /// Returns the number of currently active `maxUserConnections`-counted sessions
    /// for `(inbound_tag, account_id)` (excluding uncounted outer mux carriers).
    #[must_use]
    pub fn active_counted_connections(&self, inbound_tag: &str, account_id: &str) -> usize {
        let key: (Box<str>, Box<str>) = (inbound_tag.into(), account_id.into());
        self.accounts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .map_or(0, |acct| acct.counted_sessions)
    }

    /// Admit an incoming proxy session (TCP or UDP) against `enabled`/`notBefore`/`expiresAt`,
    /// `maxUserConnections`, `ipLimit`, and attach rate limiters & cancellation watch.
    ///
    /// When `account` is `None` (anonymous/unauthenticated or `skipAuthIps` exempted),
    /// account connection/IP limits are bypassed per spec and per-connection `rateLimit` applies.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyRejectReason`] when the account is disabled/expired, exceeds `ipLimit`,
    /// or exceeds `maxUserConnections`.
    pub fn admit_session(
        self: &Arc<Self>,
        inbound_tag: &str,
        inbound_policy: Option<&str>,
        account: Option<(&str, &NativeAccountControl)>,
        client_ip: Option<IpAddr>,
    ) -> Result<AdmittedPolicySession, PolicyRejectReason> {
        PendingEvictions::defer(|pending| {
            self.admit_session_inner(
                inbound_tag, inbound_policy, account, client_ip, SessionKind::Connection, pending,
            )
        })
    }

    /// A `WireGuard` flow has one cancellation identity shared by the policy
    /// slot, its task and any number of per-destination statistics records.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn admit_peer_flow(
        self: &Arc<Self>,
        inbound_tag: &str,
        inbound_policy: Option<&str>,
        account: (&str, &NativeAccountControl),
        client_ip: IpAddr,
        cancel: CancellationToken,
        pending: &mut PendingEvictions,
    ) -> Result<AdmittedPolicySession, PolicyRejectReason> {
        self.admit_session_inner(
            inbound_tag, inbound_policy, Some(account), Some(client_ip), SessionKind::Peer(cancel), pending,
        )
    }

    /// Admit an outer multiplexed carrier connection (`anytls`, `hysteria2`, `tuic`,
    /// `sing-mux`, `muxCool`, Trojan `smux`) enforcing `enabled`/`notBefore`/`expiresAt`
    /// and `ipLimit` WITHOUT occupying a `maxUserConnections` slot.
    ///
    /// Each inner logical TCP stream or UDP session carried on top of this outer carrier MUST
    /// acquire a real counted `maxUserConnections` slot via
    /// [`AdmittedPolicySession::try_admit_substream`] (or [`Self::admit_session`] when independent
    /// of carrier lifetime such as cross-carrier XUDP).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyRejectReason`] when the account is disabled/expired or exceeds `ipLimit`.
    pub fn admit_carrier_session(
        self: &Arc<Self>,
        inbound_tag: &str,
        inbound_policy: Option<&str>,
        account: Option<(&str, &NativeAccountControl)>,
        client_ip: Option<IpAddr>,
    ) -> Result<AdmittedPolicySession, PolicyRejectReason> {
        PendingEvictions::defer(|pending| {
            self.admit_session_inner(
                inbound_tag, inbound_policy, account, client_ip, SessionKind::Carrier, pending,
            )
        })
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keeps account validation, IP-slot eviction, and connection-cap admission under one critical section"
    )]
    fn admit_session_inner(
        self: &Arc<Self>,
        inbound_tag: &str,
        inbound_policy: Option<&str>,
        account: Option<(&str, &NativeAccountControl)>,
        client_ip: Option<IpAddr>,
        kind: SessionKind,
        pending: &mut PendingEvictions,
    ) -> Result<AdmittedPolicySession, PolicyRejectReason> {
        let Some((account_id, control)) = account else {
            let values = self.plan.inbound_values(inbound_policy, None);
            let limiter = (values.rate_limit.upload_bytes_per_sec > 0
                || values.rate_limit.download_bytes_per_sec > 0)
                .then(|| Arc::new(PolicyRateLimiter::new(values.rate_limit)));
            return Ok(AdmittedPolicySession {
                enforcer: None,
                account_key: None,
                session_id: 0,
                ip_key: Arc::new(Mutex::new(None)),
                owns_ip_slot: true,
                eviction_cancel: CancellationToken::new(),
                parent_cancel: None,
                expires_at_unix_ms: None,
                clock: Arc::clone(&self.clock),
                rate_limiter: limiter,
                values: *values,
            });
        };

        let now_ms = self.clock.now_unix_ms();
        if !control.is_active_at(now_ms) {
            return Err(PolicyRejectReason::AccountDisabledOrExpired);
        }

        let values = *self
            .plan
            .inbound_values(inbound_policy, control.policy.as_deref());
        let ip_key = (values.ip_limit.max_ips > 0)
            .then(|| client_ip.map(|ip| normalize_policy_ip(ip, values.ip_limit.ipv6_prefix_len)))
            .flatten();

        let key: (Box<str>, Box<str>) = (inbound_tag.into(), account_id.into());
        let now = Instant::now();
        let session_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (count_connection, cancel, peer_limit) = match kind {
            SessionKind::Connection => (true, CancellationToken::new(), None),
            SessionKind::Carrier => (false, CancellationToken::new(), None),
            #[cfg(feature = "experimental-vless-raw-async")]
            SessionKind::Peer(cancel) => (true, cancel, Some(values.max_user_connections)),
        };

        let rate_limiter = {
            let mut map = self
                .accounts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let acct = map
                .entry(key.clone())
                .or_insert_with(|| AccountRuntime::new(&values));
            acct.grace_secs = values.ip_limit.grace_secs;
            acct.rate_limiter.update(values.rate_limit);
            acct.prune_expired_grace(now);

            if let Some(ref ipk) = ip_key
                && !acct.ips.contains_key(ipk)
                && acct.ips.len() >= values.ip_limit.max_ips
            {
                match values.ip_limit.action {
                    NativeIpLimitAction::Reject => {
                        return Err(PolicyRejectReason::IpLimitExceeded);
                    }
                    NativeIpLimitAction::EvictOldest => {
                        // Prefer disconnected grace shells over active IP slots.
                        let evict_key = acct
                            .ips
                            .iter()
                            .filter(|(_, s)| s.active_ids.is_empty())
                            .min_by_key(|(_, s)| (s.disconnected_at.unwrap_or(now), s.seq))
                            .or_else(|| acct.ips.iter().min_by_key(|(_, s)| (s.last_active, s.seq)))
                            .map(|(k, _)| *k);
                        if let Some(evict_k) = evict_key {
                            acct.evict_ip_slot(&evict_k, None, pending, peer_limit)?;
                        }
                    }
                }
            }

            if count_connection
                && values.max_user_connections > 0
                && acct.counted_sessions >= values.max_user_connections
            {
                return Err(PolicyRejectReason::MaxUserConnectionsExceeded);
            }

            acct.insert_session(
                session_id,
                ActiveSessionSlot {
                    cancel: cancel.clone(),
                    counts_toward_connection_limit: count_connection,
                    parent_session_id: None,
                },
            );
            if let Some(ipk) = ip_key {
                let slot = acct.ips.entry(ipk).or_insert_with(|| IpSlot {
                    active_ids: Vec::new(),
                    last_active: now,
                    disconnected_at: None,
                    seq: session_id,
                });
                slot.active_ids.push(session_id);
                slot.last_active = now;
                slot.disconnected_at = None;
            }
            Some(Arc::clone(&acct.rate_limiter))
        };

        Ok(AdmittedPolicySession {
            enforcer: Some(Arc::clone(self)),
            account_key: Some(key),
            session_id,
            ip_key: Arc::new(Mutex::new(ip_key)),
            owns_ip_slot: true,
            eviction_cancel: cancel,
            parent_cancel: None,
            expires_at_unix_ms: control.expires_at_unix_ms,
            clock: Arc::clone(&self.clock),
            rate_limiter,
            values,
        })
    }
}

/// Lightweight cancellation/expiry watch handle cloned from an [`AdmittedPolicySession`]
/// while the session lease itself stays alive alongside the target socket.
#[derive(Clone)]
pub struct AdmittedPolicyWatch {
    eviction_cancel: CancellationToken,
    parent_cancel: Option<CancellationToken>,
    expires_at_unix_ms: Option<i64>,
    clock: Arc<NtpClock>,
}

impl std::fmt::Debug for AdmittedPolicyWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let evicted = self.eviction_cancel.is_cancelled()
            || self
                .parent_cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled);
        f.debug_struct("AdmittedPolicyWatch")
            .field("evicted", &evicted)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .finish_non_exhaustive()
    }
}

impl AdmittedPolicyWatch {
    /// Synchronous check for whether this watch has already been evicted/cancelled or reached `expiresAt`.
    #[must_use]
    pub fn is_cancelled_or_expired(&self) -> bool {
        self.eviction_cancel.is_cancelled()
            || self
                .parent_cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            || self
                .expires_at_unix_ms
                .is_some_and(|exp_ms| self.clock.now_unix_ms() >= exp_ms)
    }

    /// Completes when the session (or its parent carrier) is evicted (`ipLimit.evictOldest`),
    /// cancelled, or reaches `expiresAt` under the NTP-adjusted clock.
    pub async fn wait_cancelled_or_expired(&self) {
        let parent_wait = async {
            match &self.parent_cancel {
                Some(parent) => parent.cancelled().await,
                None => std::future::pending().await,
            }
        };
        let Some(exp_ms) = self.expires_at_unix_ms else {
            tokio::select! {
                biased;
                () = self.eviction_cancel.cancelled() => {}
                () = parent_wait => {}
            }
            return;
        };
        tokio::pin!(parent_wait);
        loop {
            if self.eviction_cancel.is_cancelled()
                || self
                    .parent_cancel
                    .as_ref()
                    .is_some_and(CancellationToken::is_cancelled)
            {
                return;
            }
            let notified = self.clock.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let now_ms = self.clock.now_unix_ms();
            if now_ms >= exp_ms {
                return;
            }
            let remaining_ms = u64::try_from(exp_ms - now_ms).unwrap_or(0).min(60_000);
            tokio::select! {
                biased;
                () = self.eviction_cancel.cancelled() => return,
                () = &mut parent_wait => return,
                () = &mut notified => {}
                () = tokio::time::sleep(Duration::from_millis(remaining_ms)) => {}
            }
        }
    }
}

/// Owned admission lease for one active TCP connection, UDP session, or outer mux carrier.
/// Dropping releases its `maxUserConnections` slot (when counted) and starts `ipLimit.graceSecs`
/// (when owning an IP slot).
pub struct AdmittedPolicySession {
    enforcer: Option<Arc<PolicyEnforcer>>,
    account_key: Option<(Box<str>, Box<str>)>,
    session_id: u64,
    ip_key: Arc<Mutex<Option<PolicyIpKey>>>,
    owns_ip_slot: bool,
    eviction_cancel: CancellationToken,
    parent_cancel: Option<CancellationToken>,
    expires_at_unix_ms: Option<i64>,
    clock: Arc<NtpClock>,
    rate_limiter: Option<Arc<PolicyRateLimiter>>,
    values: NativePolicyValues,
}

impl std::fmt::Debug for AdmittedPolicySession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmittedPolicySession")
            .field("session_id", &self.session_id)
            .field("evicted", &self.is_expired_or_cancelled())
            .finish_non_exhaustive()
    }
}

impl AdmittedPolicySession {
    #[must_use]
    pub fn watch(&self) -> AdmittedPolicyWatch {
        AdmittedPolicyWatch {
            eviction_cancel: self.eviction_cancel.clone(),
            parent_cancel: self.parent_cancel.clone(),
            expires_at_unix_ms: self.expires_at_unix_ms,
            clock: Arc::clone(&self.clock),
        }
    }

    /// Converts a previously counted session into an uncounted outer mux carrier slot
    /// (for protocols like `vless`/`vmess`/`trojan`/`shadowsocks` that admit an outer stream
    /// before recognizing `sing-mux`/`muxCool`/Trojan `smux` mode). Preserves `ipLimit`,
    /// `evictOldest`, `kick_account`, `graceSecs`, `expiresAt`, and `rateLimit` tracking.
    pub fn release_connection_slot(&self) {
        let (Some(enforcer), Some(key)) = (&self.enforcer, &self.account_key) else {
            return;
        };
        let mut map = enforcer
            .accounts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(acct) = map.get_mut(key) {
            acct.release_connection_slot(self.session_id);
        }
    }

    /// Admits one inner logical substream (TCP stream or UDP session) under this outer mux carrier:
    /// - Enforces `maxUserConnections` (consuming 1 counted slot released on drop),
    /// - Re-checks parent cancellation/eviction and `expiresAt`,
    /// - Shares the parent's live `ipLimit` slot (including QUIC `try_migrate_ip` updates and
    ///   `touch_activity`) without double-counting IP slots,
    /// - Shares the parent's `PolicyRateLimiter` and propagates parent eviction/kick immediately.
    ///
    /// For anonymous/unauthenticated carriers (`enforcer: None`), returns an uncounted substream
    /// guard inheriting `rate_limiter`, `expires_at_unix_ms`, and parent cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyRejectReason::AccountDisabledOrExpired`] if the parent carrier is expired,
    /// evicted, or kicked, or [`PolicyRejectReason::MaxUserConnectionsExceeded`] if the account
    /// has reached its `maxUserConnections` limit.
    pub fn try_admit_substream(
        &self,
        substream_cancel: CancellationToken,
    ) -> Result<Self, PolicyRejectReason> {
        if self.is_expired_or_cancelled() {
            return Err(PolicyRejectReason::AccountDisabledOrExpired);
        }
        let (Some(enforcer), Some(key)) = (&self.enforcer, &self.account_key) else {
            return Ok(Self {
                enforcer: None,
                account_key: None,
                session_id: 0,
                ip_key: Arc::clone(&self.ip_key),
                owns_ip_slot: false,
                eviction_cancel: substream_cancel,
                parent_cancel: Some(self.eviction_cancel.clone()),
                expires_at_unix_ms: self.expires_at_unix_ms,
                clock: Arc::clone(&self.clock),
                rate_limiter: self.rate_limiter.clone(),
                values: self.values,
            });
        };

        let sub_id = enforcer.next_id.fetch_add(1, Ordering::Relaxed);
        let rate_limiter = {
            let mut map = enforcer
                .accounts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(acct) = map.get_mut(key) else {
                return Err(PolicyRejectReason::AccountDisabledOrExpired);
            };
            if !acct.sessions.contains_key(&self.session_id) {
                return Err(PolicyRejectReason::AccountDisabledOrExpired);
            }
            if self.values.max_user_connections > 0
                && acct.counted_sessions >= self.values.max_user_connections
            {
                return Err(PolicyRejectReason::MaxUserConnectionsExceeded);
            }
            acct.insert_session(
                sub_id,
                ActiveSessionSlot {
                    cancel: substream_cancel.clone(),
                    counts_toward_connection_limit: true,
                    parent_session_id: Some(self.session_id),
                },
            );
            Some(Arc::clone(&acct.rate_limiter))
        };

        Ok(Self {
            enforcer: Some(Arc::clone(enforcer)),
            account_key: Some(key.clone()),
            session_id: sub_id,
            ip_key: Arc::clone(&self.ip_key),
            owns_ip_slot: false,
            eviction_cancel: substream_cancel,
            parent_cancel: Some(self.eviction_cancel.clone()),
            expires_at_unix_ms: self.expires_at_unix_ms,
            clock: Arc::clone(&self.clock),
            rate_limiter,
            values: self.values,
        })
    }

    #[must_use]
    pub fn derive_substream_guard(&self, eviction_cancel: CancellationToken) -> Self {
        Self {
            enforcer: None,
            account_key: None,
            session_id: 0,
            ip_key: Arc::clone(&self.ip_key),
            owns_ip_slot: false,
            eviction_cancel,
            parent_cancel: Some(self.eviction_cancel.clone()),
            expires_at_unix_ms: self.expires_at_unix_ms,
            clock: Arc::clone(&self.clock),
            rate_limiter: self.rate_limiter.clone(),
            values: self.values,
        }
    }

    /// Returns the currently held normalized `ipLimit` key for this session, if tracked.
    #[must_use]
    pub fn current_ip_key(&self) -> Option<PolicyIpKey> {
        *self
            .ip_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Atomically revalidates and migrates this session's `ipLimit` slot when a QUIC peer IP
    /// migrates after RFC 9000 path validation.
    ///
    /// - Same canonical IP / IPv6 prefix (NAT rebinding): no-op `Ok(())`.
    /// - `max_ips > 0` with `new_ip == None`: Fail-Closed `Err(PolicyRejectReason::IpLimitExceeded)`.
    /// - New IP exceeding `max_ips`: respects `action` (`Reject` keeps old slot & returns error;
    ///   `EvictOldest` prefers disconnected grace shells before evicting oldest active IP slot).
    /// - Vacated old IP slot enters `graceSecs` if `grace_secs > 0`, or is freed immediately if `0`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyRejectReason`] if the session is expired/cancelled or the new IP violates `ipLimit`.
    #[allow(
        clippy::too_many_lines,
        reason = "Atomic IP-slot migration, grace-period accounting, and oldest-slot eviction remain under one lock"
    )]
    pub fn try_migrate_ip(&self, new_ip: Option<IpAddr>) -> Result<(), PolicyRejectReason> {
        if self.values.ip_limit.max_ips == 0 || !self.owns_ip_slot {
            return Ok(());
        }
        let Some(new_ip) = new_ip else {
            return Err(PolicyRejectReason::IpLimitExceeded);
        };
        let (Some(enforcer), Some(key)) = (&self.enforcer, &self.account_key) else {
            return Ok(());
        };
        if self.is_expired_or_cancelled() {
            return Err(PolicyRejectReason::AccountDisabledOrExpired);
        }
        let next_key = normalize_policy_ip(new_ip, self.values.ip_limit.ipv6_prefix_len);
        let mut pending = PendingEvictions::default();
        let mut ip_guard = self
            .ip_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let old_key = *ip_guard;
        if old_key == Some(next_key) {
            return Ok(());
        }

        let now = Instant::now();
        let mut map = enforcer
            .accounts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(acct) = map.get_mut(key) else {
            return Err(PolicyRejectReason::AccountDisabledOrExpired);
        };
        if !acct.sessions.contains_key(&self.session_id) {
            return Err(PolicyRejectReason::AccountDisabledOrExpired);
        }
        acct.prune_expired_grace(now);

        let old_will_free_immediately = old_key.is_some_and(|ok| {
            acct.grace_secs == 0
                && acct
                    .ips
                    .get(&ok)
                    .is_some_and(|slot| {
                        slot.active_ids.len() == 1
                            && slot.active_ids.first() == Some(&self.session_id)
                    })
        });
        let effective_occupied = if old_will_free_immediately {
            acct.ips.len().saturating_sub(1)
        } else {
            acct.ips.len()
        };

        if !acct.ips.contains_key(&next_key) && effective_occupied >= self.values.ip_limit.max_ips {
            match self.values.ip_limit.action {
                NativeIpLimitAction::Reject => {
                    return Err(PolicyRejectReason::IpLimitExceeded);
                }
                NativeIpLimitAction::EvictOldest => {
                    // Prefer disconnected grace shells first, then oldest active slot other than
                    // our own vacated slot; fall back to our own vacated slot only if it's sole.
                    let evict_key = acct
                        .ips
                        .iter()
                        .filter(|(_, s)| s.active_ids.is_empty())
                        .min_by_key(|(_, s)| (s.disconnected_at.unwrap_or(now), s.seq))
                        .or_else(|| {
                            acct.ips
                                .iter()
                                .filter(|(k, _)| Some(**k) != old_key)
                                .min_by_key(|(_, s)| (s.last_active, s.seq))
                        })
                        .or_else(|| acct.ips.iter().min_by_key(|(_, s)| (s.last_active, s.seq)))
                        .map(|(k, _)| *k);
                    if let Some(evict_k) = evict_key {
                        acct.evict_ip_slot(&evict_k, Some(self.session_id), &mut pending, None)?;
                    }
                }
            }
        }

        if let Some(ok) = old_key
            && let Some(slot) = acct.ips.get_mut(&ok)
        {
            slot.active_ids.retain(|&id| id != self.session_id);
            if slot.active_ids.is_empty() {
                if acct.grace_secs == 0 {
                    acct.ips.remove(&ok);
                } else {
                    slot.disconnected_at = Some(now);
                }
            }
        }

        let slot = acct.ips.entry(next_key).or_insert_with(|| IpSlot {
            active_ids: Vec::new(),
            last_active: now,
            disconnected_at: None,
            seq: self.session_id,
        });
        if !slot.active_ids.contains(&self.session_id) {
            slot.active_ids.push(self.session_id);
        }
        slot.last_active = now;
        slot.disconnected_at = None;
        *ip_guard = Some(next_key);
        drop(map);
        drop(ip_guard);
        pending.notify();
        Ok(())
    }

    #[must_use]
    pub const fn eviction_cancel(&self) -> &CancellationToken {
        &self.eviction_cancel
    }

    #[must_use]
    pub const fn rate_limiter(&self) -> Option<&Arc<PolicyRateLimiter>> {
        self.rate_limiter.as_ref()
    }

    #[must_use]
    pub const fn values(&self) -> &NativePolicyValues {
        &self.values
    }

    /// Checks the current revocation and expiry state without waiting.
    #[must_use]
    pub fn is_expired_or_cancelled(&self) -> bool {
        self.eviction_cancel.is_cancelled()
            || self
                .parent_cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            || self
                .expires_at_unix_ms
                .is_some_and(|exp_ms| self.clock.now_unix_ms() >= exp_ms)
    }

    /// Update `last_active` for `evictOldest` ordering when session exchanges bytes.
    pub fn touch_activity(&self) {
        let Some(ipk) = self.current_ip_key() else {
            return;
        };
        let (Some(enforcer), Some(key)) = (&self.enforcer, &self.account_key) else {
            return;
        };
        let mut map = enforcer
            .accounts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(acct) = map.get_mut(key)
            && let Some(slot) = acct.ips.get_mut(&ipk)
        {
            slot.last_active = Instant::now();
        }
    }

    /// Completes when the session is evicted (`ipLimit.evictOldest`), cancelled,
    /// or reaches `expiresAt` under the NTP-adjusted clock.
    pub async fn wait_cancelled_or_expired(&self) {
        self.watch().wait_cancelled_or_expired().await;
    }
}

impl Drop for AdmittedPolicySession {
    fn drop(&mut self) {
        let (Some(enforcer), Some(key)) = (self.enforcer.take(), self.account_key.take()) else {
            return;
        };
        let held_ip = *self
            .ip_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        let mut map = enforcer
            .accounts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(acct) = map.get_mut(&key) else {
            return;
        };
        acct.remove_session(self.session_id);
        if self.owns_ip_slot
            && let Some(ipk) = held_ip
            && let Some(slot) = acct.ips.get_mut(&ipk)
        {
            slot.active_ids.retain(|&id| id != self.session_id);
            if slot.active_ids.is_empty() {
                if acct.grace_secs == 0 {
                    acct.ips.remove(&ipk);
                } else {
                    slot.disconnected_at = Some(now);
                }
            }
        }
        acct.prune_expired_grace(now);
        if acct.sessions.is_empty() && acct.ips.is_empty() {
            map.remove(&key);
        }
    }
}

/// Typed rejection reason for atomic QUIC path migration revalidation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuicMigrationRejectReason {
    ClientCertInvalid,
    AccessControlDenied,
    PerIpLimitExceeded,
    IpLimitExceeded,
    SkipAuthExemptionLost,
}

/// Atomically revalidates all source-sensitive QUIC path migration policies for `new_ip`:
/// 1. `listen.accessControl`
/// 2. `maxConnectionsPerIp` (`InboundSessionPermit::try_migrate_ip`)
/// 3. `ipLimit` (`AdmittedPolicySession::try_migrate_ip`)
/// 4. `skipAuthIps` re-evaluation (if session was admitted unauthenticated via `skipAuthIps`,
///    the migrated IP MUST still satisfy `skipAuthIps` or the session closes Fail-Closed).
///
/// # Errors
///
/// Returns [`QuicMigrationRejectReason`] if access control, `skipAuthIps`, per-IP cap, or `ipLimit` rejects `new_ip`.
pub fn revalidate_quic_path_migration<F>(
    new_ip: IpAddr,
    acl: Option<&weneed_config_adapter::InboundAccessControl>,
    session_permit: Option<&mut weneed_platform_net::connection_budget::InboundSessionPermit>,
    admitted_policy: Option<&AdmittedPolicySession>,
    auth_exempt_via_skip_auth_ips: bool,
    skips_auth_for_ip: F,
) -> Result<(), QuicMigrationRejectReason>
where
    F: FnOnce(Option<IpAddr>) -> bool,
{
    let canon_ip = new_ip.to_canonical();
    if acl.is_some_and(|a| !a.allows(canon_ip)) {
        return Err(QuicMigrationRejectReason::AccessControlDenied);
    }
    if auth_exempt_via_skip_auth_ips && !skips_auth_for_ip(Some(canon_ip)) {
        return Err(QuicMigrationRejectReason::SkipAuthExemptionLost);
    }
    if let Some(permit) = session_permit
        && !permit.try_migrate_ip(canon_ip)
    {
        return Err(QuicMigrationRejectReason::PerIpLimitExceeded);
    }
    if let Some(policy) = admitted_policy
        && policy.try_migrate_ip(Some(canon_ip)).is_err()
    {
        return Err(QuicMigrationRejectReason::IpLimitExceeded);
    }
    Ok(())
}

/// Evaluates `default_server_cfg.peer_address_policy` for QUIC endpoints (`hysteria2` / `tuic`),
/// enforcing BOTH listen socket `accessControl` AND `maxConnectionsPerIp` room check.
#[must_use]
pub fn default_quic_server_peer_allowed(
    acls: &[Option<Arc<weneed_config_adapter::InboundAccessControl>>],
    per_ip: &weneed_platform_net::connection_budget::PerIpConnectionBudget,
    peer: std::net::SocketAddr,
) -> bool {
    let ip = peer.ip().to_canonical();
    let acl_ok = acls.is_empty()
        || acls
            .iter()
            .any(|acl| acl.as_ref().is_none_or(|a| a.allows(ip)));
    acl_ok && per_ip.has_room(ip)
}

/// Default per-connection relay copy buffer size (16 KiB) when `bufferBytes == 0`.
pub const DEFAULT_RELAY_BUFFER_BYTES: usize = 16 * 1024;
/// Minimum clamped per-connection relay buffer size (1 KiB).
pub const MIN_RELAY_BUFFER_BYTES: usize = 1024;
/// Maximum clamped per-connection relay buffer size (4 MiB).
pub const MAX_RELAY_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Resolve effective user-space relay buffer size from `general.connectionPolicy.bufferBytes`.
///
/// `0` selects [`DEFAULT_RELAY_BUFFER_BYTES`] (16 KiB). Non-zero values are validated at config
/// parse time against `[MIN_RELAY_BUFFER_BYTES, MAX_RELAY_BUFFER_BYTES]` and returned verbatim
/// without silent clamping.
#[must_use]
pub const fn effective_relay_buffer_bytes(raw: usize) -> usize {
    if raw == 0 {
        DEFAULT_RELAY_BUFFER_BYTES
    } else {
        raw
    }
}

/// Effective stream timeouts and relay buffer size computed from `MergedSessionPolicy`.
#[derive(Clone, Debug)]
pub struct EffectiveStreamTimeouts {
    pub conn_idle: Option<Duration>,
    /// When `uplinkOnlySecs == 0`, falls back to `conn_idle`.
    pub uplink_only: Option<Duration>,
    /// When `downlinkOnlySecs == 0`, falls back to `conn_idle`.
    pub downlink_only: Option<Duration>,
    /// Effective UDP session idle timeout (`udpIdleTimeoutSecs: 0` -> unlimited / `None`).
    pub udp_idle: Option<Duration>,
    /// User-space forwarding buffer size in bytes (`bufferBytes: 0` -> 16 KiB).
    pub buffer_bytes: usize,
    /// Optional active connection live byte counters for live API/Clash telemetry.
    pub live_counters: Option<crate::stats_hooks::ActiveConnectionCounters>,
}

impl PartialEq for EffectiveStreamTimeouts {
    fn eq(&self, other: &Self) -> bool {
        self.conn_idle == other.conn_idle
            && self.uplink_only == other.uplink_only
            && self.downlink_only == other.downlink_only
            && self.udp_idle == other.udp_idle
            && self.buffer_bytes == other.buffer_bytes
    }
}

impl Eq for EffectiveStreamTimeouts {}

impl EffectiveStreamTimeouts {
    #[must_use]
    pub const fn from_merged(merged: MergedSessionPolicy) -> Self {
        let conn_idle = if merged.conn_idle_timeout_secs == 0 {
            None
        } else {
            Some(Duration::from_secs(merged.conn_idle_timeout_secs))
        };
        let uplink_only = if merged.uplink_only_secs == 0 {
            conn_idle
        } else {
            Some(Duration::from_secs(merged.uplink_only_secs))
        };
        let downlink_only = if merged.downlink_only_secs == 0 {
            conn_idle
        } else {
            Some(Duration::from_secs(merged.downlink_only_secs))
        };
        let udp_idle = if merged.udp_idle_timeout_secs == 0 {
            None
        } else {
            Some(Duration::from_secs(merged.udp_idle_timeout_secs))
        };
        let buffer_bytes = effective_relay_buffer_bytes(merged.buffer_bytes);
        Self {
            conn_idle,
            uplink_only,
            downlink_only,
            udp_idle,
            buffer_bytes,
            live_counters: None,
        }
    }

    #[must_use]
    pub fn with_live_counters(
        mut self,
        live_counters: Option<crate::stats_hooks::ActiveConnectionCounters>,
    ) -> Self {
        if live_counters.is_some() {
            self.live_counters = live_counters;
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn account_validity_with_ntp_offset() {
        let plan = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "s1",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 10918},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }"#,
        )
        .unwrap();
        let clock = Arc::new(NtpClock::new(true));
        let enforcer = Arc::new(PolicyEnforcer::new(
            plan.connection_policy().clone(),
            Arc::clone(&clock),
        ));
        let base_now = clock.now_unix_ms();
        let ctrl = NativeAccountControl {
            enabled: true,
            not_before_unix_ms: Some(base_now + 60_000),
            expires_at_unix_ms: Some(base_now + 180_000),
            policy: None,
        };
        // Rejected before notBefore on host clock.
        assert_eq!(
            enforcer
                .admit_session(
                    "s1",
                    None,
                    Some(("socks:alice", &ctrl)),
                    Some("127.0.0.1".parse().unwrap()),
                )
                .err(),
            Some(PolicyRejectReason::AccountDisabledOrExpired)
        );
        // Apply +90s NTP offset -> admitted!
        clock.apply_sample(90_000, base_now, 2);
        let lease = enforcer
            .admit_session(
                "s1",
                None,
                Some(("socks:alice", &ctrl)),
                Some("127.0.0.1".parse().unwrap()),
            )
            .unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let clk = Arc::clone(&clock);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                clk.apply_sample(200_000, base_now, 2);
            });
            tokio::time::timeout(Duration::from_secs(2), lease.wait_cancelled_or_expired())
                .await
                .expect("NTP jump past expiresAt should wake session cut-off immediately");
        });
    }

    #[test]
    fn max_user_connections_and_ip_limit() {
        let plan = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "connectionPolicy": {
                        "maxUserConnections": 3,
                        "ipLimit": {"maxIps": 2, "action": "reject", "graceSecs": 1, "ipv6PrefixLen": 64},
                        "profiles": {
                            "evict1": {
                                "maxUserConnections": 2,
                                "ipLimit": {"maxIps": 1, "action": "evictOldest", "graceSecs": 0}
                            }
                        }
                    }
                },
                "inbound": [
                    {"tag": "in-a", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10919}, "settings": {"versions": ["5"], "udpRelay": false}},
                    {"tag": "in-b", "protocol": "socks", "policy": "evict1", "listen": {"address": "127.0.0.1", "port": 10920}, "settings": {"versions": ["5"], "udpRelay": false}}
                ],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }"#,
        )
        .unwrap();
        let clock = Arc::new(NtpClock::new(false));
        let enforcer = Arc::new(PolicyEnforcer::new(
            plan.connection_policy().clone(),
            clock,
        ));
        let ctrl = NativeAccountControl::default();

        // IPv6 /64 prefix merges two privacy addresses + unwraps ::ffff:10.0.0.1 cleanly.
        let v6_a: IpAddr = "2001:db8:1:2::10".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:1:2::99".parse().unwrap();
        let v4_mapped: IpAddr = IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped());
        let l1 = enforcer
            .admit_session("in-a", None, Some(("socks:u", &ctrl)), Some(v6_a))
            .unwrap();
        let l2 = enforcer
            .admit_session("in-a", None, Some(("socks:u", &ctrl)), Some(v6_b))
            .unwrap();
        let l3 = enforcer
            .admit_session("in-a", None, Some(("socks:u", &ctrl)), Some(v4_mapped))
            .unwrap();
        // Cross-inbound isolation: in-b does not collide with in-a for same account_id!
        let lb1 = enforcer
            .admit_session(
                "in-b",
                Some("evict1"),
                Some(("socks:u", &ctrl)),
                Some("10.0.0.1".parse().unwrap()),
            )
            .unwrap();
        // in-a 4th connection hits maxUserConnections=3.
        assert_eq!(
            enforcer
                .admit_session("in-a", None, Some(("socks:u", &ctrl)), Some(v6_a))
                .err(),
            Some(PolicyRejectReason::MaxUserConnectionsExceeded)
        );
        drop(l3);
        // graceSecs=1 retains slot 2 (10.0.0.1), so new 3rd IP on in-a hits Reject!
        assert_eq!(
            enforcer
                .admit_session(
                    "in-a",
                    None,
                    Some(("socks:u", &ctrl)),
                    Some("10.0.0.2".parse().unwrap()),
                )
                .err(),
            Some(PolicyRejectReason::IpLimitExceeded)
        );
        drop((l1, l2));

        // in-b uses evictOldest with maxIps=1 -> new IP evicts lb1 immediately!
        assert!(!lb1.eviction_cancel().is_cancelled());
        let lb2 = enforcer
            .admit_session(
                "in-b",
                Some("evict1"),
                Some(("socks:u", &ctrl)),
                Some("10.0.0.2".parse().unwrap()),
            )
            .unwrap();
        assert!(lb1.eviction_cancel().is_cancelled());
        drop((lb1, lb2));
        let _ = Ipv6Addr::LOCALHOST;
    }

    #[test]
    fn rate_limit_and_udp() {
        let limiter = PolicyRateLimiter::new(NativeRateLimitPlan {
            upload_bytes_per_sec: 2000,
            download_bytes_per_sec: 4000,
            upload_burst_bytes: 1200,
            download_burst_bytes: 0,
        });
        assert_eq!(limiter.try_consume_udp_upload(1300), Err(UdpRateDrop::ExceedsBurst));
        assert_eq!(limiter.try_consume_udp_upload(600), Ok(()));
        assert_eq!(limiter.try_consume_udp_upload(600), Ok(()));
        assert_eq!(
            limiter.try_consume_udp_upload(600),
            Err(UdpRateDrop::BucketExhausted)
        );
        let eff = EffectiveStreamTimeouts::from_merged(MergedSessionPolicy {
            conn_idle_timeout_secs: 45,
            uplink_only_secs: 0,
            downlink_only_secs: 3,
            udp_idle_timeout_secs: 10,
            buffer_bytes: 0,
        });
        assert_eq!(eff.conn_idle, Some(Duration::from_secs(45)));
        assert_eq!(eff.uplink_only, Some(Duration::from_secs(45)));
        assert_eq!(eff.downlink_only, Some(Duration::from_secs(3)));
        assert_eq!(eff.udp_idle, Some(Duration::from_secs(10)));
        assert_eq!(eff.buffer_bytes, DEFAULT_RELAY_BUFFER_BYTES);
        let unlimited_udp = EffectiveStreamTimeouts::from_merged(MergedSessionPolicy {
            conn_idle_timeout_secs: 45,
            uplink_only_secs: 0,
            downlink_only_secs: 0,
            udp_idle_timeout_secs: 0,
            buffer_bytes: 0,
        });
        assert_eq!(unlimited_udp.udp_idle, None);
    }

    #[test]
    fn effective_relay_buffer_bytes_and_profile_override() {
        assert_eq!(effective_relay_buffer_bytes(0), DEFAULT_RELAY_BUFFER_BYTES);
        assert_eq!(effective_relay_buffer_bytes(MIN_RELAY_BUFFER_BYTES), MIN_RELAY_BUFFER_BYTES);
        assert_eq!(effective_relay_buffer_bytes(65_536), 65_536);
        assert_eq!(effective_relay_buffer_bytes(MAX_RELAY_BUFFER_BYTES), MAX_RELAY_BUFFER_BYTES);
        // No silent runtime clamping: non-zero values are preserved verbatim after config validation.
        assert_eq!(effective_relay_buffer_bytes(512), 512);
        assert_eq!(effective_relay_buffer_bytes(16 * 1024 * 1024), 16 * 1024 * 1024);

        let plan = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "connectionPolicy": {
                        "bufferBytes": 32768,
                        "profiles": {
                            "small": {"bufferBytes": 4096},
                            "tight": {"bufferBytes": 8192}
                        }
                    }
                },
                "inbound": [{
                    "tag": "s1",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 10919},
                    "policy": "small",
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{
                    "tag": "d1",
                    "protocol": "direct",
                    "policy": "tight"
                }],
                "route": {"final": "d1"}
            }"#,
        )
        .unwrap();
        let merged_in = plan
            .connection_policy()
            .merge_session_policy(Some("small"), None, Some("tight"));
        assert_eq!(EffectiveStreamTimeouts::from_merged(merged_in).buffer_bytes, 4096);

        let merged_global_out = plan
            .connection_policy()
            .merge_session_policy(None, None, Some("tight"));
        assert_eq!(EffectiveStreamTimeouts::from_merged(merged_global_out).buffer_bytes, 8192);
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "End-to-end test covering reject, evictOldest, zero-grace, IPv6 prefix, and skipAuthIps migration rules"
    )]
    fn quic_migration_revalidates_ip_limit_reject_evict_grace_ipv6_and_skip_auth_ips() {
        let plan = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "connectionPolicy": {
                        "profiles": {
                            "reject_1ip": {
                                "ipLimit": {"maxIps": 1, "action": "reject", "graceSecs": 60, "ipv6PrefixLen": 64}
                            },
                            "evict_1ip": {
                                "ipLimit": {"maxIps": 1, "action": "evictOldest", "graceSecs": 0, "ipv6PrefixLen": 64}
                            },
                            "reject_0grace": {
                                "ipLimit": {"maxIps": 1, "action": "reject", "graceSecs": 0}
                            }
                        }
                    }
                },
                "inbound": [{
                    "tag": "hy2-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 10920},
                    "settings": {
                        "versions": ["5"],
                        "udpRelay": false,
                        "users": [{"username": "u", "password": "p"}],
                        "skipAuthIps": ["127.0.0.0/8"]
                    }
                }],
                "outbound": [{"tag": "d1", "protocol": "direct"}],
                "route": {"final": "d1"}
            }"#,
        )
        .unwrap();
        let clock = Arc::new(NtpClock::new(false));
        let enforcer = Arc::new(PolicyEnforcer::new(
            plan.connection_policy().clone(),
            Arc::clone(&clock),
        ));
        let ctrl_reject = NativeAccountControl {
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: Some("reject_1ip".into()),
        };
        let ip1: IpAddr = "198.51.100.1".parse().unwrap();
        let ip2: IpAddr = "198.51.100.2".parse().unwrap();
        let v6_a: IpAddr = "2001:db8:1:2::10".parse().unwrap();
        let v6_same_prefix: IpAddr = "2001:db8:1:2::99".parse().unwrap();
        let v6_other_prefix: IpAddr = "2001:db8:1:3::10".parse().unwrap();

        // 1. With graceSecs=60 & maxIps=1 & action=reject:
        //    - Same IPv6 /64 prefix migration succeeds (no-op).
        //    - Different IPv6 /64 prefix exceeds maxIps=1 (old slot stays in grace) -> rejected!
        let s1 = enforcer
            .admit_session("hy2-in", None, Some(("acct1", &ctrl_reject)), Some(v6_a))
            .unwrap();
        assert_eq!(s1.try_migrate_ip(Some(v6_same_prefix)), Ok(()));
        assert_eq!(
            s1.try_migrate_ip(Some(v6_other_prefix)),
            Err(PolicyRejectReason::IpLimitExceeded)
        );
        // Old slot remains intact after failed reject migration.
        assert_eq!(s1.current_ip_key(), Some(normalize_policy_ip(v6_a, 64)));
        // Missing IP Fail-Closed when ipLimit > 0.
        assert_eq!(s1.try_migrate_ip(None), Err(PolicyRejectReason::IpLimitExceeded));
        drop(s1);

        // 2. With graceSecs=0 & maxIps=1 & action=reject:
        //    - Sole session migrating ip1 -> ip2 frees ip1 immediately, so migration succeeds!
        //    - If a second session ALSO holds ip1, migrating s_a to ip2 fails because ip1 stays occupied!
        let ctrl_0g = NativeAccountControl {
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: Some("reject_0grace".into()),
        };
        let sa = enforcer
            .admit_session("hy2-in", None, Some(("acct2", &ctrl_0g)), Some(ip1))
            .unwrap();
        assert_eq!(sa.try_migrate_ip(Some(ip2)), Ok(()));
        assert_eq!(sa.current_ip_key(), Some(normalize_policy_ip(ip2, 64)));
        let sb = enforcer
            .admit_session("hy2-in", None, Some(("acct2", &ctrl_0g)), Some(ip2))
            .unwrap();
        assert_eq!(
            sa.try_migrate_ip(Some(ip1)),
            Err(PolicyRejectReason::IpLimitExceeded)
        );
        drop((sa, sb));

        // 3. With action=evictOldest & maxIps=1: migrating to ip2 evicts competing session on ip1.
        let ctrl_evict = NativeAccountControl {
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: Some("evict_1ip".into()),
        };
        let s_keep = enforcer
            .admit_session("hy2-in", None, Some(("acct3", &ctrl_evict)), Some(ip1))
            .unwrap();
        let s_migr = enforcer
            .admit_session("hy2-in", None, Some(("acct3", &ctrl_evict)), Some(ip1))
            .unwrap();
        assert_eq!(s_migr.try_migrate_ip(Some(ip2)), Ok(()));
        assert!(
            s_keep.eviction_cancel().is_cancelled(),
            "evictOldest migration must cancel competing session on evicted IP"
        );
        assert!(!s_migr.eviction_cancel().is_cancelled());
        drop((s_keep, s_migr));

        // 4. skipAuthIps re-evaluation on QUIC path migration:
        //    Migrating within 127.0.0.0/8 stays allowed; migrating out of skipAuthIps fails closed!
        let socks_plan = plan.inbounds()[0].socks().unwrap();
        assert_eq!(
            revalidate_quic_path_migration(
                "127.0.0.2".parse().unwrap(),
                None,
                None,
                None,
                true,
                |ip| socks_plan.skips_auth(ip),
            ),
            Ok(())
        );
        assert_eq!(
            revalidate_quic_path_migration(
                "198.51.100.77".parse().unwrap(),
                None,
                None,
                None,
                true,
                |ip| socks_plan.skips_auth(ip),
            ),
            Err(QuicMigrationRejectReason::SkipAuthExemptionLost)
        );
    }

    #[test]
    fn default_quic_server_peer_policy_enforces_acl_and_per_ip_budget() {
        let cfg = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [
                    {
                        "tag": "in-allow",
                        "protocol": "socks",
                        "listen": {
                            "address": "127.0.0.1",
                            "port": 10921,
                            "accessControl": {"allowIps": ["10.0.0.0/8"]}
                        },
                        "settings": {"versions": ["5"], "udpRelay": false}
                    },
                    {
                        "tag": "in-allow2",
                        "protocol": "socks",
                        "listen": {
                            "address": "127.0.0.1",
                            "port": 10922,
                            "accessControl": {"allowIps": ["192.168.0.0/16"]}
                        },
                        "settings": {"versions": ["5"], "udpRelay": false}
                    }
                ],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }"#,
        )
        .unwrap();
        let acl1 = cfg.inbounds()[0].access_control().cloned().unwrap();
        let acl2 = cfg.inbounds()[1].access_control().cloned().unwrap();
        let per_ip = weneed_platform_net::connection_budget::PerIpConnectionBudget::new(1);

        let p_10: std::net::SocketAddr = "10.1.2.3:40000".parse().unwrap();
        let p_192: std::net::SocketAddr = "192.168.1.9:40000".parse().unwrap();
        let p_denied: std::net::SocketAddr = "198.51.100.8:40000".parse().unwrap();

        // Single-socket ACL: allows 10/8, rejects 192.168/16 & 198.51.100/24.
        let single = [Some(Arc::clone(&acl1))];
        assert!(default_quic_server_peer_allowed(&single, &per_ip, p_10));
        assert!(!default_quic_server_peer_allowed(&single, &per_ip, p_192));
        assert!(!default_quic_server_peer_allowed(&single, &per_ip, p_denied));

        // Multi-socket ACL: allows union of socket ACLs, still rejects globally denied IP.
        let multi = [Some(Arc::clone(&acl1)), Some(Arc::clone(&acl2))];
        assert!(default_quic_server_peer_allowed(&multi, &per_ip, p_10));
        assert!(default_quic_server_peer_allowed(&multi, &per_ip, p_192));
        assert!(!default_quic_server_peer_allowed(&multi, &per_ip, p_denied));

        // Exhausting per_ip budget (max=1) rejects even ACL-allowed IP.
        let _held = per_ip.reserve(Some(p_10.ip())).unwrap();
        assert!(!default_quic_server_peer_allowed(&single, &per_ip, p_10));
    }

    #[test]
    fn mux_carrier_and_substream_enforce_max_user_connections_without_self_lock_or_bypass() {
        let plan = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "connectionPolicy": {
                        "maxUserConnections": 1,
                        "ipLimit": {"maxIps": 1, "action": "evictOldest", "graceSecs": 0}
                    }
                },
                "inbound": [{
                    "tag": "mux-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 10923},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }"#,
        )
        .unwrap();
        let clock = Arc::new(NtpClock::new(false));
        let enforcer = Arc::new(PolicyEnforcer::new(
            plan.connection_policy().clone(),
            clock,
        ));
        let ctrl = NativeAccountControl::default();
        let ip1: IpAddr = "198.51.100.11".parse().unwrap();
        let ip2: IpAddr = "198.51.100.22".parse().unwrap();

        // 1. Carrier does not consume a maxUserConnections slot; substream #1 succeeds;
        //    substream #2 is rejected (no bypass); dropping #1 frees slot for substream #3.
        let carrier = enforcer
            .admit_carrier_session("mux-in", None, Some(("acct", &ctrl)), Some(ip1))
            .unwrap();
        assert_eq!(enforcer.active_counted_connections("mux-in", "acct"), 0);

        let sub1 = carrier
            .try_admit_substream(CancellationToken::new())
            .unwrap();
        assert_eq!(enforcer.active_counted_connections("mux-in", "acct"), 1);
        assert_eq!(
            carrier.try_admit_substream(CancellationToken::new()).err(),
            Some(PolicyRejectReason::MaxUserConnectionsExceeded)
        );

        // Parent IP migration propagates to child substream without disturbing grace.
        assert_eq!(carrier.try_migrate_ip(Some(ip2)), Ok(()));
        assert_eq!(sub1.current_ip_key(), Some(normalize_policy_ip(ip2, 64)));

        drop(sub1);
        assert_eq!(enforcer.active_counted_connections("mux-in", "acct"), 0);
        let sub2 = carrier
            .try_admit_substream(CancellationToken::new())
            .unwrap();
        assert_eq!(enforcer.active_counted_connections("mux-in", "acct"), 1);

        // 2. Evicting parent carrier via ipLimit.evictOldest atomically cancels & releases child
        //    substream's maxUserConnections slot so the new IP's counted session succeeds!
        let new_ip_session = enforcer
            .admit_session("mux-in", None, Some(("acct", &ctrl)), Some(ip1))
            .unwrap();
        assert!(carrier.eviction_cancel().is_cancelled());
        assert!(sub2.is_expired_or_cancelled());
        assert_eq!(enforcer.active_counted_connections("mux-in", "acct"), 1);
        drop((sub2, carrier));
        assert_eq!(enforcer.active_counted_connections("mux-in", "acct"), 1);

        // 3. Converting a regular admitted session to mux carrier via release_connection_slot()
        //    frees its maxUserConnections slot cleanly (sing-mux / muxCool / Trojan smux).
        new_ip_session.release_connection_slot();
        assert_eq!(enforcer.active_counted_connections("mux-in", "acct"), 0);
        let inner = enforcer
            .admit_session("mux-in", None, Some(("acct", &ctrl)), Some(ip1))
            .unwrap();
        assert_eq!(enforcer.active_counted_connections("mux-in", "acct"), 1);
        assert_eq!(
            enforcer
                .admit_session("mux-in", None, Some(("acct", &ctrl)), Some(ip1))
                .err(),
            Some(PolicyRejectReason::MaxUserConnectionsExceeded)
        );
        drop((inner, new_ip_session));
        assert_eq!(enforcer.active_counted_connections("mux-in", "acct"), 0);
    }
}
