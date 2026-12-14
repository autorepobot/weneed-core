// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-peer WireGuard outer endpoint candidate ring and failover state machine.
//!
//! Enforces:
//! - Bounded RFC 8305 family-interleaved candidate storage (up to 4 candidates).
//! - Active endpoint pinning (anti-roaming) during periodic DNS refreshes whenever
//!   the active endpoint remains present in the newly resolved candidate list.
//! - Rotation on local send route/family unreachable (with an anti-spin sweep bound)
//!   or after 2 consecutive missed Handshake Initiations without a Handshake Response.
//! - Scope-ID-preserving canonicalization so IPv6 link-local endpoints retain their
//!   interface scope while IPv4-mapped IPv6 addresses canonicalize to IPv4.

use std::net::{SocketAddr, SocketAddrV4};

use crate::dial_failover::MAX_FAILOVER_CANDIDATES;

/// Number of consecutive missed Handshake Initiations (~10s at default 5s rekey timeout)
/// before rotating a peer to its next resolved endpoint candidate.
pub(crate) const HANDSHAKE_MISSES_BEFORE_ROTATION: u32 = 2;

/// Maximum number of deduplicated RFC 8305 family-interleaved endpoint candidates stored
/// in a peer's active rotation ring.
pub(crate) const MAX_PEER_ENDPOINT_CANDIDATES: usize = MAX_FAILOVER_CANDIDATES;

/// Canonicalizes IPv4-mapped IPv6 socket addresses to IPv4 while preserving IPv6
/// `flowinfo` and `scope_id` (critical for link-local `fe80::...%iface` peers).
#[must_use]
pub(crate) fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => addr,
        },
    }
}

/// Outcome of reporting a local-unreachable outer send error for a peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LocalUnreachableDecision {
    /// Error belongs to an already-superseded endpoint; ignore it.
    StaleEndpoint,
    /// Rotated to the next untried candidate; caller should reset sticky socket and re-initiate.
    Rotated(SocketAddr),
    /// Every candidate in the current ring has already failed in this immediate sweep;
    /// back off to the handshake retry timer / DNS refresh instead of spinning.
    ExhaustedSweep,
}

/// Encapsulated per-peer endpoint candidate and failover state.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PeerEndpointFailover {
    candidates: Vec<SocketAddr>,
    current_index: usize,
    consecutive_misses: u32,
    unreachable_rotations_in_sweep: usize,
}

impl PeerEndpointFailover {
    /// Initializes failover state for a peer with an optional static endpoint.
    #[must_use]
    pub(crate) fn from_static_endpoint(endpoint: Option<SocketAddr>) -> Self {
        let mut state = Self::default();
        state.reset_static(endpoint);
        state
    }

    /// Replaces the candidate list with a single static endpoint (or clears it when `None`).
    pub(crate) fn reset_static(&mut self, endpoint: Option<SocketAddr>) {
        self.candidates.clear();
        if let Some(ep) = endpoint {
            self.candidates.push(canonicalize_socket_addr(ep));
        }
        self.current_index = 0;
        self.consecutive_misses = 0;
        self.unreachable_rotations_in_sweep = 0;
    }

    /// Returns the currently stored bounded candidate ring.
    #[must_use]
    pub(crate) fn candidates(&self) -> &[SocketAddr] {
        &self.candidates
    }

    /// Returns the number of consecutive missed Handshake Initiations on the current endpoint.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn consecutive_misses(&self) -> u32 {
        self.consecutive_misses
    }

    /// Clears transient failure streaks (for example after an explicit kick or attempt budget reset).
    pub(crate) fn reset_failure_streak(&mut self) {
        self.consecutive_misses = 0;
        self.unreachable_rotations_in_sweep = 0;
    }

    /// Applies a newly resolved RFC 8305 family-interleaved candidate list from DNS refresh.
    ///
    /// - If the peer is active with valid replies (`handshake_attempts == 0 && has_valid_reply`)
    ///   and its current endpoint is still present anywhere in `resolved_interleaved`, the
    ///   current endpoint stays pinned (anti-roaming) while the stored candidate ring refreshes.
    /// - If the peer is mid-handshake / mid-rotation (`handshake_attempts > 0`) and its current
    ///   endpoint is still present in `resolved_interleaved`, the current candidate stays active
    ///   without resetting `consecutive_misses` so an async timeout-driven DNS refresh never
    ///   yanks the peer back onto a dead leading candidate.
    /// - Otherwise, the peer switches to the leading freshly resolved candidate.
    ///
    /// Returns the effective endpoint address to use (or `current_endpoint` unchanged when
    /// `resolved_interleaved` is empty).
    pub(crate) fn update_candidates(
        &mut self,
        current_endpoint: Option<SocketAddr>,
        handshake_attempts: u32,
        has_valid_reply: bool,
        resolved_interleaved: &[SocketAddr],
    ) -> Option<SocketAddr> {
        let mut deduped = Vec::with_capacity(resolved_interleaved.len());
        for &raw in resolved_interleaved {
            let canon = canonicalize_socket_addr(raw);
            if !deduped.contains(&canon) {
                deduped.push(canon);
            }
        }
        if deduped.is_empty() {
            return current_endpoint;
        }

        let current = current_endpoint.map(canonicalize_socket_addr);
        let current_in_resolved = current.is_some_and(|cur| deduped.contains(&cur));

        if let Some(cur) = current
            && current_in_resolved
        {
            if handshake_attempts == 0 && has_valid_reply {
                let (ring, pos) = build_bounded_ring(&deduped, Some(cur));
                self.candidates = ring;
                self.current_index = pos;
                self.consecutive_misses = 0;
                self.unreachable_rotations_in_sweep = 0;
                return Some(cur);
            }
            if handshake_attempts > 0 {
                let (ring, pos) = build_bounded_ring(&deduped, Some(cur));
                let set_changed = ring != self.candidates;
                self.candidates = ring;
                self.current_index = pos;
                if set_changed {
                    self.unreachable_rotations_in_sweep = 0;
                }
                return Some(cur);
            }
        }

        let (ring, pos) = build_bounded_ring(&deduped, None);
        let selected = ring.get(pos).copied();
        let changed = selected != current;
        self.candidates = ring;
        self.current_index = pos;
        if changed {
            self.consecutive_misses = 0;
            self.unreachable_rotations_in_sweep = 0;
        }
        selected
    }

    /// Records a valid Handshake Response or promoted Noise session from `responder`,
    /// locking onto `responder` and resetting all failure streaks.
    pub(crate) fn on_authenticated_reply(&mut self, responder: SocketAddr) {
        let canon = canonicalize_socket_addr(responder);
        self.consecutive_misses = 0;
        self.unreachable_rotations_in_sweep = 0;
        if let Some(pos) = self.candidates.iter().position(|&c| c == canon) {
            self.current_index = pos;
        }
    }

    /// Synchronizes the tracked candidate position with an authenticated inbound packet's
    /// source address without clobbering an in-flight rekey attempt counter.
    pub(crate) fn sync_observed_endpoint(
        &mut self,
        observed: SocketAddr,
        clear_failure_streak: bool,
    ) {
        let canon = canonicalize_socket_addr(observed);
        if let Some(pos) = self.candidates.iter().position(|&c| c == canon) {
            self.current_index = pos;
        }
        if clear_failure_streak {
            self.consecutive_misses = 0;
            self.unreachable_rotations_in_sweep = 0;
        }
    }

    /// Records one timed-out Handshake Initiation on `current_endpoint`.
    ///
    /// Returns `Some(next_endpoint)` once [`HANDSHAKE_MISSES_BEFORE_ROTATION`] (2)
    /// consecutive initiations time out without a response and an alternate candidate exists.
    pub(crate) fn on_handshake_timeout(
        &mut self,
        current_endpoint: Option<SocketAddr>,
    ) -> Option<SocketAddr> {
        self.consecutive_misses = self.consecutive_misses.saturating_add(1);
        self.unreachable_rotations_in_sweep = 0;
        if self.consecutive_misses < HANDSHAKE_MISSES_BEFORE_ROTATION {
            return None;
        }
        self.consecutive_misses = 0;
        self.advance_candidate(current_endpoint)
    }

    /// Handles a local route/address-family unreachable send error for `failed_endpoint`.
    ///
    /// Immediately rotates to the next untried candidate when `failed_endpoint` matches
    /// `current_endpoint`, bounded to at most one full pass over the candidate ring per burst.
    pub(crate) fn on_local_unreachable(
        &mut self,
        current_endpoint: Option<SocketAddr>,
        failed_endpoint: SocketAddr,
    ) -> LocalUnreachableDecision {
        let failed = canonicalize_socket_addr(failed_endpoint);
        let Some(cur) = current_endpoint.map(canonicalize_socket_addr) else {
            return LocalUnreachableDecision::StaleEndpoint;
        };
        if cur != failed {
            return LocalUnreachableDecision::StaleEndpoint;
        }
        if self.candidates.is_empty() {
            return LocalUnreachableDecision::ExhaustedSweep;
        }
        let cur_in_candidates = self.candidates.contains(&cur);
        let max_rotations = if cur_in_candidates {
            self.candidates.len().saturating_sub(1)
        } else {
            self.candidates.len()
        };
        if max_rotations == 0 || self.unreachable_rotations_in_sweep >= max_rotations {
            return LocalUnreachableDecision::ExhaustedSweep;
        }
        let Some(next) = self.advance_candidate(Some(cur)) else {
            return LocalUnreachableDecision::ExhaustedSweep;
        };
        if cur_in_candidates {
            self.unreachable_rotations_in_sweep =
                self.unreachable_rotations_in_sweep.saturating_add(1);
        }
        self.consecutive_misses = 0;
        LocalUnreachableDecision::Rotated(next)
    }

    fn advance_candidate(&mut self, current_endpoint: Option<SocketAddr>) -> Option<SocketAddr> {
        if self.candidates.is_empty() {
            return None;
        }
        let cur = current_endpoint.map(canonicalize_socket_addr);
        if let Some(cur_addr) = cur {
            if let Some(pos) = self.candidates.iter().position(|&c| c == cur_addr) {
                if self.candidates.len() <= 1 {
                    return None;
                }
                let next_idx = (pos + 1) % self.candidates.len();
                self.current_index = next_idx;
                return self.candidates.get(next_idx).copied();
            }
            self.current_index = 0;
            return self.candidates.first().copied();
        }
        self.current_index = 0;
        self.candidates.first().copied()
    }
}

fn build_bounded_ring(
    deduped_interleaved: &[SocketAddr],
    pinned: Option<SocketAddr>,
) -> (Vec<SocketAddr>, usize) {
    let mut ring: Vec<SocketAddr> = deduped_interleaved
        .iter()
        .copied()
        .take(MAX_PEER_ENDPOINT_CANDIDATES)
        .collect();
    if let Some(pin) = pinned {
        if let Some(pos) = ring.iter().position(|&addr| addr == pin) {
            return (ring, pos);
        }
        if ring.len() >= MAX_PEER_ENDPOINT_CANDIDATES {
            if let Some(last) = ring.last_mut() {
                *last = pin;
            }
        } else {
            ring.push(pin);
        }
        let pos = ring.len().saturating_sub(1);
        return (ring, pos);
    }
    (ring, 0)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv6Addr, SocketAddrV6};

    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("valid test socket addr")
    }

    #[test]
    fn active_endpoint_pinning_keeps_active_ip_across_reordered_and_large_refreshes() {
        let mut state = PeerEndpointFailover::default();
        let v6_1 = addr("[2001:db8::1]:51820");
        let v4_1 = addr("198.51.100.1:51820");
        let v6_2 = addr("[2001:db8::2]:51820");
        let v4_2 = addr("198.51.100.2:51820");
        let v6_3 = addr("[2001:db8::3]:51820");
        let v4_3 = addr("198.51.100.3:51820");

        let selected = state.update_candidates(None, 0, false, &[v6_1, v4_1, v6_2, v4_2]);
        assert_eq!(selected, Some(v6_1));
        assert_eq!(state.candidates(), &[v6_1, v4_1, v6_2, v4_2]);

        // Rotate onto v4_1 and receive an authenticated Handshake Response.
        assert_eq!(
            state.on_local_unreachable(Some(v6_1), v6_1),
            LocalUnreachableDecision::Rotated(v4_1)
        );
        state.on_authenticated_reply(v4_1);

        // Periodic DNS refresh puts v6_1 first again, but v4_1 is still present -> stay pinned!
        let pinned = state.update_candidates(Some(v4_1), 0, true, &[v6_1, v4_1, v6_2, v4_2]);
        assert_eq!(pinned, Some(v4_1));
        assert_eq!(state.candidates(), &[v6_1, v4_1, v6_2, v4_2]);

        // Even when round-robin DNS shifts v4_1 beyond slot 4 of a 6-IP RRset, pinning retains v4_1.
        let pinned_beyond_cap = state.update_candidates(
            Some(v4_1),
            0,
            true,
            &[v6_1, v4_2, v6_2, v4_3, v6_3, v4_1],
        );
        assert_eq!(pinned_beyond_cap, Some(v4_1));
        assert_eq!(state.candidates().len(), MAX_PEER_ENDPOINT_CANDIDATES);
        assert!(state.candidates().contains(&v4_1));

        // When DNS removes v4_1 completely (DDNS IP change), switch to the new leading candidate.
        let replaced = state.update_candidates(Some(v4_1), 0, true, &[v6_2, v4_2]);
        assert_eq!(replaced, Some(v6_2));
        assert_eq!(state.candidates(), &[v6_2, v4_2]);
    }

    #[test]
    fn handshake_timeout_rotates_only_after_two_consecutive_misses_and_survives_mid_retry_refresh() {
        let mut state = PeerEndpointFailover::default();
        let c1 = addr("[2001:db8::1]:51820");
        let c2 = addr("198.51.100.1:51820");
        let c3 = addr("[2001:db8::2]:51820");

        let cur = state.update_candidates(None, 0, false, &[c1, c2, c3]);
        assert_eq!(cur, Some(c1));

        // 1st missed initiation: stay on c1.
        assert_eq!(state.on_handshake_timeout(Some(c1)), None);
        assert_eq!(state.consecutive_misses(), 1);

        // Timeout-triggered DNS refresh returning the same list must not reset consecutive_misses.
        assert_eq!(state.update_candidates(Some(c1), 2, false, &[c1, c2, c3]), Some(c1));
        assert_eq!(state.consecutive_misses(), 1);

        // 2nd consecutive missed initiation: rotate to c2!
        assert_eq!(state.on_handshake_timeout(Some(c1)), Some(c2));
        assert_eq!(state.consecutive_misses(), 0);

        // Mid-rotation DNS refresh returning [c1, c2, c3] must NOT yank peer back to dead c1.
        assert_eq!(state.update_candidates(Some(c2), 3, false, &[c1, c2, c3]), Some(c2));

        // 2 misses on c2 rotate to c3, then wrap back to c1 after 2 misses on c3.
        assert_eq!(state.on_handshake_timeout(Some(c2)), None);
        assert_eq!(state.on_handshake_timeout(Some(c2)), Some(c3));
        assert_eq!(state.on_handshake_timeout(Some(c3)), None);
        assert_eq!(state.on_handshake_timeout(Some(c3)), Some(c1));

        // Authenticated reply locks onto c1 and clears misses.
        assert_eq!(state.on_handshake_timeout(Some(c1)), None);
        assert_eq!(state.consecutive_misses(), 1);
        state.on_authenticated_reply(c1);
        assert_eq!(state.consecutive_misses(), 0);
    }

    #[test]
    fn local_unreachable_ignores_stale_errors_and_bounds_single_sweep() {
        let mut state = PeerEndpointFailover::default();
        let c1 = addr("[2001:db8::1]:51820");
        let c2 = addr("198.51.100.1:51820");
        let c3 = addr("[2001:db8::2]:51820");
        let _ = state.update_candidates(None, 0, false, &[c1, c2, c3]);

        // Rotate c1 -> c2 on unreachable.
        assert_eq!(
            state.on_local_unreachable(Some(c1), c1),
            LocalUnreachableDecision::Rotated(c2)
        );
        // Stale duplicate error for c1 is ignored while current is c2.
        assert_eq!(
            state.on_local_unreachable(Some(c2), c1),
            LocalUnreachableDecision::StaleEndpoint
        );
        // Rotate c2 -> c3.
        assert_eq!(
            state.on_local_unreachable(Some(c2), c2),
            LocalUnreachableDecision::Rotated(c3)
        );
        // All 3 candidates failed in one sweep -> exhaust without spinning back to c1.
        assert_eq!(
            state.on_local_unreachable(Some(c3), c3),
            LocalUnreachableDecision::ExhaustedSweep
        );

        // Once a timer tick runs or a reply arrives, sweep budget resets cleanly.
        assert_eq!(state.on_handshake_timeout(Some(c3)), None);
        assert_eq!(
            state.on_local_unreachable(Some(c3), c3),
            LocalUnreachableDecision::Rotated(c1)
        );
    }

    #[test]
    fn canonicalize_preserves_ipv6_link_local_scope_id_and_unmaps_v4() {
        let scoped = SocketAddr::V6(SocketAddrV6::new(
            "fe80::1".parse::<Ipv6Addr>().expect("v6"),
            51820,
            0,
            12,
        ));
        assert_eq!(canonicalize_socket_addr(scoped), scoped);

        let mapped = addr("[::ffff:198.51.100.5]:51820");
        assert_eq!(canonicalize_socket_addr(mapped), addr("198.51.100.5:51820"));
    }
}
