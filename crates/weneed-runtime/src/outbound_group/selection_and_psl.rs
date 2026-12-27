// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{self, Read as _};
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use aws_lc_rs::{
    digest::{Context, SHA256},
    rand,
};
use weneed_config_adapter::{
    NativeLoadBalanceHashKey, NativeLoadBalanceStrategy, NativeOutboundGroupKind,
    NativeOutboundGroupVariant, NativePublicSuffixScope,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    Destination, DomainName, Host, InboundUser, IngressContext, RouteNetwork,
};

use crate::config_driven_dns::state_store::write_atomic_file;

use super::{GroupRuntimeState, GroupSlot, StickyEntry};

const SELECTED_GROUPS_FILE: &str = "selected-groups.bin";
const SELECTED_MAGIC: [u8; 5] = *b"WNSG\x01";
const MAX_PERSISTED_FILE_BYTES: usize = 1024 * 1024;

fn member_outbound_index(slot: &GroupSlot, pos: usize) -> usize {
    slot.plan
        .member_indices()
        .get(pos)
        .copied()
        .or_else(|| slot.plan.member_indices().first().copied())
        .unwrap_or(usize::MAX)
}

fn digest_prefix_u64(bytes: &[u8]) -> u64 {
    bytes
        .first_chunk::<8>()
        .copied()
        .map_or(0, u64::from_be_bytes)
}

fn select_url_test_step(
    slot: &GroupSlot,
    st: &GroupRuntimeState,
    network: RouteNetwork,
    cancel_token: Option<CancellationToken>,
) -> (usize, Option<CancellationToken>, bool) {
    if !st.using_fallback
        && network == RouteNetwork::Tcp
        && slot.is_member_eligible_l4(st.active_pos, RouteNetwork::Tcp, &st.health)
    {
        return (member_outbound_index(slot, st.active_pos), cancel_token, false);
    }
    let NativeOutboundGroupVariant::UrlTest { tolerance_ms, .. } = slot.plan.variant() else {
        return (member_outbound_index(slot, 0), cancel_token, true);
    };
    let mut best: Option<(usize, u64)> = None;
    for pos in 0..slot.plan.members().len() {
        if !slot.is_member_eligible_l4(pos, network, &st.health) {
            continue;
        }
        if let Some(rtt) = st.health.get(pos).and_then(|h| h.last_rtt_ms)
            && best.is_none_or(|(_, br)| rtt < br)
        {
            best = Some((pos, rtt));
        }
    }
    if let Some((best_pos, best_rtt)) = best {
        if network == RouteNetwork::Tcp
            && slot.is_member_eligible_l4(st.active_pos, RouteNetwork::Tcp, &st.health)
            && st
                .health
                .get(st.active_pos)
                .and_then(|h| h.last_rtt_ms)
                .is_some_and(|cur| best_rtt.saturating_add(*tolerance_ms) >= cur)
        {
            return (member_outbound_index(slot, st.active_pos), cancel_token, false);
        }
        return (member_outbound_index(slot, best_pos), cancel_token, false);
    }
    if let Some(first_healthy) = (0..slot.plan.members().len())
        .find(|&pos| slot.is_member_eligible_l4(pos, network, &st.health))
    {
        return (member_outbound_index(slot, first_healthy), cancel_token, false);
    }
    let fb = fallback_target_index(slot, network);
    (fb, cancel_token, true)
}

fn select_load_balance_step(
    slot: &GroupSlot,
    st: &mut GroupRuntimeState,
    network: RouteNetwork,
    now: Instant,
    target: &Destination,
    ingress: &IngressContext<'_>,
    cancel_token: Option<CancellationToken>,
) -> (usize, Option<CancellationToken>, bool) {
    let eligible: Vec<usize> = (0..slot.plan.members().len())
        .filter(|&pos| slot.is_member_eligible_l4(pos, network, &st.health))
        .collect();
    let Some(&first_eligible) = eligible.first() else {
        let fb = fallback_target_index(slot, network);
        return (fb, cancel_token, true);
    };
    let NativeOutboundGroupVariant::LoadBalance {
        strategy,
        hash_key,
        public_suffix_scope,
        sticky_ttl_secs,
        sticky_idle_secs,
        member_weights,
        ..
    } = slot.plan.variant()
    else {
        return (member_outbound_index(slot, first_eligible), cancel_token, false);
    };
    let chosen_pos = match strategy {
        NativeLoadBalanceStrategy::RoundRobin => {
            select_swrr(&eligible, member_weights, &mut st.swrr_current)
        }
        NativeLoadBalanceStrategy::Random => {
            let seed = random_u64();
            select_weighted_by_u64(&eligible, member_weights, seed)
        }
        NativeLoadBalanceStrategy::ConsistentHashing => {
            let key_kind = hash_key.unwrap_or(NativeLoadBalanceHashKey::Dst);
            let key_str = compute_hash_key(
                key_kind,
                NativeLoadBalanceStrategy::ConsistentHashing,
                *public_suffix_scope,
                target,
                ingress,
            );
            select_hrw_consistent(&eligible, slot.plan.members(), member_weights, &key_str)
        }
        NativeLoadBalanceStrategy::StickySessions => {
            let key_kind = hash_key.unwrap_or(NativeLoadBalanceHashKey::SrcAndDst);
            let key_str = compute_hash_key(
                key_kind,
                NativeLoadBalanceStrategy::StickySessions,
                *public_suffix_scope,
                target,
                ingress,
            );
            let eligible_contains = |pos: usize| eligible.contains(&pos);
            if let Some(hit) = st.sticky.get_valid(&key_str, now, eligible_contains) {
                hit
            } else {
                // Initial, expired, and failover picks use weighted random selection.
                let seed = random_u64();
                let pick = select_weighted_by_u64(&eligible, member_weights, seed);
                let (ttl_secs, is_idle) = if let Some(idle) = sticky_idle_secs {
                    (*idle, true)
                } else {
                    (sticky_ttl_secs.unwrap_or(600), false)
                };
                st.sticky.insert(
                    key_str,
                    StickyEntry {
                        member_pos: pick,
                        started_at: now,
                        is_idle,
                        ttl: Duration::from_secs(ttl_secs),
                    },
                );
                pick
            }
        }
    };
    (member_outbound_index(slot, chosen_pos), cancel_token, false)
}

#[cfg(feature = "udp-relay")]
pub(super) fn slot_requires_destination(slot: &GroupSlot, ingress: &IngressContext<'_>) -> bool {
    let NativeOutboundGroupVariant::LoadBalance {
        strategy, hash_key, ..
    } = slot.plan.variant()
    else {
        return false;
    };
    match strategy {
        NativeLoadBalanceStrategy::RoundRobin | NativeLoadBalanceStrategy::Random => false,
        NativeLoadBalanceStrategy::ConsistentHashing => {
            let key = hash_key.unwrap_or(NativeLoadBalanceHashKey::Dst);
            hash_key_requires_destination(key, ingress)
        }
        NativeLoadBalanceStrategy::StickySessions => {
            let key = hash_key.unwrap_or(NativeLoadBalanceHashKey::SrcAndDst);
            hash_key_requires_destination(key, ingress)
        }
    }
}

#[cfg(feature = "udp-relay")]
fn hash_key_requires_destination(
    key: NativeLoadBalanceHashKey,
    ingress: &IngressContext<'_>,
) -> bool {
    match key {
        NativeLoadBalanceHashKey::SrcIp => false,
        NativeLoadBalanceHashKey::InboundUser => {
            matches!(ingress.user, None | Some(InboundUser::Username("")))
        }
        NativeLoadBalanceHashKey::Dst | NativeLoadBalanceHashKey::SrcAndDst => true,
    }
}

pub(super) fn select_step(
    slot: &GroupSlot,
    network: RouteNetwork,
    target: &Destination,
    ingress: &IngressContext<'_>,
) -> (usize, Option<CancellationToken>, bool, bool) {
    let now = Instant::now();
    let mut st = slot
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    st.last_traffic_at = now;
    let resumed_from_idle = std::mem::replace(&mut st.idle_paused, false);
    if resumed_from_idle {
        st.idle_wake_due = true;
    }
    let cancel_token = slot.plan.interrupt_existing().then(|| match network {
        RouteNetwork::Udp => st.udp_gen_cancel.clone(),
        RouteNetwork::Tcp | RouteNetwork::Icmp => st.gen_cancel.clone(),
    });

    let (idx, tok, all_unhealthy) = match slot.plan.kind() {
        NativeOutboundGroupKind::Selector => {
            let member_idx = member_outbound_index(slot, st.active_pos);
            (member_idx, cancel_token, false)
        }
        NativeOutboundGroupKind::UrlTest => select_url_test_step(slot, &st, network, cancel_token),
        NativeOutboundGroupKind::Fallback => {
            if let Some(pos) = (0..slot.plan.members().len())
                .find(|&pos| slot.is_member_eligible_l4(pos, network, &st.health))
            {
                (member_outbound_index(slot, pos), cancel_token, false)
            } else {
                let fb = fallback_target_index(slot, network);
                (fb, cancel_token, true)
            }
        }
        NativeOutboundGroupKind::LoadBalance => {
            select_load_balance_step(slot, &mut st, network, now, target, ingress, cancel_token)
        }
    };
    (idx, tok, all_unhealthy, resumed_from_idle)
}

pub(super) fn fallback_target_index(slot: &GroupSlot, network: RouteNetwork) -> usize {
    // When `fallbackOutbound` is configured, delegate solely to it
    // (if it lacks target L4/ICMP capability, fail closed with RouteRejected rather than
    // silently falling back a third time to `first_l4`).
    if let Some(fb_idx) = slot.plan.fallback_outbound_index() {
        return fb_idx;
    }
    if let Some(first_l4) =
        (0..slot.plan.members().len()).find(|&pos| slot.member_supports_l4(pos, network))
    {
        member_outbound_index(slot, first_l4)
    } else {
        member_outbound_index(slot, 0)
    }
}

pub(super) fn select_swrr(eligible: &[usize], weights: &[u32], current: &mut [i64]) -> usize {
    let Some(&first_pos) = eligible.first() else {
        return 0;
    };
    let mut total_weight: i64 = 0;
    let mut best_pos = first_pos;
    let mut best_val = i64::MIN;
    for &pos in eligible {
        let w = i64::from(weights.get(pos).copied().unwrap_or(1));
        total_weight += w;
        if let Some(slot_val) = current.get_mut(pos) {
            *slot_val += w;
            if *slot_val > best_val {
                best_val = *slot_val;
                best_pos = pos;
            }
        }
    }
    if let Some(best_slot) = current.get_mut(best_pos) {
        *best_slot -= total_weight;
    }
    best_pos
}

pub(super) fn select_weighted_by_u64(eligible: &[usize], weights: &[u32], rng: u64) -> usize {
    let Some(&first_pos) = eligible.first() else {
        return 0;
    };
    let total: u64 = eligible
        .iter()
        .map(|&pos| u64::from(weights.get(pos).copied().unwrap_or(1)))
        .sum();
    if total == 0 {
        return first_pos;
    }
    let mut target = rng % total;
    for &pos in eligible {
        let w = u64::from(weights.get(pos).copied().unwrap_or(1));
        if target < w {
            return pos;
        }
        target -= w;
    }
    first_pos
}

#[allow(
    clippy::cast_precision_loss,
    reason = "weighted Rendezvous score maps a 53-bit SHA-256 prefix into (0, 1] for -ln(u)/weight scaling"
)]
pub(super) fn select_hrw_consistent(
    eligible: &[usize],
    members: &[String],
    weights: &[u32],
    key: &str,
) -> usize {
    let Some(&first_pos) = eligible.first() else {
        return 0;
    };
    let mut best_pos = first_pos;
    let mut best_score = f64::INFINITY;
    for &pos in eligible {
        let Some(member) = members.get(pos) else {
            continue;
        };
        let mut ctx = Context::new(&SHA256);
        ctx.update(key.as_bytes());
        ctx.update(&[0]);
        ctx.update(member.as_bytes());
        let d = ctx.finish();
        let h = digest_prefix_u64(d.as_ref());
        // Complement the hash so equal weights still favor smaller hashes.
        // Exponential scores give each member a share proportional to its weight.
        let u = ((!h >> 11) as f64 + 1.0) * (1.0 / 9_007_199_254_740_992.0);
        let w = f64::from(weights.get(pos).copied().unwrap_or(1).max(1));
        let score = -u.ln() / w;
        if score < best_score {
            best_score = score;
            best_pos = pos;
        }
    }
    best_pos
}

pub(super) fn compute_hash_key(
    key: NativeLoadBalanceHashKey,
    strategy: NativeLoadBalanceStrategy,
    public_suffix_scope: NativePublicSuffixScope,
    target: &Destination,
    ingress: &IngressContext<'_>,
) -> String {
    match key {
        NativeLoadBalanceHashKey::Dst => dst_key(target, public_suffix_scope),
        NativeLoadBalanceHashKey::SrcIp => src_ip_key(ingress),
        NativeLoadBalanceHashKey::SrcAndDst => {
            format!(
                "{}|{}",
                src_ip_key(ingress),
                dst_key(target, public_suffix_scope)
            )
        }
        NativeLoadBalanceHashKey::InboundUser => match ingress.user {
            Some(InboundUser::Username(name)) if !name.is_empty() => format!("socks:{name}"),
            Some(InboundUser::Vless { uuid, .. }) => {
                let d = aws_lc_rs::digest::digest(&SHA256, &uuid);
                let h = digest_prefix_u64(d.as_ref());
                format!("vless:{h:016x}")
            }
            Some(InboundUser::Vmess { uuid, .. }) => {
                let d = aws_lc_rs::digest::digest(&SHA256, &uuid);
                let h = digest_prefix_u64(d.as_ref());
                format!("vmess:{h:016x}")
            }
            Some(InboundUser::Tuic { uuid, .. }) => {
                weneed_config_adapter::tuic_account_id(&uuid).into_string()
            }
            Some(InboundUser::Account { account_id, .. }) => account_id.to_owned(),
            None | Some(InboundUser::Username(_)) => match strategy.default_hash_key() {
                Some(NativeLoadBalanceHashKey::SrcAndDst) => {
                    format!(
                        "{}|{}",
                        src_ip_key(ingress),
                        dst_key(target, public_suffix_scope)
                    )
                }
                _ => dst_key(target, public_suffix_scope),
            },
        },
    }
}

pub(super) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

pub(super) fn src_ip_key(ingress: &IngressContext<'_>) -> String {
    ingress
        .source
        .map_or_else(|| "unknown".to_owned(), |s| normalize_ip(s.ip()).to_string())
}

pub(super) fn dst_key(
    target: &Destination,
    public_suffix_scope: NativePublicSuffixScope,
) -> String {
    match target.host() {
        Host::Ip(ip) => normalize_ip(*ip).to_string(),
        Host::Domain(domain) => etld_plus_one(domain.as_str(), public_suffix_scope),
    }
}

pub(super) fn etld_plus_one(host: &str, scope: NativePublicSuffixScope) -> String {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return trimmed.to_ascii_lowercase();
    }
    if trimmed.is_ascii() {
        let ascii = if trimmed.as_bytes().iter().any(u8::is_ascii_uppercase) {
            Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            Cow::Borrowed(trimmed)
        };
        if !ascii.contains('.') || ascii.split('.').any(str::is_empty) {
            return ascii.into_owned();
        }
        return super::psl_table::etld_plus_one_ascii(&ascii, scope).to_owned();
    }
    if let Ok(domain) = DomainName::from_hostname(trimmed) {
        let ascii = domain.as_str();
        if !ascii.contains('.') || ascii.split('.').any(str::is_empty) {
            return ascii.to_owned();
        }
        return super::psl_table::etld_plus_one_ascii(ascii, scope).to_owned();
    }
    trimmed.to_lowercase()
}

pub(super) fn random_u64() -> u64 {
    let mut buf = [0u8; 8];
    let _ = rand::fill(&mut buf);
    u64::from_le_bytes(buf)
}

pub(super) fn load_selected_groups(dir: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let path = dir.join(SELECTED_GROUPS_FILE);
    let Ok(mut file) = std::fs::File::open(path) else {
        return map;
    };
    let mut bytes = Vec::new();
    let max_read = u64::try_from(MAX_PERSISTED_FILE_BYTES + 1).unwrap_or(u64::MAX);
    if std::io::Read::by_ref(&mut file)
        .take(max_read)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > MAX_PERSISTED_FILE_BYTES
    {
        return map;
    }
    let Some(mut cursor) = bytes.strip_prefix(&SELECTED_MAGIC) else {
        return map;
    };
    let Some(count) = take_u32(&mut cursor) else {
        return map;
    };
    for _ in 0..count {
        let Some(k) = take_string(&mut cursor) else {
            return BTreeMap::new();
        };
        let Some(v) = take_string(&mut cursor) else {
            return BTreeMap::new();
        };
        map.insert(k, v);
    }
    map
}

pub(super) fn save_selected_groups(dir: &Path, map: &BTreeMap<String, String>) -> io::Result<()> {
    let mut buf = Vec::with_capacity(64 + map.len() * 32);
    buf.extend_from_slice(&SELECTED_MAGIC);
    let count = u32::try_from(map.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many selected groups"))?;
    buf.extend_from_slice(&count.to_le_bytes());
    for (k, v) in map {
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        let k_len = u32::try_from(kb.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "group tag too long"))?;
        let v_len = u32::try_from(vb.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "member tag too long"))?;
        buf.extend_from_slice(&k_len.to_le_bytes());
        buf.extend_from_slice(kb);
        buf.extend_from_slice(&v_len.to_le_bytes());
        buf.extend_from_slice(vb);
    }
    if buf.len() > MAX_PERSISTED_FILE_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "selector state exceeds read limit"));
    }
    write_atomic_file(&dir.join(SELECTED_GROUPS_FILE), &buf, true)
}

pub(super) fn take_u32(cursor: &mut &[u8]) -> Option<u32> {
    let (&bytes, rest) = cursor.split_first_chunk::<4>()?;
    *cursor = rest;
    Some(u32::from_le_bytes(bytes))
}

pub(super) fn take_string(cursor: &mut &[u8]) -> Option<String> {
    let len = usize::try_from(take_u32(cursor)?).ok()?;
    let (head, rest) = cursor.split_at_checked(len)?;
    let s = std::str::from_utf8(head).ok()?.to_owned();
    *cursor = rest;
    Some(s)
}

#[cfg(test)]
mod weighted_hrw_distribution_tests {
    use super::select_hrw_consistent;

    #[allow(
        clippy::cast_precision_loss,
        reason = "computes empirical member selection shares for tolerance-based assertions"
    )]
    fn measured_shares(weights: &[u32], samples: usize) -> Vec<f64> {
        let members: Vec<String> = (0..weights.len()).map(|i| format!("member-{i}")).collect();
        let eligible: Vec<usize> = (0..weights.len()).collect();
        let mut counts = vec![0_usize; weights.len()];
        for i in 0..samples {
            let key = format!("probe-key-{i}.example");
            let chosen = select_hrw_consistent(&eligible, &members, weights, &key);
            counts[chosen] += 1;
        }
        counts.iter().map(|&c| c as f64 / samples as f64).collect()
    }

    #[test]
    fn weighted_consistent_hashing_matches_configured_weight_ratios() {
        let n = 60_000;
        let mut failures = Vec::new();

        let eq = measured_shares(&[1, 1], n);
        if (eq[0] - 0.5).abs() > 0.02 {
            failures.push(format!("equal weights [1,1] expected ~0.5 got {}", eq[0]));
        }

        for (weights, expected) in [
            (&[2_u32, 1][..], 2.0_f64 / 3.0),
            (&[10_u32, 1][..], 10.0_f64 / 11.0),
        ] {
            let shares = measured_shares(weights, n);
            if (shares[0] - expected).abs() > 0.02 {
                failures.push(format!(
                    "weights {weights:?} expected pos0 share ~{expected:.4} got {:.4}",
                    shares[0]
                ));
            }
        }

        let s321 = measured_shares(&[3, 2, 1], n);
        let expected321 = [0.5, 1.0 / 3.0, 1.0 / 6.0];
        for i in 0..3 {
            if (s321[i] - expected321[i]).abs() > 0.02 {
                failures.push(format!(
                    "weights [3,2,1] member {i} expected share ~{:.4} got {:.4}",
                    expected321[i], s321[i]
                ));
            }
        }

        assert!(
            failures.is_empty(),
            "weighted consistent hashing distorted configured weights:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn weighted_consistent_hashing_is_deterministic_and_respects_eligibility() {
        let members: Vec<String> = (0..4).map(|i| format!("m{i}")).collect();
        let weights = [4, 2, 2, 1];
        for i in 0..2_000 {
            let key = format!("deterministic-key-{i}");
            let all_eligible = select_hrw_consistent(&[0, 1, 2, 3], &members, &weights, &key);
            assert_eq!(
                all_eligible,
                select_hrw_consistent(&[0, 1, 2, 3], &members, &weights, &key)
            );
            let restricted = select_hrw_consistent(&[1, 3], &members, &weights, &key);
            assert!(
                restricted == 1 || restricted == 3,
                "ineligible member selected: {restricted}"
            );
        }
    }
}
