// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{LiveIpSet, LiveIpSetReject, SafetyIpPolicy};
use crate::IpSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

fn range_set(start: [u8; 4], end: [u8; 4]) -> IpSet {
    let lo = u32::from_be_bytes(start);
    let hi = u32::from_be_bytes(end);
    IpSet::from_canonical_ranges([(lo, hi)], std::iter::empty::<(u128, u128)>())
}

#[test]
fn unbounded_allow_commits_full_family_while_bounded_checks_hold() {
    let ipv4_everything = Arc::new(IpSet::from_canonical_ranges(
        [(0, u32::MAX)],
        std::iter::empty::<(u128, u128)>(),
    ));
    let six_family_set = Arc::new(IpSet::from_canonical_ranges(
        std::iter::empty::<(u32, u32)>(),
        [(0, u128::MAX)],
    ));
    let open_policy_view = LiveIpSet::new_dynamic(
        "acl-open",
        "remote-open",
        SafetyIpPolicy::Allow {
            bounds: None,
            allow_unbounded: true,
        },
        None,
    );
    assert!(
        open_policy_view
            .try_commit(Arc::clone(&ipv4_everything))
            .is_ok(),
        "allowUnboundedRemote must permit full-family commits while bounds stay enforced"
    );
    assert!(
        open_policy_view
            .try_commit(Arc::clone(&six_family_set))
            .is_ok(),
        "allowUnboundedRemote must permit full-family commits while bounds stay enforced"
    );
    let allowed_window = range_set([198, 51, 100, 0], [198, 51, 100, 63]);
    let bounded_consumer = LiveIpSet::new_dynamic(
        "acl-bounded",
        "remote-bounded",
        SafetyIpPolicy::Allow {
            bounds: Some(allowed_window),
            allow_unbounded: false,
        },
        None,
    );
    let outside_candidate = Arc::new(range_set([203, 0, 113, 7], [203, 0, 113, 7]));
    assert!(
        matches!(
            bounded_consumer.try_commit(outside_candidate),
            Err(LiveIpSetReject::ExceedsAllowedBounds { .. })
        ),
        "allowUnboundedRemote must permit full-family commits while bounds stay enforced"
    );
}

#[test]
fn bounded_allow_commits_valid_sets_and_rejects_family_wide_input() {
    let allowed_window = range_set([198, 51, 100, 0], [198, 51, 100, 63]);
    let bounded_consumer = LiveIpSet::new_dynamic(
        "acl-bounded-ok",
        "remote-bounded-ok",
        SafetyIpPolicy::Allow {
            bounds: Some(allowed_window),
            allow_unbounded: false,
        },
        None,
    );
    let open_policy_view = LiveIpSet::new_dynamic(
        "acl-open-ok",
        "remote-open-ok",
        SafetyIpPolicy::Allow {
            bounds: None,
            allow_unbounded: true,
        },
        None,
    );
    let valid_candidate = Arc::new(range_set([198, 51, 100, 10], [198, 51, 100, 20]));
    assert!(
        bounded_consumer
            .try_commit(Arc::clone(&valid_candidate))
            .is_ok(),
        "valid in-bounds allow update must commit"
    );
    assert!(
        open_policy_view.try_commit(valid_candidate).is_ok(),
        "valid non-family-wide update must commit on unbounded view"
    );
    let member_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 15));
    let uncommitted_addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 40));
    assert!(
        bounded_consumer.contains(member_ip),
        "committed address must be contained in live set"
    );
    assert!(
        !bounded_consumer.contains(uncommitted_addr),
        "uncommitted address in bounds must not appear in live set"
    );
    let family_wide = Arc::new(IpSet::from_canonical_ranges(
        [(0, u32::MAX)],
        std::iter::empty::<(u128, u128)>(),
    ));
    assert!(
        bounded_consumer.try_commit(family_wide).is_err(),
        "bounded allow policy must still reject family-wide candidates"
    );
}
