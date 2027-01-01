// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Synthetic inventories exercise identity decisions without any host enumeration.
use super::*;
use crate::AdapterGuid;

fn options(name: &str) -> CreateOptions {
    let options = CreateOptions {
        guid: AdapterGuid([1; 16]),
        name: name.to_owned(),
        mtu: 1500,
        ring_capacity: 0x2_0000,
    };
    options.validate_named().expect("valid custom adapter name");
    options
}

fn receipt() -> CreationReceipt {
    let owner = options("Wn-\u{03a9}");
    CreationReceipt {
        guid: owner.guid,
        name: owner.name,
        luid: u64::from(u32::MAX) + 7,
        interface_index: 18,
        mtu: owner.mtu,
        ring_capacity: owner.ring_capacity,
    }
}

fn exact(owner: &CreationReceipt) -> AdapterIdentity {
    AdapterIdentity {
        guid: owner.guid,
        name: owner.name.clone(),
        luid: owner.luid,
        interface_index: owner.interface_index,
    }
}

fn foreign(name: &str) -> AdapterIdentity {
    AdapterIdentity {
        guid: AdapterGuid([2; 16]),
        name: name.to_owned(),
        luid: 7,
        interface_index: 28,
    }
}

#[test]
fn creation_rejects_an_ordinal_alias_or_a_guid_collision() {
    for (left, right) in [
        ("Wn-\u{00c4}", "wn-\u{00e4}"),
        ("Wn-\u{03a9}", "Wn-\u{03c9}"),
        ("Wn-\u{0416}", "Wn-\u{0436}"),
        ("Wn-Example", "wn-example"),
    ] {
        for (request, prior) in [(left, right), (right, left)] {
            let error = require_available(&[foreign(prior)], &options(request))
                .expect_err("ordinal aliases must be reserved before creation");
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        }
    }
    let same_guid = exact(&receipt());
    let error = require_available(&[same_guid], &options("different"))
        .expect_err("a GUID is exclusive independently of name");
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
}

#[test]
fn native_matching_keeps_distinct_unicode_names_and_exact_values() {
    for (left, right) in [
        ("Wn-\u{00df}", "Wn-SS"),
        ("Wn-\u{00e9}", "Wn-e\u{0301}"),
        ("Wn-\u{4e00}", "Wn-\u{4e8c}"),
        ("Wn-\u{1f6f0}0", "Wn-\u{1f6f0}1"),
    ] {
        let original = options(left);
        require_available(&[foreign(right)], &original).expect("different names");
        assert_eq!(original.name, left);
    }
}

#[test]
fn recovery_needs_one_exact_guid_spelling_luid_and_index() {
    let owner = receipt();
    let live = exact(&owner);
    assert!(owned_adapter_present(std::slice::from_ref(&live), &owner).expect("owned"));
    assert!(!owned_adapter_present(&[foreign("other")], &owner).expect("unrelated"));
    let mut changed = Vec::new();
    for field in 0..4 {
        let mut copy = live.clone();
        match field {
            0 => copy.guid = AdapterGuid([2; 16]),
            1 => copy.name = "Wn-\u{03c9}".to_owned(),
            // The low 32 bits still match. LUID comparisons must keep all 64.
            2 => copy.luid = 7,
            _ => copy.interface_index += 1,
        }
        changed.push(copy);
    }
    for copy in changed {
        assert!(!matches_receipt(&copy, &owner));
        let error = owned_adapter_present(&[copy], &owner)
            .expect_err("a modified identity is not the original adapter");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
    assert!(owned_adapter_present(&[live.clone(), live], &owner).is_err());
}

#[test]
fn recovery_refuses_a_second_ordinal_candidate_in_either_order() {
    let owner = receipt();
    let live = exact(&owner);
    let alias = foreign("Wn-\u{03c9}");
    for inventory in [
        vec![alias.clone()],
        vec![live.clone(), alias.clone()],
        vec![alias, live],
    ] {
        let error = owned_adapter_present(&inventory, &owner)
            .expect_err("a differently owned ordinal alias is not absence or proof of ownership");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
