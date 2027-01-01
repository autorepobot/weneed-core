// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the same post-open check as the Linux adapter using synthetic readback.
use super::linux::LinuxTunDeviceTracker;
use serde_json::json;
use std::io;
use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

#[derive(Clone, Copy)]
struct Observation<'a> {
    label: Option<&'a str>,
    namespace: Option<(u64, u64)>,
    name: &'a str,
    descriptor: Option<(u64, u64)>,
}

fn check(items: &[Observation<'_>]) -> io::Result<()> {
    let mut tracker = LinuxTunDeviceTracker::new(items.iter().map(|item| item.label));
    for item in items {
        tracker.register(item.name, item.descriptor, || {
            item.namespace
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        })?;
    }
    Ok(())
}

fn named(label: &str) -> Observation<'_> {
    Observation {
        label: Some(label),
        name: "tun8",
        namespace: Some((5, 52)),
        descriptor: None,
    }
}

fn rejected_both_orders(left: Observation<'_>, right: Observation<'_>, reason: io::ErrorKind) {
    for pair in [[left, right], [right, left]] {
        let error = check(&pair).expect_err("identity conflict or unresolved domain");
        assert_eq!(error.kind(), reason);
    }
}

#[test]
fn aliases_cannot_register_the_same_assigned_name_after_template_expansion() {
    let left = named("app");
    let right = named("/run/netns/app-alias");
    rejected_both_orders(left, right, io::ErrorKind::AlreadyExists);
}

#[test]
fn one_reference_never_probes_and_failed_resolution_reserves_nothing() {
    let mut single = LinuxTunDeviceTracker::new([None, None].into_iter());
    single
        .register("tun9", None, || Err(io::ErrorKind::PermissionDenied.into()))
        .expect("single reference has no namespace dependency");
    let mut mixed = LinuxTunDeviceTracker::new([None, Some("alias")].into_iter());
    let problem = mixed
        .register("tun9", None, || Err(io::ErrorKind::PermissionDenied.into()))
        .expect_err("identity unavailable");
    assert_eq!(problem.kind(), io::ErrorKind::PermissionDenied);
    mixed
        .register("tun9", None, || Ok((5, 52)))
        .expect("retry after identity discovery");
    let duplicate = mixed
        .register("tun9", None, || Ok((5, 52)))
        .expect_err("the successful retry records the device");
    assert_eq!(duplicate.kind(), io::ErrorKind::AlreadyExists);
}

#[test]
fn inherited_anonymous_fd_and_an_alias_of_the_current_namespace_share_one_device() {
    let document = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[
            {"tag":"descriptor","protocol":"tun","settings":{
                "fileDescriptor":47,"route":{"autoRoute":false},"dns":{"mode":"disabled"}
            }},
            {"tag":"named","protocol":"tun","settings":{
                "netns":"/proc/self/ns/net","interfaceName":"tun8","externalDevice":true,
                "route":{"autoRoute":false},"dns":{"mode":"disabled"}
            }}
        ],
        "outbound":[{"tag":"pass","protocol":"direct"}],"route":{"final":"pass"}
    });
    let plan =
        parse_native_config_json_for_platform(&document.to_string(), None, TunHostPlatform::Linux)
            .expect("the descriptor name is unknowable before readback");
    let devices = plan.tuns();
    assert_eq!(devices[0].file_descriptor(), Some(47));
    assert_eq!(devices[0].interface_name(), None);
    let left = Observation {
        label: devices[0].netns(),
        ..named("unused")
    };
    let right = Observation {
        label: devices[1].netns(),
        ..named("unused")
    };
    rejected_both_orders(left, right, io::ErrorKind::AlreadyExists);
}

#[test]
fn aliases_cannot_register_the_same_non_character_file_under_another_name() {
    let left = Observation {
        descriptor: Some((13, 25)),
        ..named("app")
    };
    let right = Observation {
        label: Some("other"),
        name: "tun9",
        ..left
    };
    rejected_both_orders(left, right, io::ErrorKind::AlreadyExists);
}

#[test]
fn unresolved_alias_identity_cannot_be_assumed_to_be_an_independent_namespace() {
    let left = named("app");
    let right = Observation {
        namespace: None,
        ..named("alias")
    };
    rejected_both_orders(left, right, io::ErrorKind::NotFound);
}

#[test]
fn distinct_namespaces_reuse_names_and_inodes_but_one_namespace_keeps_case() {
    let left = Observation {
        descriptor: Some((13, 25)),
        ..named("app")
    };
    for ns in [(5, 53), (6, 52), (u64::from(u32::MAX) + 6, 52)] {
        let right = Observation {
            label: Some("other"),
            namespace: Some(ns),
            ..left
        };
        check(&[left, right]).expect("separate namespace");
        check(&[right, left]).expect("reverse order");
    }
    let different = Observation {
        name: "TUN8",
        ..named("other")
    };
    check(&[named("app"), different]).expect("byte-sensitive kernel names");
    let first = Observation {
        namespace: None,
        ..named("same")
    };
    check(&[
        first,
        Observation {
            name: "tun9",
            ..first
        },
    ])
    .expect("single spelling needs no identity probe");
    rejected_both_orders(first, first, io::ErrorKind::AlreadyExists);
    check(&[Observation {
        label: None,
        ..first
    }])
    .expect("single default device");
}
