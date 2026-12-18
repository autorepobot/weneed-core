// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Opt-in Linux CLI startup regressions. On a capable runner, explicitly run:
//! `cargo test --locked -p weneed-runtime --features production --bin weneed-core linux_tun_attach_tests -- --ignored --nocapture`.
//! Requires accessible /dev/net/tun, IPv6, iproute2 (ip), util-linux (unshare),
//! and kernel/runner policy permitting unprivileged user and network namespaces.

use super::{CliLoadError, CliStartupOptions, GrpcResponsePolicy, prepare_from_json_text};
use serde_json::{Value, json};
use std::{
    env, fs, io,
    os::fd::{AsFd, AsRawFd, OwnedFd},
    path::Path,
    process::Command,
};
use weneed_network_source::linux::{
    LinuxInterfaceInfo, open_tun_device, query_linux_interfaces, set_tun_persist,
};
use weneed_runtime::CoreStartFailure;

type TestResult = Result<(), Box<dyn std::error::Error>>;
const NO_ROUTE: Option<CoreStartFailure> = Some(CoreStartFailure::LinuxTun {
    kind: io::ErrorKind::NotFound,
});
const V4: &str = "198.51.100.1/30";
const V6: &str = "2001:db8:2::1/64";
const WAN4: &str = "192.0.2.1/30";
const WAN6: &str = "2001:db8:1::1/64";

// Re-enter just this test with a private kernel routing table.
fn in_new_netns(body: impl FnOnce() -> TestResult) -> TestResult {
    const PARENT: &str = "WENEED_TEST_TUN_PARENT_NETNS";
    let ns = fs::read_link("/proc/self/ns/net")?;
    if let Some(parent) = env::var_os(PARENT) {
        assert_ne!(parent, ns.as_os_str(), "not in a new network namespace");
        assert!(
            query_linux_interfaces()?
                .iter()
                .all(LinuxInterfaceInfo::is_loopback)
        );
        ip(&["link", "set", "lo", "up"])?;
        return body();
    }

    let thread = std::thread::current();
    let name = thread.name().ok_or("expected a named test thread")?;
    let exe = env::current_exe()?;
    // libtest exits successfully for zero matches, even with --exact.
    let list = Command::new(&exe)
        .args(["--list", "--ignored", "--exact", name])
        .output()?;
    assert!(
        list.status.success()
            && String::from_utf8(list.stdout)?
                .lines()
                .any(|s| s.strip_suffix(": test") == Some(name)),
        "ignored test not found: {name}"
    );
    let status = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--"])
        .arg(exe)
        .args(["--ignored", "--exact", name, "--nocapture"])
        .env(PARENT, ns)
        .status()?;
    assert!(status.success(), "isolated test {name}: {status}");
    Ok(())
}

fn ip(args: &[&str]) -> io::Result<()> {
    let status = Command::new("ip").args(args).status()?;
    assert!(status.success(), "ip {args:?}: {status}");
    Ok(())
}

fn create_tun(name: &str, addrs: &[&str], multi: bool) -> io::Result<OwnedFd> {
    let (fd, _) = open_tun_device(Some(name), multi)?;
    if addrs.iter().any(|addr| addr.contains(':')) {
        ip(&["link", "set", "dev", name, "addrgenmode", "none"])?;
    }
    ip(&["link", "set", name, "up"])?;
    for &addr in addrs {
        if addr.contains(':') {
            ip(&["-6", "addr", "add", addr, "dev", name, "nodad"])?;
        } else {
            ip(&["-4", "addr", "add", addr, "dev", name])?;
        }
    }
    Ok(fd)
}

fn default_route(family: &str, action: &str, gateway: &str) -> io::Result<()> {
    ip(&[
        family, "route", action, "default", "via", gateway, "dev", "wnwan0",
    ])
}

fn check_start(
    mut settings: Value,
    detect_route: bool,
    expected: Option<CoreStartFailure>,
) -> TestResult {
    settings["dns"] = json!({"mode": "disabled"});
    settings["route"] = json!({"autoRoute": false, "autoDetectInterface": detect_route});
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "t", "protocol": "tun", "settings": settings}],
        "outbound": [{"tag": "d", "protocol": "direct"}], "route": {"final": "d"}
    });
    let (prepared, _, _) = prepare_from_json_text(
        &cfg.to_string(),
        Path::new("."),
        GrpcResponsePolicy::Strict,
        None,
        &CliStartupOptions::default(),
    )
    .map_err(CliLoadError::into_message)?;
    let failure = match prepared.start() {
        Ok(core) => {
            assert!(core.shutdown()?.cleanup_failures().is_empty());
            None
        }
        Err(err) => {
            assert!(err.report().cleanup_failures().is_empty(), "{err:?}");
            Some(err.failure())
        }
    };
    assert_eq!(failure, expected, "TUN settings: {settings}");
    Ok(())
}

fn check_fd(fd: &OwnedFd, configured: &[&str], expected: Option<CoreStartFailure>) -> TestResult {
    let mut settings = json!({"interfaceName": "wnfd0", "fileDescriptor": fd.as_raw_fd()});
    if !configured.is_empty() {
        settings["address"] = json!(configured);
    }
    check_start(settings, true, expected)
}

#[test]
#[ignore = "requires Linux TUN and unprivileged user/network namespaces; see module prerequisites"]
fn external_tun_attaches_with_either_queue_mode() -> TestResult {
    in_new_netns(|| {
        for (name, addr, multi) in [("wnsq0", V4, false), ("wnmq0", "198.51.100.5/30", true)] {
            let fd = create_tun(name, &[addr], multi)?;
            set_tun_persist(fd.as_fd(), true)?;
            drop(fd); // No queue remains attached when Weneed opens the interface.
            check_start(
                json!({"interfaceName": name, "externalDevice": true, "address": [addr]}),
                false,
                None,
            )?;
        }
        Ok(())
    })
}

#[test]
#[ignore = "requires Linux TUN and unprivileged user/network namespaces; see module prerequisites"]
fn external_tun_recognizes_labelled_ipv4_address() -> TestResult {
    in_new_netns(|| {
        let name = "wnlab0";
        let fd = create_tun(name, &[], false)?;
        set_tun_persist(fd.as_fd(), true)?;
        drop(fd);
        ip(&["-4", "addr", "add", V4, "dev", name, "label", "wnlab0:lab"])?;
        let settings =
            |addr: &str| json!({"interfaceName": name, "externalDevice": true, "address": [addr]});
        check_start(settings(V4), false, None)?;
        check_start(
            json!({"interfaceName": name, "externalDevice": true}),
            false,
            None,
        )?;
        for wrong in ["198.51.100.2/30", "198.51.100.1/31"] {
            check_start(
                settings(wrong),
                false,
                Some(CoreStartFailure::LinuxTun {
                    kind: io::ErrorKind::AddrNotAvailable,
                }),
            )?;
        }
        Ok(())
    })
}

fn check_single_family(addr: &str, wan_addr: &str, family: &str, gateway: &str) -> TestResult {
    let _wan = create_tun("wnwan0", &[wan_addr], false)?;
    let fd = create_tun("wnfd0", &[addr], false)?;
    check_fd(&fd, &[], NO_ROUTE)?;
    default_route(family, "add", gateway)?;
    // Same FD and config: the default route is the only change.
    check_fd(&fd, &[], None)?;
    check_fd(&fd, &[addr], None)
}

#[test]
#[ignore = "requires Linux TUN and unprivileged user/network namespaces; see module prerequisites"]
fn inherited_ipv4_checks_default_route() -> TestResult {
    in_new_netns(|| check_single_family(V4, WAN4, "-4", "192.0.2.2"))
}

#[test]
#[ignore = "requires Linux TUN and unprivileged user/network namespaces; see module prerequisites"]
fn inherited_ipv6_checks_default_route() -> TestResult {
    in_new_netns(|| check_single_family(V6, WAN6, "-6", "2001:db8:1::2"))
}

#[test]
#[ignore = "requires Linux TUN and unprivileged user/network namespaces; see module prerequisites"]
fn inherited_dual_stack_accepts_either_default_but_respects_explicit_family() -> TestResult {
    in_new_netns(|| {
        let _wan = create_tun("wnwan0", &[WAN4, WAN6], false)?;
        let fd = create_tun("wnfd0", &[V4, V6], false)?;
        default_route("-6", "add", "2001:db8:1::2")?;
        check_fd(&fd, &[], None)?;
        check_fd(&fd, &[V4], NO_ROUTE)?;
        default_route("-4", "add", "192.0.2.2")?;
        check_fd(&fd, &[V4], None)?;
        check_fd(&fd, &[V4, V6], None)?;
        default_route("-6", "del", "2001:db8:1::2")?;
        check_fd(&fd, &[], None)?;
        check_fd(&fd, &[V6], NO_ROUTE)
    })
}
