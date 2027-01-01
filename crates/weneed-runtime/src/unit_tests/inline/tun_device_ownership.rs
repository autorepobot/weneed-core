// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Privileged integration tests for a disposable guest with no host networking.
//! The guest image must contain the marker checked before any device operation.

use super::{FirstAddress, NativeNoDnsResolver, PreparedCorePlan, platform, policy};
use crate::{
    CoreInstanceBuilder, CoreReloadError, CoreReloadHost, CoreReloadOptions, CoreReloadRecovery,
    CoreStartFailure,
};
use serde_json::json;
use std::io;
use std::process::Command;
use weneed_config_adapter::{NativeLifecyclePlan, load_core_config_json_at};

const DEVICE: &str = "tun61";
const FOREIGN: &str = "tun62";

fn require_guest() {
    assert_eq!(
        std::fs::read("/tun-ownership-guest").expect("disposable guest marker"),
        b"isolated-disposable-device-test\n"
    );
}

fn settings(name: &str, mtu: u16, cidr: &str) -> serde_json::Value {
    json!({
        "interfaceName": name, "address":[cidr], "mtu":mtu,
        "route":{"autoRoute":false,"autoDetectInterface":false},
        "dns":{"mode":"disabled"}, "icmp":{"forwarding":false}
    })
}

fn plan(name: &str, mtu: u16) -> (PreparedCorePlan, NativeLifecyclePlan) {
    prepare(vec![settings(name, mtu, "198.18.0.1/30")])
}

fn prepare(devices: Vec<serde_json::Value>) -> (PreparedCorePlan, NativeLifecyclePlan) {
    let inbound = devices.into_iter().enumerate().map(|(n, settings)| {
        json!({"tag":format!("tun-{n}"), "protocol":"tun", "settings":settings})
    }).collect::<Vec<_>>();
    let text = json!({
        "general": {"schema": {"major":1,"minor":0}},
        "inbound": inbound,
        "outbound":[{"tag":"exit","protocol":"direct"}], "route":{"final":"exit"}
    });
    let cfg = load_core_config_json_at(&text.to_string(), &std::env::temp_dir()).expect("config");
    let lifecycle = cfg.lifecycle();
    let builder =
        CoreInstanceBuilder::new(cfg, NativeNoDnsResolver, FirstAddress, platform(), policy());
    #[cfg(target_os = "linux")]
    let builder = builder.with_linux_system_tun(crate::LinuxSystemTunOptions::new());
    #[cfg(target_os = "freebsd")]
    let builder = builder.with_freebsd_system_tun(crate::FreeBsdSystemTunOptions::new());
    (
        builder.prepare().expect("side-effect-free preflight"),
        lifecycle,
    )
}

fn recoverable(name: &'static str, mtu: u16) -> (PreparedCorePlan, NativeLifecyclePlan) {
    let (prepared, lifecycle) = plan(name, mtu);
    (
        prepared.with_recovery_source(move || Some(plan(name, mtu).0)),
        lifecycle,
    )
}

fn command(program: &str, args: &[&str]) {
    let status = Command::new(program)
        .args(args)
        .status()
        .expect("device fixture");
    assert!(status.success(), "{program} {args:?}: {status}");
}

#[derive(Debug, Eq, PartialEq)]
struct Snapshot {
    index: u32,
    up: bool,
    mtu: u32,
    addresses: Vec<(std::net::IpAddr, u8)>,
}

#[cfg(target_os = "linux")]
fn snapshot(name: &str) -> Option<Snapshot> {
    let link = match weneed_network_source::linux::query_linux_interface(name) {
        Ok(link) => link,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => panic!("read interface {name}: {e}"),
    };
    Some(Snapshot {
        index: link.index,
        up: link.is_up(),
        mtu: link.mtu.expect("link MTU"),
        addresses: link
            .addresses
            .iter()
            .map(|a| (a.addr, a.prefix_len))
            .collect(),
    })
}

#[cfg(target_os = "freebsd")]
fn snapshot(name: &str) -> Option<Snapshot> {
    use weneed_network_source::freebsd::{get_freebsd_interface_mtu, query_freebsd_interfaces};
    let link = query_freebsd_interfaces()
        .expect("interface list")
        .into_iter()
        .find(|link| link.name == name)?;
    Some(Snapshot {
        index: link.index,
        up: link.is_up(),
        mtu: get_freebsd_interface_mtu(name).expect("link MTU"),
        addresses: link
            .addresses
            .iter()
            .map(|a| (a.addr, a.prefix_len))
            .collect(),
    })
}

#[cfg(target_os = "linux")]
fn create_foreign() {
    use std::os::fd::AsFd;
    use weneed_network_source::linux::{open_tun_device, set_if_mtu, set_tun_persist};
    let (fd, _) = open_tun_device(Some(FOREIGN), false).expect("foreign queue");
    set_if_mtu(FOREIGN, 1412).expect("foreign MTU");
    command(
        "ip",
        &["-4", "addr", "replace", "198.18.1.1/30", "dev", FOREIGN],
    );
    command("ip", &["link", "set", "dev", FOREIGN, "up"]);
    set_tun_persist(fd.as_fd(), true).expect("retain idle interface");
}

#[cfg(target_os = "freebsd")]
fn create_foreign() {
    command("/sbin/ifconfig", &[FOREIGN, "create"]);
    command(
        "/sbin/ifconfig",
        &[
            FOREIGN,
            "inet",
            "198.18.1.1/30",
            "198.18.1.2",
            "mtu",
            "1412",
            "up",
        ],
    );
}

#[cfg(target_os = "linux")]
fn remove_foreign() {
    use std::os::fd::AsFd;
    use weneed_network_source::linux::{open_tun_device, set_tun_persist};
    let (fd, _) = open_tun_device(Some(FOREIGN), false).expect("reattach fixture");
    set_tun_persist(fd.as_fd(), false).expect("release fixture");
}

#[cfg(target_os = "freebsd")]
fn remove_foreign() {
    command("/sbin/ifconfig", &[FOREIGN, "destroy"]);
}

#[cfg(target_os = "freebsd")]
#[test]
#[ignore = "requires a disposable FreeBSD guest with an empty /root and serial execution"]
fn successful_clone_without_devfs_blocks_recovery() {
    const CHILD: &str = "WENEED_TUN_WITHOUT_DEVFS";
    const UNIT: &str = "tun97";
    require_guest();
    assert!(snapshot(UNIT).is_none());
    if std::env::var_os(CHILD).is_some() {
        let prepared = plan(UNIT, 1370).0;
        // Only the guest child loses access to devfs. The clone ioctl can
        // still succeed, but identity cannot be established after that.
        std::env::set_current_dir("/root").expect("empty guest directory");
        std::os::unix::fs::chroot(".").expect("isolate child from devfs");
        assert!(!std::fs::exists("/dev").expect("check child root"));
        let Err(error) = prepared.start() else {
            panic!("a missing device node must prevent startup");
        };
        let link = snapshot(UNIT).expect("the kernel clone survived the lookup failure");
        println!("unconfirmed clone index={} report={error:?}", link.index);
        assert_eq!(
            error.failure(),
            CoreStartFailure::FreeBsdTun {
                kind: io::ErrorKind::NotFound
            }
        );
        assert_eq!(
            error.report().cleanup_failures(),
            [crate::CoreCleanupFailure::FreeBsdTunCleanup]
        );
        assert!(!error.report().cleanup_confirmed());
        return;
    }
    let current = std::thread::current();
    let name = current.name().expect("test thread name");
    let out = Command::new(std::env::current_exe().expect("current test executable"))
        .args(["--ignored", "--exact", name, "--nocapture"])
        .env(CHILD, "1")
        .output()
        .expect("run child without devfs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let link = snapshot(UNIT).expect("parent observes the surviving clone");
    assert!(
        stdout.contains(&format!("unconfirmed clone index={} ", link.index)),
        "child did not identify the fixture: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The single-purpose guest has no other administrative actor. Only
    // the parent fixture can remove the clone it witnessed in the child.
    command("/sbin/ifconfig", &[UNIT, "destroy"]);
    assert!(snapshot(UNIT).is_none());
    assert!(
        out.status.success(),
        "devfs child {:?}: {stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_conflict(plan: PreparedCorePlan) {
    let error = match plan.start() {
        Ok(core) => {
            let report = core.shutdown().expect("stop unexpected acquisition");
            panic!(
                "a foreign device was acquired, cleanup: {:?}",
                report.cleanup_failures()
            );
        }
        Err(error) => error,
    };
    assert!(error.report().cleanup_failures().is_empty(), "{error:?}");
    #[cfg(target_os = "linux")]
    let expected = CoreStartFailure::LinuxTun {
        kind: io::ErrorKind::AlreadyExists,
    };
    #[cfg(target_os = "freebsd")]
    let expected = CoreStartFailure::FreeBsdTun {
        kind: io::ErrorKind::AlreadyExists,
    };
    assert_eq!(error.failure(), expected);
}

#[test]
#[ignore = "requires an isolated privileged TUN guest and serial execution"]
fn idle_device_appearing_after_prepare_is_never_acquired() {
    require_guest();
    assert!(snapshot(FOREIGN).is_none());
    let prepared = plan(FOREIGN, 1300).0;
    create_foreign();
    let before = snapshot(FOREIGN).expect("fixture survives last close");
    assert!(
        before.up && before.mtu == 1412 && !before.addresses.is_empty(),
        "{before:?}"
    );
    assert_conflict(prepared);
    assert_eq!(snapshot(FOREIGN).as_ref(), Some(&before));
    remove_foreign();
    assert!(snapshot(FOREIGN).is_none());
}

#[test]
#[ignore = "requires an isolated privileged TUN guest and serial execution"]
fn exclusive_start_stop_and_recreate_preserve_the_live_owner() {
    require_guest();
    assert!(snapshot(DEVICE).is_none());
    for mtu in [1370, 1380] {
        let core = plan(DEVICE, mtu).0.start().expect("fresh owner");
        let before = snapshot(DEVICE).expect("new interface");
        assert!(before.up && before.mtu == u32::from(mtu), "{before:?}");
        assert_conflict(plan(DEVICE, 1290).0);
        assert_eq!(snapshot(DEVICE).as_ref(), Some(&before));
        assert_eq!(core.shutdown().expect("clean stop").cleanup_failures(), []);
        assert!(snapshot(DEVICE).is_none());
    }
}

#[test]
#[ignore = "requires an isolated privileged TUN guest and serial execution"]
fn reload_rebuilds_only_the_released_device_and_restores_after_conflict() {
    require_guest();
    assert!(snapshot(DEVICE).is_none() && snapshot(FOREIGN).is_none());
    create_foreign();
    let foreign = snapshot(FOREIGN).expect("foreign device");
    let (prepared, lifecycle) = recoverable(DEVICE, 1370);
    let mut host = CoreReloadHost::new(prepared.start().expect("original owner"), lifecycle);
    let options = CoreReloadOptions::default();
    let before = snapshot(DEVICE).expect("previous device");
    let initial = host.current_config_gen();
    let replace = || Ok(recoverable(DEVICE, 1380));
    assert!(matches!(
        host.reload_with(options, replace),
        Err(CoreReloadError::Blocked(
            crate::CoreReloadBlock::InterruptionRequired(crate::CoreReloadResource::Tun)
        ))
    ));
    assert_eq!(host.current_config_gen(), initial);
    assert_eq!(snapshot(DEVICE), Some(before));
    assert_eq!(snapshot(FOREIGN).as_ref(), Some(&foreign));
    let switched = host
        .reload_controlled(options, true, replace)
        .expect("replace the same owned device");
    assert_eq!(snapshot(DEVICE).expect("replacement").mtu, 1380);
    let replaced = snapshot(DEVICE).expect("replacement before second attempt");
    let collide = || Ok(recoverable(FOREIGN, 1390));
    assert!(matches!(
        host.reload_with(options, collide),
        Err(CoreReloadError::Blocked(
            crate::CoreReloadBlock::InterruptionRequired(crate::CoreReloadResource::Tun)
        ))
    ));
    assert_eq!(host.current_config_gen(), switched.config_gen);
    assert_eq!(snapshot(DEVICE), Some(replaced));
    assert_eq!(snapshot(FOREIGN).as_ref(), Some(&foreign));
    let result = host.reload_controlled(options, true, collide);
    assert!(
        matches!(result, Err(CoreReloadError::Start(_))),
        "{result:?}"
    );
    let restored = host.snapshot();
    assert_eq!(restored.config_gen, switched.config_gen);
    assert_eq!(restored.last_recovery, Some(CoreReloadRecovery::Rebuilt));
    assert_eq!(snapshot(DEVICE).expect("restored").mtu, 1380);
    assert_eq!(snapshot(FOREIGN).as_ref(), Some(&foreign));
    let report = host
        .shutdown_and_take_control()
        .1
        .expect("shutdown")
        .expect("active owner");
    assert_eq!(report.cleanup_failures(), []);
    assert!(snapshot(DEVICE).is_none());
    assert_eq!(snapshot(FOREIGN), Some(foreign));
    remove_foreign();
}

#[test]
#[ignore = "requires an isolated privileged TUN guest and serial execution"]
fn later_collision_returns_only_the_newly_created_units() {
    require_guest();
    assert!(snapshot(DEVICE).is_none() && snapshot(FOREIGN).is_none());
    create_foreign();
    let prepared = prepare(vec![
        settings(DEVICE, 1280, "198.18.0.1/30"),
        settings(FOREIGN, 1350, "198.18.2.1/30"),
    ])
    .0;
    // The name persists in the plan, but the original interface no longer exists.
    remove_foreign();
    create_foreign();
    let replacement = snapshot(FOREIGN).expect("replacement");
    assert_conflict(prepared);
    assert!(snapshot(DEVICE).is_none());
    assert_eq!(snapshot(FOREIGN), Some(replacement));
    remove_foreign();
}

fn exercise_handoff(config: &serde_json::Value) {
    let (prepared, lifecycle) = prepare(vec![config.clone()]);
    let original = config.clone();
    let prepared = prepared.with_recovery_source(move || Some(prepare(vec![original.clone()]).0));
    let initial = prepared.start().expect("explicit attachment");
    let mut host = CoreReloadHost::new(initial, lifecycle);
    let before = snapshot(FOREIGN).expect("attached device");
    let initial = host.current_config_gen();
    let options = CoreReloadOptions::default();
    let reopen = || Ok(prepare(vec![config.clone()]));
    assert!(matches!(
        host.reload_with(options, reopen),
        Err(CoreReloadError::Blocked(
            crate::CoreReloadBlock::InterruptionRequired(crate::CoreReloadResource::Tun)
        ))
    ));
    assert_eq!(host.current_config_gen(), initial);
    assert_eq!(snapshot(FOREIGN).as_ref(), Some(&before));
    host.reload_controlled(options, true, reopen)
        .expect("reopen the explicit attachment");
    assert_eq!(snapshot(FOREIGN).as_ref(), Some(&before));
    assert_conflict(plan(FOREIGN, 1310).0);
    let report = host
        .shutdown_and_take_control()
        .1
        .expect("shutdown")
        .expect("owner");
    assert_eq!(report.cleanup_failures(), []);
    assert_eq!(snapshot(FOREIGN), Some(before));
}

#[test]
#[ignore = "requires an isolated privileged TUN guest and serial execution"]
fn inherited_descriptor_remains_with_the_host() {
    use std::os::fd::AsRawFd;
    require_guest();
    assert!(snapshot(FOREIGN).is_none());
    create_foreign();
    #[cfg(target_os = "linux")]
    let (file, _) = weneed_network_source::linux::open_tun_device(Some(FOREIGN), false)
        .expect("caller holds a Linux queue");
    #[cfg(target_os = "freebsd")]
    let (file, _) = weneed_network_source::freebsd::open_freebsd_tun(Some(FOREIGN))
        .expect("caller holds a FreeBSD tunnel");
    let before = snapshot(FOREIGN).expect("inherited link");
    let mut config = settings(FOREIGN, 1412, "198.18.1.1/30");
    config["fileDescriptor"] = json!(file.as_raw_fd());
    exercise_handoff(&config);
    assert_eq!(snapshot(FOREIGN), Some(before));
    assert!(file.try_clone().is_ok(), "original host descriptor closed");
    drop(file);
    remove_foreign();
}

#[test]
#[ignore = "requires an isolated privileged TUN guest and serial execution"]
fn external_name_can_be_reattached_without_becoming_owned() {
    // FreeBSD keeps a process-wide descriptor for explicit external devices.
    // Run that attachment in a child so only the fixture owns final teardown.
    const CHILD: &str = "WENEED_EXTERNAL_TUN_CHILD";
    require_guest();
    if std::env::var_os(CHILD).is_some() {
        let mut config = settings(FOREIGN, 1412, "198.18.1.1/30");
        config["externalDevice"] = json!(true);
        exercise_handoff(&config);
        println!("external attachment verified");
        return;
    }
    assert!(snapshot(FOREIGN).is_none());
    create_foreign();
    let original = snapshot(FOREIGN).expect("external fixture");
    let current = std::thread::current();
    let test_name = current.name().expect("test thread name");
    let out = Command::new(std::env::current_exe().expect("current test executable"))
        .args(["--ignored", "--exact", test_name, "--nocapture"])
        .env(CHILD, "1")
        .output()
        .expect("run the attachment child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("external attachment verified"),
        "external child {:?}: {stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let after = snapshot(FOREIGN).expect("external device retained");
    assert_eq!((after.index, after.mtu), (original.index, original.mtu));
    remove_foreign();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires an isolated privileged TUN guest and serial execution"]
fn explicit_multiqueue_attachment_preserves_the_other_queue() {
    use std::os::fd::AsFd;
    use weneed_network_source::linux::{inspect_tun_fd, open_tun_device, set_if_mtu};

    require_guest();
    assert!(snapshot(FOREIGN).is_none());
    let (other, _) = open_tun_device(Some(FOREIGN), true).expect("host multiqueue interface");
    set_if_mtu(FOREIGN, 1412).expect("host MTU");
    command(
        "ip",
        &["-4", "addr", "replace", "198.18.1.1/30", "dev", FOREIGN],
    );
    command("ip", &["link", "set", "dev", FOREIGN, "up"]);
    let before = snapshot(FOREIGN).expect("host queue");
    let mut config = settings(FOREIGN, 1412, "198.18.1.1/30");
    config["externalDevice"] = json!(true);
    exercise_handoff(&config);
    assert_eq!(snapshot(FOREIGN), Some(before));
    assert_eq!(
        inspect_tun_fd(other.as_fd())
            .expect("host queue still bound")
            .name,
        FOREIGN
    );
    drop(other);
    assert!(snapshot(FOREIGN).is_none());
}
