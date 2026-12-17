// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Management listeners use the same physical address ownership as proxy and DNS sockets.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;

use serde_json::json;
use weneed_config_adapter::NativeLifecyclePlan;
use weneed_routing_core::FirstAddress;

use crate::api_runtime::ApiStartError;
use crate::loopback::{BOUND, core_policy};
use crate::{
    ConfiguredCoreInstanceBuilder, CoreReloadHost, CoreReloadOptions, CoreStartFailure,
    PlatformNetwork, PreparedCorePlan,
};

fn prepare(path: &Path, secret: &str) -> (PreparedCorePlan, NativeLifecyclePlan) {
    let config = json!({
        "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0},
            "api":{"enabled":true,"secret":secret,"protocols":["weneedHttp"],"listen":{"unixPath":path,"unixMode":"0600"}}},
        "outbound":[{"tag":"local","protocol":"direct"}],
        "route":{"final":"local"}
    });
    let plan = weneed_config_adapter::parse_native_config_json(&config.to_string())
        .expect("management configuration");
    let lifecycle = plan.lifecycle();
    let prepared = ConfiguredCoreInstanceBuilder::new(
        plan,
        FirstAddress,
        PlatformNetwork::default(),
        core_policy(),
    )
    .prepare()
    .expect("management plan");
    (prepared, lifecycle)
}

fn status(path: &Path, secret: &str) -> u16 {
    let mut client = UnixStream::connect(path).expect("management connection");
    client.set_write_timeout(Some(BOUND)).expect("write bound");
    client.set_read_timeout(Some(BOUND)).expect("read bound");
    let request = format!(
        "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(request.as_bytes()).expect("send status");
    let mut text = String::new();
    client.read_to_string(&mut text).expect("complete response");
    text.lines()
        .next()
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("HTTP status")
}

#[test]
fn unix_management_keeps_its_inode_across_handoff_and_rejects_a_second_owner() {
    const FIRST: &str = "unix-management-test-original";
    const NEXT: &str = "unix-management-test-replacement";
    let folder = weneed_platform_net::listener_socket::create_socket_test_dir()
        .expect("management directory");
    let path = folder.join("admin");
    let (prepared, lifecycle) = prepare(&path, FIRST);
    let mut host = CoreReloadHost::new(prepared.start().expect("first API"), lifecycle);
    assert_eq!(status(&path, FIRST), 200);
    let identity = || {
        let socket = fs::symlink_metadata(&path).expect("listener identity");
        (socket.dev(), socket.ino())
    };
    let original = identity();
    let collision = prepare(&path, NEXT)
        .0
        .start()
        .expect_err("refuse occupied management socket");
    assert!(
        matches!(
            collision.failure(),
            CoreStartFailure::Api {
                source: ApiStartError::BindFailed(ErrorKind::AddrInUse)
            }
        ),
        "{collision:?}"
    );
    assert_eq!(identity(), original);
    assert_eq!(status(&path, FIRST), 200);
    let snapshot = host
        .reload_controlled(CoreReloadOptions::default(), false, || {
            Ok(prepare(&path, NEXT))
        })
        .expect("transfer API listener");
    assert_eq!(snapshot.config_gen, 2);
    assert_eq!(identity(), original);
    assert_eq!(status(&path, FIRST), 401);
    assert_eq!(status(&path, NEXT), 200);
    let end = host
        .shutdown_and_take_control()
        .1
        .expect("management shutdown")
        .expect("active report");
    assert!(end.is_clean(), "{end:?}");
    fs::remove_dir(folder).expect("management path released");
}
