// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::core_host_raw_native::RawCoreTestFault;
use crate::loopback::{BOUND, core_policy};
use serde_json::json;
use std::fs;
use std::io::{self, Read, Write};
use std::net::UdpSocket;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

fn private_directory() -> PathBuf {
    weneed_platform_net::listener_socket::create_socket_test_dir()
        .expect("private socket directory")
}

#[test]
fn unix_concurrent_bind_does_not_replace_an_active_owner() {
    let folder = private_directory();
    let path = folder.join("active");
    let target = crate::test_ports::reserve_v4_tcp().expect("TCP target");
    let wire = request(target.local_addr().expect("target address").port());
    let listen = json!({"unixPath":path});
    let original = plan(&listen).start().expect("original listener");
    let error = plan(&listen)
        .start()
        .expect_err("another running owner must keep its socket");
    assert!(!error.report().is_clean());
    let (mut client, mut peer) =
        open_stream(&path, &wire, &target).expect("original socket still reachable");
    exchange(&mut client, &mut peer);
    let report = original.shutdown().expect("original shutdown");
    assert!(report.is_clean(), "{report:?}");
    fs::remove_dir(folder).expect("no stale socket");
}

#[test]
fn unix_existing_files_links_and_abandoned_sockets_remain_untouched() {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, symlink};
    use std::os::unix::net::UnixListener;
    let folder = private_directory();
    let file = folder.join("a");
    let link = folder.join("b");
    let stale = folder.join("c");
    fs::write(&file, b"retained").expect("existing file");
    symlink(&file, &link).expect("existing symlink");
    drop(UnixListener::bind(&stale).expect("socket without running owner"));
    for path in [&file, &link, &stale] {
        let before = fs::symlink_metadata(path).expect("existing name");
        let error = plan(&json!({"unixPath":path}))
            .start()
            .expect_err("occupied name");
        assert!(!error.report().is_clean());
        let after = fs::symlink_metadata(path).expect("preserved name");
        assert_eq!(
            (before.dev(), before.ino(), before.mode()),
            (after.dev(), after.ino(), after.mode())
        );
    }
    assert!(
        fs::symlink_metadata(&stale)
            .expect("socket retained")
            .file_type()
            .is_socket()
    );
    assert_eq!(fs::read(&file).expect("file retained"), b"retained");
    assert_eq!(fs::read_link(&link).expect("link retained"), file);
    fs::remove_file(stale).expect("remove abandoned socket");
    fs::remove_file(link).expect("unlink fixture");
    fs::remove_file(file).expect("remove fixture");
    fs::remove_dir(folder).expect("directory empty");
}

fn plan(listen: &serde_json::Value) -> PreparedCorePlan {
    generation(listen).0
}

fn generation(
    listen: &serde_json::Value,
) -> (PreparedCorePlan, weneed_config_adapter::NativeLifecyclePlan) {
    let doc = json!({
        "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
        "inbound":[{"tag":"mixed","protocol":"shadowsocks","listen":listen,
            "settings":{"method":"none","udpRelay":true}}],
        "outbound":[{"tag":"local","protocol":"direct"}],
        "route":{"final":"local"}
    });
    let config = parse_native_config_json(&doc.to_string()).expect("Unix listener plan");
    let lifecycle = config.lifecycle();
    let prepared = ConfiguredCoreInstanceBuilder::new(
        config,
        FirstAddress,
        PlatformNetwork::default(),
        core_policy(),
    )
    .prepare()
    .expect("prepare mixed listener");
    (prepared, lifecycle)
}

fn open_stream(
    path: &Path,
    request: &[u8],
    target: &TcpListener,
) -> io::Result<(UnixStream, std::net::TcpStream)> {
    connect_stream(UnixStream::connect(path)?, request, target)
}

fn connect_stream(
    mut client: UnixStream,
    request: &[u8],
    target: &TcpListener,
) -> io::Result<(UnixStream, std::net::TcpStream)> {
    client.set_write_timeout(Some(BOUND))?;
    client.set_read_timeout(Some(BOUND))?;
    client.write_all(request)?;
    target.set_nonblocking(true)?;
    let deadline = Instant::now() + BOUND;
    let mut peer = loop {
        match target.accept() {
            Ok((peer, _)) => break peer,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::park_timeout(Duration::from_millis(5));
            }
            Err(err) => {
                return Err(io::Error::new(
                    err.kind(),
                    format!("TCP target accept failed: {err}"),
                ));
            }
        }
    };
    peer.set_nonblocking(false)?;
    peer.set_read_timeout(Some(BOUND))?;
    peer.set_write_timeout(Some(BOUND))?;
    let mut bytes = [0; 4];
    peer.read_exact(&mut bytes)
        .map_err(|err| io::Error::new(err.kind(), format!("TCP target request failed: {err}")))?;
    assert_eq!(&bytes, b"send");
    peer.write_all(b"back")?;
    client
        .read_exact(&mut bytes)
        .map_err(|err| io::Error::new(err.kind(), format!("Unix response failed: {err}")))?;
    assert_eq!(&bytes, b"back");
    Ok((client, peer))
}

fn verify_datagram(ingress: SocketAddr, request: &[u8], target: &UdpSocket) -> io::Result<()> {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    client.set_read_timeout(Some(BOUND))?;
    target.set_read_timeout(Some(BOUND))?;
    assert_eq!(client.send_to(request, ingress)?, request.len());
    let mut buf = [0; 64];
    let (size, peer) = target.recv_from(&mut buf).map_err(|err| {
        io::Error::new(err.kind(), format!("datagram target receive failed: {err}"))
    })?;
    assert_eq!(&buf[..size], b"send");
    assert_eq!(target.send_to(b"back", peer)?, 4);
    let (size, source) = client.recv_from(&mut buf).map_err(|err| {
        io::Error::new(err.kind(), format!("datagram client receive failed: {err}"))
    })?;
    assert_eq!(source, ingress);
    assert_eq!(size, request.len());
    assert_eq!(&buf[..7], &request[..7]);
    assert_eq!(&buf[7..size], b"back");
    Ok(())
}

#[test]
fn unix_stream_and_explicit_udp_relay_in_both_directions() {
    let folder = private_directory();
    let path = folder.join("s");
    let udp = crate::test_ports::reserve_v4_udp();
    let ingress = udp.local_addr().expect("reserved UDP");
    let (tcp_target, udp_target) = crate::test_ports::reserve_v4_tcp_udp().expect("target sockets");
    let port = udp_target.local_addr().expect("target address").port();
    let prepared = plan(&json!([
        {"unixPath":path,"unixMode":"0600"},
        {"address":"127.0.0.1","port":ingress.port(),"networks":["udp"]}
    ]));
    drop(udp);
    let core = prepared.start().expect("start stream and UDP");
    let wire = request(port);
    let stream = open_stream(&path, &wire, &tcp_target);
    let datagram = verify_datagram(ingress, &wire, &udp_target);
    let stopped = core.shutdown().expect("join both listeners");
    assert!(
        stream.is_ok() && datagram.is_ok() && stopped.is_clean(),
        "stream={stream:?} datagram={datagram:?} report={stopped:?}"
    );
    assert!(!path.try_exists().expect("stat socket after stop"));
    fs::remove_dir(&folder).expect("directory must be empty");
    drop(UdpSocket::bind(ingress).expect("reuse UDP after stop"));
}

fn request(port: u16) -> Vec<u8> {
    let mut wire = vec![1, 127, 0, 0, 1];
    wire.extend_from_slice(&port.to_be_bytes());
    wire.extend_from_slice(b"send");
    wire
}

fn exchange(client: &mut UnixStream, target: &mut std::net::TcpStream) {
    let mut buf = [0; 4];
    client
        .write_all(b"live")
        .expect("send over existing Unix socket");
    target.read_exact(&mut buf).expect("existing TCP uplink");
    assert_eq!(&buf, b"live");
    target.write_all(b"held").expect("reply to existing socket");
    client.read_exact(&mut buf).expect("existing Unix downlink");
    assert_eq!(&buf, b"held");
}

#[test]
fn unix_stop_accepting_releases_the_name_and_drains_established_streams() {
    let folder = private_directory();
    let path = folder.join("drain");
    let target = crate::test_ports::reserve_v4_tcp().expect("loopback target");
    let wire = request(target.local_addr().expect("loopback address").port());
    let core = plan(&json!({"unixPath":path}))
        .start()
        .expect("Unix listener");
    let (mut original, mut peer) = open_stream(&path, &wire, &target).expect("first connection");
    let control = core.control();
    control.stop_accepting_listeners();
    let replacement = plan(&json!({"unixPath":path}))
        .start()
        .expect("rebind during drain");
    let (mut next, mut next_peer) = open_stream(&path, &wire, &target).expect("second connection");
    exchange(&mut original, &mut peer);
    assert!(control.has_active_sessions());
    let end = core.shutdown().expect("stop original");
    assert!(end.is_clean(), "{end:?}");
    exchange(&mut next, &mut next_peer);
    assert!(path.try_exists().expect("replacement path"));
    let end = replacement.shutdown().expect("stop replacement");
    assert!(end.is_clean(), "{end:?}");
    fs::remove_dir(folder).expect("replacement removed");
}

#[test]
fn an_unrecoverable_unix_listener_rejects_interruption_alone_before_unlink() {
    use crate::{
        CoreReloadBlock, CoreReloadError, CoreReloadHost, CoreReloadOptions, CoreReloadResource,
    };

    let folder = private_directory();
    let path = folder.join("retained");
    let address = json!({"unixPath":path});
    let target = crate::test_ports::reserve_v4_tcp().expect("target");
    let wire = request(target.local_addr().expect("loopback address").port());
    let (prepared, lifecycle) = generation(&address);
    let mut host = CoreReloadHost::new(prepared.start().expect("initial listener"), lifecycle);
    let (mut client, mut peer) = open_stream(&path, &wire, &target).expect("original stream");
    let before = host.snapshot();
    let failed = host.reload_controlled(CoreReloadOptions::default(), true, || {
        Ok(generation(&address))
    });
    assert!(
        matches!(
            failed,
            Err(CoreReloadError::Blocked(
                CoreReloadBlock::RecoveryRequired {
                    resource: CoreReloadResource::NonResumableListener,
                    reason: crate::CoreReloadRecovery::Unavailable
                }
            ))
        ),
        "{failed:?}"
    );
    assert_eq!(host.snapshot(), before);
    exchange(&mut client, &mut peer);
    let (mut next, mut next_peer) =
        open_stream(&path, &wire, &target).expect("listener still available");
    exchange(&mut next, &mut next_peer);
    drop((client, peer, next, next_peer));
    let report = host
        .shutdown_and_take_control()
        .1
        .expect("join")
        .expect("active report");
    assert!(report.is_clean(), "{report:?}");
    fs::remove_dir(folder).expect("listener path removed by original owner");
}

#[test]
fn unix_failed_candidate_rebuilds_without_disrupting_the_protected_flows() {
    use crate::{CoreReloadError, CoreReloadHost, CoreReloadOptions, CoreReloadRecovery};

    let folder = private_directory();
    let path = folder.join("current");
    let occupied = folder.join("unrelated");
    fs::write(&occupied, b"protected").expect("block second candidate bind");
    let target = crate::test_ports::reserve_v4_tcp().expect("loopback target");
    let wire = request(target.local_addr().expect("loopback address").port());
    let socket = json!({"unixPath":path});
    let recovery = socket.clone();
    let (prepared, lifecycle) = generation(&socket);
    let core = prepared
        .with_recovery_source(move || Some(plan(&recovery)))
        .start()
        .expect("original listener");
    let mut host = CoreReloadHost::new(core, lifecycle);
    let (mut original, mut peer) = open_stream(&path, &wire, &target).expect("original connection");
    let failed = host.reload_controlled(CoreReloadOptions::default(), false, || {
        Ok(generation(&json!([socket, {"unixPath":occupied}])))
    });
    assert!(
        matches!(failed, Err(CoreReloadError::Start(_))),
        "{failed:?}"
    );
    let restored = host.snapshot();
    assert_eq!(
        restored.last_recovery,
        Some(CoreReloadRecovery::Rebuilt),
        "{restored:?}"
    );
    assert_eq!((restored.config_gen, restored.draining_generations), (1, 1));
    assert_eq!(fs::read(&occupied).expect("unrelated file"), b"protected");
    exchange(&mut original, &mut peer);
    let (mut recovered, mut another) =
        open_stream(&path, &wire, &target).expect("recovered connection");
    let published = host
        .reload_controlled(CoreReloadOptions::default(), false, || {
            Ok(generation(&socket))
        })
        .expect("retry at same path");
    assert_eq!(
        (published.config_gen, published.draining_generations),
        (2, 2)
    );
    let (mut latest, mut last) = open_stream(&path, &wire, &target).expect("latest connection");
    exchange(&mut recovered, &mut another);
    exchange(&mut original, &mut peer);
    exchange(&mut latest, &mut last);
    drop((original, peer, recovered, another));
    let deadline = Instant::now() + BOUND;
    while host.snapshot().draining_generations != 0 {
        assert!(
            Instant::now() < deadline,
            "protected Unix generations still live: {:?}",
            host.snapshot()
        );
        thread::park_timeout(Duration::from_millis(5));
    }
    let retired = host.snapshot();
    assert_eq!(
        (
            retired.retired_generations,
            retired.retired_failed_generations
        ),
        (2, 0),
        "{retired:?}"
    );
    exchange(&mut latest, &mut last);
    let (_, end) = host.shutdown_and_take_control();
    let end = end.expect("host shutdown").expect("last report");
    assert!(end.is_clean(), "{end:?}");
    fs::remove_file(occupied).expect("remove fixture");
    fs::remove_dir(folder).expect("no remaining socket");
}

#[cfg(target_os = "linux")]
#[test]
fn unix_abstract_listeners_release_both_names_before_rebinding() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr as UnixAddr;

    let target = crate::test_ports::reserve_v4_tcp().expect("loopback target");
    let wire = request(target.local_addr().expect("loopback address").port());
    let mut nonce = [0u8; 8];
    aws_lc_rs::rand::fill(&mut nonce).expect("abstract name");
    let name = format!("weneed-{:016x}", u64::from_be_bytes(nonce));
    let short = UnixAddr::from_abstract_name(&name).expect("short address");
    let mut padded = name.as_bytes().to_vec();
    padded.resize(107, 0);
    let long = UnixAddr::from_abstract_name(padded).expect("padded address");
    let names = json!([{"unixPath":format!("@{name}")},{"unixPath":format!("@@{name}")}]);
    let connect = |address| {
        connect_stream(
            UnixStream::connect_addr(address).expect("abstract connect"),
            &wire,
            &target,
        )
        .expect("abstract relay")
    };
    let old = plan(&names).start().expect("bind both abstract addresses");
    let (mut stream, mut peer) = connect(&short);
    let (mut other, mut another) = connect(&long);
    old.control().stop_accepting_listeners();
    let next = plan(&names)
        .start()
        .expect("rebind both while clients are active");
    exchange(&mut stream, &mut peer);
    exchange(&mut other, &mut another);
    let (mut new_stream, mut target_peer) = connect(&short);
    let report = old.shutdown().expect("stop old abstract generation");
    assert!(report.is_clean(), "{report:?}");
    exchange(&mut new_stream, &mut target_peer);
    let report = next.shutdown().expect("stop new abstract generation");
    assert!(report.is_clean(), "{report:?}");
}

#[test]
fn unix_session_cancellation_is_individual() {
    let folder = private_directory();
    let path = folder.join("cancel");
    let target = crate::test_ports::reserve_v4_tcp().expect("loopback target");
    let wire = request(target.local_addr().expect("loopback address").port());
    let core = plan(&json!({"unixPath":path}))
        .start()
        .expect("Unix listener");
    let (mut first, mut peer) = open_stream(&path, &wire, &target).expect("first connection");
    let (mut next, mut next_peer) = open_stream(&path, &wire, &target).expect("second connection");
    let control = core.control();
    let snapshot = || {
        control
            .native_raw_socks_snapshot()
            .expect("Unix generation")
    };
    assert_eq!(snapshot().registry_entries, 2);
    assert!(control.cancel_native_raw_session(1));
    let deadline = Instant::now() + BOUND;
    while snapshot().registry_entries != 1 {
        assert!(
            Instant::now() < deadline,
            "cancellation did not release the first session: {:?}",
            snapshot()
        );
        thread::park_timeout(Duration::from_millis(5));
    }
    assert!(!control.cancel_native_raw_session(1));
    assert_eq!(first.read(&mut [0; 1]).expect("cancelled Unix EOF"), 0);
    assert_eq!(peer.read(&mut [0; 1]).expect("cancelled TCP EOF"), 0);
    exchange(&mut next, &mut next_peer);
    let end = core.shutdown().expect("stop remaining session");
    assert!(end.is_clean(), "{end:?}");
    fs::remove_dir(folder).expect("socket removed");
}

#[test]
fn unix_path_is_removed_on_partial_start_and_preserves_a_replacement() {
    let folder = private_directory();
    let path = folder.join("a");
    let occupied = folder.join("b");
    fs::write(&occupied, b"other").expect("simulate unrelated file");
    let blocked = plan(&json!([{"unixPath":path},{"unixPath":occupied}]));
    let error = blocked.start().expect_err("second bind must fail");
    assert!(!error.report().is_clean());
    assert!(!path.try_exists().expect("stat rolled-back socket"));
    assert_eq!(fs::read(&occupied).expect("unrelated file"), b"other");
    fs::remove_file(occupied).expect("remove test file");

    let interrupted = plan(&json!({"unixPath":path}))
        .with_native_raw_test_fault(RawCoreTestFault::AfterListeners);
    let error = interrupted.start().expect_err("abort before readiness");
    let raw = error.report().native_raw_socks().expect("Unix task report");
    assert!(
        raw.listener_tasks.clean() && raw.resource_cleanup_clean,
        "{raw:?}"
    );
    assert!(!path.try_exists().expect("stat interrupted socket"));

    let core = plan(&json!({"unixPath":path}))
        .start()
        .expect("start replacement test");
    fs::remove_file(&path).expect("unlink the owned socket");
    fs::write(&path, b"replacement").expect("install unrelated replacement");
    let stopped = core.shutdown().expect("stop Unix listener");
    assert!(stopped.is_clean(), "{stopped:?}");
    assert_eq!(
        fs::read(&path).expect("replacement retained"),
        b"replacement"
    );
    fs::remove_file(path).expect("remove test replacement");
    fs::remove_dir(folder).expect("directory must be empty");
}
