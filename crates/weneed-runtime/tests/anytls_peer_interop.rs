#![cfg(all(windows, feature = "transport-anytls"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Sequential, local-only interoperability with registered external `AnyTLS` peers.
//! No product source or private integration-test fixture module is shared here.

#[path = "anytls_peer_interop/assets.rs"]
mod assets;
#[path = "anytls_peer_interop/core_fixture.rs"]
mod core_fixture;
#[path = "anytls_peer_interop/echo.rs"]
mod echo;
#[path = "anytls_peer_interop/process.rs"]
mod process;
#[path = "anytls_peer_interop/report.rs"]
mod report;
#[path = "anytls_peer_interop/socks.rs"]
mod socks;
#[path = "anytls_peer_interop/util.rs"]
mod util;

use assets::Assets;
use core_fixture::{CoreOwner, assert_listener_rebind};
use echo::EchoServer;
use process::{ManagedChild, probe_version, wait_ready};
use report::Report;
use serde_json::{Value, json};
use socks::{SocksTarget, exchange};
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;
use util::{err, redact, reserve_ipv4};

const PASSWORD: &str = "local-only-weneed-anytls";
const WRONG_PASSWORD: &str = "local-only-weneed-anytls-rejected";
const IO: Duration = Duration::from_secs(20);
const NEGATIVE_IO: Duration = Duration::from_secs(4);
const LARGE_PAYLOAD: usize = 128 * 1024 + 17;
const NONDEFAULT_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=120-160\n2=400-500,c,500-1000\n3=9-9,500-1000\n4=500-600\n5=500-1000\n6=500-1000\n7=500-1000";

#[test]
#[ignore = "requires registered external AnyTLS peers"]
fn peer_anytls_interop() {
    if let Err(error) = run() {
        panic!("{error}");
    }
}

#[derive(Clone, Copy)]
enum PeerKind {
    AnyTlsGo,
    SingBox,
    Mihomo,
}

impl PeerKind {
    const ALL: [Self; 3] = [Self::AnyTlsGo, Self::SingBox, Self::Mihomo];

    const fn name(self) -> &'static str {
        match self {
            Self::AnyTlsGo => "anytls-go",
            Self::SingBox => "sing-box",
            Self::Mihomo => "mihomo",
        }
    }

    fn binary(self, assets: &Assets) -> &Path {
        match self {
            Self::AnyTlsGo => &assets.anytls_go,
            Self::SingBox => &assets.sing_box,
            Self::Mihomo => &assets.mihomo,
        }
    }
}

struct RunningPeer {
    process: ManagedChild,
    address: SocketAddr,
}

fn run() -> Result<(), String> {
    let manifest_directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace = manifest_directory
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or_else(|| "cannot derive independent workspace from CARGO_MANIFEST_DIR".to_owned())?;
    let asset_root = workspace.join(".build").join("anytls-interop");
    let results = asset_root.join("results");
    let run_id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(err)?
        .as_millis();
    let work = results.join(format!("official-interop-{run_id}"));
    fs::create_dir_all(&work).map_err(err)?;
    let result_path = results.join(format!("official-interop-{run_id}.json"));
    let mut report = Report::new(result_path);

    let assets = match Assets::discover(&asset_root) {
        Ok(assets) => assets,
        Err(error) => {
            let error = format!(
                "official AnyTLS interop assets are unavailable: {error}; result: {}",
                report.path().display()
            );
            report.set_top_error(&error);
            let _ = report.finish();
            return Err(error);
        }
    };

    // This is the only test entry point and this loop is deliberately serial:
    // no two official peers share a port reservation or a results directory.
    for kind in PeerKind::ALL {
        let peer_directory = work.join(kind.name());
        fs::create_dir_all(&peer_directory).map_err(err)?;
        let version = match probe_version(kind.name(), kind.binary(&assets), &peer_directory) {
            Ok(version) => version,
            Err(error) => json!({"status": "probe-failed", "error": redact(&error)}),
        };
        let peer = report.add_peer(kind.name(), &version);
        if let Err(error) = run_peer(kind, &assets, &peer_directory, peer, &mut report) {
            report.set_peer_error(peer, &error);
        }
    }

    let failures = report.finish()?;
    fs::copy(report.path(), results.join("official-interop.json")).map_err(err)?;
    if failures == 0 {
        Ok(())
    } else {
        Err(format!(
            "official AnyTLS interop recorded {failures} failure(s); see {}",
            report.path().display()
        ))
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "the serial interop transaction records each probe and reclaims its own process before returning"
)]
fn run_peer(
    kind: PeerKind,
    assets: &Assets,
    directory: &Path,
    peer_index: usize,
    report: &mut Report,
) -> Result<(), String> {
    let mut echo_v4 = report.case(peer_index, "echo_ipv4_start", EchoServer::localhost_v4)?;
    let target_v4 = echo_v4.address();
    let mut official = report.case(peer_index, "peer_start", || {
        start_peer(kind, assets, directory)
    })?;
    report.set_startup_log(peer_index, &official.process.log_tail());
    let peer_address = official.address;

    let (socks_reservation, _) = reserve_ipv4()?;
    let good_core = report.case(peer_index, "core_start_default_sync_auto_raw", || {
        CoreOwner::start(socks_reservation, peer_address.port(), PASSWORD, &assets.ca)
    })?;
    let socks_address = good_core.address;

    let positive_ipv4 = report
        .case(peer_index, "ipv4_atyp1_echo_131089_bytes", || {
            exchange(
                socks_address,
                SocksTarget::Address(target_v4),
                LARGE_PAYLOAD,
                7,
                IO,
            )
        })
        .is_ok();

    let _ = report.case(peer_index, "localhost_atyp3_echo", || {
        exchange(
            socks_address,
            SocksTarget::Domain("localhost", target_v4.port()),
            32 * 1024 + 3,
            19,
            IO,
        )
    });

    let mut echo_v6 = match EchoServer::localhost_v6() {
        Ok(server) => {
            let target_v6 = server.address();
            match std::net::TcpStream::connect_timeout(&target_v6, Duration::from_millis(200)) {
                Err(error)
                    if error.kind() == std::io::ErrorKind::PermissionDenied
                        || error.raw_os_error() == Some(10013) =>
                {
                    report.skip(
                        peer_index,
                        "ipv6_loopback_atyp4_echo",
                        &format!(
                            "host direct ::1 connection is denied before AnyTLS is involved: {error}; ATYP=4 encoding is covered by protocol tests; official IPv6 data-plane interop is not verified"
                        ),
                    );
                }
                _ => {
                    let _ = report.case(peer_index, "ipv6_loopback_atyp4_echo", || {
                        exchange(
                            socks_address,
                            SocksTarget::Address(target_v6),
                            64 * 1024 + 5,
                            23,
                            IO,
                        )
                    });
                }
            }
            Some(server)
        }
        Err(error) => {
            report.skip(
                peer_index,
                "ipv6_loopback_atyp4_echo",
                &format!("host cannot bind an IPv6 ::1 echo listener: {error}"),
            );
            None
        }
    };

    let _ = report.case(peer_index, "same_core_sequential_stream_1", || {
        exchange(
            socks_address,
            SocksTarget::Address(target_v4),
            16 * 1024 + 1,
            29,
            IO,
        )
    });
    let _ = report.case(peer_index, "same_core_sequential_stream_2", || {
        exchange(
            socks_address,
            SocksTarget::Address(target_v4),
            32 * 1024 + 11,
            31,
            IO,
        )
    });
    let _ = report.case(
        peer_index,
        "idle_timeout_then_same_client_new_stream",
        || {
            thread::sleep(Duration::from_millis(1100));
            exchange(
                socks_address,
                SocksTarget::Address(target_v4),
                24 * 1024 + 7,
                37,
                IO,
            )
        },
    );
    let _ = report.case(peer_index, "same_core_concurrent_two_streams", || {
        concurrent_pair(socks_address, target_v4)
    });

    let _ = report.case(peer_index, "core_shutdown_raw_resource_cleanup", || {
        good_core.shutdown()
    });
    let _ = report.case(peer_index, "core_listener_rebind_after_shutdown", || {
        assert_listener_rebind(socks_address)
    });

    let bad_core = report.case(peer_index, "wrong_password_core_start", || {
        let reservation = TcpListener::bind(socks_address).map_err(err)?;
        CoreOwner::start(reservation, peer_address.port(), WRONG_PASSWORD, &assets.ca)
    });

    match bad_core {
        Ok(bad_core) => {
            if positive_ipv4 {
                let _ = report.case(peer_index, "wrong_password_rejected_no_target_data", || {
                    let before = echo_v4.stats();
                    let rejection = exchange(
                        socks_address,
                        SocksTarget::Address(target_v4),
                        8 * 1024 + 9,
                        37,
                        NEGATIVE_IO,
                    );
                    thread::sleep(Duration::from_millis(100));
                    let after = echo_v4.stats();
                    match rejection {
                        Ok(()) => {
                            Err("wrong password completed an exact target echo exchange".to_owned())
                        }
                        Err(_) if before != after => Err(format!(
                            "wrong password reached the target: before={before:?}, after={after:?}"
                        )),
                        Err(_) => Ok(()),
                    }
                });
            } else {
                let _ = report.case(
                    peer_index,
                    "wrong_password_rejected_no_target_data",
                    || -> Result<(), String> {
                        Err(
                            "negative control is invalid because the positive IPv4 exchange failed"
                                .to_owned(),
                        )
                    },
                );
            }
            let _ = report.case(
                peer_index,
                "wrong_password_core_shutdown_raw_resource_cleanup",
                || bad_core.shutdown(),
            );
            let _ = report.case(
                peer_index,
                "wrong_password_core_listener_rebind_after_shutdown",
                || assert_listener_rebind(socks_address),
            );
        }
        Err(error) => {
            let _ = report.case(
                peer_index,
                "wrong_password_rejected_no_target_data",
                || -> Result<(), String> {
                    Err(format!("wrong-password Core did not start: {error}"))
                },
            );
        }
    }

    let _ = report.case(peer_index, "peer_process_kill_and_wait", || {
        official.process.terminate().map(|_| ())
    });
    let _ = report.case(peer_index, "echo_ipv4_connections_joined", || {
        echo_v4.finish()
    });
    if let Some(server) = &mut echo_v6 {
        let _ = report.case(peer_index, "echo_ipv6_connections_joined", || {
            server.finish()
        });
    }
    Ok(())
}

fn concurrent_pair(socks_address: SocketAddr, target: SocketAddr) -> Result<(), String> {
    thread::scope(|scope| {
        let first = scope.spawn(move || {
            exchange(
                socks_address,
                SocksTarget::Address(target),
                64 * 1024 + 3,
                41,
                IO,
            )
        });
        let second = scope.spawn(move || {
            exchange(
                socks_address,
                SocksTarget::Address(target),
                64 * 1024 + 15,
                43,
                IO,
            )
        });
        let first = first
            .join()
            .map_err(|_| "first concurrent SOCKS stream panicked".to_owned())
            .and_then(|result| result);
        let second = second
            .join()
            .map_err(|_| "second concurrent SOCKS stream panicked".to_owned())
            .and_then(|result| result);
        first?;
        second
    })
}

fn start_peer(kind: PeerKind, assets: &Assets, directory: &Path) -> Result<RunningPeer, String> {
    let (reservation, address) = reserve_ipv4()?;
    let stdout = directory.join("peer.stdout.log");
    let stderr = directory.join("peer.stderr.log");
    let binary = kind.binary(assets);
    let process = match kind {
        PeerKind::AnyTlsGo => {
            let padding = directory.join("padding-scheme.txt");
            fs::write(&padding, NONDEFAULT_PADDING_SCHEME).map_err(err)?;
            let arguments = vec![
                "-l".to_owned(),
                address.to_string(),
                "-p".to_owned(),
                PASSWORD.to_owned(),
                "-cert".to_owned(),
                assets.leaf.to_string_lossy().into_owned(),
                "-key".to_owned(),
                assets.key.to_string_lossy().into_owned(),
                "-padding-scheme".to_owned(),
                padding.to_string_lossy().into_owned(),
            ];
            drop(reservation);
            spawn_with_strings(kind.name(), binary, &arguments, directory, stdout, stderr)?
        }
        PeerKind::SingBox => {
            let config = directory.join("sing-box.json");
            save_json(
                &config,
                &json!({
                    "log": {"level": "info", "timestamp": true},
                    "inbounds": [{
                        "type": "anytls",
                        "tag": "anytls-in",
                        "listen": "127.0.0.1",
                        "listen_port": address.port(),
                        "users": [{"name": "local", "password": PASSWORD}],
                        "padding_scheme": NONDEFAULT_PADDING_SCHEME.lines().collect::<Vec<_>>(),
                        "tls": {
                            "enabled": true,
                            "server_name": "anytls.test",
                            "certificate_path": assets.leaf,
                            "key_path": assets.key,
                        },
                    }],
                    "outbounds": [{"type": "direct", "tag": "direct"}],
                    "route": {"final": "direct"},
                }),
            )?;
            let arguments = vec![
                "run".to_owned(),
                "-c".to_owned(),
                config.to_string_lossy().into_owned(),
            ];
            drop(reservation);
            spawn_with_strings(kind.name(), binary, &arguments, directory, stdout, stderr)?
        }
        PeerKind::Mihomo => {
            let config = directory.join("mihomo.yaml");
            fs::write(&config, mihomo_config(address.port(), assets)).map_err(err)?;
            let arguments = vec![
                "-d".to_owned(),
                assets.root.to_string_lossy().into_owned(),
                "-f".to_owned(),
                config.to_string_lossy().into_owned(),
            ];
            drop(reservation);
            spawn_with_strings(
                kind.name(),
                binary,
                &arguments,
                &assets.root,
                stdout,
                stderr,
            )?
        }
    };
    let mut official = RunningPeer { process, address };
    wait_ready(address, &mut official.process)?;
    Ok(official)
}

fn spawn_with_strings(
    label: &str,
    binary: &Path,
    arguments: &[String],
    current_directory: &Path,
    stdout: PathBuf,
    stderr: PathBuf,
) -> Result<ManagedChild, String> {
    let arguments = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    ManagedChild::spawn(label, binary, &arguments, current_directory, stdout, stderr)
}

fn save_json(path: &Path, value: &Value) -> Result<(), String> {
    fs::write(path, serde_json::to_vec_pretty(value).map_err(err)?).map_err(err)
}

fn mihomo_config(port: u16, assets: &Assets) -> String {
    let padding = NONDEFAULT_PADDING_SCHEME
        .lines()
        .fold(String::new(), |mut text, line| {
            text.push_str("      ");
            text.push_str(line);
            text.push('\n');
            text
        });
    format!(
        "log-level: info\nmode: rule\nallow-lan: false\nipv6: true\nlisteners:\n  - name: anytls-in\n    type: anytls\n    listen: 127.0.0.1\n    port: {port}\n    users:\n      local: {PASSWORD}\n    certificate: {}\n    private-key: {}\n    padding-scheme: |\n{padding}rules:\n  - MATCH,DIRECT\n",
        yaml_string(&assets.leaf),
        yaml_string(&assets.key),
    )
}

fn yaml_string(path: &Path) -> String {
    format!(
        "'{}'",
        path.to_string_lossy()
            .replace('\\', "/")
            .replace('\'', "''")
    )
}
