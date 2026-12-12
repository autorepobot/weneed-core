// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! External Xray process peers for WebSocket interoperability tests.

use super::*;
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;

fn xray_binary() -> (&'static Path, &'static str) {
    static VERIFIED: OnceLock<(PathBuf, String)> = OnceLock::new();
    let (path, digest) = VERIFIED.get_or_init(|| {
        let path = PathBuf::from(
            std::env::var_os("XRAY_BIN")
                .expect("set XRAY_BIN to the Xray peer executable"),
        );
        let bytes = std::fs::read(&path).expect("Xray WS interop peer is unavailable");
        let digest = sha256(&bytes);
        eprintln!("WS_XRAY_PEER path={} bytes={} sha256={digest}", path.display(), bytes.len());
        (path, digest)
    });
    (path.as_path(), digest.as_str())
}

struct ManagedPeer {
    child: Option<Child>,
    address: SocketAddr,
    log: String,
    files: MaterialDirectory,
}

impl ManagedPeer {
    fn start(label: &str, value: &Value, address: SocketAddr) -> Self {
        let files = MaterialDirectory::new(label);
        let config = value.to_string();
        let config_path = files.write("config.json", config.as_bytes());
        let log = files.write("peer.log", b"");
        let stdout = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        let stderr = stdout.try_clone().unwrap();
        let (binary_path, binary_sha256) = xray_binary();
        let mut command = Command::new(binary_path);
        command
            .args(["run", "-config", &config_path])
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let child = command.spawn().expect("start the Xray peer");
        let pid = child.id();
        files.write(
            "process.json",
            json!({"pid":pid,"executable":binary_path,
            "sha256":binary_sha256,"config_sha256":sha256(config.as_bytes()),
            "listener":address.to_string()})
            .to_string()
            .as_bytes(),
        );
        let mut owner = Self {
            child: Some(child),
            address,
            log,
            files,
        };
        let deadline = Instant::now() + BOUND;
        loop {
            if let Some(status) = owner.child.as_mut().unwrap().try_wait().unwrap() {
                panic!(
                    "Xray peer {pid} exited before ready: {status}; {}",
                    owner.log_tail()
                );
            }
            if TcpStream::connect_timeout(&address, Duration::from_millis(50)).is_ok() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "Xray peer readiness deadline: {}",
                owner.log_tail()
            );
            thread::sleep(Duration::from_millis(10));
        }
        eprintln!(
            "WS_XRAY_PROCESS pid={pid} listener={address} config_sha256={} evidence={}",
            sha256(config.as_bytes()),
            owner.files.path.display()
        );
        owner
    }

    fn log_tail(&self) -> String {
        let log = std::fs::read_to_string(&self.log).unwrap_or_default();
        let mut tail = log.chars().rev().take(2000).collect::<Vec<_>>();
        tail.reverse();
        tail.into_iter().collect()
    }

    fn stop(mut self) {
        let mut child = self.child.take().unwrap();
        let pid = child.id();
        if child.try_wait().unwrap().is_none() {
            // The held Child handle targets this original process. No PID
            // enumeration, image-name kill or unrelated listener is used.
            child.kill().unwrap();
        }
        let status = child.wait().unwrap();
        assert!(
            child.try_wait().unwrap().is_some(),
            "original peer did not exit"
        );
        let deadline = Instant::now() + BOUND;
        loop {
            if let Ok(listener) = TcpListener::bind(self.address) {
                drop(listener);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "Xray listener {} did not rebind",
                self.address
            );
            thread::sleep(Duration::from_millis(5));
        }
        eprintln!(
            "WS_XRAY_RECLAIM pid={pid} waited=true status={status} listener_rebound={}",
            self.address
        );
    }
}

impl Drop for ManagedPeer {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

pub(super) fn rust_client_to_xray_server() {
    for case in CASES {
        let certificates = Certificates::new(case.name);
        let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
        let address = reservation.local_addr().unwrap();
        let value = server_value(case, address, &certificates, true);
        drop(reservation);
        let peer = ManagedPeer::start(case.name, &value, address);
        let client = start_client(case, address, &certificates);
        let target =
            ClientTerminalTarget::spawn(case.sessions(), payload(70_003, 17), payload(79_111, 29));
        for sequence in 0..case.sessions() {
            exchange(client.listener_addrs()[0], target.address, case, sequence);
        }
        let (_, report) = finish_xray_client_report(client, case);
        target.close_after_client(&report);
        peer.stop();
        eprintln!(
            "WS_XRAY_CELL direction=rust-to-xray case={} sessions={} business=exact",
            case.name,
            case.sessions()
        );
    }
}

pub(super) fn xray_client_to_rust_server() {
    for case in CASES {
        let certificates = Certificates::new(case.name);
        let server = start_server(case, &certificates, true);
        let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
        let address = reservation.local_addr().unwrap();
        let value = client_value(
            case,
            address,
            server.listener_addrs()[0],
            &certificates,
            true,
        );
        drop(reservation);
        let peer = ManagedPeer::start(case.name, &value, address);
        let target =
            TargetPeer::spawn_target_eof(case.sessions(), payload(70_003, 17), payload(79_111, 29));
        for sequence in 0..case.sessions() {
            exchange_passive_close(address, target.address, case, sequence, &server.control());
        }
        target.join();
        let _ = finish_xray_server(server, case, case.sessions());
        peer.stop();
        eprintln!(
            "WS_XRAY_CELL direction=xray-to-rust case={} sessions={} business=exact",
            case.name,
            case.sessions()
        );
    }
}
