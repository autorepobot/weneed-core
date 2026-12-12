// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::process_owner::{tcp4_rows, tcp6_rows, udp4_rows, udp6_rows};
use super::*;

#[test]
fn fixed_interface_point_query_rejects_index_reuse_guid_luid_and_oper_changes() {
    let mut row = super::MIB_IF_ROW2 {
        InterfaceIndex: 11,
        InterfaceLuid: super::NET_LUID_LH { Value: 1 },
        InterfaceGuid: windows_sys::core::GUID::from_u128(
            0x1111_1111_1111_1111_1111_1111_1111_1111,
        ),
        OperStatus: 1,
        ..super::MIB_IF_ROW2::default()
    };
    let guid = "11111111-1111-1111-1111-111111111111";
    assert!(super::matches_fixed_interface(&row, 11, 1, guid));
    assert!(!super::matches_fixed_interface(&row, 12, 1, guid));
    assert!(!super::matches_fixed_interface(&row, 11, 2, guid));
    assert!(!super::matches_fixed_interface(
        &row,
        11,
        1,
        "22222222-2222-2222-2222-222222222222"
    ));
    row.OperStatus = 2;
    assert!(!super::matches_fixed_interface(&row, 11, 1, guid));
}

#[test]
fn fixed_source_point_query_rejects_wrong_owner_unusable_dad_and_expiry() {
    let mut row = super::MIB_UNICASTIPADDRESS_ROW {
        InterfaceIndex: 11,
        InterfaceLuid: super::NET_LUID_LH { Value: 1 },
        DadState: 4,
        ValidLifetime: 10,
        ..super::MIB_UNICASTIPADDRESS_ROW::default()
    };
    assert!(super::usable_fixed_address(&row, 11, 1));
    assert!(!super::usable_fixed_address(&row, 12, 1));
    assert!(!super::usable_fixed_address(&row, 11, 2));
    for state in [0, 1, 2] {
        row.DadState = state;
        assert!(!super::usable_fixed_address(&row, 11, 1));
    }
    row.DadState = 3;
    assert!(super::usable_fixed_address(&row, 11, 1));
    row.ValidLifetime = 0;
    assert!(!super::usable_fixed_address(&row, 11, 1));
}

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, mpsc};
use std::thread;

struct Release(Arc<(Mutex<bool>, Condvar)>);
impl Release {
    fn release(&self) {
        *self
            .0
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.0.1.notify_all();
    }
}
impl Drop for Release {
    fn drop(&mut self) {
        self.release();
    }
}

#[test]
fn real_initial_callback_registration_and_stop_drain_current_contexts() {
    let release = Release(Arc::new((Mutex::new(false), Condvar::new())));
    let watchdog_release = Release(Arc::clone(&release.0));
    let (watchdog_cancel_tx, watchdog_cancel_rx) = mpsc::sync_channel(1);
    // The release watchdog is an independent OS thread. Registration and
    // cancellation never depend on the tested worker/runtime to rescue them.
    let watchdog = thread::spawn(move || {
        let _ = watchdog_cancel_rx.recv_timeout(Duration::from_secs(5));
        watchdog_release.release();
    });
    let active = Arc::new(AtomicUsize::new(0));
    let exits = Arc::new(AtomicUsize::new(0));
    let claimed = Arc::new(AtomicBool::new(false));
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (owner_tx, owner_rx) = mpsc::sync_channel(1);
    let registration = {
        let gate = Arc::clone(&release.0);
        let active = Arc::clone(&active);
        let exits = Arc::clone(&exits);
        thread::spawn(move || {
            let result = NativeWatcher::register_with_kind(move |kind, initial| {
                // Windows serializes later registrations behind an active
                // initial callback. Gate only the last registration's hint.
                if kind != 2 || !initial || claimed.swap(true, Ordering::AcqRel) {
                    return;
                }
                active.fetch_add(1, Ordering::AcqRel);
                entered_tx.send(()).unwrap();
                let mut released = gate
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while !*released {
                    released = gate
                        .1
                        .wait(released)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                active.fetch_sub(1, Ordering::AcqRel);
                exits.fetch_add(1, Ordering::AcqRel);
            });
            match result {
                Ok(owner) => {
                    let _ = owner_tx.send(Arc::new(owner));
                }
                Err((code, _)) => panic!("read-only notification registration failed: {code}"),
            }
        })
    };
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("real initial callback entered");
    let (owner, registration_blocked) = match owner_rx.recv_timeout(Duration::from_millis(50)) {
        Ok(owner) => (owner, false),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // A blocked initial callback can prevent registration completion.
            // No returned handle exists to cancel. Release first and report
            // registration overlap, never claim callback/cancel overlap.
            assert_eq!(active.load(Ordering::Acquire), 1);
            release.release();
            (
                owner_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("registration after initial callback release"),
                true,
            )
        }
        Err(error) => panic!("registration owner unavailable: {error}"),
    };
    registration.join().unwrap();
    let started = Instant::now();
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let stop = {
        let owner = Arc::clone(&owner);
        thread::spawn(move || {
            owner.stop();
            done_tx.send(()).unwrap();
        })
    };
    while !owner.cancel_started.load(Ordering::Acquire) {
        assert!(started.elapsed() < Duration::from_secs(2));
        thread::yield_now();
    }
    if !registration_blocked {
        assert_eq!(active.load(Ordering::Acquire), 1);
        assert!(
            done_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "Cancel returned before callback release"
        );
    }
    let release_after = started.elapsed();
    release.release();
    done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("cancel returned after callback release");
    stop.join().unwrap();
    assert_eq!(active.load(Ordering::Acquire), 0);
    assert_eq!(exits.load(Ordering::Acquire), 1);
    assert_eq!(owner.remaining_registrations(), 0);
    assert_eq!(owner.contexts_freed.load(Ordering::Acquire), 3);
    println!(
        "NATIVE_CALLBACK_STOP real_initial_callback=true registration_blocked_by_callback={registration_blocked} callback_stop_overlap={} release_after_us={} callback_active_after=0 callback_exits=1 registrations_after=0 contexts_freed=3",
        !registration_blocked,
        release_after.as_micros()
    );
    watchdog_cancel_tx.send(()).unwrap();
    watchdog.join().unwrap();
}

#[test]
#[ignore = "requires an external noninitial OS event; this test never mutates network configuration"]
fn real_noninitial_callback_overlaps_stop_and_drains_contexts() {
    let release = Release(Arc::new((Mutex::new(false), Condvar::new())));
    let watchdog_release = Release(Arc::clone(&release.0));
    let (arm_tx, arm_rx) = mpsc::sync_channel(1);
    let (watchdog_cancel_tx, watchdog_cancel_rx) = mpsc::sync_channel(1);
    let watchdog = thread::spawn(move || {
        if arm_rx.recv_timeout(Duration::from_secs(35)).is_ok() {
            let _ = watchdog_cancel_rx.recv_timeout(Duration::from_secs(5));
        }
        watchdog_release.release();
    });
    let active = Arc::new(AtomicUsize::new(0));
    let exits = Arc::new(AtomicUsize::new(0));
    let claimed = Arc::new(AtomicBool::new(false));
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let registration = {
        let gate = Arc::clone(&release.0);
        let active = Arc::clone(&active);
        let exits = Arc::clone(&exits);
        NativeWatcher::register(move |initial| {
            if initial || claimed.swap(true, Ordering::AcqRel) {
                return;
            }
            active.fetch_add(1, Ordering::AcqRel);
            arm_tx.send(()).unwrap();
            entered_tx.send(()).unwrap();
            let mut released = gate
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !*released {
                released = gate
                    .1
                    .wait(released)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            active.fetch_sub(1, Ordering::AcqRel);
            exits.fetch_add(1, Ordering::AcqRel);
        })
    };
    let owner = match registration {
        Ok(owner) => Arc::new(owner),
        Err((code, _)) => panic!("read-only notification registration failed: {code}"),
    };
    println!(
        "NATIVE_NONINITIAL_READY process={} event_wait_seconds=30 test_changes_network=false",
        std::process::id()
    );
    if entered_rx.recv_timeout(Duration::from_secs(30)).is_err() {
        release.release();
        owner.stop();
        watchdog.join().unwrap();
        panic!(
            "no external noninitial OS event within bounded wait; no callback/stop qualification"
        );
    }
    let started = Instant::now();
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let stop = {
        let owner = Arc::clone(&owner);
        thread::spawn(move || {
            owner.stop();
            done_tx.send(()).unwrap();
        })
    };
    while !owner.cancel_started.load(Ordering::Acquire) {
        assert!(started.elapsed() < Duration::from_secs(2));
        thread::yield_now();
    }
    assert_eq!(active.load(Ordering::Acquire), 1);
    assert!(
        done_rx.recv_timeout(Duration::from_millis(50)).is_err(),
        "cancel returned while native callback gated"
    );
    release.release();
    done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("cancel after callback release");
    stop.join().unwrap();
    assert_eq!(active.load(Ordering::Acquire), 0);
    assert_eq!(exits.load(Ordering::Acquire), 1);
    assert_eq!(owner.remaining_registrations(), 0);
    assert_eq!(owner.contexts_freed.load(Ordering::Acquire), 3);
    println!(
        "NATIVE_NONINITIAL_STOP real_noninitial_callback=true callback_stop_overlap=true cancel_waited_for_release=true callback_active_after=0 registrations_after=0 contexts_freed=3 elapsed_us={}",
        started.elapsed().as_micros()
    );
    watchdog_cancel_tx.send(()).unwrap();
    watchdog.join().unwrap();
}

#[test]
fn validate_fixed_ipv6_rejects_zero_identity_without_panicking() {
    assert_eq!(
        validate_fixed_ipv6(0, 1, "{00000000-0000-0000-0000-000000000001}", std::net::Ipv6Addr::LOCALHOST),
        Err(FixedIpv4ValidationError::InterfaceUnavailable)
    );
    assert_eq!(
        validate_fixed_ipv6(1, 0, "{00000000-0000-0000-0000-000000000001}", std::net::Ipv6Addr::LOCALHOST),
        Err(FixedIpv4ValidationError::InterfaceUnavailable)
    );
}

#[test]
fn find_socket_process_owner_resolves_live_tcp_udp_and_port_zero() {
    assert_eq!(
        crate::find_socket_process_owner(
            crate::SocketTransport::Tcp,
            std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            None,
        ),
        None
    );

    let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind tcp listener");
    let tcp_addr = tcp_listener.local_addr().expect("listener addr");
    let tcp_client = std::net::TcpStream::connect(tcp_addr).expect("connect tcp client");
    let _tcp_server = tcp_listener.accept().expect("accept tcp client");
    let client_addr = tcp_client.local_addr().expect("client local addr");

    let owner = crate::find_socket_process_owner(
        crate::SocketTransport::Tcp,
        client_addr,
        Some(tcp_addr),
    )
    .expect("live loopback tcp socket owner");
    assert_eq!(owner.pid, Some(std::process::id()));
    assert!(
        owner.process_path.as_deref().is_some_and(|p| !p.is_empty()),
        "expected non-empty process_path, got {owner:?}"
    );
    assert!(
        owner.process_name.as_deref().is_some_and(|n| n.to_ascii_lowercase().ends_with(".exe")),
        "expected .exe process_name, got {owner:?}"
    );
    assert!(
        owner.os_user.as_deref().is_some_and(|u| !u.is_empty()),
        "expected non-empty os_user, got {owner:?}"
    );
    assert_eq!(owner.os_uid, None);

    // Live wildcard UDP socket owner check (0.0.0.0:port -> peer lookup uses 127.0.0.1:port).
    let udp_sock = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind udp wildcard");
    let udp_port = udp_sock.local_addr().expect("udp local addr").port();
    let udp_owner = crate::find_socket_process_owner(
        crate::SocketTransport::Udp,
        std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port),
        None,
    )
    .expect("live loopback wildcard udp socket owner");
    assert_eq!(udp_owner.pid, Some(std::process::id()));
}

#[test]
fn strict_pipe_dacl_restricts_access_to_current_user_system_and_admins() {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, WRITE_DAC,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    let pipe_name = format!(
        r"\\.\pipe\weneed-test-strict-dacl-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let wide: Vec<u16> = OsStr::new(&pipe_name).encode_wide().chain([0]).collect();
    let owned = create_with_strict_pipe_dacl(
        || {
            // SAFETY: `wide` is a valid NUL-terminated UTF-16 pipe path.
            let raw = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | WRITE_DAC,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    4,
                    4096,
                    4096,
                    0,
                    std::ptr::null(),
                )
            };
            if raw.is_null() || raw == INVALID_HANDLE_VALUE {
                Err(std::io::Error::last_os_error())
            } else {
                // SAFETY: `raw` is a newly created valid named-pipe handle.
                Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
            }
        },
        // SAFETY: `h` stays live for the duration of the callback.
        |h| unsafe { BorrowedHandle::borrow_raw(h.as_raw_handle()) },
    )
    .expect("create named pipe with strict DACL");

    // SAFETY: `owned` stays live across `inspect_pipe_dacl_allowed_sids`.
    let report = inspect_pipe_dacl_allowed_sids(unsafe {
        BorrowedHandle::borrow_raw(owned.as_raw_handle())
    })
    .expect("inspect pipe DACL");
    assert!(report.dacl_present, "expected SE_DACL_PRESENT: {report:?}");
    assert!(report.non_null_dacl, "expected non-null DACL: {report:?}");
    assert!(report.ace_count >= 1, "expected at least one ACE: {report:?}");
    assert!(
        report.all_sids_strictly_allowed,
        "unexpected non-privileged SID on pipe DACL: {report:?}"
    );

    let pipe_name_sa = format!(
        r"\\.\pipe\weneed-test-strict-sa-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let wide_sa: Vec<u16> = OsStr::new(&pipe_name_sa).encode_wide().chain([0]).collect();
    let owned_sa = create_with_strict_pipe_security_attributes(
        |sa_ptr| {
            // SAFETY: `wide` is a valid NUL-terminated UTF-16 pipe path.
            let raw = unsafe {
                CreateNamedPipeW(
                    wide_sa.as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | WRITE_DAC,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    4,
                    4096,
                    4096,
                    0,
                    sa_ptr.cast(),
                )
            };
            if raw.is_null() || raw == INVALID_HANDLE_VALUE {
                Err(std::io::Error::last_os_error())
            } else {
                // SAFETY: `raw` is a newly created valid named-pipe handle.
                Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
            }
        },
        // SAFETY: `h` stays live for the duration of the callback.
        |h| unsafe { BorrowedHandle::borrow_raw(h.as_raw_handle()) },
    )
    .expect("create named pipe with strict SECURITY_ATTRIBUTES DACL");
    // SAFETY: `owned_sa` stays live across `inspect_pipe_dacl_allowed_sids`.
    let report_sa = inspect_pipe_dacl_allowed_sids(unsafe {
        BorrowedHandle::borrow_raw(owned_sa.as_raw_handle())
    })
    .expect("inspect pipe SA DACL");
    assert!(
        report_sa.dacl_present
            && report_sa.dacl_protected
            && report_sa.non_null_dacl
            && report_sa.all_sids_strictly_allowed
            && report_sa.ace_count >= 1,
        "{report_sa:?}"
    );
}

#[test]
fn windows_system_root_store_and_process_metrics_are_accessible() {
    let roots = load_windows_system_root_certs().expect("enumerate Windows ROOT store");
    assert!(
        !roots.is_empty(),
        "expected at least one trusted serverAuth root in Windows ROOT store"
    );
    assert!(
        process_rss_bytes().is_some_and(|b| b > 0),
        "expected positive process working set bytes"
    );
    assert!(
        process_open_handles().is_some_and(|n| n > 0),
        "expected positive process handle count"
    );
}

#[test]
fn owner_table_rows_reject_empty_and_truncated_buffers_without_oob() {
    assert!(tcp4_rows(&[]).is_none());
    assert!(tcp6_rows(&[]).is_none());
    assert!(udp4_rows(&[]).is_none());
    assert!(udp6_rows(&[]).is_none());

    // Header claims 100 entries in a single 8-byte word.
    let mut truncated = [0_u64; 1];
    truncated[0] = u64::from(100_u32);
    assert!(tcp4_rows(&truncated).is_none());
    assert!(udp4_rows(&truncated).is_none());

    // Zero-entry table in an 8-byte buffer (smaller than full MIB_TCPTABLE_OWNER_PID).
    let empty_table = [0_u64; 1];
    assert_eq!(tcp4_rows(&empty_table).map(<[_]>::len), Some(0));
    assert_eq!(udp4_rows(&empty_table).map(<[_]>::len), Some(0));
}

#[test]
fn bounded_cstr_and_sockaddr_helpers_reject_truncated_inputs() {
    let raw = *b"abc";
    let start = raw.as_ptr().addr();
    let end = start + raw.len();
    assert_eq!(cstr_lossy_bounded(raw.as_ptr(), start, end), "abc");
    assert_eq!(cstr_lossy_bounded(raw.as_ptr(), start, start), "");

    let short_sa = [0_u8; 1];
    let sa_start = short_sa.as_ptr().addr();
    let sa_end = sa_start + short_sa.len();
    let socket_addr = SOCKET_ADDRESS {
        lpSockaddr: short_sa.as_ptr().cast_mut().cast(),
        iSockaddrLength: 1,
    };
    let parsed = address_from_socket_address(&socket_addr, sa_start, sa_end);
    assert_eq!(parsed.family, 0);
    assert_eq!(parsed.address, "unsupported");
    assert!(ip_from_socket_address(&socket_addr, sa_start, sa_end).is_none());
}
