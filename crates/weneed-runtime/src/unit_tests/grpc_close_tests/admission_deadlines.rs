// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Draft submodule of `grpc_close_tests` sharing its controlled H2 peer.
//! Check handle publication, clearing before expiry and cancellation scope.
//! The original draft was unregistered and untested. Failed operations stay failed.
use super::*;
use crate::grpc_transport::GrpcDeadlineHandle;

fn admission_core(peer: SocketAddr) -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = reservation.local_addr().unwrap();
    let value = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"admission-socks","protocol":"socks","listen":{"address":"127.0.0.1","port":address.port()},"settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"admission-grpc","protocol":"vless","server":{"address":"127.0.0.1","port":peer.port()},
            "settings":{"uuid":"00000000-0000-0000-0000-000000000001"},
            "transport":{"type":"grpc","settings":{"serviceName":"CloseControl"}}}],
        "route":{"final":"admission-grpc"}
    });
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(IO, poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, IO, poll).unwrap();
    let listener = SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(15), session).unwrap();
    let policy = CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15))
        .and_then(|policy| {
            policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
        })
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            rpc_timeout: None,
            max_connections: 1,
            max_streams_per_connection: 1,
            ..GrpcCorePolicy::strict()
        });
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
    );
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    let prepared = CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, policy)
        .prepare()
        .unwrap();
    drop(reservation);
    prepared.start().unwrap()
}

struct FrontendAttempt {
    sent: mpsc::Receiver<SocketAddr>,
    original: Arc<Mutex<Option<TcpStream>>>,
    task: Option<JoinHandle<Result<SocketAddr, String>>>,
}

impl FrontendAttempt {
    fn start(address: SocketAddr) -> Self {
        let (sent_tx, sent) = mpsc::channel();
        let original = Arc::new(Mutex::new(None));
        let task_original = Arc::clone(&original);
        let task = thread::spawn(move || {
            let mut socket = TcpStream::connect_timeout(&address, IO).map_err(fail)?;
            socket.set_read_timeout(Some(IO)).map_err(fail)?;
            socket.set_write_timeout(Some(IO)).map_err(fail)?;
            *task_original.lock().unwrap() = Some(socket.try_clone().map_err(fail)?);
            let identity = socket.local_addr().map_err(fail)?;
            socket.write_all(&[5, 1, 0]).map_err(fail)?;
            let mut method = [0; 2];
            socket.read_exact(&mut method).map_err(fail)?;
            need(method == [5, 0], "SOCKS method changed")?;
            let mut request = vec![5, 1, 0, 3, u8::try_from(DOMAIN.len()).map_err(fail)?];
            request.extend_from_slice(DOMAIN.as_bytes());
            request.extend_from_slice(&HEALTHY_PORT.to_be_bytes());
            socket.write_all(&request).map_err(fail)?;
            sent_tx.send(identity).map_err(fail)?;
            let mut reply = [0; 4];
            socket.read_exact(&mut reply).map_err(fail)?;
            need(
                reply[..3] == [5, 0, 0],
                format!("SOCKS request ended without success: {reply:?}"),
            )?;
            let tail = match reply[3] {
                1 => 6,
                4 => 18,
                _ => return Err("unexpected reply address".into()),
            };
            socket.read_exact(&mut vec![0; tail]).map_err(fail)?;
            socket.write_all(&payload(311, 71)).map_err(fail)?;
            socket.shutdown(Shutdown::Write).map_err(fail)?;
            let mut response = Vec::new();
            socket.read_to_end(&mut response).map_err(fail)?;
            need(
                response == payload(419, 72),
                "Core admission response length/digest changed",
            )?;
            Ok(identity)
        });
        Self {
            sent,
            original,
            task: Some(task),
        }
    }

    fn join_result(&mut self) -> Result<SocketAddr, String> {
        self.task
            .take()
            .ok_or("frontend task already joined")?
            .join()
            .map_err(|_| "frontend task panicked".to_owned())?
    }

    fn stop_and_join(&mut self) -> Result<(), String> {
        if let Some(socket) = self.original.lock().unwrap().take() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        if let Some(task) = self.task.take() {
            let _ = task.join().map_err(|_| "frontend cleanup join panicked")?;
        }
        Ok(())
    }
}

impl Drop for FrontendAttempt {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

fn handle_before_admission(control: &CoreControl, id: usize) -> Result<GrpcDeadlineHandle, String> {
    let limit = Instant::now() + IO;
    loop {
        let state = control
            .native_raw_socks_snapshot()
            .ok_or("Core snapshot missing")?;
        if state.grpc.is_some_and(|grpc| grpc.pending_admission == 1)
            && let Some(handle) = control.grpc_session_deadlines(id)
        {
            need(
                control.grpc_session_ids().contains(&id),
                "admission waiter missing from public session enumeration",
            )?;
            return Ok(handle);
        }
        need(
            Instant::now() < limit,
            format!("Core handle was not published while RPC {id} waited for admission: {state:?}"),
        )?;
        thread::sleep(Duration::from_millis(2));
    }
}

fn wait_session_exit(control: &CoreControl, id: usize) -> Result<(), String> {
    let limit = Instant::now() + IO;
    while control.grpc_session_deadlines(id).is_some() {
        need(
            Instant::now() < limit,
            format!("RPC {id} retained its public handle after exit"),
        )?;
        thread::sleep(Duration::from_millis(2));
    }
    need(
        !control.grpc_session_ids().contains(&id),
        "finished RPC remained in public session enumeration",
    )?;
    Ok(())
}

#[derive(Debug)]
struct CoreAdmissionReceipt {
    queued_identity: SocketAddr,
    completed_identity: SocketAddr,
    queued_cancelled: bool,
    same_parent: usize,
    api_removed: bool,
}

fn run_core_admission(
    core: &CoreInstance,
    peer: &Peer,
    cancel_queued: bool,
    frontends: &mut Vec<FrontendAttempt>,
    holder: &mut Option<TcpStream>,
) -> Result<CoreAdmissionReceipt, String> {
    let address = core.listener_addrs()[0];
    *holder = Some(socks_connect(address, SILENT_HEADERS_PORT)?);
    let first_header = peer.header.recv_timeout(IO).map_err(fail)?;
    need(
        first_header.port == SILENT_HEADERS_PORT,
        "occupying RPC did not reach the controlled peer",
    )?;
    frontends.push(FrontendAttempt::start(address));
    let queued_identity = frontends[0].sent.recv_timeout(IO).map_err(fail)?;
    let control = core.control();
    // Two explicitly ordered accepts establish session ids 1 and 2.
    let deadlines = handle_before_admission(&control, 2)?;
    let completed_identity = if cancel_queued {
        deadlines.cancel();
        need(
            frontends[0].join_result().is_err(),
            "cancelled queued RPC unexpectedly completed business",
        )?;
        wait_session_exit(&control, 2)?;
        let state = control
            .native_raw_socks_snapshot()
            .ok_or("Core snapshot missing")?;
        let grpc = state.grpc.ok_or("pool snapshot missing")?;
        need(
            grpc.pending_admission == 0 && grpc.active_streams == 1 && grpc.streams_opened == 1,
            format!("queued RPC cancellation changed its occupying RPC: {grpc:?}"),
        )?;
        frontends.push(FrontendAttempt::start(address));
        frontends[1].sent.recv_timeout(IO).map_err(fail)?;
        let _new_handle = handle_before_admission(&control, 3)?;
        need(
            control.cancel_native_raw_session(1),
            "occupying RPC did not accept scoped cancellation",
        )?;
        frontends[1].join_result()?
    } else {
        // The writer is waiting for request headers. Read deadlines must not affect admission.
        deadlines.set_read_deadline(Some(
            Instant::now()
                .checked_sub(Duration::from_millis(1))
                .expect("one-millisecond test deadline must be representable"),
        ));
        deadlines.set_write_deadline(Some(Instant::now() + Duration::from_millis(400)));
        thread::sleep(Duration::from_millis(20));
        deadlines.set_write_deadline(None);
        thread::sleep(Duration::from_millis(450));
        let state = control
            .native_raw_socks_snapshot()
            .ok_or("Core snapshot missing")?;
        need(
            state
                .grpc
                .is_some_and(|grpc| grpc.pending_admission == 1 && grpc.streams_opened == 1),
            format!("cleared timer or read deadline ended write admission: {state:?}"),
        )?;
        need(
            control.grpc_session_deadlines(2).is_some(),
            "queued session handle vanished after clear",
        )?;
        deadlines.set_read_deadline(None);
        need(
            control.cancel_native_raw_session(1),
            "occupying RPC did not accept scoped cancellation",
        )?;
        frontends[0].join_result()?
    };
    let completed_id = if cancel_queued { 3 } else { 2 };
    wait_session_exit(&control, completed_id)?;
    let receipt = peer.healthy.recv_timeout(IO).map_err(fail)?;
    need(
        receipt.header.parent == first_header.parent
            && receipt.header.stream != first_header.stream,
        "Core admission resumed on a different physical parent",
    )?;
    let state = control
        .native_raw_socks_snapshot()
        .ok_or("Core snapshot missing")?;
    need(
        state
            .grpc
            .is_some_and(|grpc| grpc.h2_connections_created == 1 && grpc.streams_opened == 2),
        format!("deadline operation duplicated/replaced the physical parent or RPC: {state:?}"),
    )?;
    // Retained handles are metadata/control only. Calling them after session
    // exit must not recreate an I/O owner or retain authentication material.
    deadlines.set_write_deadline(None);
    Ok(CoreAdmissionReceipt {
        queued_identity,
        completed_identity,
        queued_cancelled: cancel_queued,
        same_parent: receipt.header.parent,
        api_removed: control.grpc_session_deadlines(completed_id).is_none(),
    })
}

fn core_admission_case(cancel_queued: bool) {
    let peer = Peer::start();
    let peer_address = peer.address;
    let counters = Arc::clone(&peer.counters);
    let core = admission_core(peer_address);
    let address = core.listener_addrs()[0];
    let control = core.control();
    let mut frontends = Vec::new();
    let mut holder = None;
    let observed = run_core_admission(&core, &peer, cancel_queued, &mut frontends, &mut holder);
    let stopped = core.shutdown();
    if let Some(socket) = holder.take() {
        let _ = socket.shutdown(Shutdown::Both);
    }
    let mut frontend_cleanup = Vec::new();
    for frontend in &mut frontends {
        frontend_cleanup.push(frontend.stop_and_join());
    }
    let peer_stopped = peer.close();
    let records = control.drain_native_raw_socks_sessions();
    eprintln!(
        "GRPC_CORE_ADMISSION cancel_queued={cancel_queued} observed={observed:?} core={stopped:?} peer={peer_stopped:?} frontend_cleanup={frontend_cleanup:?} records={records:?}"
    );
    // All real owners have been stopped and joined before assertions.
    let observed = observed.expect("Core admission mechanism failed; cleanup already completed");
    assert!(TcpListener::bind(address).is_ok());
    assert!(TcpListener::bind(peer_address).is_ok());
    let stopped = stopped.unwrap();
    assert!(stopped.cleanup_failures().is_empty(), "{stopped:?}");
    assert!(!stopped.shutdown_bound_exceeded(), "{stopped:?}");
    let raw = stopped.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    let grpc = raw.snapshot.grpc.unwrap();
    assert_eq!(
        (
            grpc.physical_connections,
            grpc.active_streams,
            grpc.pending_admission,
            grpc.pending_stream_reservations,
            grpc.buffered_wire_and_data_bytes
        ),
        (0, 0, 0, 0, 0)
    );
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_finished);
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_joined);
    assert_eq!(grpc.h2_connections_created, 1);
    assert_eq!(counters.parents.load(Ordering::Acquire), 1);
    assert_eq!(counters.requests.load(Ordering::Acquire), 2);
    assert!(observed.api_removed);
    assert_eq!(observed.same_parent, 1);
    let completed = records
        .iter()
        .find(|record| record.peer_addr == observed.completed_identity)
        .unwrap();
    assert_eq!(
        completed.report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert!(completed.report.io.response_validated_at.is_some());
    if observed.queued_cancelled {
        let cancelled = records
            .iter()
            .find(|record| record.peer_addr == observed.queued_identity)
            .unwrap();
        assert!(cancelled.report.result.is_err());
        assert!(matches!(
            cancelled.report.io.first_failure,
            Some(VlessRawFailure {
                kind: VlessRawFailureKind::Grpc(GrpcFailureKind::Cancelled),
                ..
            })
        ));
    }
    peer_stopped.unwrap();
    assert!(frontend_cleanup.iter().all(Result::is_ok));
}

#[test]
fn grpc_core_publishes_admission_handle_and_clear_preserves_queued_rpc_without_business_retry() {
    core_admission_case(false);
}

#[test]
fn grpc_core_queued_rpc_handle_cancel_preserves_occupying_rpc_parent_and_next_rpc() {
    core_admission_case(true);
}
