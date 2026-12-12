// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::net::TcpListener;
use std::thread::JoinHandle;

fn confirm_echo(
    socket: &mut AppSocket,
    session: &Session,
    receipt: &mut Receipt,
    shared: &Shared,
    bytes: &[u8; FRAME],
) -> Result<(), Failure> {
    write_frame(socket, bytes, receipt)?;
    receipt.frames += 1;
    shared.confirm(session, receipt);
    Ok(())
}
fn halfclose(
    socket: &mut AppSocket,
    session: &Session,
    receipt: &mut Receipt,
    shared: &Shared,
    bytes: &[u8; FRAME],
    sequence: usize,
    operation: u8,
) -> Result<Value, Failure> {
    receipt.phase = "halfclose";
    let started = Instant::now();
    confirm_echo(socket, session, receipt, shared, bytes)?;
    if operation == UPLOAD_END {
        eof(socket, receipt)?;
        raw_eof(socket, "halfclose")?;
        let upload_eof_ms = started.elapsed().as_millis();
        let delayed = Instant::now();
        thread::sleep(LATE);
        receipt.attempted_sequence = sequence + 1;
        write_frame(
            socket,
            &frame(
                session.token,
                session.class,
                session.slot,
                sequence + 1,
                LATE_DOWN,
                &session.nonce,
            ),
            receipt,
        )?;
        write_eof(socket, "halfclose")?;
        receipt.frames += 1;
        shared.confirm(session, receipt);
        Ok(
            json!({"direction":"upload","upload_eof":true,"download_eof_sent":true,"raw_eof":true,
            "upload_eof_ms":upload_eof_ms,"late_reverse_sent_ms":started.elapsed().as_millis(),
            "delay_after_upload_eof_ms":delayed.elapsed().as_millis(),"minimum_delay_ms":1200,"late_frame_bytes":FRAME}),
        )
    } else {
        write_eof(socket, "halfclose")?;
        let download_eof_ms = started.elapsed().as_millis();
        let delayed = Instant::now();
        let received = read_frame(socket, receipt, true, || false)?
            .ok_or_else(|| Failure::invalid("halfclose", "EOF before delayed upload"))?;
        if decode(&received, &session.nonce)?
            != (
                session.token,
                session.class,
                session.slot,
                sequence + 1,
                LATE_UP,
            )
        {
            return Err(Failure::invalid("validation", "late upload frame mismatch"));
        }
        if delayed.elapsed() < LATE {
            return Err(Failure::invalid(
                "halfclose",
                "late upload arrived before1200ms",
            ));
        }
        receipt.frames += 1;
        shared.confirm(session, receipt);
        eof(socket, receipt)?;
        raw_eof(socket, "halfclose")?;
        Ok(
            json!({"direction":"download","download_eof_sent":true,"upload_eof":true,"raw_eof":true,
            "download_eof_ms":download_eof_ms,"late_reverse_received_ms":started.elapsed().as_millis(),
            "delay_after_download_eof_sent_ms":delayed.elapsed().as_millis(),"minimum_delay_ms":1200,"late_frame_bytes":FRAME}),
        )
    }
}
fn business(
    socket: &mut AppSocket,
    session: &Session,
    receipt: &mut Receipt,
    shared: &Shared,
) -> Result<(&'static str, Value), Failure> {
    let mut next = 2;
    loop {
        receipt.phase = "business";
        receipt.attempted_sequence = next;
        let Some(bytes) = read_frame(socket, receipt, false, || {
            session.abort.load(Ordering::SeqCst) || shared.stop.load(Ordering::SeqCst)
        })?
        else {
            if session.expected.load(Ordering::SeqCst) != 0 {
                return Err(Failure::read_zero("business"));
            }
            receipt.phase = "drain";
            write_eof(socket, "drain")?;
            raw_eof(socket, "drain")?;
            return Ok((
                "drained",
                json!({"upload_eof":true,"download_eof":true,"raw_eof":true}),
            ));
        };
        let (token, class, slot, sequence, operation) = decode(&bytes, &session.nonce)?;
        if (token, class, slot, sequence) != (session.token, session.class, session.slot, next) {
            return Err(Failure::invalid(
                "validation",
                "target token/class/slot/sequence mismatch",
            ));
        }
        if operation == ECHO {
            confirm_echo(socket, session, receipt, shared, &bytes)?;
            next += 1;
        } else if matches!(operation, UPLOAD_END | DOWNLOAD_END) {
            if session.expected.load(Ordering::SeqCst) != 0 {
                return Err(Failure::invalid(
                    "validation",
                    "fault-armed slot requested halfclose",
                ));
            }
            return halfclose(
                socket, session, receipt, shared, &bytes, sequence, operation,
            )
            .map(|detail| ("halfclose", detail));
        } else {
            return Err(Failure::invalid(
                "validation",
                "unexpected late operation in business",
            ));
        }
    }
}
fn serve(raw: TcpStream, class: usize, tls: &TlsConfigs, shared: &Shared) -> Result<(), String> {
    raw.set_nodelay(true).map_err(err)?;
    let local = raw.local_addr().map_err(err)?;
    let peer = raw.peer_addr().map_err(err)?;
    let cloned = raw.try_clone().map_err(err)?;
    let mut socket = if class == 0 {
        AppSocket::plain(raw, Arc::clone(&shared.wire[0]))?
    } else {
        AppSocket::server(raw, Arc::clone(&tls.server), Arc::clone(&shared.wire[1]))?
    };
    socket.set_read_timeout(Some(POLL)).map_err(err)?;
    let mut receipt = Receipt::default();
    let first = read_frame(&mut socket, &mut receipt, true, || {
        shared.stop.load(Ordering::SeqCst)
    })
    .map_err(|e| format!("first frame failed: {}", e.snapshot()))?
    .ok_or("EOF before first frame")?;
    let (token, received_class, slot, sequence, operation) =
        decode(&first, &shared.nonce).map_err(|e| e.detail)?;
    if received_class != class || sequence != 1 || operation != ECHO {
        return Err("first frame class/sequence/operation mismatch".into());
    }
    let session = Arc::new(Session {
        nonce: shared.nonce,
        class,
        slot,
        token,
        ordinal: 0,
        local,
        peer,
        expected: AtomicUsize::new(0),
        action: AtomicUsize::new(0),
        action_sequence: AtomicUsize::new(0),
        abort: AtomicBool::new(false),
        terminal: AtomicBool::new(false),
        first: AtomicBool::new(false),
        frames: AtomicUsize::new(0),
        read_bytes: AtomicUsize::new(0),
        written_bytes: AtomicUsize::new(0),
        raw: Mutex::new(Some(cloned)),
        progress_receipt: Mutex::new(Value::Null),
        last_request: Mutex::new(Instant::now()),
    });
    {
        let mut sessions = shared.sessions.lock().unwrap();
        if sessions.contains_key(&token)
            || sessions
                .values()
                .any(|s| s.class == class && s.slot == slot)
        {
            return Err("duplicate live target token or class slot".into());
        }
        shared.admit(class)?;
        sessions.insert(token, Arc::clone(&session));
    }
    let result = (|| {
        confirm_echo(&mut socket, &session, &mut receipt, shared, &first)?;
        session.first.store(true, Ordering::SeqCst);
        business(&mut socket, &session, &mut receipt, shared)
    })();
    let (outcome, detail) = match result {
        Ok(value) => value,
        Err(error)
            if !shared.stop.load(Ordering::SeqCst) && expected_error(
                session.expected.load(Ordering::SeqCst),
                error.phase,
                error.kind,
            ) =>
        {
            let mut detail = error.snapshot();
            detail["fault_origin"] = json!(if session.abort.load(Ordering::SeqCst) {
                "controlled_target_rst_drop"
            } else {
                "armed_peer_eof_or_reset"
            });
            detail["actual_zero_linger_socket_drop"] = json!(session.abort.load(Ordering::SeqCst));
            ("expected_fault", detail)
        }
        Err(error) => {
            let detail = error.snapshot();
            shared.fail(json!({"session":session.identity(),"error":detail}));
            ("unexpected_error", detail)
        }
    };
    // ABORT configures zero linger on the shared socket. Remove the extra fd before
    // dropping the application socket; this closes the actual target with a RST.
    session.raw.lock().unwrap().take();
    drop(socket);
    shared.terminal("target", &session, &receipt, outcome, &detail);
    Ok(())
}
fn accept_loop(
    listeners: &[TcpListener; 2],
    tls: &TlsConfigs,
    shared: &Arc<Shared>,
) -> Result<(), String> {
    let mut workers: Vec<JoinHandle<()>> = Vec::with_capacity(CAPACITY);
    let mut accepted = 0;
    let mut result = Ok(());
    while !shared.stop.load(Ordering::SeqCst) {
        let mut index = 0;
        while index < workers.len() {
            if workers[index].is_finished() {
                workers
                    .swap_remove(index)
                    .join()
                    .map_err(|_| "target worker panicked")?;
            } else {
                index += 1;
            }
        }
        for (class, listener) in listeners.iter().enumerate() {
            match listener.accept() {
                Ok((raw, _)) => {
                    if accepted >= MAX_CONNECTIONS || workers.len() >= CAPACITY {
                        shared.fail(
                            json!({"admission_error":"target worker/connection bound exceeded"}),
                        );
                        result = Err("target worker/connection bound exceeded".into());
                        shared.stop.store(true, Ordering::SeqCst);
                        break;
                    }
                    accepted += 1;
                    let worker_shared = Arc::clone(shared);
                    let worker_tls = tls.clone();
                    workers.push(thread::spawn(move || {
                        if let Err(error) = serve(raw, class, &worker_tls, &worker_shared) {
                            worker_shared.fail(json!({"target_worker_error":error}));
                        }
                    }));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    result = Err(err(error));
                    shared.stop.store(true, Ordering::SeqCst);
                    break;
                }
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
    let joining = Instant::now();
    for worker in workers {
        wait_until(|| worker.is_finished(), JOIN_BOUND.saturating_sub(joining.elapsed()), "target worker join")?;
        worker.join().map_err(|_| "target worker panicked")?;
    }
    result
}
fn selected(shared: &Shared, value: &Value) -> Result<Arc<Session>, String> {
    let (class, slot, token) = session_identity(value)?;
    let session = shared
        .sessions
        .lock()
        .unwrap()
        .get(&token)
        .cloned()
        .ok_or("target token is not live")?;
    if session.class != class || session.slot != slot
        || field(value, "case_nonce")? != case_nonce(&session.nonce, token, class, slot)
    {
        return Err("target class/slot/token mismatch".into());
    }
    Ok(session)
}
fn abort(shared: &Shared, value: &Value, sequence: usize) -> Result<(), String> {
    let session = selected(shared, value)?;
    if session.expected.load(Ordering::SeqCst) != EXPECT_RST
        || !session.first.load(Ordering::SeqCst)
    {
        return Err("ABORT requires exact RST-armed confirmed slot".into());
    }
    let raw = session.raw.lock().unwrap();
    let socket = raw.as_ref().ok_or("target socket already retired")?;
    socket2::SockRef::from(socket)
        .set_linger(Some(Duration::ZERO))
        .map_err(err)?;
    session.abort.store(true, Ordering::SeqCst);
    event(
        "target",
        "ABORT_REQUESTED",
        sequence,
        json!({"session":session.identity(),"zero_linger":true}),
    )
}
#[allow(clippy::too_many_lines, reason = "One role owner contains exact IPC shutdown, worker joins and listener rebind")]
pub(super) fn run(config: &Value, output: &Path) -> Result<(), String> {
    let addresses = [address(config, "target")?, address(config, "target2")?];
    let listeners = [
        TcpListener::bind(addresses[0]).map_err(err)?,
        TcpListener::bind(addresses[1]).map_err(err)?,
    ];
    for listener in &listeners {
        listener.set_nonblocking(true).map_err(err)?;
    }
    let tls = TlsConfigs::load(Path::new(field(config, "material")?), false)?;
    let shared = Shared::new(output, "target", config)?;
    let worker_shared = Arc::clone(&shared);
    let accept = thread::spawn(move || accept_loop(&listeners, &tls, &worker_shared));
    event(
        "target",
        "READY",
        0,
        json!({"generation":1,"capacity":CAPACITY,"target":addresses[0],"target2":addresses[1],"max_connections":MAX_CONNECTIONS,
            "snapshot":shared.snapshot()}),
    )?;
    let mut exit_sequence = 0;
    let result = commands(|command, sequence, value| {
        shared.check()?;
        match command {
            "SNAPSHOT" => event(
                "target",
                "SNAPSHOT",
                sequence,
                json!({"snapshot":shared.snapshot()}),
            )?,
            "ARM_EXPECTED" => {
                let session = selected(&shared, value)?;
                session.arm(expected_mode(value)?)?;
                event(
                    "target",
                    "ARMED",
                    sequence,
                    json!({"session":session.identity()}),
                )?;
            }
            "ABORT" => abort(&shared, value, sequence)?,
            "DRAIN" => {
                wait_until(
                    || shared.active.load(Ordering::SeqCst) == 0,
                    JOIN_BOUND,
                    "target DRAIN",
                )?;
                shared.check()?;
                event(
                    "target",
                    "DRAINED",
                    sequence,
                    json!({"snapshot":shared.snapshot()}),
                )?;
            }
            "EXIT" => {
                wait_until(
                    || shared.active.load(Ordering::SeqCst) == 0,
                    JOIN_BOUND,
                    "target EXIT",
                )?;
                shared.check()?;
                exit_sequence = sequence;
                return Ok(true);
            }
            _ => return Err(format!("unknown target command {command}")),
        }
        Ok(false)
    });
    shared.stop.store(true, Ordering::SeqCst);
    if result.is_err() {
        for session in shared.sessions.lock().unwrap().values() {
            if let Some(raw) = &*session.raw.lock().unwrap() {
                let _ = raw.shutdown(Shutdown::Both);
            }
        }
    }
    wait_until(|| accept.is_finished(), JOIN_BOUND, "target accept cleanup join")?;
    let joined = accept.join().map_err(|_| "target accept thread panicked")?;
    result?;
    joined?;
    shared.check()?;
    for address in addresses {
        drop(TcpListener::bind(address).map_err(err)?);
    }
    event(
        "target",
        "STOPPED",
        exit_sequence,
        json!({"generation":1,"listeners_rebound":true,"listener_rebound":true,"all_workers_joined":true,"snapshot":shared.snapshot(),
        "wire_traces":shared.wire[0].traces(),"wire_traces2":shared.wire[1].traces()}),
    )
}
