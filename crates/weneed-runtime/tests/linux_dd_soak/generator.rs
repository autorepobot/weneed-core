// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::thread::JoinHandle;

struct Worker {
    session: Arc<Session>,
    handle: Option<JoinHandle<()>>,
}
struct Generator {
    shared: Arc<Shared>,
    socks: [SocketAddr; 2],
    targets: [SocketAddr; 2],
    tls: TlsConfigs,
    slots: Vec<Option<Worker>>,
    next_token: usize,
    ordinals: [usize; 2],
    run: Option<JoinHandle<Result<(), String>>>,
}
fn exchange(
    socket: &mut AppSocket,
    session: &Session,
    receipt: &mut Receipt,
    sequence: usize,
    op: u8,
) -> Result<(), Failure> {
    receipt.attempted_sequence = sequence;
    let bytes = frame(session.token, session.class, session.slot, sequence, op);
    write_frame(socket, &bytes, receipt)?;
    let received = read_frame(socket, receipt, true, || false)?
        .ok_or_else(|| Failure::io(receipt.phase, io::Error::from(io::ErrorKind::UnexpectedEof)))?;
    if decode(&received)? != (session.token, session.class, session.slot, sequence, op)
        || received != bytes
    {
        return Err(Failure::invalid(
            "validation",
            "echo token/class/slot/sequence mismatch",
        ));
    }
    receipt.frames += 1;
    Ok(())
}
fn halfclose(
    socket: &mut AppSocket,
    session: &Session,
    receipt: &mut Receipt,
    sequence: usize,
    direction: usize,
) -> Result<Value, Failure> {
    receipt.phase = "halfclose";
    let started = Instant::now();
    let operation = if direction == ACT_UPLOAD {
        UPLOAD_END
    } else {
        DOWNLOAD_END
    };
    exchange(socket, session, receipt, sequence, operation)?;
    if direction == ACT_UPLOAD {
        write_eof(socket, "halfclose")?;
        let uploaded_eof_ms = started.elapsed().as_millis();
        let response = read_frame(socket, receipt, true, || false)?
            .ok_or_else(|| Failure::invalid("halfclose", "EOF before delayed reverse frame"))?;
        if decode(&response)?
            != (
                session.token,
                session.class,
                session.slot,
                sequence + 1,
                LATE_DOWN,
            )
        {
            return Err(Failure::invalid(
                "validation",
                "delayed download frame mismatch",
            ));
        }
        let reverse_ms = started.elapsed().as_millis();
        if started.elapsed() < LATE {
            return Err(Failure::invalid(
                "halfclose",
                "late reply arrived before1200ms",
            ));
        }
        receipt.frames += 1;
        eof(socket, receipt)?;
        raw_eof(socket, "halfclose")?;
        Ok(
            json!({"direction":"upload","upload_eof":true,"download_eof":true,"raw_eof":true,
            "upload_eof_ms":uploaded_eof_ms,"late_reverse_received_ms":reverse_ms,
            "minimum_delay_ms":1200,"elapsed_ms":started.elapsed().as_millis(),"late_frame_bytes":FRAME}),
        )
    } else {
        eof(socket, receipt)?;
        raw_eof(socket, "halfclose")?;
        let downloaded_eof_ms = started.elapsed().as_millis();
        let delay_start = Instant::now();
        thread::sleep(LATE);
        receipt.attempted_sequence = sequence + 1;
        write_frame(
            socket,
            &frame(
                session.token,
                session.class,
                session.slot,
                sequence + 1,
                LATE_UP,
            ),
            receipt,
        )?;
        write_eof(socket, "halfclose")?;
        raw_eof(socket, "halfclose")?;
        receipt.frames += 1;
        Ok(
            json!({"direction":"download","upload_eof":true,"download_eof":true,"raw_eof":true,
            "download_eof_ms":downloaded_eof_ms,"late_reverse_sent_ms":started.elapsed().as_millis(),
            "delay_after_download_eof_ms":delay_start.elapsed().as_millis(),"minimum_delay_ms":1200,
            "elapsed_ms":started.elapsed().as_millis(),"late_frame_bytes":FRAME}),
        )
    }
}
fn drain_socket(socket: &mut AppSocket, receipt: &mut Receipt) -> Result<Value, Failure> {
    receipt.phase = "drain";
    write_eof(socket, "drain")?;
    eof(socket, receipt)?;
    raw_eof(socket, "drain")?;
    Ok(json!({"upload_eof":true,"download_eof":true,"raw_eof":true}))
}
fn worker(mut socket: AppSocket, session: &Session, shared: &Shared, mut receipt: Receipt) {
    let mut sequence = 2;
    loop {
        let action = session.action.load(Ordering::SeqCst);
        if action == 0
            && !shared.running.load(Ordering::SeqCst)
            && !shared.stop.load(Ordering::SeqCst)
        {
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        shared.busy.fetch_add(1, Ordering::SeqCst);
        // Recheck under the in-flight count so RUN_COMPLETE cannot race a new frame.
        if action == 0
            && !shared.running.load(Ordering::SeqCst)
            && !shared.stop.load(Ordering::SeqCst)
        {
            shared.busy.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        receipt.phase = "business";
        let ending = if matches!(action, ACT_UPLOAD | ACT_DOWNLOAD) {
            Some(
                halfclose(&mut socket, session, &mut receipt, sequence, action)
                    .map(|detail| ("halfclose", detail)),
            )
        } else if action == ACT_DRAIN || shared.stop.load(Ordering::SeqCst) {
            Some(drain_socket(&mut socket, &mut receipt).map(|detail| ("drained", detail)))
        } else {
            match exchange(&mut socket, session, &mut receipt, sequence, ECHO) {
                Ok(()) => {
                    shared.confirm(session, &receipt);
                    sequence += 1;
                    None
                }
                Err(error) => Some(Err(error)),
            }
        };
        shared.busy.fetch_sub(1, Ordering::SeqCst);
        if let Some(result) = ending {
            let (outcome, detail) = match result {
                Ok((outcome, detail)) => {
                    shared.confirm(session, &receipt);
                    (outcome, detail)
                }
                Err(error)
                    if expected_error(
                        session.expected.load(Ordering::SeqCst),
                        error.phase,
                        error.kind,
                    ) =>
                {
                    ("expected_fault", error.snapshot())
                }
                Err(error) => {
                    let detail = error.snapshot();
                    shared.fail(json!({"session":session.identity(),"error":detail}));
                    ("unexpected_error", detail)
                }
            };
            drop(socket);
            shared.terminal("generator", session, &receipt, outcome, &detail);
            if outcome == "halfclose"
                && let Err(error) = event(
                    "generator",
                    "HALFCLOSE_COMPLETE",
                    session.action_sequence.load(Ordering::SeqCst),
                    json!({"session":session.identity(),"result":detail,"receipt":receipt.snapshot()}),
                )
            {
                shared.fail(json!({"event_error":error}));
            }
            return;
        }
        thread::sleep(POLL);
    }
}
impl Generator {
    fn slots(&self) -> Vec<Value> {
        self.slots
            .iter()
            .flatten()
            .map(|w| w.session.identity())
            .collect()
    }
    fn fingerprint(&self) -> String {
        let ledger: Vec<_> = self
            .slots
            .iter()
            .flatten()
            .map(|worker| {
                let s = &worker.session;
                json!({"class":class_name(s.class),"slot":s.slot,"token":s.token,
                "admission_ordinal":s.ordinal,"local_addr":s.local,"peer_addr":s.peer})
            })
            .collect();
        super::super::fixture::sha256(serde_json::to_vec(&ledger).unwrap().as_slice())
    }
    fn selected(&self, value: &Value) -> Result<&Worker, String> {
        let (class, slot, token) = session_identity(value)?;
        let worker = self.slots[class * PER_CLASS + slot]
            .as_ref()
            .ok_or("slot is not open")?;
        if worker.session.token != token {
            return Err("token does not match current slot".into());
        }
        Ok(worker)
    }
    fn open_slot(&mut self, class: usize, slot: usize, replacement: bool) -> Result<Value, String> {
        self.shared.check()?;
        if self.next_token > MAX_CONNECTIONS {
            return Err("connection budget exhausted".into());
        }
        let raw = super::super::fixture::socks(self.socks[class], self.targets[class], false, &[])?;
        raw.set_nodelay(true).map_err(err)?;
        let local = raw.local_addr().map_err(err)?;
        let peer = raw.peer_addr().map_err(err)?;
        let mut socket = if class == 0 {
            AppSocket::plain(raw, Arc::clone(&self.shared.wire[0]))?
        } else {
            AppSocket::client(
                raw,
                Arc::clone(&self.tls.client),
                Arc::clone(&self.shared.wire[1]),
            )?
        };
        self.ordinals[class] += 1;
        let session = Arc::new(Session {
            class,
            slot,
            token: self.next_token,
            ordinal: self.ordinals[class],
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
            raw: Mutex::new(None),
        });
        self.next_token += 1;
        let mut receipt = Receipt::default();
        exchange(&mut socket, &session, &mut receipt, 1, ECHO)
            .map_err(|e| format!("first confirmed frame: {}", e.snapshot()))?;
        self.shared.admit(class)?;
        session.first.store(true, Ordering::SeqCst);
        self.shared.confirm(&session, &receipt);
        self.shared
            .sessions
            .lock()
            .unwrap()
            .insert(session.token, Arc::clone(&session));
        if replacement {
            self.shared.classes[class]
                .replacements
                .fetch_add(1, Ordering::SeqCst);
        }
        let identity = session.identity();
        let thread_session = Arc::clone(&session);
        let shared = Arc::clone(&self.shared);
        let handle = thread::spawn(move || worker(socket, &thread_session, &shared, receipt));
        self.slots[class * PER_CLASS + slot] = Some(Worker {
            session,
            handle: Some(handle),
        });
        Ok(identity)
    }
    fn collect_run(&mut self) -> Result<(), String> {
        if self.run.as_ref().is_some_and(JoinHandle::is_finished) {
            self.run
                .take()
                .unwrap()
                .join()
                .map_err(|_| "RUN monitor panicked")??;
        }
        Ok(())
    }
    fn open(&mut self, count: usize) -> Result<(), String> {
        self.collect_run()?;
        if count != CAPACITY || self.run.is_some() || self.slots.iter().any(Option::is_some) {
            return Err("OPEN requires empty C16 device".into());
        }
        for class in 0..2 {
            for slot in 0..PER_CLASS {
                self.open_slot(class, slot, false)?;
            }
        }
        Ok(())
    }
    fn start_run(&mut self, value: &Value, sequence: usize) -> Result<(), String> {
        self.collect_run()?;
        self.shared.check()?;
        let duration = number(value, "duration_ms")?;
        let formal = value["formal"]
            .as_bool()
            .ok_or("RUN requires formal boolean")?;
        let cycle = number(value, "cycle")?;
        if duration == 0
            || duration > 660_000
            || (formal && (duration < 240_000 || !(1..=6).contains(&cycle)))
        {
            return Err("RUN duration/cycle outside registered bound".into());
        }
        if self.run.is_some() || self.shared.active.load(Ordering::SeqCst) != CAPACITY {
            return Err("RUN requires16 confirmed live slots and no existing RUN".into());
        }
        let before = self.shared.snapshot();
        let shared = Arc::clone(&self.shared);
        let started = Instant::now();
        self.shared.running.store(true, Ordering::SeqCst);
        event(
            "generator",
            "RUNNING",
            sequence,
            json!({"generation":1,"cycle":cycle,"formal":formal,
            "duration_ms":duration,"session_ledger_fingerprint":self.fingerprint(),"slots":self.slots(),"snapshot":before}),
        )?;
        self.run = Some(thread::spawn(move || {
            while started.elapsed() < Duration::from_millis(u64::try_from(duration).unwrap()) {
                if shared.fatal.lock().unwrap().is_some() || shared.stop.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            shared.running.store(false, Ordering::SeqCst);
            wait_until(
                || shared.busy.load(Ordering::SeqCst) == 0,
                IO,
                "RUN quiescence",
            )?;
            shared.check()?;
            let after = shared.snapshot();
            if after["active"].as_u64() != Some(u64::try_from(CAPACITY).unwrap()) {
                return Err("RUN completed without restoring all16 live slots".into());
            }
            for name in ["None", "Vision"] {
                if after["classes"][name]["confirmed_frames"].as_u64().unwrap()
                    <= before["classes"][name]["confirmed_frames"]
                        .as_u64()
                        .unwrap()
                {
                    return Err(format!("no confirmed {name} progress during RUN"));
                }
            }
            event(
                "generator",
                "RUN_COMPLETE",
                sequence,
                json!({"generation":1,"cycle":cycle,"formal":formal,
                "monotonic_elapsed_ms":started.elapsed().as_millis(),"requested_duration_ms":duration,"before":before,"after":after}),
            )
        }));
        Ok(())
    }
    fn replace(&mut self, value: &Value) -> Result<Value, String> {
        let class = class(value)?;
        let slot = number(value, "slot")?;
        let old = number(value, "retired_token")?;
        if slot >= PER_CLASS {
            return Err("replacement slot outside class".into());
        }
        let index = class * PER_CLASS + slot;
        let previous = self.slots[index]
            .as_mut()
            .ok_or("replacement slot absent")?;
        if !previous.session.replacement_allowed(old) {
            return Err("REPLACE requires the exact expected/halfclose terminal slot".into());
        }
        previous
            .handle
            .take()
            .unwrap()
            .join()
            .map_err(|_| "retired worker panicked")?;
        self.slots[index] = None;
        self.open_slot(class, slot, true)
    }
    fn drain(&mut self) -> Result<(), String> {
        self.collect_run()?;
        if self.run.is_some() {
            return Err("DRAIN requires RUN_COMPLETE first".into());
        }
        for worker in self.slots.iter().flatten() {
            if !worker.session.terminal.load(Ordering::SeqCst) {
                worker.session.action.store(ACT_DRAIN, Ordering::SeqCst);
            }
        }
        wait_until(
            || self.shared.active.load(Ordering::SeqCst) == 0,
            Duration::from_secs(30),
            "generator DRAIN",
        )?;
        for slot in &mut self.slots {
            if let Some(mut worker) = slot.take() {
                worker
                    .handle
                    .take()
                    .unwrap()
                    .join()
                    .map_err(|_| "generator worker panicked")?;
            }
        }
        self.shared.check()
    }
    fn cleanup(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.running.store(false, Ordering::SeqCst);
        if let Some(run) = self.run.take() {
            let _ = run.join();
        }
        for slot in &mut self.slots {
            if let Some(mut worker) = slot.take()
                && let Some(handle) = worker.handle.take()
            {
                let _ = handle.join();
            }
        }
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "One bounded IPC dispatch makes the permitted actions auditable"
)]
pub(super) fn run(config: &Value, output: &Path) -> Result<(), String> {
    let mut generator = Generator {
        shared: Shared::new(output, "generator")?,
        socks: [address(config, "socks")?, address(config, "socks2")?],
        targets: [address(config, "target")?, address(config, "target2")?],
        tls: TlsConfigs::load(Path::new(field(config, "material")?), false)?,
        slots: (0..CAPACITY).map(|_| None).collect(),
        next_token: 1,
        ordinals: [0; 2],
        run: None,
    };
    event(
        "generator",
        "READY",
        0,
        json!({"generation":1,"capacity":CAPACITY,"per_class":PER_CLASS,"frame_bytes":FRAME,"max_connections":MAX_CONNECTIONS}),
    )?;
    let result = commands(|command, sequence, value| {
        generator.collect_run()?;
        generator.shared.check()?;
        match command {
            "OPEN" => {
                generator.open(number(value, "count")?)?;
                event(
                    "generator",
                    "READY_C",
                    sequence,
                    json!({"generation":1,"actual":CAPACITY,"slots":generator.slots(),"session_ledger_fingerprint":generator.fingerprint(),"snapshot":generator.shared.snapshot()}),
                )?;
            }
            "RUN" => generator.start_run(value, sequence)?,
            "ARM_EXPECTED" => {
                let worker = generator.selected(value)?;
                worker.session.arm(expected_mode(value)?)?;
                event(
                    "generator",
                    "ARMED",
                    sequence,
                    json!({"session":worker.session.identity()}),
                )?;
            }
            "HALFCLOSE" => {
                let worker = generator.selected(value)?;
                if !generator.shared.running.load(Ordering::SeqCst)
                    || worker.session.expected.load(Ordering::SeqCst) != 0
                    || worker.session.terminal.load(Ordering::SeqCst)
                {
                    return Err("HALFCLOSE requires a healthy live RUN slot".into());
                }
                let action = match field(value, "direction")? {
                    "upload" => ACT_UPLOAD,
                    "download" => ACT_DOWNLOAD,
                    _ => return Err("unknown halfclose direction".into()),
                };
                worker
                    .session
                    .action_sequence
                    .store(sequence, Ordering::SeqCst);
                worker
                    .session
                    .action
                    .compare_exchange(0, action, Ordering::SeqCst, Ordering::SeqCst)
                    .map_err(|_| "slot already has an action")?;
                event(
                    "generator",
                    "HALFCLOSE_STARTED",
                    sequence,
                    json!({"session":worker.session.identity(),"direction":field(value,"direction")?}),
                )?;
            }
            "REPLACE" => {
                let retired = number(value, "retired_token")?;
                let replacement = generator.replace(value)?;
                event(
                    "generator",
                    "REPLACED",
                    sequence,
                    json!({"retired_token":retired,"session":replacement,"snapshot":generator.shared.snapshot()}),
                )?;
            }
            "SNAPSHOT" => event(
                "generator",
                "SNAPSHOT",
                sequence,
                json!({"snapshot":generator.shared.snapshot(),"slots":generator.slots()}),
            )?,
            "DRAIN" => {
                generator.drain()?;
                event(
                    "generator",
                    "DRAINED",
                    sequence,
                    json!({"snapshot":generator.shared.snapshot()}),
                )?;
            }
            "EXIT" => {
                generator.drain()?;
                event(
                    "generator",
                    "STOPPED",
                    sequence,
                    json!({"generation":1,"snapshot":generator.shared.snapshot(),
                "wire_traces":generator.shared.wire[0].traces(),"wire_traces2":generator.shared.wire[1].traces()}),
                )?;
                return Ok(true);
            }
            _ => return Err(format!("unknown generator command {command}")),
        }
        Ok(false)
    });
    generator.cleanup();
    result
}
