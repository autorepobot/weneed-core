// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Independent P2 coverage of the unauthenticated, threaded fallback relay.
//! Ordinary verified TLS is only the client/target protocol; no VLESS request
//! or Reality proof is sent, and authenticated-session counts must stay zero.
use super::*;

const UPLOAD: &[u8] = b"ordinary-tls-through-unauthenticated-fallback";
const REPLY: &[u8] = b"fallback-target-business-complete";

fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

fn read_exact_until(
    reader: &mut impl Read,
    output: &mut [u8],
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<(), String> {
    let mut offset = 0;
    while offset < output.len() {
        require(
            !stop.load(Ordering::Acquire) && Instant::now() < deadline,
            "fallback TLS read deadline/cancel",
        )?;
        match reader.read(&mut output[offset..]) {
            Ok(0) => {
                return Err(format!(
                    "fallback TLS EOF after {offset}/{} plaintext bytes",
                    output.len()
                ));
            }
            Ok(read) => offset += read,
            Err(error) if transient(&error) => thread::sleep(POLL),
            Err(error) => {
                return Err(format!(
                    "fallback TLS read after {offset}/{} bytes: {error}",
                    output.len()
                ));
            }
        }
    }
    Ok(())
}

fn write_all_until(
    writer: &mut impl Write,
    input: &[u8],
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<(), String> {
    let mut offset = 0;
    while offset < input.len() {
        require(
            !stop.load(Ordering::Acquire) && Instant::now() < deadline,
            "fallback TLS write deadline/cancel",
        )?;
        match writer.write(&input[offset..]) {
            Ok(0) => return Err("fallback TLS write zero".into()),
            Ok(written) => offset += written,
            Err(error) if transient(&error) => thread::sleep(POLL),
            Err(error) => return Err(failure(error)),
        }
    }
    loop {
        require(
            !stop.load(Ordering::Acquire) && Instant::now() < deadline,
            "fallback TLS flush deadline/cancel",
        )?;
        match writer.flush() {
            Ok(()) => return Ok(()),
            Err(error) if transient(&error) => thread::sleep(POLL),
            Err(error) => return Err(failure(error)),
        }
    }
}

pub(super) fn client_process(directory: &Path, proxy: SocketAddr) -> Result<(), String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ORDINARY_ROOT))
        .map_err(failure)?;
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(failure)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connection = rustls::ClientConnection::new(
        Arc::new(config),
        rustls::pki_types::ServerName::try_from("www.microsoft.com").map_err(failure)?,
    )
    .map_err(failure)?;
    let socket = TcpStream::connect_timeout(&proxy, CASE_IO).map_err(failure)?;
    socket.set_read_timeout(Some(CASE_IO)).map_err(failure)?;
    socket.set_write_timeout(Some(CASE_IO)).map_err(failure)?;
    let mut stream = rustls::StreamOwned::new(connection, socket);
    let stop = AtomicBool::new(false);
    let deadline = Instant::now() + CASE_IO;
    write_all_until(&mut stream, UPLOAD, &stop, deadline)?;
    let mut reply = vec![0; REPLY.len()];
    read_exact_until(&mut stream, &mut reply, &stop, deadline)?;
    require(
        reply == REPLY,
        "fallback child received wrong business reply",
    )?;
    require(
        stream.conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
        "fallback TLS1.3 not negotiated",
    )?;
    save(
        &directory.join("client-ready.json"),
        &json!({"pid":std::process::id(),"authenticated":false,"ordinary_tls_verified":true,"mode":"fallback","business_exact":true}),
    )?;
    let mut command = [0];
    io::stdin().read_exact(&mut command).map_err(failure)?;
    match command[0] {
        b'r' => socket2::SockRef::from(&stream.sock)
            .set_linger(Some(Duration::ZERO))
            .map_err(failure)?,
        b's' => {
            write_all_until(
                &mut stream,
                b"fallback-probe-must-be-dropped",
                &stop,
                Instant::now() + CASE_IO,
            )?;
            save(
                &directory.join("client-probe.json"),
                &json!({"sent":true,"pid":std::process::id()}),
            )?;
            io::stdin().read_exact(&mut command).map_err(failure)?;
            require(command[0] == b'x', "unexpected fallback silent release")?;
        }
        b'x' => {}
        other => return Err(format!("unknown fallback child command: {other}")),
    }
    // No close_notify: this is an abnormal socket/process lifecycle stimulus.
    drop(stream);
    Ok(())
}

pub(super) fn target_loop(listener: &TcpListener, stop: &AtomicBool) -> Result<Value, String> {
    let socket = accept_local(listener, stop)?;
    let connection =
        rustls::ServerConnection::new(reality_observation_config()).map_err(failure)?;
    let mut stream = rustls::StreamOwned::new(connection, socket);
    let mut actual = vec![0; UPLOAD.len()];
    let deadline = Instant::now() + CASE_IO;
    read_exact_until(&mut stream, &mut actual, stop, deadline)?;
    require(
        actual == UPLOAD,
        "fallback target received wrong business upload",
    )?;
    write_all_until(&mut stream, REPLY, stop, deadline)?;
    stream
        .sock
        .set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(failure)?;
    // Observe the physical target socket after the exact TLS transaction;
    // do not classify rustls UnexpectedEof as an independently observed RST.
    let began = Instant::now();
    let terminal = loop {
        require(
            !stop.load(Ordering::Acquire) && began.elapsed() < Duration::from_secs(30),
            "fallback target terminal deadline/cancel",
        )?;
        match stream.sock.read(&mut [0; 1]) {
            Ok(0) => break json!({"kind":"fin"}),
            Ok(_) => {
                return Err(
                    "fallback target received data after the registered TLS transaction".into(),
                );
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) if expected_cancel_io(&error) => {
                break json!({"kind":"error","io_kind":format!("{:?}",error.kind()),"os":error.raw_os_error()});
            }
            Err(error) => return Err(failure(error)),
        }
    };
    let _ = stream.sock.shutdown(Shutdown::Write);
    Ok(
        json!({"business_exact":true,"ordinary_tls_verified":true,"transport":"physical fallback target socket","terminal":terminal,"after_business_ms":began.elapsed().as_millis()}),
    )
}

fn selected(stimulus: Stimulus) -> Result<(), String> {
    let root = PathBuf::from(
        std::env::var_os("WENEED_ABNORMAL_CASE_DIR").ok_or("fresh case directory required")?,
    );
    require(
        root.is_dir(),
        "runner must create fresh fallback case directory",
    )?;
    let directory = root.join("fixture");
    std::fs::create_dir(&directory).map_err(failure)?;
    save(
        &directory.join("case.json"),
        &json!({"mode":"unauthenticated-fallback","stimulus":stimulus.name(),"server":"Core Reality fallback thread relay","client":"ordinary TLS original Child","authenticated_path_claimed":false}),
    )?;
    let result = execute(&directory, stimulus);
    save(
        &directory.join("result.json"),
        &json!({"valid":result.is_ok(),"facts":result.as_ref().ok(),"error":result.as_ref().err()}),
    )?;
    result.map(|_| ())
}

struct DiagnosticCore {
    inner: Option<CoreInstance>,
    directory: PathBuf,
}

impl DiagnosticCore {
    fn shutdown(&mut self, reason: &str) -> Result<Arc<CoreRunReport>, String> {
        let result = self
            .inner
            .take()
            .ok_or("fallback Core already consumed")?
            .shutdown()
            .map_err(failure);
        let recorded = save(
            &self.directory.join("server-cleanup.json"),
            &json!({
                "reason":reason,"shutdown_returned":true,"error":result.as_ref().err(),
                "report":result.as_ref().ok().map(|report| format!("{report:?}")),
            }),
        );
        let report = result?;
        recorded?;
        Ok(report)
    }
}

impl Drop for DiagnosticCore {
    fn drop(&mut self) {
        if self.inner.is_some() {
            let _ = self.shutdown("early fixture unwind");
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One bounded fallback case retains all original owners until independent target and server proofs are saved"
)]
fn execute(directory: &Path, stimulus: Stimulus) -> Result<Value, String> {
    let mut target = TargetOwner::start(directory, Mode::Fallback, stimulus)?;
    // This is the actual Reality fallback destination, not a Freedom target.
    let core = start_server(target.address)?;
    let server_address = core.listener_addrs()[0];
    let mut core = DiagnosticCore {
        inner: Some(core),
        directory: directory.to_owned(),
    };
    let mut bridge = Bridge::start(server_address, directory)?;
    let mut child =
        ClientProcess::start(directory, bridge.address, target.address, Mode::Fallback)?;
    let ready = child.ready()?;
    require(
        ready["authenticated"] == false && ready["ordinary_tls_verified"] == true,
        "fallback child used an authenticated proxy path",
    )?;
    let before = bridge.facts();
    require(
        before.client_terminal.is_none() && before.server_terminal.is_none(),
        "fallback ended before fault",
    )?;
    save(&directory.join("before-fault.json"), &before.json())?;
    let fault_at = Instant::now();
    let (target_facts, report) = match stimulus {
        Stimulus::SilentCancel => {
            bridge.silent.store(true, Ordering::Release);
            child.command(b's')?;
            wait_json(
                &directory.join("client-probe.json"),
                Instant::now() + CASE_IO,
            )?;
            let deadline = Instant::now() + Duration::from_secs(2);
            while bridge.facts().dropped == 0 {
                require(
                    Instant::now() < deadline,
                    "fallback gate did not drop real TLS probe",
                )?;
                thread::sleep(POLL);
            }
            thread::sleep(Duration::from_millis(350));
            require(child.alive()?, "silent fallback child exited")?;
            require(
                matches!(target.result.try_recv(), Err(mpsc::TryRecvError::Empty)),
                "silent fallback target already ended",
            )?;
            let silent = bridge.facts();
            require(
                silent.client_terminal.is_none() && silent.server_terminal.is_none(),
                "silent fallback interval contained FIN/reset",
            )?;
            save(&directory.join("silent-no-eof.json"), &silent.json())?;
            let cancelling = Instant::now();
            let report = core.shutdown("explicit cancellation of silent fallback")?;
            require(
                cancelling.elapsed() < FAULT_BOUND,
                "fallback explicit cancellation exceeded bound",
            )?;
            let target_facts = target.ended(FAULT_BOUND)?;
            child.command(b'x')?;
            require(child.finish()?.success(), "fallback child release failed")?;
            (target_facts, report)
        }
        Stimulus::ProcessExit | Stimulus::Reset => {
            if stimulus == Stimulus::ProcessExit {
                child.terminate()?;
            } else {
                child.command(b'r')?;
            }
            let status = child.finish()?;
            require(
                status.success() == (stimulus == Stimulus::Reset),
                "fallback child exit status did not match the stimulus",
            )?;
            let remaining = FAULT_BOUND
                .checked_sub(fault_at.elapsed())
                .ok_or("fallback child/fault exceeded bound")?;
            // Target must finish without relying on parent Core cancellation.
            let target_facts = target.ended(remaining)?;
            let report = core.shutdown("after independently observed target closure")?;
            (target_facts, report)
        }
        Stimulus::HalfClose => return Err("fallback half-close is not this fault cell".into()),
    };
    target.finish()?;
    let facts = bridge.finish()?;
    save(&directory.join("bridge.json"), &facts.json())?;
    std::fs::write(directory.join("client-wire.bin"), &facts.client_wire).map_err(failure)?;
    std::fs::write(directory.join("server-wire.bin"), &facts.server_wire).map_err(failure)?;
    require(
        report.cleanup_failures().is_empty() && !report.shutdown_bound_exceeded(),
        "fallback Core cleanup failed",
    )?;
    let Some(VlessServerCoreReport::Reality(server)) = report.native_vless_server() else {
        return Err("fallback server report missing".into());
    };
    require(
        server.authenticated_started() == 0
            && server.fallback_started() == 1
            && server.handshake_failures() == 0
            && server.worker_panics() == 0,
        "wrong fallback ownership/accounting path",
    )?;
    require(
        server.fallback_completed() + server.fallback_failed() + server.fallback_cancelled() == 1,
        "fallback worker directions not joined/accounted",
    )?;
    if stimulus == Stimulus::SilentCancel {
        require(
            server.fallback_cancelled() == 1,
            "fallback silence was not ended by explicit cancellation",
        )?;
    } else {
        require(
            facts.client_terminal.as_deref().is_some_and(|kind| {
                kind == "fin"
                    || kind.starts_with("ConnectionReset")
                    || kind.starts_with("ConnectionAborted")
            }),
            "fallback client FIN/reset not independently observed",
        )?;
        if stimulus == Stimulus::Reset {
            require(facts.propagated_reset, "fallback reset was not propagated")?;
        }
    }
    save(
        &directory.join("server.json"),
        &json!({"report":format!("{report:?}"),"fallback_only":true,"cleanup_valid":true}),
    )?;
    drop(TcpListener::bind(server_address).map_err(failure)?);
    drop(TcpListener::bind(bridge.address).map_err(failure)?);
    drop(TcpListener::bind(target.address).map_err(failure)?);
    Ok(
        json!({"ready":ready,"target":target_facts,"observed_transport":facts.json(),"original_child_reaped":true,"bridge_joined":true,"target_joined":true,"listeners_rebound":true,"fallback_only":true,"server_cleanup_valid":true}),
    )
}

#[test]
#[ignore = "explicit serial P2 fallback child-process exit; fresh WENEED_ABNORMAL_CASE_DIR"]
fn fallback_client_process_exit_releases_original_target() -> Result<(), String> {
    selected(Stimulus::ProcessExit)
}
#[test]
#[ignore = "explicit serial P2 fallback SO_LINGER0 reset; fresh WENEED_ABNORMAL_CASE_DIR"]
fn fallback_client_rst_releases_original_target() -> Result<(), String> {
    selected(Stimulus::Reset)
}
#[test]
#[ignore = "explicit serial P2 fallback silent drop and cancellation; fresh WENEED_ABNORMAL_CASE_DIR"]
fn fallback_silent_transport_requires_explicit_cancel() -> Result<(), String> {
    selected(Stimulus::SilentCancel)
}

#[test]
fn fallback_fixture_transient_io_keeps_plaintext_offsets() {
    struct Fragmented {
        input: io::Cursor<Vec<u8>>,
        output: Vec<u8>,
        reads: usize,
        writes: usize,
        flushes: usize,
    }
    impl Read for Fragmented {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            if self.reads == 2 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let limit = output.len().min(2);
            self.input.read(&mut output[..limit])
        }
    }
    impl Write for Fragmented {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            if self.writes == 2 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let length = input.len().min(2);
            self.output.extend_from_slice(&input[..length]);
            Ok(length)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            if self.flushes == 1 {
                Err(io::ErrorKind::TimedOut.into())
            } else {
                Ok(())
            }
        }
    }
    let mut stream = Fragmented {
        input: io::Cursor::new(b"abcdef".to_vec()),
        output: Vec::new(),
        reads: 0,
        writes: 0,
        flushes: 0,
    };
    let stop = AtomicBool::new(false);
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut received = [0; 6];
    read_exact_until(&mut stream, &mut received, &stop, deadline).unwrap();
    assert_eq!(&received, b"abcdef");
    write_all_until(&mut stream, b"ghijkl", &stop, deadline).unwrap();
    assert_eq!(stream.output, b"ghijkl");
    assert_eq!(stream.reads, 4);
    assert_eq!(stream.writes, 4);
    assert_eq!(stream.flushes, 2);
}
