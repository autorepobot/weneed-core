// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit abnormal-disconnect cases: child owns the client, Rust owns target.
use super::*;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};

#[path = "vless_raw_abnormal_owners.rs"]
mod owners;
use owners::{Bridge, ClientProcess, save, wait_json};
#[path = "vless_fallback_abnormal_tests.rs"]
mod fallback;

const CASE_IO: Duration = Duration::from_secs(10);
const FAULT_BOUND: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(5);
const CHILD_TEST: &str = "vless_raw_vision_tests::abnormal_disconnect::client_process_fixture";
const TEST_PUBLIC_KEY: &str = "7Xnyxrue9cBDZzQyNOFUhMVVRVTbOXgNUKamvGuC-jY";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    Ordinary,
    Direct,
    Fallback,
}
impl Mode {
    const fn name(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::Direct => "direct",
            Self::Fallback => "fallback",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stimulus {
    ProcessExit,
    Reset,
    SilentCancel,
    HalfClose,
}
impl Stimulus {
    const fn name(self) -> &'static str {
        match self {
            Self::ProcessExit => "process-exit",
            Self::Reset => "reset",
            Self::SilentCancel => "silent-cancel",
            Self::HalfClose => "half-close",
        }
    }
}
fn failure(error: impl std::fmt::Display) -> String {
    error.to_string()
}
fn require(condition: bool, message: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.to_owned())
    }
}
fn bind_local() -> Result<TcpListener, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(failure)?;
    require(
        ![10808, 10812, 10814].contains(&listener.local_addr().map_err(failure)?.port()),
        "protected port selected",
    )?;
    Ok(listener)
}
fn accept_local(listener: &TcpListener, stop: &AtomicBool) -> Result<TcpStream, String> {
    listener.set_nonblocking(true).map_err(failure)?;
    let deadline = Instant::now() + CASE_IO;
    loop {
        require(!stop.load(Ordering::Acquire), "fixture accept cancelled")?;
        match listener.accept() {
            Ok((socket, _)) => {
                // Windows accepted sockets can inherit the listener's mode.
                // Application fixtures use timed blocking IO; the bridge opts
                // its own accepted socket back into nonblocking explicitly.
                socket.set_nonblocking(false).map_err(failure)?;
                socket
                    .set_read_timeout(Some(Duration::from_millis(50)))
                    .map_err(failure)?;
                socket.set_write_timeout(Some(CASE_IO)).map_err(failure)?;
                return Ok(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(failure(error)),
        }
        require(Instant::now() < deadline, "fixture accept deadline")?;
        thread::sleep(POLL);
    }
}
fn transcript(mode: Mode) -> Vec<(Vec<u8>, Vec<u8>)> {
    if mode == Mode::Direct {
        vec![
            (tls13_client_hello_record(), tls13_server_hello_record()),
            (
                tls13_app_record(b"abnormal-direct-first-upload"),
                tls13_app_record(b"abnormal-direct-first-reply"),
            ),
            (
                tls13_app_record(b"abnormal-direct-raw-upload"),
                tls13_app_record(b"abnormal-direct-raw-reply"),
            ),
        ]
    } else {
        vec![
            (
                b"ordinary-first-upload".to_vec(),
                b"ordinary-first-reply".to_vec(),
            ),
            (
                b"ordinary-second-upload".to_vec(),
                b"ordinary-second-reply".to_vec(),
            ),
        ]
    }
}
fn delayed_reply(mode: Mode) -> Vec<u8> {
    if mode == Mode::Direct {
        tls13_app_record(b"late-reverse-after-half-close")
    } else {
        b"late-reverse-after-half-close".to_vec()
    }
}
fn child_stream(
    proxy: SocketAddr,
    target: SocketAddr,
) -> Result<VisionStream<VlessTransport<RealityClientStream>>, String> {
    let config = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{"tag":"dummy-in","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}},"settings":{{"versions":["5"],"udpRelay":false}}}}],
            "outbound":[{{
                "tag":"abnormal-client","protocol":"vless",
                "server":{{"address":"127.0.0.1","port":{}}},
                "settings":{{"uuid":"{UUID}","flow":"{FLOW}"}},
                "transport":{{"type":"tcp"}},
                "security":{{"type":"reality","settings":{{"fingerprint":"chrome","serverName":"www.microsoft.com","publicKey":"{TEST_PUBLIC_KEY}","shortId":"1020304050607080","clientVer":"26.6.27"}}}}
            }}],
            "route":{{"rules":[],"final":"abnormal-client"}}
        }}"#,
        proxy.port()
    ))
    .map_err(failure)?;
    let outbound = &config.outbounds()[0];
    let Some(weneed_config_adapter::StreamSecurityPlan::Reality(RealityPlan::Client(plan))) =
        outbound.stream().map(|s| s.security())
    else {
        return Err("expected client Reality plan".into());
    };
    let security = raw_reality_client_config();
    let connector = RealityClientConnector::from_plan_with_platform(
        plan,
        security.client_version(),
        Arc::clone(security.crypto_provider()),
        Arc::clone(security.fallback_verifier()),
        security.reality_deadlines(),
        PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
        ),
    )
    .map_err(failure)?;
    let EstablishedRealityClient::RealityAuthenticated(stream) = connector
        .connect(proxy, CancellationToken::new())
        .map_err(failure)?
    else {
        return Err("client unexpectedly used WebPKI fallback".into());
    };
    stream
        .tcp_stream()
        .set_read_timeout(Some(CASE_IO))
        .map_err(failure)?;
    stream
        .tcp_stream()
        .set_write_timeout(Some(CASE_IO))
        .map_err(failure)?;
    let weneed_config_adapter::OutboundProtocolPlan::Vless(plan) = outbound.protocol() else {
        return Err("expected VLESS outbound plan".into());
    };
    let runtime = VlessOutboundRuntime::from_plan(plan).map_err(failure)?;
    let pending = runtime
        .send_request(
            stream,
            weneed_vless_wire::Destination {
                address: weneed_vless_wire::Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: target.port(),
            },
        )
        .map_err(failure)?;
    let VlessBodyMode::Vision { user_id } = pending.body_mode() else {
        return Err("Vision mode missing".into());
    };
    let established = pending.read_response().map_err(failure)?;
    Ok(VisionStream::client(established.into_inner(), user_id))
}

#[test]
#[ignore = "internal child role; original Child owner and case environment required"]
fn client_process_fixture() -> Result<(), String> {
    let directory = PathBuf::from(
        std::env::var_os("WENEED_ABNORMAL_CHILD_DIR").ok_or("child directory missing")?,
    );
    let proxy = std::env::var("WENEED_ABNORMAL_PROXY")
        .map_err(failure)?
        .parse()
        .map_err(failure)?;
    let target = std::env::var("WENEED_ABNORMAL_TARGET")
        .map_err(failure)?
        .parse()
        .map_err(failure)?;
    let mode = match std::env::var("WENEED_ABNORMAL_MODE")
        .map_err(failure)?
        .as_str()
    {
        "ordinary" => Mode::Ordinary,
        "direct" => Mode::Direct,
        "fallback" => Mode::Fallback,
        _ => return Err("invalid child mode".into()),
    };
    if mode == Mode::Fallback {
        return fallback::client_process(&directory, proxy);
    }
    let mut stream = child_stream(proxy, target)?;
    for (upload, response) in transcript(mode) {
        stream.write_all(&upload).map_err(failure)?;
        stream.flush().map_err(failure)?;
        let mut actual = vec![0; response.len()];
        stream.read_exact(&mut actual).map_err(failure)?;
        require(actual == response, "child response mismatch")?;
    }
    require(
        mode != Mode::Direct || stream.classification().direct_copy_eligible(),
        "Direct classification missing",
    )?;
    save(
        &directory.join("client-ready.json"),
        &json!({"pid":std::process::id(),"authenticated":true,"mode":mode.name(),"business_exact":true}),
    )?;
    let mut command = [0];
    io::stdin().read_exact(&mut command).map_err(failure)?;
    match command[0] {
        b'r' => socket2::SockRef::from(stream.inner_ref().get_ref().tcp_stream())
            .set_linger(Some(Duration::ZERO))
            .map_err(failure)?,
        b's' => {
            stream
                .write_all(b"probe-must-be-dropped-without-fin")
                .map_err(failure)?;
            stream.flush().map_err(failure)?;
            save(
                &directory.join("client-probe.json"),
                &json!({"sent":true,"pid":std::process::id()}),
            )?;
            io::stdin().read_exact(&mut command).map_err(failure)?;
            require(command[0] == b'x', "unexpected silent release")?;
        }
        b'h' => {
            stream.close_write().map_err(failure)?;
            let expected = delayed_reply(mode);
            let mut received = Vec::new();
            stream.read_to_end(&mut received).map_err(failure)?;
            require(
                received == expected,
                "half-close destroyed delayed reverse reply",
            )?;
            save(
                &directory.join("client-half-close.json"),
                &json!({"exact_late_reply":true,"bytes":received.len()}),
            )?;
        }
        b'x' => {}
        other => return Err(format!("unknown child command: {other}")),
    }
    drop(stream);
    Ok(())
}

struct TargetOwner {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    result: mpsc::Receiver<Result<Value, String>>,
    join: Option<thread::JoinHandle<Result<Value, String>>>,
}
impl TargetOwner {
    fn start(directory: &Path, mode: Mode, stimulus: Stimulus) -> Result<Self, String> {
        let listener = bind_local()?;
        let address = listener.local_addr().map_err(failure)?;
        let stop = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::clone(&stop);
        let directory = directory.to_owned();
        let (done, result) = mpsc::sync_channel(1);
        let join = thread::spawn(move || {
            let result = target_loop(&listener, &cancelled, mode, stimulus);
            let saved = save(
                &directory.join("target.json"),
                &json!({"valid":result.is_ok(),"facts":result.as_ref().ok(),"error":result.as_ref().err()}),
            );
            let result = result.and_then(|value| saved.map(|()| value));
            let _ = done.send(result.clone());
            result
        });
        Ok(Self {
            address,
            stop,
            result,
            join: Some(join),
        })
    }
    fn ended(&self, bound: Duration) -> Result<Value, String> {
        self.result.recv_timeout(bound).map_err(failure)?
    }
    fn finish(&mut self) -> Result<Value, String> {
        self.join
            .take()
            .ok_or("target already joined")?
            .join()
            .map_err(|_| "target panic")?
    }
}
impl Drop for TargetOwner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}
fn exact_target_read(
    socket: &mut TcpStream,
    expected: &[u8],
    stop: &AtomicBool,
) -> Result<(), String> {
    let deadline = Instant::now() + CASE_IO;
    let mut actual = vec![0; expected.len()];
    let mut offset = 0;
    while offset < actual.len() {
        require(
            !stop.load(Ordering::Acquire) && Instant::now() < deadline,
            "target exact-read deadline/cancel",
        )?;
        match socket.read(&mut actual[offset..]) {
            Ok(0) => return Err("target EOF before business completed".into()),
            Ok(read) => offset += read,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(failure(error)),
        }
    }
    require(actual == expected, "target business bytes mismatch")
}
fn target_loop(
    listener: &TcpListener,
    stop: &AtomicBool,
    mode: Mode,
    stimulus: Stimulus,
) -> Result<Value, String> {
    if mode == Mode::Fallback {
        return fallback::target_loop(listener, stop);
    }
    let mut socket = accept_local(listener, stop)?;
    let mut uploaded = 0;
    for (upload, reply) in transcript(mode) {
        exact_target_read(&mut socket, &upload, stop)?;
        uploaded += upload.len();
        socket.write_all(&reply).map_err(failure)?;
    }
    let began = Instant::now();
    let terminal = loop {
        require(
            !stop.load(Ordering::Acquire) && began.elapsed() < Duration::from_secs(30),
            "target terminal deadline/cancel",
        )?;
        match socket.read(&mut [0; 1]) {
            Ok(0) => break json!({"kind":"fin"}),
            Ok(_) => return Err("target received bytes after registered transcript".into()),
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
    if stimulus == Stimulus::HalfClose {
        require(
            terminal["kind"] == "fin",
            "half-close control unexpectedly reset target",
        )?;
        thread::sleep(Duration::from_millis(1200));
        socket.write_all(&delayed_reply(mode)).map_err(failure)?;
    }
    let _ = socket.shutdown(Shutdown::Write);
    Ok(
        json!({"business_exact":true,"uploaded_bytes":uploaded,"terminal":terminal,"late_reply_sent":stimulus==Stimulus::HalfClose,"after_business_ms":began.elapsed().as_millis()}),
    )
}

fn start_server(observation: SocketAddr) -> Result<CoreInstance, String> {
    let reservation = bind_local()?;
    let address = reservation.local_addr().map_err(failure)?;
    let config = json!({
        // This fixture times immediate cancellation, excluding the configurable grace period.
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
            "tag": "abnormal-server",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": address.port()},
            "settings": {"users": [{"uuid": UUID, "flow": FLOW}]},
            "transport": {"type": "tcp"},
            "security": {
                "type": "reality",
                "settings": {
                    "dest": observation.to_string(),
                    "serverNames": ["www.microsoft.com"],
                    "privateKey": REALITY_SERVER_PRIVATE_KEY,
                    "shortIds": ["1020304050607080"]
                }
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"rules": [], "final": "direct"}
    });
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::RealityTcp)
            .with(PlatformNetworkPurpose::VlessRawTcp)
            .with(PlatformNetworkPurpose::FreedomTcp),
    );
    let prepared = CoreInstanceBuilder::new(
        parse_native_config_json(&config.to_string()).map_err(failure)?,
        NoLocalDns,
        FirstAddress,
        platform,
        policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
    .prepare()
    .map_err(failure)?;
    drop(reservation);
    prepared.start().map_err(failure)
}

struct Observation(Option<thread::JoinHandle<()>>);
impl Drop for Observation {
    fn drop(&mut self) {
        if let Some(join) = self.0.take() {
            let _ = join.join();
        }
    }
}

fn selected_case(mode: Mode, stimulus: Stimulus) -> Result<(), String> {
    let root = PathBuf::from(
        std::env::var_os("WENEED_ABNORMAL_CASE_DIR").ok_or("fresh case directory required")?,
    );
    require(root.is_dir(), "runner must create the case directory")?;
    let directory = root.join("fixture");
    std::fs::create_dir(&directory).map_err(failure)?;
    save(
        &directory.join("case.json"),
        &json!({"mode":mode.name(),"stimulus":stimulus.name(),"server":"Core Reality raw/Vision","client":"original Child","target":"independent TCP owner","ipv4_loopback_only":true}),
    )?;
    let result = execute_case(&directory, mode, stimulus);
    save(
        &directory.join("result.json"),
        &json!({"valid":result.is_ok(),"facts":result.as_ref().ok(),"error":result.as_ref().err()}),
    )?;
    result.map(|_| ())
}

#[allow(
    clippy::too_many_lines,
    reason = "One selected fault retains original owners until terminal and cleanup facts are saved"
)]
fn execute_case(directory: &Path, mode: Mode, stimulus: Stimulus) -> Result<Value, String> {
    let observation_listener = bind_local()?;
    let observation_address = observation_listener.local_addr().map_err(failure)?;
    let _observation = Observation(Some(reality_observation_peer(observation_listener)));
    let mut target = TargetOwner::start(directory, mode, stimulus)?;
    let core = start_server(observation_address)?;
    let server_address = core.listener_addrs()[0];
    let mut bridge = Bridge::start(server_address, directory)?;
    let mut child = ClientProcess::start(directory, bridge.address, target.address, mode)?;
    let ready = child.ready()?;
    let before = bridge.facts();
    save(&directory.join("before-fault.json"), &before.json())?;
    if mode == Mode::Direct {
        let records = transcript(mode);
        let (upload, reply) = records.last().ok_or("Direct transcript missing")?;
        require(
            before.client_wire.ends_with(upload) && before.server_wire.ends_with(reply),
            "wire did not expose both expected Direct raw suffixes",
        )?;
    }
    require(
        before.client_terminal.is_none() && before.server_terminal.is_none(),
        "transport ended before fault",
    )?;
    let fault_at = Instant::now();
    let (terminal, report) = match stimulus {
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
                    "silence gate did not drop real probe bytes",
                )?;
                thread::sleep(POLL);
            }
            thread::sleep(Duration::from_millis(350));
            require(child.alive()?, "silent transport exited child")?;
            require(
                matches!(target.result.try_recv(), Err(mpsc::TryRecvError::Empty)),
                "silent transport invented target EOF",
            )?;
            let silent = bridge.facts();
            require(
                silent.client_terminal.is_none() && silent.server_terminal.is_none(),
                "silent interval contained FIN/RST",
            )?;
            save(&directory.join("silent-no-eof.json"), &silent.json())?;
            let cancelling = Instant::now();
            let report = core.shutdown().map_err(failure)?;
            require(
                cancelling.elapsed() < FAULT_BOUND,
                "explicit server cancellation exceeded bound",
            )?;
            let terminal = target.ended(FAULT_BOUND)?;
            child.command(b'x')?;
            require(child.finish()?.success(), "silent client release failed")?;
            (terminal, report)
        }
        Stimulus::ProcessExit | Stimulus::Reset | Stimulus::HalfClose => {
            match stimulus {
                Stimulus::ProcessExit => child.terminate()?,
                Stimulus::Reset => child.command(b'r')?,
                Stimulus::HalfClose => child.command(b'h')?,
                Stimulus::SilentCancel => unreachable!(),
            }
            let status = child.finish()?;
            if stimulus == Stimulus::ProcessExit {
                require(
                    !status.success(),
                    "terminated client unexpectedly exited successfully",
                )?;
            } else {
                require(status.success(), "cooperative client exit failed")?;
            }
            let budget = if stimulus == Stimulus::HalfClose {
                CASE_IO
            } else {
                FAULT_BOUND
            };
            let remaining = budget
                .checked_sub(fault_at.elapsed())
                .ok_or("fault/child exit exceeded bound")?;
            let terminal = target.ended(remaining)?;
            let report = core.shutdown().map_err(failure)?;
            (terminal, report)
        }
    };
    target.finish()?;
    let facts = bridge.finish()?;
    save(&directory.join("bridge.json"), &facts.json())?;
    std::fs::write(directory.join("client-wire.bin"), &facts.client_wire).map_err(failure)?;
    std::fs::write(directory.join("server-wire.bin"), &facts.server_wire).map_err(failure)?;
    require(
        report.cleanup_failures().is_empty() && !report.shutdown_bound_exceeded(),
        "Core cleanup did not complete",
    )?;
    let Some(VlessServerCoreReport::Reality(server)) = report.native_vless_server() else {
        return Err("Reality server report missing".into());
    };
    require(
        server.authenticated_started() == 1
            && server.handshake_failures() == 0
            && server.worker_panics() == 0
            && server.fallback_started() == 0,
        "server admission/accounting mismatch",
    )?;
    require(
        server.authenticated_completed()
            + server.authenticated_failed()
            + server.authenticated_cancelled()
            == 1,
        "server worker was not accounted exactly once",
    )?;
    if stimulus == Stimulus::ProcessExit {
        require(
            facts.client_terminal.as_deref().is_some_and(|kind| {
                kind == "fin"
                    || kind.starts_with("ConnectionReset")
                    || kind.starts_with("ConnectionAborted")
            }),
            "process exit did not produce an independently observed FIN/reset",
        )?;
    }
    if stimulus == Stimulus::Reset {
        require(
            facts.propagated_reset
                && facts.client_terminal.as_deref().is_some_and(|kind| {
                    kind.starts_with("ConnectionReset") || kind.starts_with("ConnectionAborted")
                }),
            "explicit linger reset was not observed/propagated",
        )?;
    }
    if stimulus == Stimulus::SilentCancel {
        require(
            server.authenticated_cancelled() == 1,
            "silence was not released by explicit cancellation",
        )?;
    }
    if stimulus == Stimulus::HalfClose {
        require(
            server.authenticated_completed() == 1 && server.authenticated_failed() == 0,
            "legitimate half-close was misclassified",
        )?;
    }
    save(
        &directory.join("server.json"),
        &json!({"report":format!("{report:?}"),"workers_accounted":true,"cleanup_valid":true}),
    )?;
    drop(TcpListener::bind(server_address).map_err(failure)?);
    drop(TcpListener::bind(bridge.address).map_err(failure)?);
    drop(TcpListener::bind(target.address).map_err(failure)?);
    Ok(
        json!({"ready":ready,"target":terminal,"observed_transport":facts.json(),"process_kill_does_not_imply_rst":true,"original_child_reaped":true,"bridge_joined":true,"target_joined":true,"listeners_rebound":true,"server_cleanup_valid":true}),
    )
}

macro_rules! abnormal_case {
    ($name:ident, $mode:ident, $stimulus:ident) => {
        #[test]
        #[ignore = "explicit serial original-Child abnormal-disconnect qualification; fresh WENEED_ABNORMAL_CASE_DIR required"]
        fn $name() -> Result<(), String> { selected_case(Mode::$mode, Stimulus::$stimulus) }
    };
}
abnormal_case!(
    ordinary_client_process_exit_releases_server_target,
    Ordinary,
    ProcessExit
);
abnormal_case!(
    direct_client_process_exit_releases_server_target,
    Direct,
    ProcessExit
);
abnormal_case!(ordinary_client_rst_releases_server_target, Ordinary, Reset);
abnormal_case!(direct_client_rst_releases_server_target, Direct, Reset);
abnormal_case!(
    ordinary_silent_transport_requires_explicit_server_cancel,
    Ordinary,
    SilentCancel
);
abnormal_case!(
    direct_silent_transport_requires_explicit_server_cancel,
    Direct,
    SilentCancel
);
abnormal_case!(
    ordinary_half_close_keeps_delayed_reverse_reply,
    Ordinary,
    HalfClose
);
abnormal_case!(
    direct_half_close_keeps_delayed_reverse_reply,
    Direct,
    HalfClose
);
