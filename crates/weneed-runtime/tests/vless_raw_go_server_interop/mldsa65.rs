// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Opt-in Go Xray client -> configuration-driven Rust ML-DSA-65 server.
//! Every address, including the Go spider's SNI, is local. No EOF forwarding
//! assertion is made: the business protocol has explicit lengths and an ACK.
use super::*;
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server::RealityCertificateTemplate;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use weneed_routing_core::{Destination, DialError, Dialer, Host};

const POLL: Duration = Duration::from_millis(10);
const SEED: [u8; 32] = [0x83; 32];
const ACK: &[u8] = b"downlink-received-exact";
const PROTECTED: [u16; 3] = [10808, 10812, 10814];

fn local_listener() -> Result<TcpListener, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(err)?;
    if PROTECTED.contains(&listener.local_addr().map_err(err)?.port()) {
        return Err("ephemeral allocation selected a protected port".to_owned());
    }
    Ok(listener)
}

fn local_port() -> Result<u16, String> {
    Ok(local_listener()?.local_addr().map_err(err)?.port())
}

/// Matches the genuine 32KB-extension TLS observation fixture used by the
/// runtime's Reality VLESS ML-DSA test. These are actual encrypted TLS flights.
fn large_observation_config() -> Result<Arc<ServerConfig>, String> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(err)?;
    let mut params = rcgen::CertificateParams::default();
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let padding = (0..32 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect();
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 55_555, 1],
            padding,
        ));
    let cert = params.self_signed(&key).map_err(err)?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(err)?
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
    .map_err(err)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[derive(Default)]
struct LocalFacts {
    accepted: AtomicUsize,
    upload_bytes: AtomicUsize,
    exact_exchanges: AtomicUsize,
    flight_bytes: Mutex<Vec<usize>>,
}

/// Owns the listener thread and every accepted socket. Drop interrupts an
/// in-progress read and joins, including when setup or a Go operation fails.
struct LocalOwner {
    address: SocketAddr,
    stop: CancellationToken,
    sockets: Arc<Mutex<Vec<TcpStream>>>,
    facts: Arc<LocalFacts>,
    owner: Option<JoinHandle<Result<(), String>>>,
}

impl LocalOwner {
    fn spawn(config: Option<Arc<ServerConfig>>) -> Result<Self, String> {
        let listener = local_listener()?;
        let address = listener.local_addr().map_err(err)?;
        listener.set_nonblocking(true).map_err(err)?;
        let stop = CancellationToken::new();
        let sockets = Arc::new(Mutex::new(Vec::new()));
        let facts = Arc::new(LocalFacts::default());
        let worker_stop = stop.clone();
        let worker_sockets = Arc::clone(&sockets);
        let worker_facts = Arc::clone(&facts);
        let owner = thread::spawn(move || {
            while !worker_stop.is_cancelled() {
                let mut socket = match listener.accept() {
                    Ok((socket, _)) => socket,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(POLL);
                        continue;
                    }
                    Err(e) => return Err(err(e)),
                };
                // Windows accepted sockets inherit the listener's nonblocking mode.
                // This worker uses bounded blocking I/O and an owned shutdown clone.
                socket.set_nonblocking(false).map_err(err)?;
                socket.set_read_timeout(Some(IO)).map_err(err)?;
                socket.set_write_timeout(Some(IO)).map_err(err)?;
                worker_sockets
                    .lock()
                    .map_err(err)?
                    .push(socket.try_clone().map_err(err)?);
                worker_facts.accepted.fetch_add(1, Ordering::SeqCst);
                let result = if let Some(config) = &config {
                    observation_flight(&mut socket, Arc::clone(config), &worker_facts)
                } else {
                    business_exchange(&mut socket, &worker_facts)
                };
                let _ = socket.shutdown(Shutdown::Both);
                worker_sockets.lock().map_err(err)?.clear();
                if let Err(error) = result
                    && !worker_stop.is_cancelled()
                {
                    return Err(error);
                }
            }
            Ok(())
        });
        Ok(Self {
            address,
            stop,
            sockets,
            facts,
            owner: Some(owner),
        })
    }

    fn shutdown(&mut self) -> Result<(), String> {
        self.stop.cancel();
        // Do not hold the mutex while joining the worker that clears it.
        let sockets = self
            .sockets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for socket in sockets.iter() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        drop(sockets);
        let joined = self.owner.take().map_or(Ok(()), |owner| {
            owner
                .join()
                .map_err(|_| "local fixture worker panicked".to_owned())?
        });
        let rebound = fixed::assert_rebind(self.address, "MLDSA local fixture");
        joined.and(rebound)
    }
}

impl Drop for LocalOwner {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn observation_flight(
    socket: &mut TcpStream,
    config: Arc<ServerConfig>,
    facts: &LocalFacts,
) -> Result<(), String> {
    let mut tls = ServerConnection::new(config).map_err(err)?;
    while !tls.wants_write() {
        if tls.read_tls(socket).map_err(err)? == 0 {
            return Err("observation EOF before ClientHello".to_owned());
        }
        tls.process_new_packets().map_err(err)?;
    }
    let mut bytes = 0;
    while tls.wants_write() {
        let written = tls.write_tls(socket).map_err(err)?;
        if written == 0 {
            return Err("observation TLS write zero".to_owned());
        }
        bytes += written;
    }
    socket.flush().map_err(err)?;
    facts.flight_bytes.lock().map_err(err)?.push(bytes);
    // The Reality observer closes after collecting the shaped first flight.
    // Drain without parsing its later bytes, as in the runtime test fixture.
    let mut sink = [0; 4096];
    loop {
        match socket.read(&mut sink) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                break;
            }
            Err(error) => return Err(err(error)),
        }
    }
    Ok(())
}

fn business_exchange(socket: &mut TcpStream, facts: &LocalFacts) -> Result<(), String> {
    let mut upload = vec![0; UP.len()];
    socket.read_exact(&mut upload).map_err(err)?;
    facts.upload_bytes.fetch_add(upload.len(), Ordering::SeqCst);
    if upload != UP {
        return Err("target uplink differs".to_owned());
    }
    socket.write_all(DOWN).map_err(err)?;
    let mut ack = vec![0; ACK.len()];
    socket.read_exact(&mut ack).map_err(err)?;
    if ack != ACK {
        return Err("target downlink acknowledgement differs".to_owned());
    }
    facts.exact_exchanges.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

struct LocalDialer {
    target: SocketAddr,
    attempts: Arc<AtomicUsize>,
}

impl Dialer for LocalDialer {
    type Connection = TcpStream;
    fn dial(&self, destination: &Destination) -> Result<TcpStream, DialError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if destination.host() != &Host::Ip(self.target.ip())
            || destination.port() != self.target.port()
        {
            return Err(DialError::new("fixture denied non-target destination"));
        }
        TcpStream::connect_timeout(&self.target, IO).map_err(|e| DialError::new(e.to_string()))
    }
}

struct ServerOwner {
    address: SocketAddr,
    public_key: String,
    verify: Vec<u8>,
    stop: CancellationToken,
    owner: Option<JoinHandle<Result<RealityServerRunReport, RealityServerServeError>>>,
    core: Option<CoreInstance>,
    control: Option<CoreControl>,
}

struct CountCoreBusiness(Arc<AtomicUsize>);
impl PlatformSocketPolicy for CountCoreBusiness {
    fn protect(&self, descriptor: PlatformSocketDescriptor, _: PlatformSocketRef<'_>)
        -> Result<(), PlatformPolicyError>
    {
        if descriptor.purpose() == PlatformNetworkPurpose::FreedomTcp {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

impl ServerOwner {
    fn start(
        observation: SocketAddr,
        target: SocketAddr,
        attempts: Arc<AtomicUsize>,
        directory: &Path,
    ) -> Result<Self, String> {
        let mut config: Value = serde_json::from_str(&rust_server_json(
            local_port()?,
            observation,
            "reality",
            "none",
            None,
        ))
        .map_err(err)?;
        config["inbound"][0]["security"]["settings"]["mldsa65Seed"] =
            json!(base64url_nopad(&SEED));
        config["inbound"][0]["security"]["settings"]["serverNames"] =
            json!(["localhost"]);
        save(&directory.join("rust-server.json"), &config)?;
        let plan = parse_native_config_json(&config.to_string()).map_err(err)?;
        if std::env::var("WENEED_MLDSA_REVERSE_ENGINE").as_deref() == Ok("core-async") {
            let platform = PlatformNetwork::new(Arc::new(CountCoreBusiness(attempts)),
                PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp)
                    .with(PlatformNetworkPurpose::RealityTcp));
            let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, core_policy())
                .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
                .prepare().map_err(err)?;
            let core = prepared.start().map_err(err)?;
            let template = RealityCertificateTemplate::generate_with_mldsa65_seed(&SEED).map_err(err)?;
            return Ok(Self {
                address: core.listener_addrs()[0],
                public_key: base64url_nopad(&weneed_vless_encryption::x25519_public_key(&REALITY_PRIVATE_KEY).map_err(err)?),
                verify: template.mldsa65_verify_key().ok_or("missing derived MLDSA key")?.to_vec(),
                control: Some(core.control()), core: Some(core), owner: None,
                stop: CancellationToken::new(),
            });
        }
        let server = RealityVlessServer::from_plan(
            &plan.inbounds()[0],
            plan.outbounds(),
            plan.routing(),
            NoLocalDns,
            LocalDialer { target, attempts },
            FirstAddress,
            RealityServerExecutionLimits::new(8, 4, POLL).map_err(err)?,
        )
        .map_err(err)?;
        let address = server.local_addr().map_err(err)?;
        let public_key = base64url_nopad(&server.public_key());
        let verify = server
            .mldsa65_verify_key()
            .ok_or("configured seed did not expose a verify key")?
            .to_vec();
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let owner = thread::spawn(move || {
            let observer = server.observer();
            server.serve(&worker_stop, Duration::from_secs(5), &observer)
        });
        Ok(Self {
            address,
            public_key,
            verify,
            stop,
            owner: Some(owner),
            core: None,
            control: None,
        })
    }

    fn shutdown(&mut self) -> Result<RealityServerRunReport, String> {
        if let Some(core) = self.core.take() {
            let report = core.shutdown().map_err(err)?;
            if !report.cleanup_failures().is_empty() { return Err(format!("Core cleanup: {report:?}")); }
            let snapshot = self.control.as_ref().and_then(CoreControl::native_vless_server_snapshot)
                .ok_or("missing actual async server snapshot")?;
            let cpu = snapshot.reality.as_ref().and_then(|r| r.cpu.as_ref())
                .ok_or("MLDSA test did not reach the async Reality CPU owner")?;
            if snapshot.active != 0 || snapshot.handshakes != 0
                || snapshot.tasks_started != snapshot.tasks_finished
                || snapshot.tasks_finished != snapshot.tasks_joined
                || cpu.submitted != cpu.finished || cpu.inflight != 0 || cpu.worker_alive != 0
            { return Err(format!("async MLDSA owner conservation failed: {snapshot:?}")); }
            fixed::assert_rebind(self.address, "Rust Core MLDSA server")?;
            return match report.native_vless_server() {
                Some(VlessServerCoreReport::Reality(report)) => Ok(report.clone()),
                _ => Err("missing Reality Core terminal report".to_owned()),
            };
        }
        self.stop.cancel();
        let report = self
            .owner
            .take()
            .ok_or("server already joined")?
            .join()
            .map_err(|_| "Rust Reality server owner panicked".to_owned())?
            .map_err(err)?;
        fixed::assert_rebind(self.address, "Rust MLDSA server")?;
        Ok(report)
    }
}

impl Drop for ServerOwner {
    fn drop(&mut self) {
        if self.owner.is_some() || self.core.is_some() {
            let _ = self.shutdown();
        }
    }
}

fn wait_exact(facts: &LocalFacts, expected: usize) -> Result<(), String> {
    let deadline = Instant::now() + IO;
    while facts.exact_exchanges.load(Ordering::SeqCst) < expected {
        if Instant::now() >= deadline {
            return Err("target did not acknowledge exact business exchange".to_owned());
        }
        thread::sleep(POLL);
    }
    Ok(())
}

/// Go logs carry the certificate verifier's error. A socket EOF alone cannot
/// satisfy the negative case; require entry into ML-DSA verification and its
/// failed certificate fallback, with no verified Reality handshake. The exact
/// Windows verifier error is accepted only with the server's `BadCertificate`
/// alert check in the final report; it is not itself an ML-DSA error type.
fn rejection_lines(log: &str) -> Vec<&str> {
    log.lines()
        .filter(|line| {
            (line.contains("x509:") && (line.contains("certificate") || line.contains("authority")))
                || (line.contains("common/retry: [Invalid algorithm specified.]")
                    && line.contains("common/retry: all retry attempts failed"))
        })
        .collect()
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "A single phase binds the explicit peer, server, target, key and evidence owners"
)]
fn go_phase(
    binary: &Path,
    directory: &Path,
    label: &str,
    server: &ServerOwner,
    target: &LocalOwner,
    attempts: &AtomicUsize,
    verify: Option<&[u8]>,
    negative: bool,
) -> Result<Value, String> {
    let phase_dir = directory.join(label);
    fs::create_dir(&phase_dir).map_err(err)?;
    let socks = SocketAddr::from((Ipv4Addr::LOCALHOST, local_port()?));
    let mut config: Value = serde_json::from_str(&go_client_json(
        socks,
        server.address,
        "reality",
        "none",
        None,
        &server.public_key,
    ))
    .map_err(err)?;
    config["log"]["loglevel"] = json!("debug");
    config["outbounds"]
        .as_array_mut()
        .ok_or("outbounds array missing")?
        .truncate(1);
    let reality = &mut config["outbounds"][0]["streamSettings"]["realitySettings"];
    reality["serverName"] = json!("localhost");
    reality["show"] = json!(true);
    reality["spiderX"] = json!("/?p=0-0&c=0-0&t=0-0&i=0-0&r=0-0");
    if let Some(verify) = verify {
        reality["mldsa65Verify"] = json!(base64url_nopad(verify));
    }
    let config_path = phase_dir.join("go-client.json");
    save(&config_path, &config)?;
    let config_sha256 = fixed_sha256(&fs::read_to_string(&config_path).map_err(err)?);
    let mut preflight = fixed::ManagedXray::spawn(
        binary,
        &config_path,
        phase_dir.join("preflight.log"),
        phase_dir.join("preflight-process.txt"),
        true,
    )?;
    let preflight_pid = preflight.pid();
    if !preflight.wait_for_exit(IO)?.success() {
        return Err("Xray Go config preflight failed".to_owned());
    }
    let mut peer = fixed::ManagedXray::spawn(
        binary,
        &config_path,
        phase_dir.join("client.log"),
        phase_dir.join("client-process.txt"),
        false,
    )?;
    let pid = peer.pid();
    let before_dials = attempts.load(Ordering::SeqCst);
    let before_accepts = target.facts.accepted.load(Ordering::SeqCst);
    let before_bytes = target.facts.upload_bytes.load(Ordering::SeqCst);
    let before_exact = target.facts.exact_exchanges.load(Ordering::SeqCst);
    let outcome = (|| {
        fixed::wait_for_server_ready(socks, &mut peer)?;
        let mut app = socks_connect(socks, target.address, &[])?;
        app.write_all(UP).map_err(err)?;
        if negative {
            app.set_read_timeout(Some(Duration::from_millis(100)))
                .map_err(err)?;
            let deadline = Instant::now() + IO;
            let mut response = [0; 128];
            loop {
                match app.read(&mut response) {
                    Ok(n) if n > 0 => {
                        return Err("wrong verify returned application bytes".to_owned());
                    }
                    Ok(_) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        ) => {}
                    Err(e) => return Err(err(e)),
                }
                let log = fs::read_to_string(phase_dir.join("client.log")).map_err(err)?;
                if !rejection_lines(&log).is_empty() {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(
                        "no certificate-verification rejection in bounded Go log window".to_owned(),
                    );
                }
                thread::sleep(POLL);
            }
        } else {
            let mut reply = vec![0; DOWN.len()];
            app.read_exact(&mut reply).map_err(err)?;
            if reply != DOWN {
                return Err("Go client downlink differs".to_owned());
            }
            app.write_all(ACK).map_err(err)?;
            wait_exact(&target.facts, before_exact + 1)?;
            // The target has finished both directions and fully closes now.
            // This exercises no one-direction EOF forwarding or late upload.
            let mut extra = Vec::new();
            app.read_to_end(&mut extra).map_err(err)?;
            if !extra.is_empty() {
                return Err("unexpected bytes after exact downlink".to_owned());
            }
        }
        Ok(())
    })();
    // Reap the precise held process before reading final logs/counters; Go
    // outbound retries cannot cross into the same-server recovery phase.
    let termination = peer.terminate().map(|status| status.code());
    let rebound = fixed::assert_rebind(socks, "Xray Go MLDSA SOCKS");
    let log = fs::read_to_string(phase_dir.join("client.log")).map_err(err)?;
    let dials = attempts.load(Ordering::SeqCst) - before_dials;
    let accepted = target.facts.accepted.load(Ordering::SeqCst) - before_accepts;
    let bytes = target.facts.upload_bytes.load(Ordering::SeqCst) - before_bytes;
    let exact = target.facts.exact_exchanges.load(Ordering::SeqCst) - before_exact;
    let rejected = rejection_lines(&log);
    let verification_entered =
        log.contains("is using ML-DSA-65 for cert's extra verification: true");
    let verified = log.contains("uConn.Verified: true");
    let checks = if negative {
        verification_entered
            && !rejected.is_empty()
            && !verified
            && dials == 0
            && accepted == 0
            && bytes == 0
            && exact == 0
    } else {
        verified
            && verification_entered == verify.is_some()
            && dials == 1
            && accepted == 1
            && bytes == UP.len()
            && exact == 1
    };
    let phase = json!({"label":label,"negative":negative,"pid":pid,"preflight_pid":preflight_pid,"preflight_exit_success":true,"config_sha256":config_sha256,"socks":socks.to_string(),"server":server.address.to_string(),
        "mldsa65_verify_configured":verify.is_some(),"mldsa65_verification_entered":verification_entered,"go_verified":verified,
        "go_certificate_verification_attempts":log.matches("is using ML-DSA-65 for cert's extra verification:").count(),
        "certificate_rejection_lines":rejected,"target_dials":dials,"target_connections":accepted,"target_upload_bytes":bytes,"exact_business_exchanges":exact,
        "drive_error":outcome.as_ref().err(),"process_reaped":termination.is_ok(),"termination_error":termination.as_ref().err(),"listener_rebound":rebound.is_ok(),"checks_pass":checks});
    save(&phase_dir.join("result.json"), &phase)?;
    outcome?;
    termination?;
    rebound?;
    if !checks {
        return Err(format!(
            "{label}: certificate/business assertions failed; see phase result"
        ));
    }
    Ok(phase)
}

fn report_json(report: &RealityServerRunReport) -> Value {
    json!({"accepted":report.accepted_connections(),"handshake_failures":report.handshake_failures(),"handshakes_cancelled":report.handshakes_cancelled(),
        "authenticated_started":report.authenticated_started(),"authenticated_completed":report.authenticated_completed(),"authenticated_failed":report.authenticated_failed(),"authenticated_cancelled":report.authenticated_cancelled(),
        "fallback_started":report.fallback_started(),"fallback_failed":report.fallback_failed(),"worker_panics":report.worker_panics(),
        "first_handshake_failure":report.first_handshake_failure(),"first_authenticated_failure":report.first_authenticated_failure()})
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep phase execution and all owner cleanup evidence in one auditable sequence"
)]
fn run_case(directory: &Path, mode: &str) -> Result<(), String> {
    let (binary, hash) = fixed::registered_peer(fixed::Peer::Xray)?;
    let mut observation = LocalOwner::spawn(Some(large_observation_config()?))?;
    let mut target = LocalOwner::spawn(None)?;
    let attempts = Arc::new(AtomicUsize::new(0));
    let mut server = ServerOwner::start(
        observation.address,
        target.address,
        Arc::clone(&attempts),
        directory,
    )?;
    let wrong_template =
        RealityCertificateTemplate::generate_with_mldsa65_seed(&[0x91; 32]).map_err(err)?;
    let wrong_verify = wrong_template
        .mldsa65_verify_key()
        .ok_or("alternate template missing key")?;
    if server.verify.len() != 1952 || wrong_verify.len() != 1952 || server.verify == wrong_verify {
        return Err("MLDSA key shape/distinction failed".to_owned());
    }
    save(
        &directory.join("case.json"),
        &json!({"schema":1,"direction":"xray-go-client-to-rust-server","case":mode,
        "execution":if server.control.is_some(){"CoreHost/shared-Reality-async"}else{"RealityVlessServer::from_plan/serve"},"peer_path":binary,"peer_sha256":hash,"source":std::env::var("WENEED_RAW_SOURCE").ok(),
        "server":server.address.to_string(),"observation":observation.address.to_string(),"target":target.address.to_string(),"server_mldsa65_seed_configured":true,
        "server_verify_key":base64url_nopad(&server.verify),"wrong_verify_key":base64url_nopad(wrong_verify),"wrong_verify_origin":"different valid 32-byte seed",
        "sni":"localhost","protected_ports":PROTECTED,"business_uplink_bytes":UP.len(),"business_downlink_bytes":DOWN.len(),"half_close_asserted":false}),
    )?;
    let mut phases = Vec::new();
    let drive = (|| {
        let verify = match mode {
            "wrong" => Some(wrong_verify),
            "legacy" => None,
            _ => Some(server.verify.as_slice()),
        };
        phases.push(go_phase(
            &binary,
            directory,
            mode,
            &server,
            &target,
            &attempts,
            verify,
            mode == "wrong",
        )?);
        if mode == "wrong" {
            phases.push(go_phase(
                &binary,
                directory,
                "recovery",
                &server,
                &target,
                &attempts,
                Some(&server.verify),
                false,
            )?);
        }
        Ok::<(), String>(())
    })();
    let server_result = server.shutdown();
    let target_result = target.shutdown();
    let observation_result = observation.shutdown();
    let flights = observation.facts.flight_bytes.lock().map_err(err)?.clone();
    let report = server_result.as_ref().ok();
    let report_ok = report.is_some_and(|r| {
        r.worker_panics() == 0
            && r.fallback_started() == 0
            && r.authenticated_started() == 1
            && r.authenticated_completed() == 1
            && r.authenticated_failed() == 0
            && r.authenticated_cancelled() == 0
            && (if mode == "wrong" {
                r.handshake_failures() > 0
                    && r.first_handshake_failure().is_some_and(|failure| {
                        failure.contains("received fatal alert: BadCertificate")
                    })
            } else {
                r.handshake_failures() == 0
            })
    });
    let observation_ok = !flights.is_empty() && flights.iter().all(|bytes| *bytes > 32 * 1024);
    let pass = drive.is_ok()
        && server_result.is_ok()
        && target_result.is_ok()
        && observation_result.is_ok()
        && report_ok
        && observation_ok;
    save(
        &directory.join("result.json"),
        &json!({"schema":1,"status":if pass {"pass"} else {"fail"},"case":mode,"peer_sha256":hash,
        "phases":phases,"same_server_recovery":mode == "wrong" && drive.is_ok(),"server":report.map(report_json),
        "drive_error":drive.as_ref().err(),"server_cleanup_error":server_result.as_ref().err(),"target_cleanup_error":target_result.as_ref().err(),"observation_cleanup_error":observation_result.as_ref().err(),
        "server_joined":server.owner.is_none() && server.core.is_none(),"target_joined":target.owner.is_none(),"observation_joined":observation.owner.is_none(),
        "async_snapshot":server.control.as_ref().and_then(CoreControl::native_vless_server_snapshot).map(|s|json!({
            "tasks_started":s.tasks_started,"tasks_finished":s.tasks_finished,"tasks_joined":s.tasks_joined,
            "active":s.active,"handshakes":s.handshakes,"bridge_submitted":s.bridge_submitted,"bridge_finished":s.bridge_finished,
            "cpu":s.reality.as_ref().and_then(|r|r.cpu.as_ref()).map(|c|json!({"submitted":c.submitted,"finished":c.finished,
                "queued":c.queued,"active":c.active,"inflight":c.inflight,"worker_alive":c.worker_alive,"panics":c.panics})),
        })),
        "observation_flight_bytes":flights,"genuine_large_tls_observation":observation_ok,"server_report_checks_pass":report_ok}),
    )?;
    drive?;
    server_result?;
    target_result?;
    observation_result?;
    if !pass {
        return Err("server report or observation assertions failed; see result.json".to_owned());
    }
    Ok(())
}

#[test]
#[ignore = "requires Xray Go peer via XRAY_BIN and explicit fresh WENEED_MLDSA_REVERSE_DIR / WENEED_MLDSA_REVERSE_CASE"]
fn registered_mldsa65_reverse() {
    let run = || -> Result<(), String> {
        let mode = selected("WENEED_MLDSA_REVERSE_CASE", &["valid", "wrong", "legacy"])?;
        let directory = PathBuf::from(
            std::env::var_os("WENEED_MLDSA_REVERSE_DIR").ok_or("WENEED_MLDSA_REVERSE_DIR required")?,
        )
        .join("fixture");
        fs::create_dir(&directory).map_err(err)?;
        let result = run_case(&directory, &mode);
        if let Err(error) = &result {
            save(
                &directory.join("failure.json"),
                &json!({"case":mode,"error":error}),
            )?;
        }
        result
    };
    if let Err(error) = run() {
        panic!("{error}");
    }
}
