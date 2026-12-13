// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test-owned real WS + production Encryption/VLESS peer with a response gate.
//! It is deliberately not counted as a formal Core server or target-routing run.
use super::*;

pub(super) const ESTABLISH: Duration = Duration::from_secs(1);

pub(super) enum Command {
    Reply { request: Vec<u8>, response: Vec<u8> },
    ObserveCancellation,
}

pub(super) struct ControlledPeer {
    pub(super) address: SocketAddr,
    pub(super) seen: mpsc::Receiver<usize>,
    commands: std::collections::VecDeque<tokio::sync::oneshot::Sender<Command>>,
    stop: CancellationToken,
    owner: Option<JoinHandle<()>>,
}

impl ControlledPeer {
    pub(super) fn start(case: Case, certificates: &Certificates, sessions: usize) -> Self {
        Self::with_prefix_gate(case, certificates, sessions, false)
    }

    pub(super) fn start_with_first_prefix_held(case: Case, certificates: &Certificates) -> Self {
        Self::with_prefix_gate(case, certificates, 2, true)
    }

    fn with_prefix_gate(
        case: Case,
        certificates: &Certificates,
        sessions: usize,
        hold_prefix: bool,
    ) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let plan =
            parse_native_config_json(&server_value(case, address, certificates, false).to_string())
                .unwrap();
        let inbound = VlessInboundRuntime::from_plan(plan.inbounds()[0].vless().unwrap()).unwrap();
        let crypto =
            ServerEncryptionRuntime::from_plan(plan.inbounds()[0].vless().unwrap().decryption())
                .unwrap()
                .unwrap();
        let mut commands = std::collections::VecDeque::new();
        let mut receivers = Vec::new();
        for _ in 0..sessions {
            let (tx, rx) = tokio::sync::oneshot::channel();
            commands.push_back(tx);
            receivers.push(rx);
        }
        let (seen_tx, seen) = mpsc::channel();
        let stop = CancellationToken::new();
        let owner_stop = stop.clone();
        let owner = thread::spawn(move || {
            runtime().block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            for (sequence, command) in receivers.into_iter().enumerate() {
                let run = async {
                    let (socket, _) = listener.accept().await.unwrap(); let deadline = Instant::now() + BOUND;
                    let mut ws_options = options(); ws_options.max_early_data = crate::ws_transport::WS_MAX_EARLY_DATA;
                    let ws = server_upgrade(socket, ws_options, deadline, CancellationToken::new()).await.unwrap();
                    let (mut ws, maintenance) = shared_with_maintenance(ws);
                    let buffers = EncryptionServerBufferState::new(); let cancel = CancellationToken::new();
                    if hold_prefix && sequence == 0 {
                        {
                            // The production handshake authenticates the whole
                            // real client flight/padding before reaching this
                            // distinct server-prefix application write gate.
                            let mut gate = PrefixGate { io: ws, seen: Some((seen_tx.clone(), sequence)) };
                            let attempt = encryption_server_handshake(&mut gate, &crypto, Some(deadline), &cancel, &buffers);
                            tokio::select! {
                                result = attempt => panic!("server prefix gate completed unexpectedly: {result:?}"),
                                command = command => assert!(matches!(command.unwrap(), Command::ObserveCancellation)),
                                () = maintenance => unreachable!(),
                            }
                        }
                        assert_eq!(buffers.snapshot().handshake_capacity, 0);
                        return;
                    }
                    let serve = async {
                        let (established, _) = encryption_server_handshake(&mut ws, &crypto, Some(deadline), &cancel, &buffers).await.unwrap();
                        let EncryptedServerHalves { mut reader, mut writer } = split_encrypted_session(ws, established, &buffers).unwrap();
                        let parsed = read_encrypted_request(&mut reader, &inbound, Some(deadline), &cancel, &buffers).await.unwrap();
                        assert_eq!(parsed.request.request().destination().unwrap().port, 443);
                        seen_tx.send(sequence).unwrap();
                        match tokio::time::timeout(BOUND, command).await.unwrap().unwrap() {
                            Command::Reply { request, response } => {
                                let mut received = parsed.uplink_prefix;
                                while received.len() < request.len() { let mut bytes = [0; 256]; let count = reader.read(&mut bytes).await.unwrap(); assert!(count > 0); received.extend_from_slice(&bytes[..count]); }
                                assert_eq!(received, request, "request replayed or reordered while response was held");
                                send_encrypted_response(&mut writer, parsed.request, None, &cancel).await.unwrap();
                                writer.write_all(&response).await.unwrap(); writer.flush().await.unwrap();
                                let mut tail = Vec::new(); reader.read_to_end(&mut tail).await.unwrap(); assert_eq!(tail, [] as [u8; 0]); writer.shutdown().await.unwrap();
                            }
                            Command::ObserveCancellation => {
                                assert_eq!(parsed.uplink_prefix, [] as [u8; 0]); let mut byte = [0];
                                assert!(!matches!(reader.read(&mut byte).await, Ok(count) if count > 0), "cancelled empty request was replayed");
                            }
                        }
                        drop(reader); drop(writer);
                    };
                    tokio::select! { () = serve => {}, () = maintenance => unreachable!() }
                    let state = buffers.snapshot(); assert_eq!((state.handshake_capacity, state.header_capacity, state.fill_capacity, state.facade_capacity, state.codec_capacity), (0,0,0,0,0));
                };
                tokio::select! { biased; () = owner_stop.cancelled() => return, () = run => {} }
            }
        });
        });
        Self {
            address,
            seen,
            commands,
            stop,
            owner: Some(owner),
        }
    }

    pub(super) fn send(&mut self, command: Command) {
        self.commands
            .pop_front()
            .unwrap()
            .send(command)
            .unwrap_or_else(|_| panic!("controlled crypto peer ended before command"));
    }

    pub(super) fn join(mut self) {
        self.owner.take().unwrap().join().unwrap();
        assert!(TcpListener::bind(self.address).is_ok());
    }
}

struct PrefixGate<T> {
    io: T,
    seen: Option<(mpsc::Sender<usize>, usize)>,
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixGate<T> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        output: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_read(cx, output)
    }
}
impl<T: Unpin> tokio::io::AsyncWrite for PrefixGate<T> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _input: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if let Some((sender, sequence)) = self.get_mut().seen.take() {
            sender.send(sequence).unwrap();
        }
        std::task::Poll::Pending
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Pending
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Pending
    }
}

impl Drop for ControlledPeer {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(owner) = self.owner.take() {
            let _ = owner.join();
        }
    }
}

pub(super) fn short_budget_client(
    case: Case,
    peer: SocketAddr,
    certificates: &Certificates,
) -> CoreInstance {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_millis(500), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, ESTABLISH, poll).unwrap();
    let listener = SocksListenerPolicy::new(8, 16, poll, BOUND, session).unwrap();
    let policy = CoreHostPolicy::new(1, listener, poll, poll, BOUND)
        .and_then(|policy| {
            policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
        })
        .unwrap();
    let reserve = crate::test_ports::reserve_v4_tcp().unwrap();
    let value = client_value(
        case,
        reserve.local_addr().unwrap(),
        peer,
        certificates,
        false,
    );
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    drop(reserve);
    CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform(), policy)
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

pub(super) fn hold_past_budget(socket: &TcpStream) {
    thread::sleep(ESTABLISH + Duration::from_millis(150));
    socket
        .set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    let mut byte = [0];
    let result = socket.peek(&mut byte);
    assert!(
        matches!(result, Err(ref error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)),
        "established connection ended at the expired establishment budget: {result:?}"
    );
    bounded(socket);
}
