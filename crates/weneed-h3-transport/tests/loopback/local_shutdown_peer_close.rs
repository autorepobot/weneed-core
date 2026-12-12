// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Drop client datagrams at the send boundary until its explicit peer close.
//! No response ACK can have entered the OS socket before that close begins.

use std::{
    future::poll_fn,
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use quinn::{AsyncUdpSocket, Runtime, UdpPoller, udp};
use tokio::{sync::Notify, sync::oneshot, task::JoinHandle, time::timeout};

use weneed_h3_transport::{
    client::recv_full_body,
    endpoint::{H3EndpointOwner, bounded, immediate_rebind, join_task, join_task_within},
    error::H3Error,
    h3, h3_quinn,
    interop::{RESPONSE_BODY, SERVER_NAME},
    task_runtime::{LiveCounts, LiveGuard, Snapshot, TrackedRuntime},
};

use super::{
    CloseObservation, LOOPBACK_TIMEOUT, ServerBarriers, barrier, close_server, localhost_tls,
    loopback_addr, response_finished, send_request,
};

#[tokio::test(flavor = "current_thread")]
async fn peer_h3_no_error_completes_response_with_ack_withheld() {
    let observed = timeout(
        LOOPBACK_TIMEOUT,
        run_peer_close(h3::error::Code::H3_NO_ERROR.value()),
    )
    .await
    .expect("peer close case exceeded the original whole-test budget")
    .expect("peer close fixture and cleanup must succeed");
    print_observation(&observed);
    assert!(observed.dropped_datagrams > 0);
    assert!(!observed.finished_before_peer_close);
    assert!(observed.server.response_result.is_ok());
    assert!(observed.server.shutdown.is_ok());
    assert!(matches!(
        observed.server.peer_close_before_shutdown,
        Some(quinn::ConnectionError::ApplicationClosed(close))
            if close.error_code.into_inner() == h3::error::Code::H3_NO_ERROR.value()
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn peer_error_close_is_not_normal_response_completion() {
    let code = h3::error::Code::H3_GENERAL_PROTOCOL_ERROR.value();
    let observed = timeout(LOOPBACK_TIMEOUT, run_peer_close(code))
        .await
        .expect("peer error case exceeded the original whole-test budget")
        .expect("peer error fixture and cleanup must succeed");
    print_observation(&observed);
    assert!(observed.dropped_datagrams > 0);
    assert!(!observed.finished_before_peer_close);
    assert_eq!(response_close_code(&observed.server.response_result), Some(code));
    assert!(observed.server.shutdown.is_err());
    assert!(matches!(
        observed.server.peer_close_before_shutdown,
        Some(quinn::ConnectionError::ApplicationClosed(close))
            if close.error_code.into_inner() == code
    ));
}

fn response_close_code(result: &Result<(), H3Error>) -> Option<u64> {
    match result {
        Err(H3Error::Connection(quinn::ConnectionError::ApplicationClosed(close))) => {
            Some(close.error_code.into_inner())
        }
        Err(H3Error::H3SendCompletion(
            h3::quic::StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error:
                    h3::quic::ConnectionErrorIncoming::ApplicationClose { error_code },
            },
        )) => Some(*error_code),
        _ => None,
    }
}

struct PeerCloseObservation {
    server: CloseObservation,
    dropped_datagrams: usize,
    finished_before_peer_close: bool,
}

fn print_observation(observed: &PeerCloseObservation) {
    eprintln!(
        "H3_PEER_CLOSE|dropped_client_datagrams={}|finish_before_close={}|response={:?}|peer_close_before_shutdown={:?}|shutdown={:?}",
        observed.dropped_datagrams,
        observed.finished_before_peer_close,
        observed.server.response_result,
        observed.server.peer_close_before_shutdown,
        observed.server.shutdown,
    );
}

async fn run_peer_close(code: u64) -> Result<PeerCloseObservation, H3Error> {
    let counts = Arc::new(LiveCounts::default());
    let (server_config, client_config) = localhost_tls()?;
    let runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::server(loopback_addr(), server_config, &counts, &runtime)?;
    let address = owner.local_addr()?;
    let (ready_send, ready_receive) = oneshot::channel();
    let (response_send, response_receive) = oneshot::channel();
    let (finished_send, mut finished_receive) = oneshot::channel();
    let (stop_send, stop_receive) = oneshot::channel();
    let server_counts = Arc::clone(&counts);
    let server = tokio::spawn(async move {
        close_server(
            owner,
            server_counts,
            Bytes::from_static(RESPONSE_BODY),
            ServerBarriers {
                request_ready: ready_send,
                send_response: response_receive,
                response_finished: finished_send,
                stop: stop_receive,
            },
        )
        .await
    });
    let gate = Arc::new(TransmitGate::default());
    let mut client =
        ClosingClient::connect(address, client_config, &counts, Arc::clone(&gate)).await?;
    let mut stream = send_request(&mut client.sender, address).await?;
    barrier("peer-close request received", ready_receive).await?;
    gate.blocked.store(true, Ordering::Release);
    let _ = response_send.send(());
    let head = bounded("peer-close response HEADERS", stream.recv_response()).await??;
    assert_eq!(head.status(), http::StatusCode::OK);
    assert_eq!(recv_full_body(&mut stream).await?, RESPONSE_BODY);
    drop(stream);
    bounded(
        "actual client ACK transmission dropped",
        gate.dropped.notified(),
    )
    .await?;
    let finished_before_peer_close = response_finished(&mut finished_receive)?;
    // This current-thread test opens the gate and closes QUIC synchronously,
    // without letting an ACK timer run between those actions. Earlier ACK sends
    // returned Ok at the gate and never reached the UDP socket.
    client.close(code).await?;
    let _ = stop_send.send(());
    let server = join_task_within("peer-close server", server, LOOPBACK_TIMEOUT).await?;
    assert_eq!(counts.snapshot(), Snapshot::ZERO);
    Ok(PeerCloseObservation {
        server,
        dropped_datagrams: gate.dropped_datagrams.load(Ordering::Acquire),
        finished_before_peer_close,
    })
}

struct ClosingClient {
    endpoint: quinn::Endpoint,
    runtime: Arc<TrackedRuntime>,
    connection: quinn::Connection,
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver: JoinHandle<Result<(), H3Error>>,
    endpoint_guard: LiveGuard,
    connection_guard: LiveGuard,
    gate: Arc<TransmitGate>,
    address: SocketAddr,
}

impl ClosingClient {
    async fn connect(
        server: SocketAddr,
        config: quinn::ClientConfig,
        counts: &Arc<LiveCounts>,
        gate: Arc<TransmitGate>,
    ) -> Result<Self, H3Error> {
        let socket = UdpSocket::bind(loopback_addr())?;
        let address = socket.local_addr()?;
        let runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
        let socket = Arc::new(GatedTransmitSocket {
            inner: runtime.wrap_udp_socket(socket)?,
            gate: Arc::clone(&gate),
        });
        let runtime_handle: Arc<dyn Runtime> = runtime.clone();
        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            runtime_handle,
        )?;
        let endpoint_guard = LiveCounts::guard(&counts.endpoints);
        endpoint.set_default_client_config(config);
        let connection = bounded(
            "ACK gate client connect",
            endpoint.connect(server, SERVER_NAME)?,
        )
        .await??;
        let connection_guard = LiveCounts::guard(&counts.connections);
        let (mut driver, sender) = bounded(
            "ACK gate HTTP/3 setup",
            h3::client::new(h3_quinn::Connection::new(connection.clone())),
        )
        .await??;
        let task_guard = LiveCounts::guard(&counts.tasks);
        let driver = tokio::spawn(async move {
            let _guard = task_guard;
            let error = poll_fn(|context| driver.poll_close(context)).await;
            if error.is_h3_no_error() {
                Ok(())
            } else {
                Err(error.into())
            }
        });
        Ok(Self {
            endpoint,
            runtime,
            connection,
            sender,
            driver,
            endpoint_guard,
            connection_guard,
            gate,
            address,
        })
    }

    async fn close(self, code: u64) -> Result<(), H3Error> {
        self.gate.blocked.store(false, Ordering::Release);
        self.connection.close(
            quinn::VarInt::from_u64(code).expect("HTTP/3 close code fits QUIC varint"),
            b"client completed response while ACK was withheld",
        );
        drop(self.sender);
        let driver = join_task("ACK gate client driver", self.driver).await;
        drop(self.connection);
        drop(self.connection_guard);
        let idle = bounded("ACK gate client wait_idle", self.endpoint.wait_idle()).await;
        drop(self.endpoint);
        drop(self.endpoint_guard);
        self.runtime.drain().await?;
        let rebind = immediate_rebind(self.address);
        driver?;
        idle?;
        rebind?;
        Ok(())
    }
}

#[derive(Debug, Default)]
struct TransmitGate {
    blocked: AtomicBool,
    dropped_datagrams: AtomicUsize,
    dropped: Notify,
}

#[derive(Debug)]
struct GatedTransmitSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    gate: Arc<TransmitGate>,
}

impl AsyncUdpSocket for GatedTransmitSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &udp::Transmit<'_>) -> io::Result<()> {
        if self.gate.blocked.load(Ordering::Acquire) {
            self.gate.dropped_datagrams.fetch_add(1, Ordering::AcqRel);
            self.gate.dropped.notify_one();
            Ok(())
        } else {
            self.inner.try_send(transmit)
        }
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(context, buffers, metadata)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
