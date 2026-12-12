// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Server-initiated close must own request delivery and not require peer close.

use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use tokio::{sync::Notify, sync::oneshot, time::timeout};

use weneed_h3_transport::{
    client::{H3ClientConnection, recv_full_body},
    endpoint::{H3EndpointOwner, bounded, immediate_rebind, join_task, join_task_within},
    error::{H3Error, protocol_violation},
    h3, h3_quinn,
    interop::{REQUEST_BODY, RESPONSE_BODY, SERVER_NAME, interop_request, interop_response},
    server::H3ServerConnection,
    task_runtime::{LiveCounts, Snapshot, TrackedRuntime},
};

use super::{LOOPBACK_TIMEOUT, localhost_tls, loopback_addr};

#[path = "local_shutdown_peer_close.rs"]
mod peer_close;

#[tokio::test(flavor = "current_thread")]
async fn local_server_shutdown_finishes_with_live_client_parent() {
    let observed = timeout(LOOPBACK_TIMEOUT, run_close_case(false))
        .await
        .expect("local close case exceeded its original whole-test budget")
        .expect("local close fixture and cleanup must succeed");
    assert!(
        observed.response_result.is_ok(),
        "response must finish normally: {:?}",
        observed.response_result
    );
    assert!(
        observed.shutdown.is_ok(),
        "server stop must finish while the client still owns its H3 sender: {:?}",
        observed.shutdown
    );
    assert!(observed.close_deadline_available);
}

#[tokio::test(flavor = "current_thread")]
async fn local_server_shutdown_preserves_delayed_response_tail() {
    let observed = timeout(LOOPBACK_TIMEOUT, run_close_case(true))
        .await
        .expect("delayed response case exceeded its original whole-test budget")
        .expect("delayed response fixture and cleanup must succeed");
    assert!(observed.held_response_bytes > 0);
    assert!(
        !observed.response_finished_while_held,
        "response finish returned while its actual UDP delivery was withheld"
    );
    assert!(
        observed.response_result.is_ok(),
        "released response must finish normally: {:?}",
        observed.response_result
    );
    assert!(
        observed.shutdown.is_ok(),
        "server stop must finish after the delayed response is delivered: {:?}",
        observed.shutdown
    );
    assert!(observed.close_deadline_available);
}

#[derive(Debug)]
struct CloseObservation {
    response_result: Result<(), H3Error>,
    shutdown: Result<(), H3Error>,
    peer_close_before_shutdown: Option<quinn::ConnectionError>,
    close_deadline_available: bool,
    response_finished_while_held: bool,
    held_response_bytes: usize,
}

struct ServerBarriers {
    request_ready: oneshot::Sender<()>,
    send_response: oneshot::Receiver<()>,
    response_finished: oneshot::Sender<bool>,
    stop: oneshot::Receiver<()>,
}

async fn close_server(
    owner: H3EndpointOwner,
    counts: Arc<LiveCounts>,
    response: Bytes,
    barriers: ServerBarriers,
) -> Result<CloseObservation, H3Error> {
    let mut connection = H3ServerConnection::accept(&owner, &counts).await?;
    let quic = connection.quic_handle();
    let mut request = connection.recv_request(&counts).await?;
    assert_eq!(request.recv_full_body().await?, REQUEST_BODY);
    let _ = barriers.request_ready.send(());
    barrier("allow server response", barriers.send_response).await?;
    let response_result = request.respond(interop_response()?, response).await;
    let response_ok = response_result.is_ok();
    let _ = barriers.response_finished.send(response_ok);
    barrier("request local server stop", barriers.stop).await?;
    let peer_close_before_shutdown = quic.close_reason();
    let shutdown = connection.shutdown().await;
    let close_deadline_available = quic.close_deadline().is_some();
    drop(quic);
    let address = owner.close_and_drain().await?;
    immediate_rebind(address)?;
    Ok(CloseObservation {
        response_result,
        shutdown,
        peer_close_before_shutdown,
        close_deadline_available,
        response_finished_while_held: false,
        held_response_bytes: 0,
    })
}

async fn barrier<T>(step: &'static str, receiver: oneshot::Receiver<T>) -> Result<T, H3Error> {
    bounded(step, receiver)
        .await?
        .map_err(|_| protocol_violation(format!("{step}: sender disappeared")))
}

// The two cases share exactly the endpoint, request and cleanup path. The second
// case adds only a one-shot gate on real server-to-client UDP delivery.
async fn run_close_case(delay_response: bool) -> Result<CloseObservation, H3Error> {
    let counts = Arc::new(LiveCounts::default());
    let (server_config, client_config) = localhost_tls()?;
    let server_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::server(loopback_addr(), server_config, &counts, &server_runtime)?;
    let server_address = owner.local_addr()?;
    let gate = Arc::new(ResponseGate::default());
    let (address, relay) = if delay_response {
        let front = tokio::net::UdpSocket::bind(loopback_addr()).await?;
        let back = tokio::net::UdpSocket::bind(loopback_addr()).await?;
        let address = front.local_addr()?;
        let gate = Arc::clone(&gate);
        let task =
            tokio::spawn(async move { relay_response(front, back, server_address, gate).await });
        (address, Some(task))
    } else {
        (server_address, None)
    };
    let response = if delay_response {
        Bytes::from(
            (0..32_768)
                .map(|offset| u8::try_from(offset % 251).expect("bounded pattern byte"))
                .collect::<Vec<_>>(),
        )
    } else {
        Bytes::from_static(RESPONSE_BODY)
    };
    let (ready_send, ready_receive) = oneshot::channel();
    let (response_send, response_receive) = oneshot::channel();
    let (finished_send, mut finished_receive) = oneshot::channel();
    let (stop_send, stop_receive) = oneshot::channel();
    let mut stop_send = Some(stop_send);
    let server_counts = Arc::clone(&counts);
    let server_response = response.clone();
    let server_task = tokio::spawn(async move {
        close_server(
            owner,
            server_counts,
            server_response,
            ServerBarriers {
                request_ready: ready_send,
                send_response: response_receive,
                response_finished: finished_send,
                stop: stop_receive,
            },
        )
        .await
    });
    let (client, client_owner, mut stream) = open_request(address, client_config, &counts).await?;
    barrier("server request received", ready_receive).await?;

    gate.holding.store(delay_response, Ordering::Release);
    let _ = response_send.send(());
    let response_finished_while_held = if delay_response {
        release_response(
            &gate,
            &mut finished_receive,
            stop_send.take().expect("one local stop trigger"),
        )
        .await?
    } else {
        false
    };
    let head = bounded("regression response HEADERS", stream.recv_response()).await??;
    assert_eq!(head.status(), http::StatusCode::OK);
    assert_eq!(recv_full_body(&mut stream).await?, response.as_ref());
    drop(stream);
    if !delay_response {
        barrier("response delivery completed", finished_receive).await?;
        assert!(
            client.close_reason().is_none(),
            "client parent closed before server stop"
        );
        let _ = stop_send.take().expect("one local stop trigger").send(());
    }

    // Keep the client's original H3 sender alive through the entire server stop.
    // Even a red shutdown result is retained until both owned endpoints close.
    let mut observed =
        join_task_within("local shutdown server", server_task, LOOPBACK_TIMEOUT).await?;
    client.close().await?;
    let address = client_owner.close_and_drain().await?;
    immediate_rebind(address)?;
    if let Some(relay) = relay {
        gate.stop.notify_one();
        join_task("response gate relay", relay).await?;
    }
    assert_eq!(counts.snapshot(), Snapshot::ZERO);
    observed.response_finished_while_held = response_finished_while_held;
    observed.held_response_bytes = gate.held_bytes.load(Ordering::Acquire);
    Ok(observed)
}

type ResponseStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn open_request(
    address: SocketAddr,
    config: quinn::ClientConfig,
    counts: &Arc<LiveCounts>,
) -> Result<(H3ClientConnection, H3EndpointOwner, ResponseStream), H3Error> {
    let runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::client(loopback_addr(), config, counts, &runtime)?;
    let client = H3ClientConnection::connect(&owner, address, SERVER_NAME, counts).await?;
    let mut sender = client.send_request_handle();
    let stream = send_request(&mut sender, address).await?;
    Ok((client, owner, stream))
}

async fn send_request(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    address: SocketAddr,
) -> Result<ResponseStream, H3Error> {
    let authority = format!("{SERVER_NAME}:{}", address.port());
    let mut stream = bounded(
        "regression request HEADERS",
        sender.send_request(interop_request(&authority)?),
    )
    .await??;
    bounded(
        "regression request DATA",
        stream.send_data(Bytes::from_static(REQUEST_BODY)),
    )
    .await??;
    bounded("regression request FIN", stream.finish()).await??;
    Ok(stream)
}

async fn release_response(
    gate: &ResponseGate,
    finished: &mut oneshot::Receiver<bool>,
    stop: oneshot::Sender<()>,
) -> Result<bool, H3Error> {
    bounded("actual server UDP held", gate.packet_held.notified()).await?;
    let early = response_finished(finished)?;
    // Stop is requested before delivery resumes. A correct response owner still
    // awaits confirmation, so local close cannot discard the withheld tail.
    let _ = stop.send(());
    gate.holding.store(false, Ordering::Release);
    gate.release.notify_one();
    Ok(early)
}

fn response_finished(finished: &mut oneshot::Receiver<bool>) -> Result<bool, H3Error> {
    match finished.try_recv() {
        Ok(finished) => Ok(finished),
        Err(oneshot::error::TryRecvError::Empty) => Ok(false),
        Err(oneshot::error::TryRecvError::Closed) => {
            Err(protocol_violation("server response owner disappeared"))
        }
    }
}

#[derive(Default)]
struct ResponseGate {
    holding: AtomicBool,
    packet_held: Notify,
    release: Notify,
    stop: Notify,
    held_bytes: AtomicUsize,
}

async fn relay_response(
    front: tokio::net::UdpSocket,
    back: tokio::net::UdpSocket,
    server: SocketAddr,
    gate: Arc<ResponseGate>,
) -> Result<(), H3Error> {
    let mut client = None;
    let mut outgoing = vec![0_u8; 65_535];
    let mut incoming = vec![0_u8; 65_535];
    let mut held = VecDeque::<Vec<u8>>::new();
    loop {
        if !gate.holding.load(Ordering::Acquire) {
            while let Some(bytes) = held.pop_front() {
                let peer =
                    client.ok_or_else(|| protocol_violation("relay lacks client address"))?;
                front.send_to(&bytes, peer).await?;
            }
        }
        tokio::select! {
            biased;
            () = gate.stop.notified() => return Ok(()),
            () = gate.release.notified() => {},
            received = front.recv_from(&mut outgoing) => {
                let (length, peer) = received?;
                client = Some(peer);
                back.send_to(&outgoing[..length], server).await?;
            }
            received = back.recv_from(&mut incoming) => {
                let (length, peer) = received?;
                if peer != server {
                    return Err(protocol_violation("unexpected server-side relay address"));
                }
                if gate.holding.load(Ordering::Acquire) {
                    if held.len() == 128 {
                        return Err(protocol_violation("response gate reached its packet bound"));
                    }
                    held.push_back(incoming[..length].to_vec());
                    gate.held_bytes.fetch_add(length, Ordering::AcqRel);
                    gate.packet_held.notify_one();
                } else {
                    let peer = client.ok_or_else(|| protocol_violation("relay lacks client address"))?;
                    front.send_to(&incoming[..length], peer).await?;
                }
            }
        }
    }
}
