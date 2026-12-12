// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use quinn::{AsyncUdpSocket, Connection, Endpoint, Runtime, TokioRuntime, UdpPoller};
use tokio::time::timeout;

use super::{SERVER_NAME, localhost_tls, loopback_addr};

const DEADLINE: Duration = Duration::from_secs(8);
const NO_PATH_RESPONSE: Duration = Duration::from_millis(200);

fn address(octet: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, octet)
}

fn socket(octet: u8) -> UdpSocket {
    let socket = UdpSocket::bind((address(octet), 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    socket
}

struct Fixture {
    server: Endpoint,
    client: Endpoint,
    original_socket: UdpSocket,
    policy_calls: Arc<Mutex<Vec<SocketAddr>>>,
    acl: bool,
}

impl Fixture {
    fn new(client_ip: u8, acl: bool) -> Self {
        let (mut server_config, client_config) = localhost_tls().unwrap();
        let policy_calls = Arc::new(Mutex::new(Vec::new()));
        if acl {
            let reported = Arc::clone(&policy_calls);
            server_config.peer_address_policy(move |peer| {
                reported.lock().unwrap().push(peer);
                peer.ip() != address(3)
            });
        } else {
            server_config.validate_migrated_peer_address(true);
        }
        let server = Endpoint::server(server_config, loopback_addr()).unwrap();
        let original_socket = socket(client_ip);
        let mut client = Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            original_socket.try_clone().unwrap(),
            Arc::new(TokioRuntime),
        )
        .unwrap();
        client.set_default_client_config(client_config);
        Self {
            server,
            client,
            original_socket,
            policy_calls,
            acl,
        }
    }

    async fn connect(&self) -> (Connection, Connection) {
        let server = async {
            let incoming = self.server.accept().await.unwrap();
            assert_eq!(incoming.remote_address_validated(), self.acl);
            incoming.await.unwrap()
        };
        let client = self
            .client
            .connect(self.server.local_addr().unwrap(), SERVER_NAME)
            .unwrap();
        let (server, client) = timeout(DEADLINE, async { tokio::join!(server, client) })
            .await
            .expect("TLS after initial address proof");
        (server, client.unwrap())
    }

    fn calls_from(&self, octet: u8) -> usize {
        self.policy_calls
            .lock()
            .unwrap()
            .iter()
            .filter(|peer| peer.ip() == address(octet))
            .count()
    }
}

async fn send(connection: &Connection, body: &[u8]) {
    let mut stream = connection.open_uni().await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.finish().unwrap();
}

async fn read(connection: &Connection, body: &[u8], source: SocketAddr) {
    let mut stream = timeout(DEADLINE, connection.accept_uni())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        connection.remote_address(),
        source,
        "path committed before application admission"
    );
    assert_eq!(
        timeout(DEADLINE, stream.read_to_end(body.len()))
            .await
            .unwrap()
            .unwrap(),
        body
    );
}

#[tokio::test(flavor = "current_thread")]
async fn peer_address_policy_requires_initial_proof_and_commits_validated_migration() {
    let fixture = Fixture::new(1, true);
    let (server, client) = fixture.connect().await;
    let original = fixture.original_socket.local_addr().unwrap();
    send(&client, b"initial").await;
    read(&server, b"initial", original).await;

    let allowed = socket(2);
    let allowed_addr = allowed.local_addr().unwrap();
    fixture.client.rebind(allowed).unwrap();
    send(&client, b"allowed IP").await;
    read(&server, b"allowed IP", allowed_addr).await;
    assert_eq!(fixture.calls_from(2), 1);

    let rebound = socket(2);
    let rebound_addr = rebound.local_addr().unwrap();
    fixture.client.rebind(rebound).unwrap();
    send(&client, b"same IP new port").await;
    read(&server, b"same IP new port", rebound_addr).await;
    assert_eq!(fixture.calls_from(2), 1);

    fixture.client.rebind(socket(3)).unwrap();
    send(&client, b"denied before application").await;
    let error = timeout(DEADLINE, server.accept_uni())
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error, quinn::ConnectionError::TransportError(_)),
        "{error}"
    );
    assert!(
        error.to_string().contains("peer address not admitted"),
        "{error}"
    );
    assert_eq!(server.remote_address(), rebound_addr);
    assert_eq!(fixture.calls_from(3), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn peer_address_policy_drops_denied_initial_datagrams_before_accept() {
    let fixture = Fixture::new(3, true);
    let connecting = fixture
        .client
        .connect(fixture.server.local_addr().unwrap(), SERVER_NAME)
        .unwrap();
    let (client, server) = tokio::join!(
        timeout(NO_PATH_RESPONSE, connecting),
        timeout(NO_PATH_RESPONSE, fixture.server.accept()),
    );
    assert!(client.is_err(), "client received a handshake or refusal");
    assert!(server.is_err(), "denied peer appeared in the accept queue");
    assert!(fixture.calls_from(3) > 0);
}

#[tokio::test(flavor = "current_thread")]
async fn peer_address_policy_keeps_the_old_path_when_the_candidate_cannot_prove_reachability() {
    let fixture = Fixture::new(1, true);
    let (server, client) = fixture.connect().await;
    let original = fixture.original_socket.local_addr().unwrap();
    send(&client, b"ready").await;
    read(&server, b"ready", original).await;

    let candidate = TokioRuntime.wrap_udp_socket(socket(2)).unwrap();
    fixture
        .client
        .rebind_abstract(Arc::new(SendOnlySocket(candidate)))
        .unwrap();
    let before = server.stats().frame_tx.path_challenge;
    send(&client, b"retry after path timeout").await;
    assert!(
        timeout(NO_PATH_RESPONSE, server.accept_uni())
            .await
            .is_err()
    );
    assert!(
        server.stats().frame_tx.path_challenge > before,
        "server actually probed the new source"
    );
    assert_eq!(fixture.calls_from(2), 0);
    assert_eq!(server.remote_address(), original);

    fixture
        .client
        .rebind(fixture.original_socket.try_clone().unwrap())
        .unwrap();
    send(&client, b"original path remains usable").await;
    read(&server, b"retry after path timeout", original).await;
    read(&server, b"original path remains usable", original).await;
    assert_eq!(fixture.calls_from(2), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn peer_address_policy_migration_proof_alone_keeps_initial_admission_and_gates_data() {
    let fixture = Fixture::new(1, false);
    let (server, client) = fixture.connect().await;
    let original = fixture.original_socket.local_addr().unwrap();
    send(&client, b"ready").await;
    read(&server, b"ready", original).await;

    let candidate = socket(2);
    let candidate_address = candidate.local_addr().unwrap();
    let send_only = TokioRuntime.wrap_udp_socket(candidate.try_clone().unwrap()).unwrap();
    fixture.client.rebind_abstract(Arc::new(SendOnlySocket(send_only))).unwrap();
    send(&client, b"wait for proof").await;
    assert!(timeout(NO_PATH_RESPONSE, server.accept_uni()).await.is_err());
    assert_eq!(server.remote_address(), original);

    fixture.client.rebind(candidate).unwrap();
    read(&server, b"wait for proof", candidate_address).await;
}

#[derive(Debug)]
struct SendOnlySocket(Arc<dyn AsyncUdpSocket>);

impl AsyncUdpSocket for SendOnlySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.0).create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        self.0.try_send(transmit)
    }

    fn poll_recv(
        &self,
        _context: &mut Context<'_>,
        _bufs: &mut [IoSliceMut<'_>],
        _meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}
