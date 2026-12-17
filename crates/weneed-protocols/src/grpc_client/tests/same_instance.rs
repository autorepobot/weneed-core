// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Shutdown, TcpListener as StdTcpListener};
use std::thread;

use weneed_reality_server_runtime::AcceptedConnection;
use weneed_routing_core::{DomainName, FirstAddress, ResolveQuery};

use super::network_evolution::{network_pool, network_snapshot};
use super::*;
use weneed_stream_transport::reality_client::native_tests::{
    ORDINARY_ROOT, Peer, connector, deadlines, listener, observation_peer, reality_plan,
};
use weneed_stream_transport::reality_client::{NativeRealityEstablished, RealityClientConnector};
use crate::ws_resolution::ScopedServerResolver;
use weneed_platform_net::PlatformCancellationSet;
use crate::{
    NetworkAdmissionError, NetworkAuthority, PathId, PathLease, PlatformNetwork, RealityServer,
    PlatformNetworkPurpose,
};

struct DirectServer {
    address: SocketAddr,
    peers: Arc<Mutex<Vec<IpAddr>>>,
    worker: Option<thread::JoinHandle<Vec<thread::JoinHandle<()>>>>,
}

impl DirectServer {
    fn start(connections: usize) -> Self {
        let listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let peers = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&peers);
        let worker = thread::spawn(move || {
            let mut workers = Vec::new();
            for _ in 0..connections {
                let (mut stream, peer) = listener.accept().unwrap();
                observed.lock().unwrap().push(peer.ip());
                workers.push(thread::spawn(move || {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut buffer = [0; 64];
                    loop {
                        match stream.read(&mut buffer) {
                            Ok(0) | Err(_) => break,
                            Ok(count) => stream.write_all(&buffer[..count]).unwrap(),
                        }
                    }
                }));
            }
            workers
        });
        Self {
            address,
            peers,
            worker: Some(worker),
        }
    }

    fn close(mut self) {
        for worker in self.worker.take().unwrap().join().unwrap() {
            worker.join().unwrap();
        }
    }
}

fn direct_connect(
    platform: &PlatformNetwork,
    address: SocketAddr,
) -> (std::net::TcpStream, PathLease) {
    platform
        .connect_tcp_with_lease(
            PlatformNetworkPurpose::FreedomTcp,
            address,
            None,
            Instant::now() + BOUND,
            Duration::from_millis(10),
            &CancellationToken::new(),
        )
        .unwrap()
}

fn abort_on_reset(stream: &std::net::TcpStream, lease: &PathLease) {
    let abort = stream.try_clone().unwrap();
    lease.register_abort(move || {
        let _ = abort.shutdown(Shutdown::Both);
    });
}

fn direct_roundtrip(stream: &mut std::net::TcpStream, payload: &[u8]) {
    stream.write_all(payload).unwrap();
    let mut response = vec![0; payload.len()];
    stream.read_exact(&mut response).unwrap();
    assert_eq!(response, payload);
}

fn scoped_reality(
    authority: &NetworkAuthority,
    answers: Vec<IpAddr>,
    port: u16,
) -> ScopedServerResolver {
    struct Answers(Mutex<std::collections::VecDeque<IpAddr>>);
    impl weneed_routing_core::Resolver for Answers {
        fn lookup(
            &self,
            _: &DomainName,
            _: ResolveQuery,
        ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
            Ok(vec![self.0.lock().unwrap().pop_front().unwrap()])
        }
    }
    ScopedServerResolver::new(
        DomainName::new("combined.example").unwrap(),
        port,
        crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(Answers(
            Mutex::new(answers.into()),
        ))),
        Arc::new(FirstAddress),
        authority.clone(),
    )
}

fn spawn_reality_half_close(mut server: RealityServer) -> Peer<io::Result<()>> {
    Peer::spawn(move |cancellation| -> io::Result<()> {
        let accepted = server.accept(cancellation).map_err(io::Error::other)?;
        let AcceptedConnection::Authenticated(mut session) =
            accepted.handshake().map_err(io::Error::other)?
        else {
            return Err(io::Error::other("unexpected REALITY fallback"));
        };
        for _ in 0..2 {
            let mut ping = [0; 4];
            session.read_exact(&mut ping)?;
            if &ping != b"ping" {
                return Err(io::Error::other("REALITY payload changed"));
            }
            session.write_all(b"pong")?;
            session.flush()?;
        }
        let mut eof = [0; 1];
        if session.read(&mut eof)? != 0 {
            return Err(io::Error::other("REALITY upload did not half-close"));
        }
        Ok(())
    })
}

async fn reality_connect(
    connector: &RealityClientConnector,
    scoped: &ScopedServerResolver,
) -> RawIo {
    let resolved = scoped
        .resolve_async(Instant::now() + BOUND, &CancellationToken::new())
        .await
        .unwrap();
    let (established, lease) = connector
        .connect_native_with_lease_scoped(
            resolved.address(),
            None,
            Some(Instant::now() + BOUND),
            resolved.scope(),
            PlatformCancellationSet::single(CancellationToken::new()),
            |_| {},
        )
        .await
        .unwrap();
    let NativeRealityEstablished::RealityAuthenticated(stream) = established else {
        panic!("valid REALITY connection fell back");
    };
    RawIo::with_network_lease(RawIo::Reality(Box::new(stream)), lease)
}

async fn reality_roundtrip(stream: &mut RawIo) {
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut pong = [0; 4];
    stream.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines, reason = "one same-instance network transition keeps all three protocol owners live")]
async fn direct_reality_and_grpc_share_authority_without_cross_protocol_resets() {
    bounded(async {
        let authority = NetworkAuthority::from_snapshot(network_snapshot(1, 1, &[1, 2])).unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let direct_server = DirectServer::start(3);
        let (mut direct_old, direct_old_lease) = direct_connect(&platform, direct_server.address);
        abort_on_reset(&direct_old, &direct_old_lease);

        let (target_old_listener, target_old) = listener();
        let target_old_peer = observation_peer(target_old_listener, false);
        let (reality_old_server, reality_old_address) = {
            let server = RealityServer::bind(
                &reality_plan(target_old, false),
                target_old,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            )
            .unwrap();
            let address = server.local_addr().unwrap();
            (server, address)
        };
        let reality_key = reality_old_server.public_key();
        let reality_port = reality_old_address.port();
        let reality_old_peer = spawn_reality_half_close(reality_old_server);
        let (target_new_listener, target_new) = listener();
        let target_new_peer = observation_peer(target_new_listener, false);
        let (reality_new_server, reality_new_address) = {
            let server = RealityServer::bind(
                &reality_plan(target_new, false),
                target_new,
                SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), reality_port)),
            )
            .unwrap();
            let address = server.local_addr().unwrap();
            (server, address)
        };
        let reality_new_peer = spawn_reality_half_close(reality_new_server);
        let scoped = scoped_reality(
            &authority,
            vec![reality_old_address.ip(), reality_new_address.ip()],
            reality_port,
        );
        let connector = connector(reality_key, None, deadlines(), platform.clone(), ORDINARY_ROOT);
        let mut reality_old = reality_connect(&connector, &scoped).await;
        reality_roundtrip(&mut reality_old).await;

        let mut grpc_old_server = Server::new().await;
        let mut grpc_new_server = Server::new().await;
        let pool = network_pool(
            &authority,
            &platform,
            BTreeMap::from([
                (PathId(1), grpc_old_server.address),
                (PathId(2), grpc_new_server.address),
            ]),
            GrpcCorePolicy::strict(),
        );
        let grpc_old = pool.open(Instant::now() + BOUND, &CancellationToken::new()).await.unwrap();
        let grpc_old_rpc = grpc_old_server.request().await;

        authority.apply_snapshot(network_snapshot(2, 2, &[1, 2])).unwrap();
        let (direct_new, direct_new_lease) = direct_connect(&platform, direct_server.address);
        abort_on_reset(&direct_new, &direct_new_lease);
        let mut reality_new = reality_connect(&connector, &scoped).await;
        reality_roundtrip(&mut reality_new).await;
        let mut grpc_new = pool.open(Instant::now() + BOUND, &CancellationToken::new()).await.unwrap();
        let grpc_new_rpc = grpc_new_server.request().await;

        let other_authority = NetworkAuthority::from_snapshot(network_snapshot(1, 3, &[3])).unwrap();
        let other_platform = PlatformNetwork::default().with_network_authority(other_authority.clone());
        let (mut direct_other, direct_other_lease) = direct_connect(&other_platform, direct_server.address);
        abort_on_reset(&direct_other, &direct_other_lease);

        authority.apply_snapshot(network_snapshot(3, 1, &[1])).unwrap();
        assert!(direct_new_lease.is_cancelled());
        assert!(!direct_old_lease.is_cancelled());
        assert!(!direct_other_lease.is_cancelled());
        assert!(reality_new.write_all(b"ping").await.is_err());
        let grpc_reset_error = if let Err(error) = grpc_new.write_all(b"reset").await {
            Some(error)
        } else if let Err(error) = grpc_new.shutdown().await {
            Some(error)
        } else {
            let mut terminal = Vec::new();
            grpc_new.read_to_end(&mut terminal).await.err()
        };
        assert!(grpc_reset_error.is_some(), "invalidated gRPC stream remained live");
        drop(reality_new);
        drop(grpc_new);
        drop(grpc_new_rpc);

        direct_roundtrip(&mut direct_old, b"direct-old-survives");
        reality_roundtrip(&mut reality_old).await;
        reality_old.shutdown().await.unwrap();
        exchange(grpc_old, grpc_old_rpc, b"grpc-old-trailers").await;
        direct_roundtrip(&mut direct_other, b"other-instance-survives");
        pool.shutdown().await;
        authority.stop();
        assert!(matches!(
            authority.begin_candidate(),
            Err(NetworkAdmissionError::Stopped)
        ));
        direct_roundtrip(&mut direct_other, b"other-after-stop");

        drop((direct_old, direct_new, direct_other));
        drop((direct_old_lease, direct_new_lease, direct_other_lease));
        drop(reality_old);
        assert_eq!(authority.snapshot().active_leases, 0);
        assert_eq!(other_authority.snapshot().active_leases, 0);
        assert_eq!(
            *direct_server.peers.lock().unwrap(),
            vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)),
            ]
        );
        reality_old_peer.join().unwrap();
        assert!(reality_new_peer.join().is_err());
        target_old_peer.join().unwrap();
        target_new_peer.join().unwrap();
        grpc_old_server.close().await;
        grpc_new_server.close().await;
        direct_server.close();
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn reality_handshake_completion_cannot_publish_an_old_view() {
    let authority = NetworkAuthority::from_snapshot(network_snapshot(1,1,&[1,2])).unwrap();
    let platform = PlatformNetwork::default().with_network_authority(authority.clone());
    let (target_listener, target) = listener();
    let target_peer = observation_peer(target_listener, false);
    let mut server = RealityServer::bind(
        &reality_plan(target, false),
        target,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let key = server.public_key();
    let peer = Peer::spawn(move |cancellation| -> io::Result<()> {
        let accepted = server.accept(cancellation).map_err(io::Error::other)?;
        let AcceptedConnection::Authenticated(_session) =
            accepted.handshake().map_err(io::Error::other)?
        else {
            return Err(io::Error::other("unexpected fallback"));
        };
        Ok(())
    });
    let scoped = scoped_reality(&authority, vec![address.ip()], address.port());
    let resolved = scoped
        .resolve_async(
            Instant::now() + Duration::from_secs(5),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let mut connector = connector(key, None, deadlines(), platform, ORDINARY_ROOT);
    let (reached, release) = connector.arm_native_publication_probe();
    let task = tokio::spawn(async move {
        connector
            .connect_native_with_lease_scoped(
                resolved.address(),
                None,
                Some(Instant::now() + Duration::from_secs(5)),
                resolved.scope(),
                PlatformCancellationSet::single(CancellationToken::new()),
                |_| {},
            )
            .await
    });
    reached.await.unwrap();
    authority.apply_snapshot(network_snapshot(2,2,&[1,2])).unwrap();
    release.send(()).unwrap();
    let result = task.await.unwrap();
    assert!(matches!(
        result,
        Err(crate::RealityClientRuntimeError::Platform(
            crate::PlatformNetworkError::NetworkAdmission(NetworkAdmissionError::StaleCandidate)
        ))
    ));
    peer.join().unwrap();
    target_peer.join().unwrap();
}
