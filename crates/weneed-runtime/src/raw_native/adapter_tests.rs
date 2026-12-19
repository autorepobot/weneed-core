// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A deliberately small endpoint with no production protocol identifier.
//! The fixture controls admission and uses the ordinary relay loop.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::sync::{Semaphore, mpsc, oneshot};
use weneed_config_adapter::{OutboundDescriptor, RelayCapabilities};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;

use super::{OpenPurpose, StreamOpenError, StreamRequest, assert_released, forward, target};
use crate::native_socks_transport::NativeFuture;
use crate::raw_native::adapter::{Binding, RelayRequest, StreamAdapter};
use crate::raw_native::{EndpointTransport, RawNativeEndpoint};
use crate::socks_raw_async_session::{DetourStreamReady, LeafStream, RawUploadReady};
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase,
};
use crate::{NetworkAuthority, ResolverScope, TcpDispatchError};

const BOUND: Duration = Duration::from_secs(30);

struct Call {
    destination: Destination,
    deadline: Instant,
    scope: Option<ResolverScope>,
    answer: oneshot::Sender<Result<DuplexStream, Kind>>,
}

struct Fixture {
    pending: mpsc::Sender<Call>,
    slots: Arc<Semaphore>,
}

impl StreamAdapter for Fixture {
    fn connect<'a>(
        &'a self,
        req: RelayRequest<'a>,
        facts: Arc<RawSessionFacts>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
        Box::pin(async move {
            let _slot = self.slots.try_acquire().expect("one pending attempt");
            let (answer, reply) = oneshot::channel();
            self.pending
                .try_send(Call {
                    destination: req.target.clone(),
                    deadline: req.deadline,
                    scope: req.scope,
                    answer,
                })
                .expect("test receiver must be ready");
            let result = tokio::select! {
                biased;
                () = req.cancel.cancelled() => Err(Kind::Cancelled),
                () = tokio::time::sleep_until(req.deadline.into()) => Err(Kind::Deadline),
                result = reply => result.expect("test completion"),
            };
            let stream =
                result.map_err(|kind| facts.fail(VlessRawFailure::new(Phase::Connect, kind)))?;
            Ok(RawUploadReady::DetourStream(DetourStreamReady::new(
                stream,
                req.cancel.clone(),
            )))
        })
    }
}

fn prepare(
    tcp: bool,
    udp: bool,
) -> (
    Result<RawNativeEndpoint, crate::raw_native::RawNativePrepareError>,
    mpsc::Receiver<Call>,
    Arc<Semaphore>,
) {
    let (pending, calls) = mpsc::channel(1);
    let slots = Arc::new(Semaphore::new(1));
    let adapter = Fixture {
        pending,
        slots: Arc::clone(&slots),
    };
    let endpoint = RawNativeEndpoint::bind(
        OutboundDescriptor {
            name: "fixture",
            capabilities: RelayCapabilities {
                tcp,
                udp,
                icmp: false,
            },
            forbids_detour: false,
        },
        EndpointTransport::Relay(Binding::new(adapter)),
    );
    (endpoint, calls, slots)
}

#[tokio::test]
async fn admission_failure_and_cancel_release_the_opening_permit() {
    let (endpoint, mut calls, slots) = prepare(true, false);
    let endpoint = endpoint.expect("bind stream adapter");
    let counts = Arc::new(RawCounters::default());
    let dst = target();
    let facts = Arc::new(RawSessionFacts::new());
    for cause in [Kind::Cancelled, Kind::Authentication] {
        let cancel = CancellationToken::new();
        let request = StreamRequest {
            target: &dst,
            deadline: Instant::now() + BOUND,
            cancel: &cancel,
            purpose: forward(&facts, &counts),
        };
        let drive = async {
            let mut call = calls.recv().await.expect("request");
            assert_eq!(slots.available_permits(), 0);
            if cause == Kind::Cancelled {
                cancel.cancel();
                call.answer.closed().await;
            } else {
                call.answer.send(Err(cause)).expect("inject failure");
            }
        };
        let (result, ()) = tokio::time::timeout(BOUND, async {
            tokio::join!(endpoint.open_stream(request), drive)
        })
        .await
        .expect("completion deadline");
        let Err(err @ StreamOpenError::Transport(failure)) = result else {
            panic!("unexpected adapter outcome")
        };
        assert_eq!(failure.kind, cause);
        assert_eq!(failure.protocol, Some("fixture"));
        let expected = if cause == Kind::Cancelled {
            TcpDispatchError::Cancelled
        } else {
            TcpDispatchError::EndpointEstablishment {
                protocol: "fixture",
            }
        };
        assert_eq!(endpoint.dispatch_error(err), expected);
        assert_eq!(slots.available_permits(), 1);
    }
    let first = facts.snapshot().first_failure.expect("first failure");
    assert_eq!(
        (first.protocol, first.kind),
        (Some("fixture"), Kind::Cancelled)
    );
    assert_released(&counts);
    drop(endpoint);
    assert!(calls.is_closed());
}

#[tokio::test]
async fn all_purposes_use_the_same_endpoint_and_keep_their_scope() {
    let (endpoint, mut calls, slots) = prepare(true, false);
    let endpoint = endpoint.expect("stream");
    let dst = target();
    let cancel = CancellationToken::new();
    let counts = Arc::new(RawCounters::default());
    let scope = NetworkAuthority::default().resolver_scope();
    for (purpose, expected) in [
        (
            OpenPurpose::Forward {
                facts: Arc::new(RawSessionFacts::new()),
                counters: &counts,
                scope: Some(scope),
                source: None,
                local: None,
            },
            Some(scope),
        ),
        (OpenPurpose::Probe, None),
        (OpenPurpose::Detour { counters: &counts }, None),
    ] {
        tokio::time::timeout(BOUND, async {
            let deadline = Instant::now() + BOUND;
            let serve = async {
                let call = calls.recv().await.expect("request");
                assert_eq!(
                    (&call.destination, call.deadline, call.scope),
                    (&dst, deadline, expected)
                );
                let (local, mut peer) = tokio::io::duplex(2);
                call.answer.send(Ok(local)).expect("connect");
                let mut bytes = [0; 5];
                peer.read_exact(&mut bytes).await.expect("request bytes");
                assert_eq!(&bytes, b"hello");
                peer.write_all(b"reply").await.expect("answer");
                peer.shutdown().await.expect("peer EOF");
                assert_eq!(peer.read(&mut bytes).await.expect("client EOF"), 0);
            };
            let use_stream = async {
                let ready = endpoint
                    .open_stream(StreamRequest {
                        target: &dst,
                        cancel: &cancel,
                        deadline,
                        purpose,
                    })
                    .await
                    .expect("open");
                let mut stream = LeafStream::try_from(ready).expect("leaf");
                stream
                    .write_all_bytes(b"hello")
                    .await
                    .expect("fragmented write");
                let mut data = Vec::new();
                let mut bytes = [0; 2];
                loop {
                    let n = stream.read_bytes(&mut bytes).await.expect("response data");
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&bytes[..n]);
                }
                assert_eq!(data, b"reply");
            };
            tokio::join!(serve, use_stream);
        })
        .await
        .expect("bounded exchange");
        assert_eq!(slots.available_permits(), 1);
        assert_released(&counts);
    }
}

#[tokio::test]
async fn disabled_expired_and_pre_cancelled_attempts_never_enter_the_adapter() {
    let counts = Arc::new(RawCounters::default());
    for (enabled, cancelled) in [(false, false), (true, false), (true, true)] {
        let (endpoint, mut calls, slots) = prepare(enabled, false);
        let endpoint = endpoint.expect("stream adapter");
        let cancel = CancellationToken::new();
        if cancelled {
            cancel.cancel();
        }
        let dst = target();
        let request = StreamRequest {
            target: &dst,
            deadline: Instant::now(),
            cancel: &cancel,
            purpose: OpenPurpose::Detour { counters: &counts },
        };
        let result = endpoint.open_stream(request).await;
        match result {
            Err(StreamOpenError::RelayDisabled) => assert!(!enabled),
            Err(StreamOpenError::Transport(f)) => {
                assert!(enabled);
                assert_eq!(
                    f.kind,
                    if cancelled {
                        Kind::Cancelled
                    } else {
                        Kind::Deadline
                    }
                );
            }
            _ => panic!("unexpected admission"),
        }
        assert!(matches!(
            calls.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_eq!(slots.available_permits(), 1);
    }
    assert_released(&counts);
}

#[cfg(feature = "udp-relay")]
#[test]
fn a_stream_only_adapter_cannot_advertise_datagrams() {
    assert!(matches!(
        prepare(true, true).0,
        Err(crate::raw_native::RawNativePrepareError::Unsupported(_))
    ));
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn configured_capabilities_control_a_fixed_target_adapter() {
    use crate::raw_native::DatagramAdapter;
    use weneed_protocols::udp_hooks::{UdpConnection, UdpDispatchError};
    use weneed_routing_core::Network;

    struct Fixed;
    impl StreamAdapter for Fixed {
        fn connect<'a>(
            &'a self,
            _: RelayRequest<'a>,
            _: Arc<RawSessionFacts>,
        ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
            panic!("datagram adapter should never receive a stream")
        }
        fn datagrams(self: Arc<Self>) -> Option<Arc<dyn DatagramAdapter>> {
            Some(self)
        }
    }
    impl DatagramAdapter for Fixed {
        fn supports_multiple_targets(&self) -> bool {
            false
        }
        fn associate<'a>(
            &'a self,
            request: RelayRequest<'a>,
            multi: bool,
        ) -> NativeFuture<'a, Result<UdpConnection, UdpDispatchError>> {
            Box::pin(async move {
                assert_eq!(request.target.network(), Network::Udp);
                assert!(!multi);
                let (tx, rx) = mpsc::channel(1);
                Ok(UdpConnection::from_channel(rx, tx))
            })
        }
    }
    let bind = |udp, icmp| {
        RawNativeEndpoint::bind(
            OutboundDescriptor {
                name: "fixed",
                capabilities: RelayCapabilities {
                    tcp: false,
                    udp,
                    icmp,
                },
                forbids_detour: false,
            },
            EndpointTransport::Relay(Binding::new(Fixed)),
        )
    };
    assert!(bind(true, true).is_err());
    let disabled = bind(false, false).expect("disabled");
    assert!(
        matches!(disabled.transport(),EndpointTransport::Relay(binding) if binding.datagrams.is_none())
    );
    let enabled = bind(true, false).expect("enabled");
    let EndpointTransport::Relay(binding) = enabled.transport() else {
        panic!("adapter expected")
    };
    let packets = binding.datagrams.as_ref().expect("packet handle");
    assert!(!packets.supports_multiple_targets());
    let target = Destination::new(Network::Udp, target().host().clone(), 53);
    let cancel = CancellationToken::new();
    tokio::time::timeout(BOUND, async {
        let conn = packets
            .associate(
                RelayRequest {
                    target: &target,
                    deadline: Instant::now() + BOUND,
                    cancel: &cancel,
                    scope: None,
                },
                false,
            )
            .await
            .expect("association");
        let (mut reader, mut writer) = conn
            .try_into_multi_target()
            .err()
            .expect("fixed target")
            .split();
        for payload in [b"".as_slice(), b"datagram"] {
            writer.send(payload).await.expect("send");
            assert_eq!(reader.recv().await.expect("reply"), payload);
        }
        writer.finish().await.expect("finish");
        assert!(matches!(
            reader.recv().await,
            Err(UdpDispatchError::Io(std::io::ErrorKind::UnexpectedEof))
        ));
    })
    .await
    .expect("bounded datagrams");
}
