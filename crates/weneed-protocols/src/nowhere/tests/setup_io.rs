// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Drive the request, response and rejection shutdown independently. A later
//! cancellation must not rewrite a completed I/O outcome.
use super::super::address::{encode_tcp_request, encode_udp_request};
use super::super::flow::{Flow, FlowOwner, FlowResult, handshake_error};
use super::fixture::{MorphSpec, build_portal_and_services, generate_test_cert};
use super::quic_loopback::{bind_nonblocking_udp, quic_test_config};
use crate::native_socks_transport::NativeFrontendReport as _;
use crate::raw_server_async_session::RawAsyncServerCancelled;
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport as Report, AsyncRawSocksSessionTermination as End,
};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use weneed_nowhere_wire::wire::SetupResult;
use weneed_platform_net::ntp_clock::NtpClock;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host, Network};
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum Boundary {
    Read,
    Response,
    Shutdown,
}

#[derive(Debug, Clone, Copy)]
enum Behavior {
    Stop,
    WrappedStop,
    Error(io::ErrorKind),
    FailedInput(io::ErrorKind),
    Truncated,
    Malformed,
    Finish,
}

struct Fault {
    boundary: Boundary,
    behavior: Behavior,
    cancel: CancellationToken,
}

impl Fault {
    fn apply(&self, point: Boundary) -> Poll<io::Result<()>> {
        if self.boundary != point {
            return Poll::Ready(Ok(()));
        }
        match self.behavior {
            Behavior::Stop => {
                self.cancel.cancel();
                Poll::Pending
            }
            Behavior::WrappedStop => Poll::Ready(Err(io::Error::other(Arc::new(
                io::Error::other(RawAsyncServerCancelled),
            )))),
            Behavior::Error(kind) => {
                let cause = io::Error::new(kind, "ordinary transport error");
                self.cancel.cancel();
                Poll::Ready(Err(cause))
            }
            Behavior::FailedInput(kind) => {
                Poll::Ready(Err(io::Error::new(kind, "request input failed")))
            }
            Behavior::Truncated | Behavior::Malformed => Poll::Ready(Ok(())),
            Behavior::Finish => {
                self.cancel.cancel();
                Poll::Ready(Ok(()))
            }
        }
    }
}

struct Input<'a>(&'a Fault, &'a [u8]);

impl AsyncRead for Input<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if matches!(
            self.0.behavior,
            Behavior::FailedInput(_) | Behavior::Truncated
        ) {
            if !self.1.is_empty() {
                buffer.put_slice(&self.1[..1]);
                self.1 = &[];
                return Poll::Ready(Ok(()));
            }
            if matches!(self.0.behavior, Behavior::Truncated) {
                return Poll::Ready(Ok(()));
            }
        }
        std::task::ready!(self.0.apply(Boundary::Read))?;
        Pin::new(&mut self.1).poll_read(cx, buffer)
    }
}

struct Output<'a>(&'a Fault, Vec<u8>);

impl AsyncWrite for Output<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.1.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.apply(Boundary::Response)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.apply(Boundary::Shutdown)
    }
}

#[derive(Clone, Copy, Debug)]
struct Scenario {
    primary: Behavior,
    rejection: Option<(Boundary, Behavior)>,
}

impl Scenario {
    fn is_invalid_request(self) -> bool {
        matches!(
            self.primary,
            Behavior::Truncated | Behavior::Malformed | Behavior::FailedInput(_)
        )
    }

    fn expected(self) -> FlowResult {
        match self.primary {
            Behavior::Error(kind) | Behavior::FailedInput(kind) => Err(handshake_error(kind)),
            Behavior::Stop | Behavior::WrappedStop => Ok(End::Cancelled),
            Behavior::Finish => Ok(End::Blocked),
            Behavior::Truncated | Behavior::Malformed => match self.rejection {
                None => Ok(End::Blocked),
                Some((_, Behavior::Error(kind))) => Err(handshake_error(kind)),
                Some(_) => Ok(End::Cancelled),
            },
        }
    }
}

fn scenarios(point: Boundary) -> Vec<Scenario> {
    let mut cases = vec![
        Behavior::Error(io::ErrorKind::Other),
        Behavior::Error(io::ErrorKind::ConnectionReset),
    ];
    if point == Boundary::Read {
        cases.push(Behavior::Truncated);
        cases.push(Behavior::Malformed);
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::NotConnected,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::InvalidData,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::Other,
        ] {
            cases.push(Behavior::FailedInput(kind));
        }
    } else {
        cases.push(Behavior::Error(io::ErrorKind::Interrupted));
    }
    if point == Boundary::Shutdown {
        cases.push(Behavior::Finish);
    }
    cases.extend([Behavior::Stop, Behavior::WrappedStop]);
    let mut matrix = Vec::new();
    for primary in cases {
        let case = Scenario {
            primary,
            rejection: None,
        };
        matrix.push(case);
        if case.is_invalid_request() {
            for boundary in [Boundary::Response, Boundary::Shutdown] {
                for error in [
                    Behavior::Stop,
                    Behavior::WrappedStop,
                    Behavior::Error(io::ErrorKind::WriteZero),
                ] {
                    matrix.push(Scenario {
                        rejection: Some((boundary, error)),
                        ..case
                    });
                }
            }
        }
    }
    matrix
}

async fn exercise(point: Boundary, network: Network) {
    let bound = bind_nonblocking_udp();
    let cert = generate_test_cert(false);
    let address = bound.local_addr;
    let mut config = quic_test_config(&[address.port()], &cert, MorphSpec::OFF, None);
    config["general"]["limits"] = serde_json::json!({"maxStreams":1,"maxUdpSessions":1});
    let bound = Duration::from_secs(40);
    let clock = Arc::new(NtpClock::new(false));
    let (portal, services, _) = build_portal_and_services(&config, bound, &clock);
    let payload = if network == Network::Udp {
        encode_udp_request()
    } else {
        encode_tcp_request(&Destination::new(
            Network::Tcp,
            Host::Ip(address.ip()),
            7103,
        ))
        .expect("TCP request")
    };
    for case in scenarios(point) {
        let fault = Fault {
            boundary: point,
            behavior: case.primary,
            cancel: CancellationToken::new(),
        };
        let reply = case.rejection.map(|(boundary, behavior)| Fault {
            boundary,
            behavior,
            cancel: fault.cancel.clone(),
        });
        let mut writer = Output(reply.as_ref().unwrap_or(&fault), Vec::new());
        let ledger = &services.resource_budgets;
        let busy =
            (point == Boundary::Shutdown).then(|| ledger.streams.reserve().expect("fill one slot"));
        let registration = services.registry.register();
        let now = Instant::now();
        let flow = Flow {
            owner: FlowOwner::Portal(&portal),
            services: &services,
            endpoint: InboundEndpointContext::direct_udp_or_detour(address, address),
            streams: &ledger.streams,
            observer: &registration,
            cancel: &fault.cancel,
            admitted_at: now,
            deadline: now + bound,
        };
        let mut report = Report::new_report();
        let invalid_address = [payload[0], 0xff];
        let input: &[u8] = if matches!(case.primary, Behavior::Malformed) {
            &invalid_address
        } else {
            &payload
        };
        let completed = tokio::time::timeout(
            bound,
            flow.run(
                Input(&fault, input),
                &mut writer,
                None,
                None,
                None,
                &mut report,
            ),
        )
        .await
        .expect("setup completion");
        let result = completed.outcome;
        let submitted = (case.is_invalid_request() && case.rejection.is_none())
            || matches!(case.primary, Behavior::Finish);
        assert_eq!(
            completed.submitted, submitted,
            "response lifetime: {case:?}"
        );
        drop(registration);
        drop(busy);
        assert!(services.registry.is_empty());
        assert_eq!(
            (ledger.streams.occupied(), ledger.udp_sessions.occupied()),
            (0, 0)
        );
        println!(
            "SETUP_IO network={network:?} stage={point:?} cause={:?} reply={:?} result={result:?}",
            case.primary, case.rejection
        );
        assert_eq!(result, case.expected(), "boundary={point:?} case={case:?}");
        match point {
            Boundary::Read if case.is_invalid_request() => {
                assert_eq!(writer.1, [SetupResult::InvalidRequest.encode()]);
            }
            Boundary::Read => assert!(writer.1.is_empty(), "interrupted read sent a rejection"),
            Boundary::Response => assert_eq!(writer.1, [SetupResult::Ready.encode()]),
            Boundary::Shutdown => assert_eq!(writer.1, [SetupResult::FlowLimit.encode()]),
        }
    }
}

#[tokio::test]
async fn request_read_distinguishes_an_io_error_from_a_typed_stop() {
    Box::pin(exercise(Boundary::Read, Network::Tcp)).await;
}

#[tokio::test]
async fn tcp_readiness_preserves_the_first_returned_cause() {
    Box::pin(exercise(Boundary::Response, Network::Tcp)).await;
}

#[tokio::test]
async fn udp_readiness_always_releases_the_prepared_outlet() {
    Box::pin(exercise(Boundary::Response, Network::Udp)).await;
}

#[tokio::test]
async fn rejection_shutdown_does_not_reclassify_a_completed_refusal() {
    Box::pin(exercise(Boundary::Shutdown, Network::Tcp)).await;
}
