// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Business UDP socket ownership across the establishment worker and reactor.

use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::ReadBuf;
use tokio::sync::Mutex;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::UdpNoisePlan;

use crate::anti_dpi::UdpNoiseSender;
use crate::network_causal::{NetworkOwnerKind, NetworkTransportOperation};
use crate::{NetworkAdmissionError, NetworkAuthority, PathLease};

use super::{OutboundSocket, PlatformNetworkError, check_lifetime_with_lease};

/// The worker owns an already protected, bound and connected std socket. Its
/// reply transfers the socket, unpublished lease and original session budget.
#[derive(Debug)]
pub struct PreparedUdpSocket {
    pub socket: OutboundSocket<UdpSocket>,
    lease: PathLease,
    authority: NetworkAuthority,
    deadline: Instant,
    cancel: CancellationToken,
    udp_noise: Option<Arc<Mutex<UdpNoiseSender>>>,
    peer_ip: Option<IpAddr>,
    peer_addr: Option<SocketAddr>,
    connected: bool,
}

impl PreparedUdpSocket {
    pub(super) const fn new(
        socket: OutboundSocket<UdpSocket>,
        lease: PathLease,
        authority: NetworkAuthority,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            socket,
            lease,
            authority,
            deadline,
            cancel,
            udp_noise: None,
            peer_ip: None,
            peer_addr: None,
            connected: true,
        }
    }

    #[must_use]
    pub fn with_udp_noise(
        mut self,
        plan: Option<Arc<UdpNoisePlan>>,
        peer_ip: IpAddr,
    ) -> Self {
        self.udp_noise = plan.map(|p| Arc::new(Mutex::new(UdpNoiseSender::new(p))));
        self.peer_ip = Some(peer_ip);
        self
    }

    #[must_use]
    pub fn with_udp_noise_target(
        mut self,
        plan: Option<Arc<UdpNoisePlan>>,
        peer_addr: SocketAddr,
        connected: bool,
    ) -> Self {
        self.udp_noise = plan.map(|p| Arc::new(Mutex::new(UdpNoiseSender::new(p))));
        self.peer_ip = Some(peer_addr.ip());
        self.peer_addr = Some(peer_addr);
        self.connected = connected;
        self
    }

    /// Emits configured initial `udpNoise` datagrams before handshake packets on this UDP socket.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError::Connect`] if cancelled, timed out, or the OS send fails.
    #[cfg(any(
        feature = "transport-quic",
        feature = "transport-xhttp-h3",
        feature = "transport-hysteria2",
        feature = "transport-tuic",
        test
    ))]
    pub async fn emit_initial_udp_noise(&mut self) -> Result<(), PlatformNetworkError> {
        let (Some(noise_arc), Some(peer_ip)) = (self.udp_noise.as_ref(), self.peer_ip) else {
            return Ok(());
        };
        let mut sender = noise_arc.lock().await;
        let deadline = self.deadline;
        let cancel = &self.cancel;
        let sock = &*self.socket;
        let connected = self.connected;
        let peer_addr = self.peer_addr;
        sender
            .send_noise_if_needed(peer_ip, |pkt| async move {
                loop {
                    if cancel.is_cancelled() {
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
                    }
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded"));
                    }
                    let res = if connected {
                        sock.send(&pkt)
                    } else if let Some(addr) = peer_addr {
                        sock.send_to(&pkt, addr)
                    } else {
                        sock.send(&pkt)
                    };
                    match res {
                        Ok(_) => return Ok(()),
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) =>
                        {
                            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                        }
                        Err(e) => return Err(e),
                    }
                }
            })
            .await
            .map_err(|error| PlatformNetworkError::Connect {
                kind: super::PlatformIoErrorKind::from_io_error(&error),
            })
    }

    /// Register in the consuming session's Tokio reactor and publish under
    /// the original candidate scope. A cancelled waiter or a stale scope
    /// drops the socket without exposing it to the relay.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] if the lease/lifetime expired, Tokio registration fails,
    /// or publishing the candidate is rejected by the network authority.
    pub fn register(self) -> Result<LeasedUdpSocket, PlatformNetworkError> {
        check_lifetime_with_lease(self.deadline, &self.cancel, Some(&self.lease))?;
        let socket = self
            .socket
            .map(tokio::net::UdpSocket::from_std)
            .map_err(|error| PlatformNetworkError::Finalize {
                kind: super::PlatformIoErrorKind::from_io_error(&error),
            })?;
        check_lifetime_with_lease(self.deadline, &self.cancel, Some(&self.lease))?;
        self.authority
            .publish_candidate(&self.lease)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        Ok(LeasedUdpSocket {
            socket,
            lease: self.lease,
            authority: self.authority,
            udp_noise: self.udp_noise,
            peer_ip: self.peer_ip,
        })
    }
}

/// An established application UDP socket. Only the path binding authorizes
/// datagrams. A new resolver view or a different default path is compatible
/// with this socket for as long as its original binding remains valid.
#[derive(Debug)]
pub struct LeasedUdpSocket {
    pub socket: OutboundSocket<tokio::net::UdpSocket>,
    lease: PathLease,
    authority: NetworkAuthority,
    udp_noise: Option<Arc<Mutex<UdpNoiseSender>>>,
    peer_ip: Option<IpAddr>,
}

/// Deconstructed components of a [`LeasedUdpSocket`] including its optional async `udpNoise` state.
#[cfg(any(
    feature = "transport-mkcp",
    feature = "transport-quic",
    feature = "transport-xhttp-h3",
    test
))]
pub type LeasedUdpNoiseParts = (
    OutboundSocket<tokio::net::UdpSocket>,
    PathLease,
    Option<Arc<Mutex<UdpNoiseSender>>>,
    Option<IpAddr>,
);

impl LeasedUdpSocket {
    #[must_use]
    pub fn with_udp_noise(
        mut self,
        plan: Option<Arc<UdpNoisePlan>>,
        peer_ip: IpAddr,
    ) -> Self {
        self.udp_noise = plan.map(|p| Arc::new(Mutex::new(UdpNoiseSender::new(p))));
        self.peer_ip = Some(peer_ip);
        self
    }

    #[cfg(any(
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp-h3"
    ))]
    pub fn into_parts(self) -> (OutboundSocket<tokio::net::UdpSocket>, PathLease) {
        (self.socket, self.lease)
    }

    #[cfg(any(
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp-h3",
        test
    ))]
    pub fn into_parts_with_udp_noise(self) -> LeasedUdpNoiseParts {
        (self.socket, self.lease, self.udp_noise, self.peer_ip)
    }

    #[cfg(any(
        feature = "transport-quic",
        feature = "transport-xhttp-h3",
        feature = "transport-hysteria2",
        feature = "transport-tuic",
        test
    ))]
    pub fn into_parts_with_sync_udp_noise(
        self,
    ) -> (
        OutboundSocket<tokio::net::UdpSocket>,
        PathLease,
        Option<UdpNoiseSender>,
        Option<IpAddr>,
    ) {
        let sender = self.udp_noise.and_then(|arc| match Arc::try_unwrap(arc) {
            Ok(mutex) => Some(mutex.into_inner()),
            Err(arc) => arc.try_lock().ok().map(|guard| guard.clone()),
        });
        (self.socket, self.lease, sender, self.peer_ip)
    }

    #[cfg(all(
        any(test, feature = "test-support"),
        any(
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        )
    ))]
    pub fn test_socket(&self) -> &tokio::net::UdpSocket {
        &self.socket
    }

    pub const fn lease(&self) -> &PathLease {
        &self.lease
    }

    async fn emit_udp_noise_if_needed(&self) -> io::Result<()> {
        let (Some(noise_arc), Some(peer_ip)) = (self.udp_noise.as_ref(), self.peer_ip) else {
            return Ok(());
        };
        let mut sender = noise_arc.lock().await;
        sender
            .send_noise_if_needed(peer_ip, |pkt| async move {
                self.io(NetworkTransportOperation::Write, |cx| {
                    self.socket.poll_send(cx, &pkt)
                })
                .await
                .map(|_| ())
            })
            .await
    }

    /// Sends `payload` over the leased UDP socket, emitting any due `udpNoise` packets first.
    ///
    /// # Errors
    /// Returns an `io::Error` if the path lease was invalidated or the UDP send fails.
    pub async fn send(&self, payload: &[u8]) -> io::Result<usize> {
        self.emit_udp_noise_if_needed().await?;
        let sent = self
            .io(NetworkTransportOperation::Write, |cx| {
                self.socket.poll_send(cx, payload)
            })
            .await?;
        if let Some(noise_arc) = self.udp_noise.as_ref() {
            noise_arc.lock().await.record_app_activity();
        }
        Ok(sent)
    }

    /// Receives one datagram into `payload` while enforcing path lease admission.
    ///
    /// # Errors
    /// Returns an `io::Error` if the path lease was invalidated or the UDP receive fails.
    pub async fn recv(&self, payload: &mut [u8]) -> io::Result<usize> {
        self.io(NetworkTransportOperation::Read, |cx| {
            let mut output = ReadBuf::new(payload);
            self.socket
                .poll_recv(cx, &mut output)
                .map_ok(|()| output.filled().len())
        })
        .await
    }

    async fn io(
        &self,
        operation: NetworkTransportOperation,
        mut step: impl FnMut(&mut Context<'_>) -> Poll<io::Result<usize>>,
    ) -> io::Result<usize> {
        tokio::select! {
            biased;
            () = self.lease.cancelled_by(NetworkOwnerKind::DirectUdp) => {
                Err(admission_error(NetworkAdmissionError::StaleCandidate))
            }
            result = poll_fn(|cx| self.poll_admitted(operation, || step(cx))) => result,
        }
    }

    pub fn poll_admitted(
        &self,
        operation: NetworkTransportOperation,
        step: impl FnOnce() -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        // Hold the authority lock across one nonblocking I/O poll. The
        // cancellation wake alone cannot fence a concurrent ready socket.
        match self.authority.with_path_lease_admission(&self.lease, step) {
            Ok(result) => {
                if let Poll::Ready(Err(error)) = &result {
                    self.lease.note_transport_error(
                        NetworkOwnerKind::DirectUdp,
                        operation,
                        error.kind(),
                    );
                }
                result
            }
            Err(error) => {
                if self.lease.is_cancelled() {
                    self.lease.observe_cancellation(NetworkOwnerKind::DirectUdp);
                }
                Poll::Ready(Err(admission_error(error)))
            }
        }
    }
}

#[cfg(all(test, feature = "transport-xhttp-h3"))]
mod socket_budget_tests {
    use super::*;
    use crate::{
        AllowAllSocketPolicy, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
    };
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn udp_budget_releases_after_last_socket_owner_drops() {
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        )
        .with_outbound_socket_limit(1);
        let target: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let prepare = |cancel: &CancellationToken| {
            platform.prepare_shared_quic_udp(
                PlatformNetworkPurpose::VlessQuicUdp,
                target,
                None,
                Instant::now() + Duration::from_secs(2),
                cancel,
                None,
            )
        };
        let cancelled = CancellationToken::new();
        let pending = prepare(&cancelled).unwrap();
        assert_eq!(
            prepare(&CancellationToken::new()).unwrap_err(),
            PlatformNetworkError::OutboundSocketLimit
        );
        cancelled.cancel();
        assert_eq!(
            pending.register().unwrap_err(),
            PlatformNetworkError::Cancelled
        );

        let (socket, path) = prepare(&CancellationToken::new())
            .unwrap()
            .register()
            .unwrap()
            .into_parts();
        let socket = Arc::new(socket);
        let shared_owner = Arc::clone(&socket);
        drop(socket);
        assert_eq!(
            prepare(&CancellationToken::new()).unwrap_err(),
            PlatformNetworkError::OutboundSocketLimit
        );
        drop(shared_owner);
        assert!(!path.is_cancelled());
        assert!(prepare(&CancellationToken::new()).is_ok());
    }
}

fn admission_error(error: NetworkAdmissionError) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, error)
}

