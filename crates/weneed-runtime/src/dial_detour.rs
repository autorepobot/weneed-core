// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Outbound `dial.detour` and DNS `detour` bridge helpers.
//!
//! Core detour traits (`DetourBackend`, `DetourHub`, `DetourDialer`, `PlatformNetworkDetourExt`)
//! live in `weneed_protocols::dial_detour_hooks`; this module re-exports them and provides
//! `DispatcherDetourBackend` wired to `weneed-runtime`'s TCP/UDP dispatchers.

pub(crate) use weneed_protocols::dial_detour_hooks::*;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host};

use crate::PlatformNetworkError;
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport as _, NativeTcpDispatcher,
};
use crate::platform_network::{PlatformIoErrorKind, PlatformPolicyError};
use crate::socks_handshake::SocksReplyVersion;
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, RawUploadReady};
use weneed_protocols::hooks::NullMuxObserver;
#[cfg(feature = "udp-relay")]
use weneed_protocols::udp_hooks::{UdpDispatcher, UdpOpen};

mod loopback;
mod relays;
pub(crate) use loopback::pair as bind_loopback_pair;
pub(crate) use relays::Relays as DetourRelays;

#[cfg(test)]
#[path = "unit_tests/dispatcher_detour_tests.rs"]
mod tests;

pub(crate) struct DispatcherDetourBackend {
    tcp: Weak<dyn NativeTcpDispatcher<Session = RawUploadReady>>,
    #[cfg(feature = "udp-relay")]
    udp: Option<Weak<dyn UdpDispatcher>>,
    shutdown: CancellationToken,
    relays: relays::Relays,
}

impl DispatcherDetourBackend {
    pub(crate) fn new(
        tcp: &Arc<dyn NativeTcpDispatcher<Session = RawUploadReady>>,
        #[cfg(feature = "udp-relay")] udp: Option<&Arc<dyn UdpDispatcher>>,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            tcp: Arc::downgrade(tcp),
            #[cfg(feature = "udp-relay")]
            udp: udp.map(Arc::downgrade),
            shutdown,
            relays: relays::Relays::new(),
        })
    }

    pub(crate) fn bind_runtime(&self, runtime: &tokio::runtime::Handle) -> io::Result<()> {
        self.relays.bind(runtime)
    }

    pub(crate) async fn finish(&self, started: Instant, limit: Duration) -> bool {
        self.shutdown.cancel();
        self.relays.finish(started, limit).await
    }
}

type TcpDispatcher = dyn NativeTcpDispatcher<Session = RawUploadReady>;
type Opened = Result<(TcpStream, usize), PlatformNetworkError>;

struct TcpDetour {
    dispatcher: Arc<TcpDispatcher>,
    outbound: usize,
    target: Destination,
    deadline: Instant,
    cancel: CancellationToken,
    shutdown: CancellationToken,
}

impl TcpDetour {
    async fn open(&self) -> Result<(OpenedRelay, TcpStream), PlatformNetworkError> {
        let registry = self
            .dispatcher
            .raw_registry()
            .ok_or(PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::Other,
            })?;
        let registration = registry.register();
        let (dispatch, selected) = self
            .dispatcher
            .dispatch_outbound_index_with_member(
                self.outbound,
                &self.target,
                Some(registration.id()),
                self.deadline,
                &self.cancel,
            )
            .await
            .map_err(|error| map_dispatch_error_to_platform(&error))?;
        let NativeDispatch::UploadReady(ready) = dispatch else {
            return Err(PlatformNetworkError::PolicyDenied {
                reason: PlatformPolicyError::Denied,
            });
        };
        let (server, client) = loopback::pair(self.deadline, &self.cancel, &self.shutdown).await?;
        let address = server
            .local_addr()
            .map_err(|error| PlatformNetworkError::Connect {
                kind: error.kind().into(),
            })?;
        Ok((
            OpenedRelay {
                ready,
                selected,
                server,
                address,
                registration,
            },
            client,
        ))
    }

    async fn run(self, mut reply: tokio::sync::oneshot::Sender<Opened>) {
        let result = tokio::select! {
            biased;
            () = reply.closed() => return,
            () = self.shutdown.cancelled() => Err(PlatformNetworkError::Cancelled),
            () = self.cancel.cancelled() => Err(PlatformNetworkError::Cancelled),
            () = tokio::time::sleep_until(self.deadline.into()) => Err(PlatformNetworkError::DeadlineExceeded),
            open = Box::pin(self.open()) => open,
        };
        match result {
            Ok((relay, client)) => {
                if reply.send(Ok((client, relay.selected))).is_ok() {
                    drop(self.dispatcher);
                    relay.serve(self.deadline, &self.shutdown).await;
                }
            }
            Err(error) => {
                // A cancelled caller may already have discarded its receiver.
                drop(reply.send(Err(error)));
            }
        }
    }
}

struct OpenedRelay {
    ready: RawUploadReady,
    selected: usize,
    server: TcpStream,
    address: SocketAddr,
    registration: crate::vless_raw_state::SessionRegistration,
}

impl OpenedRelay {
    async fn serve(self, deadline: Instant, cancel: &CancellationToken) {
        let (mut rd, mut wr) = tokio::io::split(self.server);
        let mut report = AsyncRawSocksSessionReport::new_report();
        let observer = NullMuxObserver;
        let result = Box::pin(self.ready.serve_ready_split_io(
            &mut rd,
            &mut wr,
            self.address,
            Vec::new(),
            SocksReplyVersion::V5,
            true,
            deadline,
            Instant::now(),
            cancel,
            &observer,
            &mut report,
        ))
        .await;
        report.set_result(result.map_err(Into::into));
        drop(self.registration);
    }
}

impl DetourBackend for DispatcherDetourBackend {
    fn connect_tcp<'a>(
        &'a self,
        outbound_index: usize,
        target: SocketAddr,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<TcpStream, PlatformNetworkError>> + Send + 'a>> {
        let dst = Destination::new(
            weneed_routing_core::Network::Tcp,
            Host::Ip(target.ip().to_canonical()),
            target.port(),
        );
        Box::pin(async move {
            self.connect_tcp_destination_locked(outbound_index, dst, deadline, cancel)
                .await
                .map(|(stream, _)| stream)
        })
    }

    fn connect_tcp_destination_locked<'a>(
        &'a self,
        outbound_index: usize,
        dst: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<(TcpStream, usize), PlatformNetworkError>> + Send + 'a>>
    {
        Box::pin(async move {
            let request = TcpDetour {
                dispatcher: self.tcp.upgrade().ok_or(PlatformNetworkError::Cancelled)?,
                outbound: outbound_index,
                target: dst,
                deadline,
                cancel,
                shutdown: self.shutdown.clone(),
            };
            let (reply, result) = tokio::sync::oneshot::channel();
            self.relays.spawn(Box::pin(request.run(reply)))?;
            result.await.map_err(|_| PlatformNetworkError::Cancelled)?
        })
    }

    #[cfg(feature = "udp-relay")]
    fn open_udp<'a>(
        &'a self,
        outbound_index: usize,
        target: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<UdpOpen, PlatformNetworkError>> + Send + 'a>> {
        Box::pin(async move {
            let Some(udp) = self.udp.as_ref().and_then(Weak::upgrade) else {
                return Err(PlatformNetworkError::Cancelled);
            };
            let request = weneed_protocols::udp_hooks::UdpOutboundOpenRequest {
                outbound_index,
                selection: None,
                logical: target,
                allow_multi_target: false,
                deadline,
                scope: None,
                source: None,
            };
            tokio::select! {
                biased;
                () = self.shutdown.cancelled() => Err(PlatformNetworkError::Cancelled),
                opened = udp.open_outbound_index(request, &cancel) => {
                    opened.map_err(|err| map_udp_error_to_platform(&err))
                }
            }
        })
    }
}
