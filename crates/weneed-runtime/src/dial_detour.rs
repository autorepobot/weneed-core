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
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::Instant;

use tokio::net::{TcpListener, TcpStream};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host};

use crate::PlatformNetworkError;
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport as _, NativeTcpDispatcher,
};
use crate::outbound_mux_pool::{MuxRegistryGuard, NullMuxObserver};
use crate::platform_network::{PlatformIoErrorKind, PlatformPolicyError};
use crate::socks_handshake::SocksReplyVersion;
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, RawUploadReady};
#[cfg(feature = "tun-tcp")]
use crate::tun_udp_outbound::{TunUdpDispatcher, TunUdpOpen};

pub(crate) struct DispatcherDetourBackend {
    tcp: Weak<dyn NativeTcpDispatcher<Session = RawUploadReady>>,
    #[cfg(feature = "tun-tcp")]
    udp: Option<Weak<dyn TunUdpDispatcher>>,
    shutdown: CancellationToken,
}

impl DispatcherDetourBackend {
    pub(crate) fn new(
        tcp: &Arc<dyn NativeTcpDispatcher<Session = RawUploadReady>>,
        #[cfg(feature = "tun-tcp")] udp: Option<&Arc<dyn TunUdpDispatcher>>,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            tcp: Arc::downgrade(tcp),
            #[cfg(feature = "tun-tcp")]
            udp: udp.map(Arc::downgrade),
            shutdown,
        })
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
            let Some(tcp) = self.tcp.upgrade() else {
                return Err(PlatformNetworkError::Cancelled);
            };
            let registry = tcp
                .raw_registry()
                .ok_or(PlatformNetworkError::Connect {
                    kind: PlatformIoErrorKind::Other,
                })?;
            let guard = MuxRegistryGuard::register(&registry);
            let (dispatch, selected_outbound_index) = tcp
                .dispatch_outbound_index_with_member(
                    outbound_index,
                    &dst,
                    Some(guard.id),
                    deadline,
                    &cancel,
                )
                .await
                .map_err(|err| map_dispatch_error_to_platform(&err))?;
            let ready = match dispatch {
                NativeDispatch::UploadReady(ready) => ready,
                NativeDispatch::Blocked => {
                    return Err(PlatformNetworkError::PolicyDenied {
                        reason: PlatformPolicyError::Denied,
                    });
                }
            };
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .map_err(|e| PlatformNetworkError::Bind {
                    kind: e.kind().into(),
                })?;
            let local_addr = listener.local_addr().map_err(|e| PlatformNetworkError::Bind {
                kind: e.kind().into(),
            })?;
            let accept_fut = async {
                loop {
                    let (stream, peer_addr) = listener.accept().await?;
                    // Accept only our own loopback pair.
                    if peer_addr.ip().is_loopback() {
                        return Ok::<(TcpStream, SocketAddr), io::Error>((stream, peer_addr));
                    }
                }
            };
            let (accept_res, connect_res) =
                tokio::join!(accept_fut, TcpStream::connect(local_addr));
            let (server_stream, _) = accept_res.map_err(|e| PlatformNetworkError::Connect {
                kind: e.kind().into(),
            })?;
            let client_stream = connect_res.map_err(|e| PlatformNetworkError::Connect {
                kind: e.kind().into(),
            })?;
            let _ = client_stream.set_nodelay(true);
            let _ = server_stream.set_nodelay(true);
            let relay_cancel = self.shutdown.clone();
            tokio::spawn(async move {
                let _guard = guard;
                let (mut rd, mut wr) = tokio::io::split(server_stream);
                let mut report = AsyncRawSocksSessionReport::new_report();
                let observer = NullMuxObserver;
                let _ = Box::pin(ready.serve_ready_split_io(
                    &mut rd,
                    &mut wr,
                    local_addr,
                    Vec::new(),
                    SocksReplyVersion::V5,
                    true,
                    deadline,
                    Instant::now(),
                    &relay_cancel,
                    &observer,
                    &mut report,
                ))
                .await;
            });
            Ok((client_stream, selected_outbound_index))
        })
    }

    #[cfg(feature = "tun-tcp")]
    fn open_udp<'a>(
        &'a self,
        outbound_index: usize,
        target: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<TunUdpOpen, PlatformNetworkError>> + Send + 'a>> {
        Box::pin(async move {
            let Some(udp) = self.udp.as_ref().and_then(Weak::upgrade) else {
                return Err(PlatformNetworkError::Cancelled);
            };
            udp.open_outbound_index(
                weneed_protocols::udp_hooks::UdpOutboundOpenRequest {
                    outbound_index,
                    logical: target,
                    allow_multi_target: false,
                    deadline,
                    scope: None,
                    source: None,
                },
                &cancel,
            )
                .await
                .map_err(|err| map_udp_error_to_platform(&err))
        })
    }
}
