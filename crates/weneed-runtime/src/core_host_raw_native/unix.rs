// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unix socket binding, ACL verification and per-path cleanup for one generation.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::listener_tasks::ListenerTasks;
use crate::socks_async_auth::SocksAsyncAuthHandle;
use weneed_config_adapter::InboundHandlerPlan;
use weneed_protocols::inbound::{InboundServices, PreparedInboundSlot as Slot};
use weneed_reality_server_flight::CancellationToken;

use crate::listener_socket::{UnixAclAnchor, UnixPathLease};

struct UnixInboundWatch {
    path: std::path::PathBuf,
    anchor: Arc<UnixAclAnchor>,
    slot_stop: CancellationToken,
}

struct BoundUnixSlotListener {
    slot_idx: usize,
    listener: tokio::net::UnixListener,
    raw_path: Box<str>,
    path_lease: Option<UnixPathLease>,
    options: weneed_config_adapter::InboundSocketOptions,
    slot_stop: CancellationToken,
    // Field drop order closes the FD and releases the inode before acknowledgement.
    _accept: weneed_platform_net::accept_stop::AcceptLease,
}

#[derive(Default)]
pub(super) struct Listeners {
    sockets: Vec<BoundUnixSlotListener>,
    watches: Vec<UnixInboundWatch>,
}

fn streamable(slot: &Slot) -> bool {
    match slot {
        Slot::Proxy { .. }
        | Slot::Direct(_)
        | Slot::SniRouter
        | Slot::Trojan(_)
        | Slot::Vmess(_)
        | Slot::Shadowsocks(_) => true,
        Slot::Vless(vless) => vless.transport.is_tcp_transport(),
        #[cfg(feature = "transport-anytls")]
        Slot::AnyTls(_) => true,
        #[cfg(feature = "transport-hysteria2")]
        Slot::HysteriaRealm(_) => true,
        _ => false,
    }
}

impl Listeners {
    pub(super) fn bind(
        services: &InboundServices,
        accept_stop: &crate::core_host::AcceptStopSignal,
    ) -> io::Result<Self> {
        let mut entries = Self::default();
        for (slot_idx, handler) in services.table.config().inbounds().iter().enumerate() {
            if handler.unix_listeners().is_empty() {
                continue;
            }
            let Some(slot) = services.table.slots().get(slot_idx) else {
                return Err(io::Error::other(
                    "unixPath inbound slot index out of bounds",
                ));
            };
            if !streamable(slot) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unixPath requires a stream inbound protocol",
                ));
            }
            for unix_sock in handler.unix_listeners() {
                let (unix_listener, path_lease) =
                    crate::listener_socket::bind_unix_listener_with_acl(
                        unix_sock.path(),
                        unix_sock.mode(),
                        unix_sock.is_abstract(),
                        unix_sock.strict_owner_only(),
                        unix_sock.options().rx_buffer_bytes(),
                        unix_sock.options().tx_buffer_bytes(),
                    )?;
                let listener = tokio::net::UnixListener::from_std(unix_listener)?;
                #[cfg(feature = "transport-hysteria2")]
                if !unix_sock.is_abstract()
                    && let Slot::HysteriaRealm(realm_in) = slot
                    && !realm_in.coordinator.arm_unix_socket_acl(
                        std::path::Path::new(unix_sock.path()),
                        unix_sock.mode(),
                        realm_in.plan.trusts_unix_proxy(),
                        Some(&services.log_runtime),
                    )
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "hysteriaRealm unixPath ACL verification failed",
                    ));
                }
                let slot_stop = CancellationToken::new();
                if let Some(lease) = &path_lease {
                    entries.watches.push(UnixInboundWatch {
                        path: std::path::PathBuf::from(unix_sock.path()),
                        anchor: Arc::clone(lease.anchor()),
                        slot_stop: slot_stop.clone(),
                    });
                }
                entries.sockets.push(BoundUnixSlotListener {
                    slot_idx,
                    listener,
                    raw_path: Box::from(unix_sock.path()),
                    path_lease,
                    options: unix_sock.options().clone(),
                    slot_stop,
                    _accept: accept_stop
                        .track_listener()
                        .ok_or(io::ErrorKind::Interrupted)?,
                });
            }
        }
        Ok(entries)
    }

    pub(super) fn start(
        self,
        services: &Arc<InboundServices>,
        auth: Option<&SocksAsyncAuthHandle>,
        policy: crate::SocksListenerPolicy,
        session_stop: &CancellationToken,
        accept_stop: &CancellationToken,
        tasks: &mut ListenerTasks,
    ) {
        for bound in self.sockets {
            let executor = if bound.slot_idx == 0 {
                auth.cloned()
            } else {
                None
            };
            tasks.spawn_io(run_unified_unix_listener(
                bound,
                Arc::clone(services),
                executor,
                policy,
                session_stop.clone(),
                accept_stop.clone(),
            ));
        }
        if !self.watches.is_empty() {
            tasks.jobs().spawn(watch_paths(
                self.watches,
                accept_stop.clone(),
                Arc::clone(&services.log_runtime),
            ));
        }
    }
}

async fn watch_paths(
    watches: Vec<UnixInboundWatch>,
    stop: CancellationToken,
    log: Arc<crate::LogRuntime>,
) {
    let mut interval = tokio::time::interval(Duration::from_millis(250));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            _ = interval.tick() => {}
        }
        for watch in &watches {
            if watch.slot_stop.is_cancelled() {
                continue;
            }
            if !watch.anchor.verify_runtime(&watch.path) && !stop.is_cancelled() {
                log.emit_runtime(
                    weneed_config_adapter::NativeLogLevel::Error,
                    "inbound",
                    &format!(
                        "inbound unixPath '{}' ACL/inode verification failed; stopping listener",
                        watch.path.display()
                    ),
                );
                watch.slot_stop.cancel();
            }
        }
    }
}

struct UnixRequest {
    slot: usize,
    accept_proxy: bool,
    admitted_at: Instant,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    stream: tokio::net::UnixStream,
    registration: crate::vless_raw_state::SessionRegistration,
}

impl BoundUnixSlotListener {
    fn admit(
        &self,
        stream: tokio::net::UnixStream,
        services: &InboundServices,
    ) -> Option<UnixRequest> {
        let path = std::path::Path::new(&*self.raw_path);
        let anchor = self.path_lease.as_ref().map(UnixPathLease::anchor);
        let verified = anchor.is_some_and(|a| a.verify_runtime(path));
        if anchor.is_some() && !verified {
            services.log_runtime.emit_runtime(
                weneed_config_adapter::NativeLogLevel::Error,
                "inbound",
                &format!(
                    "inbound unixPath '{}' ACL/inode verification failed; stopping listener",
                    path.display()
                ),
            );
            self.slot_stop.cancel();
            return None;
        }
        if self.options.accept_proxy_protocol
            && !self.options.allow_untrusted_proxy_protocol
            && !verified
        {
            return None;
        }
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut endpoint =
            crate::proxy_protocol::InboundEndpointContext::unix_local(local, verified);
        if !self.raw_path.starts_with('@') {
            endpoint = endpoint.with_physical_socket_options(self.options.clone());
        }
        if let Some(anchor) = anchor {
            endpoint = endpoint.with_unix_live_acl(Arc::clone(anchor), path.to_owned());
        }
        // Publish the registration before the listener can acknowledge a drain,
        // including while an accepted connection is reading the PROXY header.
        Some(UnixRequest {
            slot: self.slot_idx,
            accept_proxy: self.options.accept_proxy_protocol,
            admitted_at: Instant::now(),
            endpoint,
            stream,
            registration: services.registry.register_with_report_details(false),
        })
    }
}

impl UnixRequest {
    async fn serve(
        self,
        outer_permit: weneed_platform_net::connection_budget::InboundSessionPermit,
        services: Arc<InboundServices>,
        auth: Option<SocksAsyncAuthHandle>,
        policy: crate::SocksListenerPolicy,
        session_stop: CancellationToken,
        slot_stop: CancellationToken,
    ) {
        let Self {
            slot,
            mut stream,
            mut endpoint,
            registration,
            admitted_at,
            accept_proxy,
        } = self;
        let mut outer_permit = Some(outer_permit);
        let cancellation = registration.cancellation();
        let session = async {
            if accept_proxy {
                let timeout = services
                    .tcp_dispatcher
                    .inbound_handshake_timeout(
                        services
                            .table
                            .config()
                            .inbounds()
                            .get(slot)
                            .map(InboundHandlerPlan::tag),
                    )
                    .unwrap_or_else(|| policy.session().handshake().timeout());
                let Ok(header) = crate::proxy_protocol::read_proxy_protocol_header(
                    &mut stream,
                    admitted_at + timeout,
                    cancellation,
                )
                .await
                else {
                    return;
                };
                endpoint = endpoint.with_proxy_header(header);
            }
            weneed_protocols::inbound::InboundStream {
                socket: crate::listener_socket::InboundStreamIo::Unix(stream),
                endpoint,
                admitted_at,
                policy: policy.session(),
                cancellation,
                observer: &registration,
                streams: &services.resource_budgets.streams,
                outer_permit: outer_permit.take(),
            }
            .serve_listener(slot, &services, auth.as_ref())
            .await;
        };
        crate::native_socks_frontend::await_session_owner(
            session,
            cancellation,
            &session_stop,
            Some(&slot_stop),
        )
        .await;
    }
}

async fn run_unified_unix_listener(
    bound: BoundUnixSlotListener,
    services: Arc<InboundServices>,
    auth: Option<SocksAsyncAuthHandle>,
    listener_policy: crate::SocksListenerPolicy,
    session_stop: CancellationToken,
    accept_stop: CancellationToken,
) -> io::Result<()> {
    let budget = services
        .table
        .budget(bound.slot_idx)
        .ok_or_else(|| io::Error::other("Unix listener budget index out of bounds"))?;
    let vless = match services.table.slots().get(bound.slot_idx) {
        Some(Slot::Vless(inbound)) => Some(&inbound.state),
        _ => None,
    };
    let lease = vless.map(weneed_protocols::vless_inbound_transports::VlessInboundState::listener);
    let inbound_stop = async {
        if let Some(state) = vless {
            state.stop.cancelled().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(inbound_stop);
    let slot_stop = bound.slot_stop.clone();
    let driver = services.accepted_stream_driver(bound.slot_idx);
    let mut sessions = tokio::task::JoinSet::new();
    let mut result = loop {
        tokio::select! {
            biased;
            () = session_stop.cancelled() => break Ok(()),
            () = slot_stop.cancelled() => break Ok(()),
            () = &mut inbound_stop => {
                slot_stop.cancel();
                break Ok(());
            }
            () = accept_stop.cancelled() => break Ok(()),
            joined = sessions.join_next(), if !sessions.is_empty() => {
                if let Some(Err(error)) = joined {
                    break Err(io::Error::other(error));
                }
            }
            accepted = std::future::poll_fn(|cx| {
                let _scope = driver.as_ref().map(tokio::runtime::Handle::enter);
                bound.listener.poll_accept(cx)
            }), if sessions.len() < listener_policy.max_active_sessions() => {
                let stream = match accepted {
                    Ok((stream, _)) => stream,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => break Err(error),
                };
                let Some(permit) = services.resource_budgets.admit_outer_inbound(budget, None) else {
                    continue;
                };
                let Some(request) = bound.admit(stream, &services) else {
                    continue;
                };
                let session = request.serve(
                    permit,
                    Arc::clone(&services),
                    auth.clone(),
                    listener_policy,
                    session_stop.clone(),
                    slot_stop.clone(),
                );
                sessions.spawn(session);
            }
        }
    };

    // Retire the address before draining. Only an explicit cancellation, ACL
    // failure or runtime error terminates an established stream.
    drop(lease);
    drop(bound);
    if result.is_err() {
        slot_stop.cancel();
    }
    while !sessions.is_empty() {
        tokio::select! {
            biased;
            () = &mut inbound_stop, if !slot_stop.is_cancelled() => slot_stop.cancel(),
            joined = sessions.join_next() => {
                if let Some(Err(error)) = joined {
                    if result.is_ok() {
                        result = Err(io::Error::other(error));
                    }
                    slot_stop.cancel();
                }
            }
        }
    }
    result
}
