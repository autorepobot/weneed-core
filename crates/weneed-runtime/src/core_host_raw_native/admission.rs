// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reopen the exact physical TCP addresses on the original listener runtime.
//! The accept loop retains the original security policy and account tables.

use std::io;
use std::sync::Arc;
use std::time::Duration;
use weneed_config_adapter::ProxyProtocolKind;
use weneed_protocols::inbound::{InboundSecurity, InboundServices, PreparedInboundSlot};
use weneed_reality_server_flight::CancellationToken;

use crate::core_host::AcceptStopSignal;
use crate::native_frontend_owner::NativeFrontendTaskOwner;
use crate::native_socks_frontend::{
    accept_native_inbound_listeners, accept_native_sessions_with_netns,
};
use crate::socks_async_auth::SocksAsyncAuthHandle;

use super::CoreNativeRawSocksObserver;
use super::bindings::{RawInboundTarget, bind_raw_tcp_listener};
use crate::native_socks_frontend::{AdmissionHandle, AdmissionRequests, BoundRawInbound};

fn register(
    socket: std::net::TcpListener,
    entry: &RawInboundTarget,
    accepted_driver: Option<tokio::runtime::Handle>,
) -> io::Result<BoundRawInbound> {
    if socket.local_addr()? != entry.bind_addr {
        return Err(io::Error::other("listener address changed during handoff"));
    }
    socket.set_nonblocking(true)?;
    Ok(BoundRawInbound {
        listener: tokio::net::TcpListener::from_std(socket)?,
        spec: entry.spec.clone(),
        accepted_driver,
        #[cfg(target_os = "linux")]
        netns: entry.netns.clone(),
    })
}

pub(super) struct Admission {
    sockets: Vec<BoundRawInbound>,
    commands: Option<AdmissionRequests>,
}

pub(super) struct Control<'a> {
    pub session_stop: &'a CancellationToken,
    pub accept_stop: &'a AcceptStopSignal,
    pub observer: &'a Arc<CoreNativeRawSocksObserver>,
}

pub(super) fn install(
    observer: &CoreNativeRawSocksObserver,
    listeners: Vec<std::net::TcpListener>,
    targets: Vec<RawInboundTarget>,
    services: &InboundServices,
) -> io::Result<Admission> {
    if listeners.len() != targets.len() {
        return Err(io::Error::other("inconsistent TCP listener inventory"));
    }
    if listeners.is_empty() {
        return Ok(Admission {
            sockets: Vec::new(),
            commands: None,
        });
    }
    let log = Arc::clone(&services.log_runtime);
    let targets = targets
        .into_iter()
        .map(|target| {
            let driver = services.accepted_stream_driver(target.spec.index);
            (target, driver)
        })
        .collect::<Vec<_>>();
    let sockets = listeners
        .into_iter()
        .zip(&targets)
        .map(|(socket, (target, driver))| register(socket, target, driver.clone()))
        .collect::<io::Result<Vec<_>>>()?;
    let addresses = targets.iter().map(|(target, _)| target.bind_addr).collect();
    let rebind = move || {
        targets
            .iter()
            .map(|(target, driver)| {
                let socket = bind_raw_tcp_listener(target, Some(&log))?;
                register(socket, target, driver.clone())
            })
            .collect()
    };
    let (handle, commands) = AdmissionHandle::channel(addresses, Box::new(rebind));
    observer
        .admission
        .set(handle)
        .map_err(|_| io::Error::other("listener control already installed"))?;
    Ok(Admission {
        sockets,
        commands: Some(commands),
    })
}

impl Control<'_> {
    pub(super) fn watch_shutdown(
        &self,
        parent: &CancellationToken,
        stop: &CancellationToken,
        grace: Option<Duration>,
        tasks: &mut super::listener_tasks::ListenerTasks,
    ) {
        let parent = parent.clone();
        let stop = stop.clone();
        let accept = self.accept_stop.clone();
        let sessions = self.session_stop.clone();
        let observer = Arc::clone(self.observer);
        tasks.jobs().spawn(async move {
            tokio::select! {
                biased;
                () = sessions.cancelled() => return,
                () = parent.cancelled() => {}
                () = stop.cancelled() => {}
            }
            if !accept.cancel.is_cancelled() {
                accept.cancel.cancel();
                if let Some(grace) = grace.filter(|d| !d.is_zero()) {
                    let deadline = tokio::time::Instant::now() + grace;
                    while tokio::time::Instant::now() < deadline {
                        if !observer.has_active_ingress() {
                            break;
                        }
                        let next = tokio::time::Instant::now() + Duration::from_millis(10);
                        tokio::select! {
                            biased;
                            () = sessions.cancelled() => return,
                            () = tokio::time::sleep_until(next.min(deadline)) => {}
                        }
                    }
                }
            }
            sessions.cancel();
        });
    }

    async fn wait_without_tcp(self) {
        tokio::select! {
            biased;
            ()=self.accept_stop.cancel.cancelled()=> {
                self.observer.update(|s| s.listener_alive = false);
                self.accept_stop.mark_stopped();
                self.session_stop.cancelled().await;
            }
            ()=self.session_stop.cancelled()=>{}
        }
    }
}

fn single_plain_socks(services: &InboundServices) -> bool {
    matches!(
        services.table.slots(),
        [PreparedInboundSlot::Proxy {
            protocol: ProxyProtocolKind::Socks,
            security: InboundSecurity::None,
        }]
    ) && services
        .table
        .config()
        .inbounds()
        .first()
        .is_some_and(|plan| {
            !plan.socket_options().accept_proxy_protocol
                && !plan.has_udp_listener()
                && plan.unix_listeners().is_empty()
                && plan.additional_tcp_listeners().is_empty()
                && plan.host_selections().is_empty()
                && plan.detour().is_none()
        })
}

impl Admission {
    pub(super) async fn serve(
        self,
        services: Arc<InboundServices>,
        policy: crate::CoreHostPolicy,
        auth: Option<SocksAsyncAuthHandle>,
        control: Control<'_>,
        frontend: &mut NativeFrontendTaskOwner<()>,
    ) -> io::Result<()> {
        if self.sockets.is_empty() {
            control.wait_without_tcp().await;
            return Ok(());
        }
        let Control {
            session_stop,
            accept_stop,
            observer,
        } = control;
        let on_stop = {
            let observer = Arc::clone(observer);
            Box::new(move || observer.update(|s| s.listener_alive = false))
        };
        if self.sockets.len() == 1 && single_plain_socks(&services) {
            let bound = self
                .sockets
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::other("single TCP listener missing"))?;
            accept_native_sessions_with_netns(
                bound.listener,
                #[cfg(target_os = "linux")]
                bound.netns,
                Arc::clone(services.table.config()),
                policy,
                Arc::clone(&services.tcp_dispatcher),
                auth,
                Arc::clone(&services.resource_budgets),
                services.table.budget(0).map(Arc::clone),
                session_stop,
                session_stop,
                accept_stop,
                Some(on_stop),
                self.commands,
                observer,
                frontend,
            )
            .await
        } else {
            accept_native_inbound_listeners(
                self.sockets,
                policy,
                services,
                auth,
                session_stop,
                session_stop,
                accept_stop,
                Some(on_stop),
                self.commands,
                observer,
                frontend,
            )
            .await
        }
    }
}
