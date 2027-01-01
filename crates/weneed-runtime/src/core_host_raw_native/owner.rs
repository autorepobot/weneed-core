// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The native host owns one executor and releases each resource in dependency order.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Instant;

use super::bindings::BoundListeners;
use super::listener_tasks::ListenerTasks;
use super::listeners::{ReadySender, empty_report};
use super::prepared::PreparedNativeRawCore;
#[cfg(test)]
use super::prepared::{RawCoreTestFault, startup_fault};
use super::session_tasks::SessionTasks;
use super::{CoreNativeRawSocksObserver, CoreNativeRawSocksReport};
#[cfg(target_os = "linux")]
use crate::tcp_outbound::raw as raw_outbound;
use crate::tcp_outbound::raw::TransportOwner;
use crate::wireguard::WireguardEndpointRuntime;
use tokio::runtime::Runtime;
use weneed_protocols::inbound::InboundServices;
use weneed_reality_server_flight::CancellationToken;

pub(super) struct RunOwnerArgs<'a> {
    pub(super) prepared: PreparedNativeRawCore,
    pub(super) startup: Option<super::StartupIo>,
    pub(super) live_reload: Option<&'a Arc<crate::live_reload::LiveReloadRegistry>>,
    pub(super) caller_reverse_handoff: Option<&'a weneed_protocols::reverse::ActiveReversePools>,
    pub(super) parent: &'a CancellationToken,
    pub(super) stop: &'a CancellationToken,
    pub(super) session_stop: &'a CancellationToken,
    pub(super) accept_stop: &'a crate::core_host::AcceptStopSignal,
    pub(super) observer: &'a Arc<CoreNativeRawSocksObserver>,
    pub(super) ready: Option<ReadySender>,
}

impl RunOwnerArgs<'_> {
    fn check_running(&self) -> io::Result<()> {
        if self.parent.is_cancelled() || self.stop.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }

    fn bind(&mut self, endpoints: &[Arc<WireguardEndpointRuntime>]) -> io::Result<BoundListeners> {
        // A co-hosted listener borrows the TUN owner's already materialized namespace map.
        #[cfg(target_os = "linux")]
        self.prepared
            .netns_map
            .if_owner(raw_outbound::LinuxNetnsMap::materialize_all)
            .transpose()?;
        let mut targets = std::mem::take(&mut self.prepared.targets);
        targets.expand(self.prepared.config())?;
        self.check_running()?;
        let bundle = &self.prepared.bundle;
        let bound = targets.bind(&bundle.log_runtime, &bundle.counters, endpoints)?;
        #[cfg(test)]
        startup_fault(&self.prepared, RawCoreTestFault::AfterBind);
        Ok(bound)
    }

    async fn start_endpoints(
        &self,
        endpoints: &[Arc<WireguardEndpointRuntime>],
        services: &InboundServices,
    ) -> io::Result<()> {
        if endpoints.is_empty() {
            return Ok(());
        }
        let context = crate::wireguard::WireguardStartServices {
            tcp_dispatcher: Arc::clone(&services.tcp_dispatcher),
            #[cfg(feature = "udp-relay")]
            udp_dispatcher: services.udp_dispatcher.clone(),
            dns_hijack: self.prepared.dns_hijack.clone(),
            icmp_router: Arc::clone(&self.prepared.bundle.icmp_router),
            outbound_tags: Arc::clone(&services.outbound_tags),
        };
        for endpoint in endpoints {
            self.check_running()?;
            endpoint
                .start(Some(context.clone()), self.parent.clone())
                .await?;
        }
        Ok(())
    }

    fn serve(
        &mut self,
        runtime: &Runtime,
        endpoints: &[Arc<WireguardEndpointRuntime>],
        sessions: &mut SessionTasks,
        listeners: &mut ListenerTasks,
    ) -> io::Result<()> {
        let bound = self.bind(endpoints)?;
        let policy = self.prepared.policy;
        let platform = crate::outbound_group::build_internal_escape_platform(
            self.prepared.config(),
            &self.prepared.bundle.platform,
        );
        let services = self.prepared.inbound_services(platform);
        sessions.start_reality(&services, policy, self.parent, self.session_stop)?;
        #[cfg(unix)]
        let unix = {
            let _context = runtime.enter();
            super::unix::Listeners::bind(&services, self.accept_stop)?
        };
        let mut reverse_tx = weneed_protocols::reverse::ReverseTransaction::default();
        {
            let reverse_startup = weneed_protocols::reverse::ReverseStartupContext {
                services: &services,
                platform: &self.prepared.bundle.platform,
                client: self.prepared.client_config.as_ref(),
                enforcer: &self.prepared.bundle.policy_enforcer,
                policy: policy.listener().session(),
            };
            crate::vless_reverse::stage_vless_reverse(
                &mut reverse_tx,
                &reverse_startup,
                self.caller_reverse_handoff,
            )?;
            #[cfg(feature = "transport-nowhere")]
            weneed_protocols::nowhere::stage_nowhere_egress(
                &reverse_startup,
                self.caller_reverse_handoff,
                &mut reverse_tx,
            )?;
        }
        runtime.block_on(async {
            #[cfg(feature = "transport-xhttp")]
            super::xhttp_listeners::start(
                &services,
                &bound.targets,
                &bound.udp,
                &policy,
                &super::xhttp_listeners::StopSignals {
                    admission: &self.accept_stop.cancel,
                    sessions: self.session_stop,
                },
                listeners,
            )?;
            let admission =
                super::admission::install(self.observer, bound.tcp, bound.targets, &services)?;
            super::datagram_listeners::Listeners {
                services: &services,
                policy,
                accept_stop: &self.accept_stop.cancel,
                stop: self.session_stop,
                #[cfg(all(feature = "transport-nowhere", feature = "quic"))]
                reports: self.observer,
                #[cfg(feature = "udp-relay")]
                enforcer: &self.prepared.bundle.policy_enforcer,
            }
            .start(bound.udp, listeners)?;
            #[cfg(unix)]
            unix.start(
                &services,
                sessions.auth().as_ref(),
                policy.listener(),
                self.session_stop,
                &self.accept_stop.cancel,
                listeners,
            );
            #[cfg(test)]
            startup_fault(&self.prepared, RawCoreTestFault::AfterListeners);
            listeners.check()?;
            self.start_endpoints(endpoints, &services).await?;
            listeners.check()?;
            self.check_running()?;
            self.prepared
                .reverse_handoff
                .pools
                .commit_transaction(reverse_tx, self.caller_reverse_handoff)?;
            let control = super::admission::Control {
                session_stop: self.session_stop,
                accept_stop: self.accept_stop,
                observer: self.observer,
            };
            control.watch_shutdown(self.parent, self.stop, policy.shutdown_drain(), listeners);
            self.observer.update(|s| s.listener_alive = true);
            self.ready
                .take()
                .ok_or_else(|| io::Error::other("listener readiness already published"))?
                .send(Ok(bound.ready))
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            admission
                .serve(
                    services,
                    policy,
                    sessions.auth(),
                    control,
                    sessions.frontend(),
                )
                .await
        })
    }

    fn retire_bridges(
        &mut self,
        runtime: Option<&Runtime>,
        report: &mut CoreNativeRawSocksReport,
        shutdown_started: Instant,
    ) -> bool {
        let policy = self.prepared.policy;
        let reverse_grace = policy
            .shutdown_drain()
            .unwrap_or_else(|| policy.listener().shutdown_timeout());
        report.listener_tasks.reverse = self.prepared.reverse_handoff.pools.retire(
            reverse_grace.as_secs(),
            policy
                .shutdown_timeout()
                .saturating_sub(shutdown_started.elapsed()),
        );
        #[cfg(feature = "udp-relay")]
        {
            runtime.is_none_or(|runtime| {
                let remaining = policy
                    .shutdown_timeout()
                    .saturating_sub(shutdown_started.elapsed());
                runtime.block_on(self.prepared.migrations.shutdown(remaining))
            })
        }
        #[cfg(not(feature = "udp-relay"))]
        {
            let _ = runtime;
            true
        }
    }

    fn stop_accepting(&self) -> Instant {
        let started = self.observer.stopping();
        self.session_stop.cancel();
        self.stop.cancel();
        self.accept_stop.cancel.cancel();
        self.prepared.table.stop_workers();
        self.observer.update(|s| s.listener_alive = false);
        started
    }

    fn retire(
        &self,
        runtime: &Runtime,
        transports: Option<&mut TransportOwner>,
        listeners: ListenerTasks,
        sessions: Option<SessionTasks>,
        report: &mut CoreNativeRawSocksReport,
        started: Instant,
    ) {
        let policy = self.prepared.policy;
        let (frontend, listener_tasks) = runtime.block_on(async {
            let limit = policy.listener().shutdown_timeout()
                .min(policy.shutdown_timeout().saturating_sub(started.elapsed()));
            // The frontend and each active listener need the same remaining window.
            // Join the CPU/auth owners only after the frontend has finished using them.
            let drained = tokio::join!(
                async {
                    match sessions {
                        Some(sessions) => Some(sessions.drain_frontend(self.observer, &self.prepared, limit).await),
                        None => None,
                    }
                },
                listeners.finish(limit),
            );
            if let Some(owner) = transports {
                owner.stop_endpoints(started, policy.shutdown_timeout()).await;
            }
            drained
        });
        report.listener_tasks = listener_tasks;
        if let Some((auxiliary, result)) = frontend {
            report.frontend_drain = result;
            auxiliary.finish(self.observer, report);
        }
    }
}

pub(super) fn run_owner(mut args: RunOwnerArgs<'_>) -> CoreNativeRawSocksReport {
    let observer = args.observer;
    #[cfg(feature = "quic")]
    let transport_exit = super::transport_exit::Worker(&observer.transport_exit);
    observer.update(|s| s.owner_alive = true);
    let policy = args.prepared.policy;
    let (mut runtime, mut transports) = match args.startup.take().and_then(super::StartupIo::claim)
    {
        Some((runtime, owner)) => (Some(runtime), Some(owner)),
        None => (None, args.prepared.bundle.take_transports()),
    };
    // These owners outlive the unwind boundary, including a failure before readiness.
    let mut sessions = None;
    let mut listeners = ListenerTasks::new(args.stop.clone());
    let result = catch_unwind(AssertUnwindSafe(|| -> io::Result<()> {
        args.check_running()?;
        let _live_scope = args
            .live_reload
            .map(crate::live_reload::enter_prepare_scope);
        if runtime.is_none() {
            runtime = Some(PreparedNativeRawCore::build_io_runtime(
                observer,
                #[cfg(feature = "transport-xhttp")]
                args.prepared.blocking_limit(),
            )?);
        }
        let runtime = runtime
            .as_ref()
            .ok_or_else(|| io::Error::other("native I/O unavailable"))?;
        let endpoints = if let Some(owner) = &transports {
            owner.publish_runtime(runtime.handle())?;
            owner.endpoints()
        } else {
            &[]
        };
        #[cfg(test)]
        startup_fault(&args.prepared, RawCoreTestFault::AfterRuntime);
        let tasks = sessions.insert(SessionTasks::start(runtime, &args.prepared, observer)?);
        #[cfg(test)]
        startup_fault(&args.prepared, RawCoreTestFault::AfterAuth);
        args.serve(runtime, endpoints, tasks, &mut listeners)
    }));
    let shutdown_started = args.stop_accepting();
    let mut report = empty_report(observer);
    if let Some(runtime) = runtime.as_ref() {
        args.retire(
            runtime,
            transports.as_mut(),
            listeners,
            sessions,
            &mut report,
            shutdown_started,
        );
    }
    report.exit_error = match result {
        Ok(Ok(())) => report.listener_tasks.first_io_error,
        Ok(Err(e)) => Some(e.kind()),
        Err(_) => {
            observer.update(|s| s.owner_panics += 1);
            Some(io::ErrorKind::Other)
        }
    };
    let migrations_clean = args.retire_bridges(runtime.as_ref(), &mut report, shutdown_started);
    let prepared = args.prepared;
    let closed = match (runtime.as_ref(), transports) {
        (Some(runtime), Some(owner)) => {
            Some(runtime.block_on(owner.shutdown(shutdown_started, policy.shutdown_timeout())))
        }
        _ => None,
    };
    #[cfg(feature = "quic")]
    drop(transport_exit);
    drop(runtime);
    if closed.is_some() {
        prepared.bundle.platform.network_authority().stop();
    }
    while observer.has_active_ingress()
        && shutdown_started.elapsed() < policy.shutdown_timeout()
    {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    report.dispatcher = prepared.bundle.counters.snapshot();
    #[cfg(target_os = "linux")]
    prepared
        .netns_map
        .if_owner(raw_outbound::LinuxNetnsMap::cleanup_all);
    drop(prepared);
    observer.update(|s| s.owner_alive = false);
    report.snapshot = observer.snapshot();
    report.complete(
        closed.as_ref(),
        shutdown_started,
        policy.shutdown_timeout(),
        migrations_clean,
    );
    if let Some(ready) = args.ready {
        let cause = report.exit_error.unwrap_or(io::ErrorKind::Other);
        if ready.send(Err(cause)).is_err() {
            report.exit_error.get_or_insert(io::ErrorKind::BrokenPipe);
        }
    }
    report
}
