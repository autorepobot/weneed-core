// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Dispatch bound UDP sockets by inbound slot. A multi-socket carrier owns
//! its complete group. Per-socket carriers inherit the same admission context.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use weneed_protocols::inbound::{BoundDatagram, InboundServices, PreparedInboundSlot};
use weneed_reality_server_flight::CancellationToken;

use super::listener_tasks::ListenerTasks;
#[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
use weneed_protocols::inbound::transport::UdpCarrierListenerContext;

pub(super) struct Listeners<'a> {
    pub services: &'a Arc<InboundServices>,
    pub policy: crate::CoreHostPolicy,
    pub accept_stop: &'a CancellationToken,
    pub stop: &'a CancellationToken,
    #[cfg(all(feature = "transport-nowhere", feature = "quic"))]
    pub reports: &'a Arc<super::CoreNativeRawSocksObserver>,
    #[cfg(feature = "udp-relay")]
    pub enforcer: &'a Arc<crate::PolicyEnforcer>,
}

impl Listeners<'_> {
    fn slot(&self, index: usize) -> io::Result<&PreparedInboundSlot> {
        self.services
            .table
            .slots()
            .get(index)
            .ok_or_else(|| io::Error::other("UDP listener slot index out of bounds"))
    }

    #[cfg(any(
        feature = "transport-tuic",
        feature = "transport-hysteria2",
        all(feature = "transport-nowhere", feature = "quic"),
        feature = "transport-mkcp",
        feature = "transport-quic"
    ))]
    fn budget(&self, index: usize) -> io::Result<Arc<crate::connection_budget::ConnectionBudget>> {
        self.services
            .table
            .budget(index)
            .map(Arc::clone)
            .ok_or_else(|| io::Error::other("UDP listener budget index out of bounds"))
    }

    pub(super) fn start(
        &self,
        sockets: BTreeMap<usize, Vec<BoundDatagram>>,
        tasks: &mut ListenerTasks,
    ) -> io::Result<()> {
        for (index, group) in sockets {
            #[cfg(feature = "transport-xhttp-h3")]
            if super::xhttp_listeners::accepts_group(self.slot(index)?) {
                super::xhttp_listeners::start_h3(
                    self.services, index, group, self.accept_stop, self.stop, tasks,
                )?;
                continue;
            }
            let services = crate::inbound_detour::services_for_inbound_slot(
                self.services,
                index,
                self.policy.listener().session(),
            );
            #[cfg(any(
                feature = "transport-hysteria2",
                feature = "transport-tuic",
                all(feature = "transport-nowhere", feature = "quic")
            ))]
            {
                let primary = group
                    .first()
                    .ok_or_else(|| io::Error::other("datagram listener missing primary socket"))?
                    .local_addr;
                let limits = self.policy.listener();
                match self.slot(index)? {
                    #[cfg(feature = "transport-hysteria2")]
                    PreparedInboundSlot::Hysteria2(hy2) => {
                        let (endpoint, acl, cost, realm) =
                            crate::hysteria2::prepare_hysteria2_endpoint(
                                hy2,
                                group,
                                &services,
                                limits.max_active_sessions(),
                                limits.max_pending_handshakes(),
                            )?;
                        tasks.jobs().spawn(crate::hysteria2::run_hysteria2_endpoint(
                            Arc::clone(hy2),
                            endpoint,
                            acl,
                            cost,
                            primary,
                            services,
                            self.budget(index)?,
                            limits.max_active_sessions(),
                            limits.max_pending_handshakes(),
                            Arc::clone(&self.services.resource_budgets.quic_memory),
                            realm,
                            self.accept_stop.clone(),
                            self.stop.clone(),
                        ));
                        continue;
                    }
                    #[cfg(feature = "transport-tuic")]
                    PreparedInboundSlot::Tuic(tuic) => {
                        let (endpoint, acl, cost) = crate::tuic::prepare_tuic_endpoint(
                            tuic,
                            group,
                            &services,
                            limits.max_pending_handshakes(),
                        )?;
                        tasks.jobs().spawn(crate::tuic::run_tuic_endpoint(
                            Arc::clone(tuic),
                            endpoint,
                            acl,
                            cost,
                            primary,
                            services,
                            self.budget(index)?,
                            limits.max_active_sessions(),
                            Arc::clone(&self.services.resource_budgets.quic_memory),
                            self.accept_stop.clone(),
                            self.stop.clone(),
                        ));
                        continue;
                    }
                    #[cfg(all(feature = "transport-nowhere", feature = "quic"))]
                    PreparedInboundSlot::Nowhere(portal) => {
                        let (endpoint, acl, cost) =
                            weneed_protocols::nowhere::prepare_nowhere_quic_endpoint(
                                portal,
                                group,
                                &services,
                                limits.max_pending_handshakes(),
                            )?;
                        tasks.jobs().spawn(weneed_protocols::nowhere::run_nowhere_quic_endpoint(
                            Arc::clone(portal),
                            endpoint,
                            acl,
                            cost,
                            primary,
                            weneed_protocols::nowhere::QuicListenerServices::observed(
                                services,
                                self.reports.clone(),
                            ),
                            self.budget(index)?,
                            limits.max_active_sessions(),
                            Arc::clone(&self.services.resource_budgets.quic_memory),
                            self.accept_stop.clone(),
                            self.stop.clone(),
                        ));
                        continue;
                    }
                    _ => {}
                }
            }
            for socket in group {
                self.start_one(index, socket, Arc::clone(&services), tasks)?;
            }
        }
        Ok(())
    }

    fn start_one(
        &self,
        index: usize,
        bound: BoundDatagram,
        services: Arc<InboundServices>,
        tasks: &mut ListenerTasks,
    ) -> io::Result<()> {
        let slot = self.slot(index)?;
        let socket = bound.socket;
        let acl = bound.access_control;
        match slot {
            #[cfg(feature = "udp-relay")]
            PreparedInboundSlot::Direct(direct) => {
                let dispatcher = services.udp_dispatcher.clone().ok_or_else(|| {
                    io::Error::other("direct UDP listener requires UDP dispatcher")
                })?;
                tasks
                    .jobs()
                    .spawn(crate::direct_inbound::run_direct_udp_listener(
                        Arc::new(tokio::net::UdpSocket::from_std(socket)?),
                        acl,
                        Arc::clone(direct),
                        dispatcher,
                        Arc::clone(self.enforcer),
                        Arc::clone(&services.stats),
                        Arc::clone(&services.outbound_tags),
                        self.policy.listener().session().establishment_timeout(),
                        self.policy.listener().shutdown_timeout(),
                        Arc::clone(&services.resource_budgets),
                        Arc::clone(&services.registry),
                        self.accept_stop.clone(),
                        self.stop.clone(),
                    ));
            }
            #[cfg(all(feature = "udp-relay", any(target_os = "linux", target_os = "android")))]
            PreparedInboundSlot::Tproxy(tproxy) => {
                let dispatcher = services.udp_dispatcher.clone().ok_or_else(|| {
                    io::Error::other("tproxy UDP listener requires UDP dispatcher")
                })?;
                tasks.jobs().spawn(Arc::clone(tproxy).run_tproxy_udp(
                    socket,
                    acl,
                    dispatcher,
                    Arc::clone(self.enforcer),
                    Arc::clone(&services.stats),
                    Arc::clone(&services.outbound_tags),
                    self.policy.listener().session().establishment_timeout(),
                    self.policy.listener().shutdown_timeout(),
                    Arc::clone(&services.resource_budgets),
                    Arc::clone(&services.registry),
                    self.accept_stop.clone(),
                    self.stop.clone(),
                ));
            }
            PreparedInboundSlot::Shadowsocks(ss) if ss.accepts_native_datagrams() => {
                tasks.spawn_io(
                    crate::shadowsocks_inbound::run_shadowsocks_bare_udp_listener(
                        socket,
                        acl,
                        Arc::clone(ss),
                        services,
                        self.accept_stop.clone(),
                        self.stop.clone(),
                    ),
                );
            }
            #[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
            slot if slot.transport().is_some() => {
                let stop = match slot {
                    PreparedInboundSlot::Vless(vless) => &vless.state.stop,
                    _ => self.stop,
                };
                let ctx = UdpCarrierListenerContext {
                    local_addr: bound.local_addr,
                    services,
                    listener_budget: self.budget(index)?,
                    access_control: acl,
                    admission_stop: Some(self.accept_stop.clone()),
                    stop: stop.clone(),
                };
                tasks.spawn_io(slot.start_udp_streams(socket, ctx)?);
            }
            _ => return Err(io::Error::other("unsupported UDP listener in this build")),
        }
        Ok(())
    }
}
