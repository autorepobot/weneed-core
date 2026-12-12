// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A Core containing WS or gRPC may compose VLESS listener owners. Each listener
//! keeps its cancellation, executor, permits and report; DNS remains Core-owned.
use std::net::IpAddr;
use std::sync::Arc;

use weneed_reality_server_flight::CancellationToken;
use weneed_config_adapter::CoreConfigPlan;
use weneed_routing_core::{AddressSelector, DomainName, ResolveError, ResolveQuery, Resolver};

use super::{
    CoreVlessServerPrepareError, PreparedVlessServerCore, VlessServerCoreReport,
    VlessServerCoreService, VlessServerCoreShutdownFailure, VlessServerEngineKind,
    VlessServerInboundReport, prepare_one_server_core,
};
use crate::CoreHostPolicy;
use crate::server_network::ServerNetwork;

struct SharedResolver<R>(Arc<R>);
impl<R: Resolver> Resolver for SharedResolver<R> {
    fn lookup(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup(domain, query)
    }

    fn lookup_named(
        &self,
        resolver: weneed_routing_core::DnsResolverId,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup_named(resolver, domain, query)
    }

    fn lookup_with_options(
        &self,
        resolver: Option<weneed_routing_core::DnsResolverId>,
        domain: &DomainName,
        query: ResolveQuery,
        options: weneed_routing_core::DnsQueryOptions,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup_with_options(resolver, domain, query, options)
    }
}
struct SharedSelector<S>(Arc<S>);
impl<S: AddressSelector> AddressSelector for SharedSelector<S> {
    fn select(&self, addresses: &[IpAddr]) -> usize {
        self.0.select(addresses)
    }
}

pub(super) fn prepare_group<R, S>(
    config: &CoreConfigPlan,
    resolver: R,
    selector: S,
    policy: CoreHostPolicy,
    network: &Arc<ServerNetwork>,
) -> Result<PreparedVlessServerCore, CoreVlessServerPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let resolver = Arc::new(resolver);
    let selector = Arc::new(selector);
    for (index, inbound) in config.inbounds().iter().enumerate() {
        if inbound.tag().is_empty()
            || config
                .inbounds()
                .get(..index)
                .unwrap_or_default()
                .iter()
                .any(|prior| prior.tag() == inbound.tag())
        {
            return Err(CoreVlessServerPrepareError::Plain(
                "VLESS server groups require nonempty unique inbound tags",
            ));
        }
    }
    let mut prepared = Vec::with_capacity(config.inbounds().len());
    for (index, inbound) in config.inbounds().iter().enumerate() {
        let server = prepare_one_server_core(
            config,
            inbound,
            SharedResolver(Arc::clone(&resolver)),
            SharedSelector(Arc::clone(&selector)),
            policy,
            Arc::clone(network),
        )?;
        if prepared
            .iter()
            .any(|(_, prior): &(usize, PreparedVlessServerCore)| {
                prior.listener == server.listener
            })
        {
            return Err(CoreVlessServerPrepareError::Plain(
                "duplicate VLESS server listener address",
            ));
        }
        prepared.push((index, server));
    }
    let Some((_, first_server)) = prepared.first() else {
        return Err(CoreVlessServerPrepareError::Plain(
            "VLESS server group requires at least one inbound",
        ));
    };
    let listener = first_server.listener;
    let local_addr = listener.socket_addr();
    let other_addrs = prepared
        .iter()
        .skip(1)
        .map(|(_, server)| server.local_addr())
        .collect();
    Ok(PreparedVlessServerCore {
        listener,
        other_addrs,
        starter: Box::new(move |parent| {
            let mut children = Vec::with_capacity(prepared.len());
            for (index, server) in prepared {
                match server.start(parent.clone()) {
                    Ok(service) => children.push((index, service)),
                    Err(error) => {
                        // Stop all prior owners before dropping/joining any one.
                        for (_, prior) in &children {
                            prior.request_shutdown();
                        }
                        drop(children);
                        return Err(error);
                    }
                }
            }
            Ok(VlessServerCoreService {
                stop: CancellationToken::new(),
                engine: VlessServerEngineKind::Group,
                local_addr,
                additional_local_addrs: Vec::new(),
                worker: None,
                observer: None,
                children: Some(children),
                group_reports: Vec::new(),
            })
        }),
    })
}

impl VlessServerCoreService {
    /// Reap a completed listener without stopping its siblings or Core DNS.
    pub(crate) fn reap_finished(&mut self) -> Vec<(usize, bool)> {
        let mut exited = Vec::new();
        let Some(children) = &mut self.children else {
            return exited;
        };
        let mut index = 0;
        while index < children.len() {
            let Some((_, child)) = children.get(index) else {
                break;
            };
            if !child.is_finished() {
                index += 1;
                continue;
            }
            let (inbound_index, mut service) = children.remove(index);
            let report = match service.finish() {
                Ok(report) => VlessServerInboundReport {
                    inbound_index,
                    report: Some(Box::new(report)),
                    failed: false,
                },
                Err(failure) => VlessServerInboundReport {
                    inbound_index,
                    report: failure.report,
                    failed: true,
                },
            };
            exited.push((inbound_index, report.failed));
            self.group_reports.push(report);
        }
        exited
    }

    pub(super) fn finish_group(
        &mut self,
    ) -> Result<VlessServerCoreReport, VlessServerCoreShutdownFailure> {
        if let Some(children) = self.children.take() {
            for (_, service) in &children {
                service.request_shutdown();
            }
            for (inbound_index, mut service) in children {
                self.group_reports.push(match service.finish() {
                    Ok(report) => VlessServerInboundReport {
                        inbound_index,
                        report: Some(Box::new(report)),
                        failed: false,
                    },
                    Err(failure) => VlessServerInboundReport {
                        inbound_index,
                        report: failure.report,
                        failed: true,
                    },
                });
            }
        }
        self.group_reports
            .sort_by_key(|report| report.inbound_index);
        let reports = std::mem::take(&mut self.group_reports).into_boxed_slice();
        let failed = reports.iter().any(|report| report.failed);
        let report = VlessServerCoreReport::Group(reports);
        if failed {
            Err(VlessServerCoreShutdownFailure {
                report: Some(Box::new(report)),
            })
        } else {
            Ok(report)
        }
    }
}
