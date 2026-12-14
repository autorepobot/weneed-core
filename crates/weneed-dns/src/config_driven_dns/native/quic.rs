// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::hooks::{
    DnsQuicClient, DnsQuicDial, DnsQuicFailure, DnsQuicOperation, DnsQuicPreparedEndpoint,
    DnsQuicRegistry, DnsQuicStreamReservation,
};

use super::{
    Arc, CancellationToken, DomainName, EndpointQueryIo, Future, IpAddr, Ipv4Addr, LookupFailure,
    Pin, SocketAddr, map_platform_failure,
};

pub(super) struct Client {
    transport: Arc<dyn DnsQuicClient>,
    registry: Arc<dyn DnsQuicRegistry>,
}

impl Client {
    pub(super) fn new(
        prepared: &Arc<dyn DnsQuicPreparedEndpoint>,
        registry: Arc<dyn DnsQuicRegistry>,
    ) -> Self {
        Self {
            transport: prepared.client(),
            registry,
        }
    }

    #[cfg(test)]
    pub(super) fn from_parts(
        transport: Arc<dyn DnsQuicClient>,
        registry: Arc<dyn DnsQuicRegistry>,
    ) -> Self {
        Self {
            transport,
            registry,
        }
    }

    pub(super) async fn exchange<T: Send + 'static>(
        &self,
        domain: &str,
        endpoint: SocketAddr,
        io: &EndpointQueryIo<'_>,
        operation: impl FnOnce(
            Box<dyn DnsQuicStreamReservation>,
        ) -> Pin<Box<dyn Future<Output = Result<T, LookupFailure>> + Send>>
        + Send
        + 'static,
    ) -> Result<T, LookupFailure> {
        if *io.cancellation.borrow() || io.network_cancellation.is_cancelled() {
            return Err(LookupFailure::Cancelled);
        }
        let scope = io
            .resolver_scope
            .unwrap_or_else(|| io.platform.network_authority().resolver_scope());
        let stop = CancelOnDrop(CancellationToken::new());
        let detour_domain = io
            .extra
            .and_then(|e| e.detour_domain.as_ref())
            .and_then(|(host, _)| DomainName::new(host.as_ref()).ok());
        let remote = if detour_domain.is_some() && endpoint.ip().is_unspecified() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), endpoint.port())
        } else {
            endpoint
        };
        let source = io
            .extra
            .and_then(|e| e.bind_sources.for_address(remote.ip()));
        let dial = DnsQuicDial {
            platform: io.platform,
            remote,
            detour_domain,
            source,
            deadline: io.deadline,
            cancel: &stop.0,
            scope: Some(scope),
            is_staggered_probe: io.extra.is_some_and(|e| e.is_staggered_probe),
        };
        let mut cancelled = io.cancellation.clone();
        let loop_domain: Box<str> = Box::from(domain);
        let loop_ingress = io.extra.and_then(|e| e.local_ingress.clone());
        let dynamic_quarantine = io.extra.and_then(|e| e.dynamic_quarantine.clone());
        let boxed_op: DnsQuicOperation<'_> = Box::new(move |reservation| {
            Box::pin(async move {
                let loop_guard = reservation
                    .local_addr()
                    .zip(loop_ingress.as_ref())
                    .map(|(local_addr, reg)| {
                        if let Some((ref tag, scope_gen)) = dynamic_quarantine {
                            reg.register_in_flight_for_dynamic(
                                &loop_domain,
                                true,
                                local_addr,
                                remote,
                                tag,
                                scope_gen,
                            )
                        } else {
                            reg.register_in_flight(&loop_domain, true, local_addr, remote)
                        }
                    });
                let mut res: Result<T, LookupFailure> = operation(reservation).await;
                if loop_guard
                    .as_ref()
                    .is_some_and(super::super::loop_guard::InFlightFourTupleGuard::was_loop_detected)
                {
                    res = Err(LookupFailure::SelfLoop);
                }
                Box::new(res) as Box<dyn std::any::Any + Send>
            })
        });
        let raw = tokio::select! {
            biased;
            _ = cancelled.changed() => return Err(LookupFailure::Cancelled),
            () = io.network_cancellation.cancelled() => return Err(LookupFailure::Cancelled),
            result = self.transport.run_with_parent(&self.registry, dial, boxed_op) => {
                result.map_err(map_quic_failure)?
            }
        };
        match raw.downcast::<Result<T, LookupFailure>>() {
            Ok(result) => *result,
            Err(_) => Err(LookupFailure::Network),
        }
    }
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

fn map_quic_failure(error: DnsQuicFailure) -> LookupFailure {
    match error {
        DnsQuicFailure::Cancelled => LookupFailure::Cancelled,
        DnsQuicFailure::Deadline => LookupFailure::DeadlineExceeded,
        DnsQuicFailure::Platform(error) => map_platform_failure(error),
        DnsQuicFailure::Network => LookupFailure::Network,
    }
}
