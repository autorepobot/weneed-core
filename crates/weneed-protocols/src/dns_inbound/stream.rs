// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! DNS byte streams share one accept loop, regardless of the socket family.
//! The address lease ends before the session guards finish draining.

use std::io;
use std::net::IpAddr;
#[cfg(unix)]
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use weneed_config_adapter::{InboundAccessControl, InboundSocketOptions};
use weneed_dns::config_driven_dns::loop_guard::LocalDnsIngressRegistry;
use weneed_dns::tun_dns::TunDns;
use weneed_platform_net::accept_stop::AcceptLease;
use weneed_platform_net::connection_budget::{ConnectionBudget, CoreResourceBudgets};
use weneed_platform_net::listener_socket::{InboundStreamIo, apply_accepted_tcp_options};
use weneed_reality_server_flight::CancellationToken;
use weneed_stream_transport::proxy_protocol::{InboundEndpointContext, read_proxy_protocol_header};

use super::{PreparedInbound, TcpCarrier, serve_stream_with_carrier};

pub(super) enum StreamSocket {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix {
        listener: tokio::net::UnixListener,
        path: Box<str>,
        lease: Option<weneed_platform_net::listener_socket::UnixPathLease>,
    },
}

pub(super) struct StreamListener {
    socket: StreamSocket,
    options: InboundSocketOptions,
    carrier: Arc<TcpCarrier>,
    acl: Option<Arc<InboundAccessControl>>,
    budget: Option<(Arc<CoreResourceBudgets>, Arc<ConnectionBudget>)>,
}

struct Admission {
    // Close and release a filesystem path before signalling the owner.
    listener: StreamListener,
    lease: AcceptLease,
}

struct Accepted {
    stream: InboundStreamIo,
    endpoint: InboundEndpointContext,
    peer: Option<IpAddr>,
}

impl StreamListener {
    pub(super) fn new(
        socket: StreamSocket,
        options: InboundSocketOptions,
        carrier: Arc<TcpCarrier>,
        acl: Option<Arc<InboundAccessControl>>,
        plan: &PreparedInbound,
    ) -> Self {
        Self {
            socket,
            options,
            carrier,
            acl,
            budget: plan
                .resource_budgets
                .clone()
                .zip(plan.listener_budget.clone()),
        }
    }

    async fn accept(&self) -> io::Result<Option<Accepted>> {
        match &self.socket {
            StreamSocket::Tcp(listener) => {
                let (stream, source) = listener.accept().await?;
                if self
                    .acl
                    .as_ref()
                    .is_some_and(|acl| !acl.allows(source.ip()))
                {
                    return Ok(None);
                }
                apply_accepted_tcp_options(&stream, &self.options);
                let target = stream.local_addr().or_else(|_| listener.local_addr())?;
                Ok(Some(Accepted {
                    stream: InboundStreamIo::Tcp(stream),
                    endpoint: InboundEndpointContext::direct_tcp(target, source),
                    peer: Some(source.ip()),
                }))
            }
            #[cfg(unix)]
            StreamSocket::Unix {
                listener,
                path,
                lease,
            } => {
                let (stream, _) = listener.accept().await?;
                let path = Path::new(&**path);
                if lease
                    .as_ref()
                    .is_some_and(|lease| !lease.anchor().verify_runtime(path))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "DNS Unix socket ACL runtime verification failed",
                    ));
                }
                if self.options.accept_proxy_protocol
                    && !self.options.allow_untrusted_proxy_protocol
                    && lease.is_none()
                {
                    return Ok(None);
                }
                let local = SocketAddr::from(([127, 0, 0, 1], 0));
                let mut endpoint = InboundEndpointContext::unix_local(local, lease.is_some());
                if let Some(lease) = lease {
                    endpoint =
                        endpoint.with_unix_live_acl(Arc::clone(lease.anchor()), path.to_owned());
                }
                Ok(Some(Accepted {
                    stream: InboundStreamIo::Unix(stream),
                    endpoint,
                    peer: None,
                }))
            }
        }
    }

    pub(super) async fn serve(
        self,
        service: TunDns,
        local: Arc<LocalDnsIngressRegistry>,
        stop: CancellationToken,
        accept_stop: CancellationToken,
        lease: AcceptLease,
    ) -> io::Result<()> {
        let mut admission = Some(Admission {
            listener: self,
            lease,
        });
        let mut sessions = JoinSet::new();
        let limit = service.max_tcp_connections();
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                () = accept_stop.cancelled(), if admission.is_some() => drop(admission.take()),
                joined = sessions.join_next(), if !sessions.is_empty() => {
                    if let Some(Err(error)) = joined {
                        return Err(io::Error::other(error));
                    }
                }
                incoming = async {
                    match admission.as_ref() {
                        Some(open) => open.listener.accept().await,
                        None => std::future::pending().await,
                    }
                }, if admission.is_some() && sessions.len() < limit => {
                    let accepted = match incoming {
                        Ok(Some(value)) => value,
                        Ok(None) => continue,
                        Err(error) if matches!(
                            error.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionReset
                        ) => continue,
                        Err(error) => return Err(error),
                    };
                    if let Some(open) = &admission {
                        open.spawn(accepted, &mut sessions, &service, &local, &stop);
                    }
                }
            }
        }
        drop(admission);
        while let Some(joined) = sessions.join_next().await {
            joined.map_err(io::Error::other)?;
        }
        Ok(())
    }
}

impl Admission {
    fn spawn(
        &self,
        accepted: Accepted,
        sessions: &mut JoinSet<()>,
        service: &TunDns,
        local: &Arc<LocalDnsIngressRegistry>,
        stop: &CancellationToken,
    ) {
        let permit = if let Some((budgets, limit)) = &self.listener.budget {
            let Some(permit) = budgets.admit_outer_inbound(limit, accepted.peer) else {
                return;
            };
            Some(permit)
        } else {
            None
        };
        let session = self.lease.session();
        let service = service.clone();
        let stop = stop.clone();
        let carrier = Arc::clone(&self.listener.carrier);
        let local = Arc::clone(local);
        let proxy_deadline = self
            .listener
            .options
            .accept_proxy_protocol
            .then(|| Instant::now() + carrier.handshake_timeout());
        sessions.spawn(async move {
            let _session = session;
            let _permit = permit;
            let Accepted {
                mut stream,
                mut endpoint,
                ..
            } = accepted;
            if let Some(deadline) = proxy_deadline {
                let Ok(header) = read_proxy_protocol_header(&mut stream, deadline, &stop).await
                else {
                    return;
                };
                endpoint = endpoint.with_proxy_header(header);
            }
            Box::pin(serve_stream_with_carrier(
                stream,
                endpoint,
                service,
                &carrier,
                Some(local),
                &stop,
            ))
            .await;
        });
    }
}
