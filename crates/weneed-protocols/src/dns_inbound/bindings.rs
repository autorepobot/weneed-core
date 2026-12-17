// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Build a complete DNS listener set before publishing any address.
//! Literal and expanded addresses use the same carrier and socket options.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinSet;
use weneed_config_adapter::InboundAccessControl;
use weneed_dns::config_driven_dns::loop_guard::LocalDnsIngressRegistry;
use weneed_dns::tun_dns::TunDns;
use weneed_platform_net::accept_stop::AcceptStopSignal;
use weneed_platform_net::listener_socket;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Network;

use super::stream::{StreamListener, StreamSocket};
use super::{
    ListenerPlan, PreparedInbound, PreparedSocket, WorkerStop, serve_udp, supervise_listeners,
};
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
use crate::quic_dns_inbound::QuicDnsListener;

#[derive(Default)]
pub(super) struct Addresses {
    pub local: Vec<SocketAddr>,
    pub tcp: Vec<SocketAddr>,
    pub udp: Vec<SocketAddr>,
    pub unix: Vec<(Box<str>, bool)>,
}

enum Listener {
    Stream(Box<StreamListener>),
    Udp(Arc<UdpSocket>, Option<Arc<InboundAccessControl>>),
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    Quic(Box<QuicDnsListener>),
}

#[derive(Default)]
pub(super) struct BoundListeners {
    addresses: Addresses,
    listeners: Vec<(Listener, TunDns)>,
}

pub(super) struct Binder {
    #[cfg(target_os = "linux")]
    pub netns: Option<weneed_platform_net::netns_runtime::LinuxNetnsMap>,
}

impl Binder {
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            clippy::unused_self,
            reason = "Only Linux needs the binder's namespace map"
        )
    )]
    fn within<T: Send>(
        &self,
        spec: Option<&str>,
        operation: impl FnOnce() -> io::Result<T> + Send,
    ) -> io::Result<T> {
        #[cfg(target_os = "linux")]
        if let Some(handle) = resolve_listener_netns(spec, self.netns.as_ref())? {
            return handle.run(operation);
        }
        #[cfg(not(target_os = "linux"))]
        if spec.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DNS inbound listen.netns is only supported on Linux",
            ));
        }
        operation()
    }

    fn expand(&self, inbound: &mut PreparedInbound) -> io::Result<()> {
        for selection in &*inbound.host_selections {
            let expanded = self.within(selection.options.netns.as_deref(), || {
                listener_socket::expand_host_selection_addrs(selection)
            })?;
            for (network, address, access_control, options) in expanded {
                let carrier = match network {
                    Network::Tcp => ListenerPlan::Tcp(Arc::clone(&inbound.tcp_carrier)),
                    Network::Udp if inbound.has_udp_plain => ListenerPlan::Udp,
                    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                    Network::Udp => match &inbound.quic {
                        Some(config) => ListenerPlan::Quic(Arc::clone(config)),
                        None => continue,
                    },
                    #[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
                    Network::Udp => continue,
                };
                inbound.sockets.push(PreparedSocket {
                    address,
                    carrier,
                    access_control,
                    options,
                });
            }
        }
        Ok(())
    }

    fn bind_socket(
        &self,
        socket: PreparedSocket,
        inbound: &PreparedInbound,
    ) -> io::Result<(Listener, SocketAddr, Network)> {
        let PreparedSocket {
            address,
            carrier,
            access_control,
            options,
        } = socket;
        let netns = options.netns.as_deref();
        let udp = || {
            self.within(netns, || {
                listener_socket::bind_configured_udp_listener(address, &options, false, None)
            })
        };
        match carrier {
            ListenerPlan::Tcp(carrier) => {
                let listener = self.within(netns, || {
                    listener_socket::bind_configured_tcp_listener(
                        address, &options, false, 128, None,
                    )
                })?;
                listener.set_nonblocking(true)?;
                let address = listener.local_addr()?;
                let socket = StreamSocket::Tcp(TcpListener::from_std(listener)?);
                let stream = StreamListener::new(socket, options, carrier, access_control, inbound);
                Ok((Listener::Stream(Box::new(stream)), address, Network::Tcp))
            }
            ListenerPlan::Udp => {
                let listener = udp()?;
                listener.set_nonblocking(true)?;
                let address = listener.local_addr()?;
                let socket = UdpSocket::from_std(listener)?;
                Ok((
                    Listener::Udp(Arc::new(socket), access_control),
                    address,
                    Network::Udp,
                ))
            }
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            ListenerPlan::Quic(config) => {
                let listener = config.bind_socket(udp()?, access_control)?;
                let address = listener.local_addr()?;
                Ok((Listener::Quic(Box::new(listener)), address, Network::Udp))
            }
        }
    }

    pub(super) fn bind(
        &self,
        mut inbound: PreparedInbound,
        service: &TunDns,
        bound: &mut BoundListeners,
    ) -> io::Result<()> {
        self.expand(&mut inbound)?;
        for socket in std::mem::take(&mut inbound.sockets) {
            let (listener, address, network) = self.bind_socket(socket, &inbound)?;
            bound.addresses.local.push(address);
            match network {
                Network::Tcp => bound.addresses.tcp.push(address),
                Network::Udp => bound.addresses.udp.push(address),
            }
            bound.listeners.push((listener, service.clone()));
        }
        #[cfg(unix)]
        for entry in &*inbound.unix_sockets {
            let (listener, lease) = self.within(entry.options().netns.as_deref(), || {
                listener_socket::bind_unix_listener_with_acl(
                    entry.path(),
                    entry.mode(),
                    entry.is_abstract(),
                    entry.strict_owner_only(),
                    entry.options().rx_buffer_bytes(),
                    entry.options().tx_buffer_bytes(),
                )
            })?;
            let socket = StreamSocket::Unix {
                listener: tokio::net::UnixListener::from_std(listener)?,
                path: Box::from(entry.path()),
                lease,
            };
            let stream = StreamListener::new(
                socket,
                entry.options().clone(),
                Arc::clone(&inbound.tcp_carrier),
                None,
                &inbound,
            );
            bound
                .addresses
                .unix
                .push((Box::from(entry.path()), entry.is_abstract()));
            bound
                .listeners
                .push((Listener::Stream(Box::new(stream)), service.clone()));
        }
        Ok(())
    }
}

impl BoundListeners {
    pub(super) fn take_addresses(&mut self) -> Addresses {
        std::mem::take(&mut self.addresses)
    }

    pub(super) async fn run(
        self,
        local: Arc<LocalDnsIngressRegistry>,
        stop: &WorkerStop,
        accepting: &AcceptStopSignal,
        timeout: Duration,
    ) -> io::Result<()> {
        let mut jobs = JoinSet::new();
        let closing = CancellationToken::new();
        for (listener, service) in self.listeners {
            let stop = closing.clone();
            match listener {
                Listener::Stream(stream) => {
                    let accept = accepting.cancel.clone();
                    let lease = accepting
                        .track_listener()
                        .ok_or(io::ErrorKind::Interrupted)?;
                    jobs.spawn(stream.serve(service, Arc::clone(&local), stop, accept, lease));
                }
                Listener::Udp(socket, acl) => {
                    let local = Arc::clone(&local);
                    jobs.spawn(
                        async move { serve_udp(socket, service, acl, Some(local), &stop).await },
                    );
                }
                #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                Listener::Quic(listener) => {
                    jobs.spawn(async move { listener.run(service, &stop).await });
                }
            }
        }
        // All address leases are now held by the corresponding listener tasks.
        accepting.mark_stopped();
        supervise_listeners(jobs, stop, closing, timeout).await
    }
}

#[cfg(target_os = "linux")]
fn resolve_listener_netns(
    spec: Option<&str>,
    netns_map: Option<&weneed_platform_net::netns_runtime::LinuxNetnsMap>,
) -> io::Result<Option<Arc<weneed_platform_net::netns_runtime::LinuxNetnsHandle>>> {
    let Some(spec) = spec else {
        return Ok(None);
    };
    if let Some(map) = netns_map {
        let handle = map.resolve(spec).map_err(|err| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("DNS inbound netns '{spec}': {err}"),
            )
        })?;
        return Ok(Some(handle));
    }
    if let Some(scoped) = weneed_platform_net::netns_runtime::current_linux_netns_map() {
        let handle = scoped.resolve(spec).map_err(|err| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("DNS inbound netns '{spec}': {err}"),
            )
        })?;
        return Ok(Some(handle));
    }
    let path = weneed_config_adapter::resolve_linux_netns_path(spec);
    let handle = weneed_platform_net::netns_runtime::LinuxNetnsHandle::existing(&path)?;
    Ok(Some(Arc::new(handle)))
}
