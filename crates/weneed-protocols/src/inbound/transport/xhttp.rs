// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Every HTTP version of one inbound sends applications to the same admission queue.

#[cfg(feature = "transport-xhttp-h3")]
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::xhttp_server::QueuedApplication;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use weneed_reality_server_flight::CancellationToken;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum XhttpTcpMode {
    PlainH1,
    PlainH2,
    PlainBoth,
    Tls,
    Reality,
    H3Only,
}

pub struct XhttpInbound {
    pub(super) tcp_mode: XhttpTcpMode,
    pub(in crate::inbound) options: crate::xhttp_server::Options,
    #[cfg(feature = "transport-xhttp-h3")]
    pub(super) h3_config: Option<XhttpH3Config>,
    pub(super) live: std::sync::OnceLock<XhttpLive>,
}

#[cfg(feature = "transport-xhttp-h3")]
pub(super) struct XhttpH3Config {
    pub tls: weneed_h3_transport::quinn::ServerConfig,
    pub prepared_tls: weneed_tls_certs::raw_tls_config::PreparedServerTls,
    pub options: crate::xhttp_h3_server::inbound::Options,
}

pub(super) struct XhttpLive {
    pub h1: Option<Arc<crate::XhttpH1PacketApplicationRouter>>,
    pub h1_policy: crate::H1ServerPolicy,
    pub h2: crate::XhttpH2ConnectionService,
    pub legacy: weneed_xhttp::xhttp_h2_legacy::XhttpH2LegacyExecutor,
    pub drain: Duration,
    #[cfg(feature = "transport-xhttp-h3")]
    pub raw_observer: crate::raw_server_async_observe::RawServerAsyncObserver,
}

impl XhttpInbound {
    pub(super) fn owns_tcp(&self) -> bool {
        self.tcp_mode != XhttpTcpMode::H3Only
    }

    #[cfg(feature = "transport-xhttp-h3")]
    #[must_use]
    pub fn supports_h3(&self) -> bool {
        self.h3_config.is_some()
    }

    pub fn close_legacy(&self) {
        if let Some(live) = self.live.get() {
            live.legacy.close();
        }
    }

    pub(super) fn install(
        &self,
        tag: &str,
        log: &Arc<crate::LogRuntime>,
        stop: &CancellationToken,
        packet_idle: Option<Duration>,
        #[cfg(feature = "transport-xhttp-h3")] raw_observer: RawServerAsyncObserver,
    ) -> io::Result<tokio::sync::mpsc::Receiver<QueuedApplication>> {
        if self.live.get().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "XHTTP applications already running",
            ));
        }
        let limits = self.options.limits;
        let capacity = limits.max_active_connections();
        let (dispatch, rx) = crate::xhttp_server::application_queue(limits, stop.clone());
        let (registry_policy, _) =
            weneed_xhttp::xhttp_session_registry::xhttp_registry_and_transition_policy(
                &self.options.plan,
                std::num::NonZeroUsize::new(capacity.saturating_mul(2))
                    .unwrap_or(std::num::NonZeroUsize::MIN),
            );
        let h2 = crate::XhttpH2ConnectionService::spawn_listener(
            &self.options.plan,
            stop.clone(),
            self.options.h2,
            registry_policy.with_packet_upload_idle(packet_idle),
        )
        .map_err(io::Error::other)?
        .with_trusted_proxies(
            self.options.trusted_proxies.clone(),
            Some((Arc::clone(log), tag.into())),
        );
        let legacy = weneed_xhttp::xhttp_h2_legacy::XhttpH2LegacyExecutor::spawn(
            &self.options.plan,
            h2.application_registry(),
            dispatch.legacy.clone(),
            stop.clone(),
            limits.cancellation_poll(),
        );
        let h1 = self.options.has_h1.then(|| {
            Arc::new(crate::XhttpH1PacketApplicationRouter::for_listener(
                &self.options.plan,
                h2.envelope().clone(),
                dispatch.legacy.clone(),
                Arc::clone(&dispatch.duplex),
                legacy.clone(),
            ))
        });
        let live = XhttpLive {
            h1,
            h1_policy: self.options.h1,
            h2,
            legacy,
            drain: self.options.drain,
            #[cfg(feature = "transport-xhttp-h3")]
            raw_observer,
        };
        self.live.set(live).map_err(|duplicate| {
            duplicate.legacy.close();
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "XHTTP application setup raced",
            )
        })?;
        Ok(rx)
    }

    /// # Errors
    /// Returns a configuration or socket error before starting any H3 task.
    #[cfg(feature = "transport-xhttp-h3")]
    pub fn start_h3(
        &self,
        sockets: Vec<(
            std::net::UdpSocket,
            Option<Arc<weneed_config_adapter::InboundAccessControl>>,
        )>,
        base_acl: Option<&Arc<weneed_config_adapter::InboundAccessControl>>,
        budgets: Option<(
            &Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>,
            &Arc<weneed_platform_net::connection_budget::ConnectionBudget>,
        )>,
        stop: CancellationToken,
        admission_stop: Option<CancellationToken>,
    ) -> io::Result<
        impl std::future::Future<
            Output = (
                Option<weneed_xhttp::xhttp_h3_server::XhttpH3PacketEndpointReport>,
                Result<(), String>,
            ),
        >
        + Send
        + 'static
        + use<>,
    > {
        let (started, _transport_stop) =
            self.build_and_start_h3_listeners(sockets, base_acl, budgets)?;
        Ok(async move {
            crate::xhttp_h3_server::inbound::serve_listeners_with_admission(
                started, &stop, admission_stop,
            )
            .await
        })
    }

    #[cfg(feature = "transport-xhttp-h3")]
    fn build_and_start_h3_listeners(
        &self,
        sockets: Vec<(
            std::net::UdpSocket,
            Option<Arc<weneed_config_adapter::InboundAccessControl>>,
        )>,
        base_acl: Option<&Arc<weneed_config_adapter::InboundAccessControl>>,
        budgets: Option<(
            &Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>,
            &Arc<weneed_platform_net::connection_budget::ConnectionBudget>,
        )>,
    ) -> io::Result<(
        Vec<crate::xhttp_h3_server::inbound::ActiveListener>,
        CancellationToken,
    )> {
        let cfg = self
            .h3_config
            .as_ref()
            .ok_or_else(|| io::Error::other("XHTTP has no H3 endpoint"))?;
        let live = self
            .live
            .get()
            .ok_or_else(|| io::Error::other("XHTTP applications are not ready"))?;
        let mut built = Vec::with_capacity(sockets.len());
        for (sock, sock_acl) in sockets {
            let mut opts = cfg.options.clone();
            if let Some((resource_budgets, listener_budget)) = budgets {
                opts = opts.with_resource_budgets(
                    Arc::clone(resource_budgets),
                    Arc::clone(listener_budget),
                );
            } else {
                opts = opts.without_outer_budgets();
            }
            let mut tls = cfg.tls.clone();
            tls.validate_migrated_peer_address(true);
            let acl = sock_acl.as_ref().or(base_acl).cloned();
            let per_ip = budgets
                .map(|(resource_budgets, _)| Arc::clone(&resource_budgets.per_ip))
                .or_else(|| opts.per_ip_budget());
            let acl_for_dyn = acl.clone();
            let per_ip_for_dyn = per_ip.clone();
            if acl.is_some() || per_ip.is_some() {
                tls.peer_address_policy(move |peer| {
                    acl.as_ref().is_none_or(|control| control.allows(peer.ip()))
                        && per_ip
                            .as_ref()
                            .is_none_or(|budget| budget.has_room(peer.ip()))
                });
            }
            built.push(
                crate::xhttp_h3_server::inbound::Listener::new(sock, tls, opts).with_dynamic_tls(
                    crate::xhttp_h3_server::inbound::H3TlsSource::Prepared(
                        cfg.prepared_tls.clone(),
                    ),
                    acl_for_dyn,
                    per_ip_for_dyn,
                ),
            );
        }
        let transport_stop = CancellationToken::new();
        let started = crate::xhttp_h3_server::inbound::start_listeners(
            built,
            live.h2.envelope().clone(),
            live.legacy.clone(),
            transport_stop.clone(),
            &live.raw_observer,
        )?;
        Ok((started, transport_stop))
    }
}

#[cfg(all(test, feature = "transport-xhttp-h3"))]
mod tests {
    use super::super::{InboundTransport, PreparedTransport, TransportRequirements};
    use crate::raw_server_async_observe::RawServerAsyncObserver;
    use crate::{
        CoreHostPolicy, LogRuntime, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
    };
    use base64ct::{Base64, Encoding};
    use std::net::{Ipv4Addr, UdpSocket};
    use std::sync::Arc;
    use std::time::Duration;
    use weneed_reality_server_flight::CancellationToken;

    fn pem(label: &str, der: &[u8]) -> String {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            Base64::encode_string(der)
        )
    }

    #[test]
    fn start_h3_isolates_server_shared_stop_from_caller_token() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("self-signed cert");
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "trojan-xhttp-h3",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": 18444, "networks": ["udp"]},
                "settings": {"users": [{"password": "test-password"}]},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": ["h3"],
                        "certificates": [{
                            "cert": pem("CERTIFICATE", cert.cert.der()),
                            "key": pem("PRIVATE KEY", &cert.signing_key.serialize_der())
                        }]
                    }
                },
                "transport": {"type": "xhttp", "settings": {"httpVersions": ["h3"], "path": "/x"}}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let parsed =
            weneed_config_adapter::parse_native_config_json(&cfg.to_string()).expect("config");
        let poll = Duration::from_millis(20);
        let handshake = SocksHandshakePolicy::new(Duration::from_secs(2), poll).expect("handshake");
        let session =
            SocksSessionPolicy::new(handshake, Duration::from_secs(2), poll).expect("session");
        let listener =
            SocksListenerPolicy::new(8, 32, poll, Duration::from_secs(2), session).expect("policy");
        let host_policy =
            CoreHostPolicy::new(4, listener, poll, Duration::from_secs(2), Duration::from_secs(2))
                .expect("host policy");
        let prepared = PreparedTransport::prepare(
            &parsed.inbounds()[0],
            host_policy,
            parsed.quic(),
            parsed.quic_limits(),
            TransportRequirements::default(),
        )
        .expect("prepare transport");
        let InboundTransport::Xhttp(xhttp) = prepared.transport else {
            panic!("expected XHTTP transport");
        };
        let log = Arc::new(LogRuntime::new_prepared(parsed.log()));
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let shared_session_stop = CancellationToken::new();
            let raw = RawServerAsyncObserver::new(8, 8);
            let _apps = xhttp
                .install("trojan-xhttp-h3", &log, &shared_session_stop, None, raw)
                .expect("install xhttp");
            let (started, transport_stop) = xhttp
                .build_and_start_h3_listeners(vec![(udp, None)], None, None)
                .expect("start h3 listeners");
            // Force a real QUIC accept-loop error exit while shared_session_stop stays live.
            started[0].close_endpoint_for_test();
            let (_report, outcome) =
                crate::xhttp_h3_server::inbound::serve_listeners_with_admission(
                    started,
                    &shared_session_stop,
                    None,
                )
                .await;
            assert!(outcome.is_err(), "closed endpoint must exit via error path");
            assert!(
                transport_stop.is_cancelled(),
                "H3 endpoint error teardown must cancel its own local transport_stop"
            );
            assert!(
                !shared_session_stop.is_cancelled(),
                "XhttpInbound::start_h3 error exit must never cancel caller shared_session_stop"
            );
            xhttp.close_legacy();
            shared_session_stop.cancel();
        });
    }
}
