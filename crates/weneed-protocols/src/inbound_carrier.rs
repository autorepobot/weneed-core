// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Upgrade a stream and resolve its client identity exactly once. A carrier
//! does not choose a protocol account, destination or routing policy.

use std::io;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite};
use weneed_config_adapter::SourceList;
use weneed_platform_net::log_runtime::LogRuntime;
use weneed_reality_server_flight::CancellationToken;
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;

#[cfg(feature = "transport-ws")]
use crate::ws_transport::{self, SharedWsIo, WsClosureSnapshot, WsMaintenance, WsStream};

pub(crate) struct Admission<'a> {
    endpoint: &'a InboundEndpointContext,
    trusted: Option<&'a SourceList>,
    log: (&'a LogRuntime, &'a str),
    deadline: Instant,
    cancellation: &'a CancellationToken,
}

impl<'a> Admission<'a> {
    pub(crate) const fn new(
        endpoint: &'a InboundEndpointContext,
        trusted: Option<&'a SourceList>,
        log: (&'a LogRuntime, &'a str),
        deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> Self {
        Self {
            endpoint,
            trusted,
            log,
            deadline,
            cancellation,
        }
    }

    fn resolve(&self, headers: &[String]) -> InboundEndpointContext {
        self.endpoint.with_resolved_http_xff(
            self.trusted,
            headers.iter().map(String::as_bytes),
            Some(self.log),
        )
    }

    #[cfg(feature = "transport-httpupgrade")]
    pub(crate) async fn http_upgrade<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: IO,
        plan: &weneed_config_adapter::HttpUpgradePlan,
    ) -> io::Result<(
        weneed_platform_net::prefixed_io::PrefixedIo<IO>,
        InboundEndpointContext,
    )> {
        let (stream, headers) = crate::raw_server_async_session::select_establishment(
            weneed_stream_transport::http_upgrade::accept_with_xff(io, plan),
            Some(self.deadline),
            self.cancellation,
        )
        .await?;
        Ok((stream, self.resolve(&headers)))
    }

    #[cfg(feature = "transport-ws")]
    pub(crate) async fn websocket<
        IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin,
    >(
        &self,
        io: IO,
        options: &ws_transport::WsOptions,
    ) -> io::Result<Upgraded<IO>> {
        let outer_max_plaintext = io.effective_max_plaintext();
        let stream = ws_transport::server_upgrade(
            io,
            options.clone(),
            self.deadline,
            self.cancellation.clone(),
        )
        .await?
        .with_max_plaintext(outer_max_plaintext);
        let endpoint = self.resolve(stream.xff_headers());
        let (shared, maintenance) = ws_transport::shared_with_maintenance(stream);
        Ok(Upgraded {
            shared,
            maintenance,
            endpoint,
        })
    }
}

#[cfg(feature = "transport-ws")]
pub(crate) struct Upgraded<IO> {
    pub(crate) shared: SharedWsIo<WsStream<IO>>,
    pub(crate) maintenance: WsMaintenance<WsStream<IO>>,
    pub(crate) endpoint: InboundEndpointContext,
}

#[cfg(feature = "transport-ws")]
pub(crate) async fn supervise<IO: AsyncRead + AsyncWrite + Unpin, F: std::future::Future>(
    mut maintenance: WsMaintenance<WsStream<IO>>,
    protocol: F,
    observer: &(impl crate::socks_async_session::AsyncSocksSessionObserver + ?Sized),
) -> (Option<F::Output>, WsClosureSnapshot) {
    let result = tokio::select! {
        biased;
        result = protocol => Some(result),
        () = &mut maintenance => None,
    };
    let snapshot = maintenance.join_retirement().await.into_snapshot();
    observer.observe_inbound_ws(&snapshot);
    (result, snapshot)
}
