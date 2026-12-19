// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{CLIENT_PAYLOAD, TARGET_PAYLOAD, reality_fallback_verifier, reality_provider};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::native_socks_transport::{
    NativeFrontendReport, NativeSocksRead, NativeSocksWrite, NativeStreamingWrite,
};
pub(super) use crate::socks_raw_async_session::AsyncRawSocksSessionTermination;
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, RawUploadReady, VlessRawUploadReady,
};
use crate::vless_raw_native::RawEndpoint;
use crate::vless_raw_state::{RawCounters, RawSessionFacts, VlessRawBodyMode, VlessRawFailure};
use crate::xhttp_tcp_tasks::XhttpTcpTasks;
use crate::{
    CancellationToken, CoreVlessClientConfig, PlatformNetwork, RealityClientDeadlinePolicy,
};
use weneed_config_adapter::OutboundHandlerPlan;
use weneed_routing_core::{Destination, FirstAddress};

const LOOPBACK_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct Client {
    endpoint: Arc<RawEndpoint>,
    tasks: Arc<XhttpTcpTasks>,
    counters: Arc<RawCounters>,
}

impl Client {
    pub(super) fn new(outbound: &OutboundHandlerPlan, platform: PlatformNetwork) -> Self {
        let deadlines = RealityClientDeadlinePolicy::new(
            LOOPBACK_TIMEOUT,
            LOOPBACK_TIMEOUT,
            LOOPBACK_TIMEOUT,
            Duration::from_millis(20),
        )
        .unwrap();
        let security = CoreVlessClientConfig::new(
            deadlines,
            [26, 6, 27],
            reality_provider(),
            reality_fallback_verifier(),
        );
        let counters = Arc::<RawCounters>::default();
        let tasks = Arc::<XhttpTcpTasks>::default();
        let mut endpoint = RawEndpoint::prepare(
            outbound,
            crate::vless_raw_native::RawEndpointPrepareContext {
                platform,
                download_platform: None,
                client: Some(&security),
                counters: counters.clone(),
                resolution_backend: None,
                selector: Arc::new(FirstAddress),
                ws_domain_mode: crate::vless_raw_native::WsDomainResolutionMode::Startup,
                quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
                quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
                resource_budgets: None,
                runtime: None,
            },
        )
        .unwrap();
        endpoint.set_xhttp_tcp_registry(&tasks);
        Self {
            endpoint: Arc::new(endpoint),
            tasks,
            counters,
        }
    }

    pub(super) fn open(
        &self,
        target: Destination,
    ) -> tokio::task::JoinHandle<Result<VlessRawUploadReady, VlessRawFailure>> {
        self.open_with_cancellation(target, CancellationToken::new())
    }

    pub(super) fn open_with_cancellation(
        &self,
        target: Destination,
        cancellation: CancellationToken,
    ) -> tokio::task::JoinHandle<Result<VlessRawUploadReady, VlessRawFailure>> {
        let endpoint = self.endpoint.clone();
        tokio::spawn(async move {
            let ready = endpoint
                .begin(
                    &target,
                    Instant::now() + LOOPBACK_TIMEOUT,
                    &cancellation,
                    Arc::new(RawSessionFacts::new()),
                )
                .await?;
            let RawUploadReady::Vless(ready) = ready else {
                panic!("expected native VLESS session")
            };
            Ok(ready)
        })
    }

    pub(super) async fn shutdown(self) {
        drop(self.endpoint);
        assert!(self.tasks.shutdown(LOOPBACK_TIMEOUT).await);
        let tasks = self.tasks.snapshot();
        assert_eq!(tasks.started, tasks.joined);
        assert!(!tasks.failed);
        for counter in [
            &self.counters.attempts,
            &self.counters.io,
            &self.counters.handshakes,
            &self.counters.reads,
            &self.counters.writes,
            &self.counters.request_buffers,
            &self.counters.response_buffers,
        ] {
            assert_eq!(counter.values().0, 0);
        }
    }
}

pub(super) async fn exchange(mut ready: VlessRawUploadReady, mode: VlessRawBodyMode) {
    assert_eq!(ready.writer.facts().snapshot().body_mode, Some(mode));
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut remaining = CLIENT_PAYLOAD;
        while !remaining.is_empty() {
            let n = ready.writer.write(remaining).await.unwrap();
            assert!(n > 0);
            remaining = &remaining[n..];
        }
        let mut response = Vec::new();
        let mut buffer = [0; 1024];
        loop {
            let n = ready.reader.read(&mut buffer).await.unwrap();
            if n == 0 {
                break;
            }
            response.extend_from_slice(&buffer[..n]);
            assert!(response.len() <= TARGET_PAYLOAD.len());
        }
        assert_eq!(response, TARGET_PAYLOAD);
        assert!(
            ready
                .writer
                .facts()
                .snapshot()
                .response_validated_at
                .is_some()
        );
        let first = ready.writer.finish_upload().await.unwrap();
        assert!(matches!(
            first,
            crate::VlessRawUploadEnd::XhttpPacketUploadsDrained { .. }
        ));
        assert_eq!(ready.writer.finish_upload().await.unwrap(), first);
        assert!(ready.writer.write(b"late").await.is_err());
    })
    .await
    .expect("native XHTTP bidirectional exchange");
}

pub(super) fn relay(
    ready: VlessRawUploadReady,
) -> (
    tokio::io::DuplexStream,
    CancellationToken,
    tokio::task::JoinHandle<AsyncRawSocksSessionTermination>,
) {
    let cancel = ready.writer.facts().cancellation.clone();
    let relay_cancel = cancel.clone();
    let (frontend, incoming) = tokio::io::duplex(4096);
    let task = tokio::spawn(async move {
        let (mut reader, mut writer) = tokio::io::split(incoming);
        let now = Instant::now();
        let mut report = AsyncRawSocksSessionReport::new_report();
        RawUploadReady::Vless(ready)
            .serve_ready_split_dyn(
                &mut reader,
                &mut writer,
                "127.0.0.1:1080".parse().unwrap(),
                Vec::new(),
                crate::socks_handshake::SocksReplyVersion::V5,
                true,
                now + Duration::from_secs(5),
                now,
                &relay_cancel,
                &(),
                &mut report,
            )
            .await
            .unwrap()
    });
    (frontend, cancel, task)
}
