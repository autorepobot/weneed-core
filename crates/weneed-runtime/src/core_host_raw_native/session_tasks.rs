// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Session workers are retained across partial startup, then joined after all listeners stop.

use super::{CoreNativeRawSocksObserver, CoreNativeRawSocksReport, PreparedNativeRawCore};
use crate::CoreHostPolicy;
use crate::native_frontend_owner::NativeFrontendTaskOwner;
use crate::native_socks_frontend::drain_native_frontend;
use crate::socks_async_auth::{SocksAsyncAuthHandle, SocksAsyncAuthOwner};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;
use weneed_config_adapter::SocksAuthPlan;
use weneed_protocols::inbound::InboundServices;
use weneed_reality_server_flight::CancellationToken;

pub(super) struct SessionTasks {
    frontend: NativeFrontendTaskOwner<()>,
    auth: Option<SocksAsyncAuthOwner>,
    reality: Vec<weneed_protocols::reality_server_async_cpu::RealityCpuOwner>,
}

impl SessionTasks {
    pub(super) fn start(
        runtime: &Runtime,
        prepared: &PreparedNativeRawCore,
        observer: &CoreNativeRawSocksObserver,
    ) -> io::Result<Self> {
        let limits = prepared.policy.listener();
        let frontend =
            NativeFrontendTaskOwner::new(runtime.handle().clone(), limits.max_active_sessions());
        let auth = if let [inbound] = prepared.config().inbounds()
            && inbound
                .socks()
                .is_some_and(|socks| socks.auth() == SocksAuthPlan::Password)
        {
            let owner = SocksAsyncAuthOwner::start(
                Arc::clone(prepared.table.config()),
                0,
                limits.max_pending_handshakes().min(4096),
            )?;
            observer
                .auth
                .set(owner.handle().observer())
                .map_err(|_| io::Error::other("SOCKS authentication already started"))?;
            Some(owner)
        } else {
            None
        };
        Ok(Self {
            frontend,
            auth,
            reality: Vec::new(),
        })
    }

    pub(super) fn start_reality(
        &mut self,
        services: &InboundServices,
        policy: CoreHostPolicy,
        parent: &CancellationToken,
        stop: &CancellationToken,
    ) -> io::Result<()> {
        let params = crate::inbound_reality::InboundRealityStartParams {
            max_active_connections: policy.listener().max_active_sessions(),
            max_pending_handshakes: policy.listener().max_pending_handshakes(),
            resolution_backend: &services.resolution_backend,
            platform: &services.platform,
            operation_timeout: policy.listener().session().establishment_timeout(),
            poll: policy.connect_poll_interval(),
            parent,
            stop,
        };
        for slot in services.table.slots() {
            if let Some(worker) = slot.start_reality(&params)? {
                self.reality.push(worker);
            }
        }
        Ok(())
    }

    pub(super) fn auth(&self) -> Option<SocksAsyncAuthHandle> {
        self.auth.as_ref().map(SocksAsyncAuthOwner::handle)
    }

    pub(super) fn frontend(&mut self) -> &mut NativeFrontendTaskOwner<()> {
        &mut self.frontend
    }

    pub(super) async fn drain_frontend(
        self,
        observer: &CoreNativeRawSocksObserver,
        prepared: &PreparedNativeRawCore,
        remaining: Duration,
    ) -> (AuxiliarySessions, crate::DrainOutcome) {
        let Self { frontend, auth, reality } = self;
        let result = drain(frontend, observer, remaining).await;
        #[cfg(feature = "transport-grpc")]
        prepared.table.drain_aborted_rpcs().await;
        #[cfg(not(feature = "transport-grpc"))]
        let _ = prepared;
        (AuxiliarySessions { auth, reality }, result)
    }
}

pub(super) struct AuxiliarySessions {
    auth: Option<SocksAsyncAuthOwner>,
    reality: Vec<weneed_protocols::reality_server_async_cpu::RealityCpuOwner>,
}

impl AuxiliarySessions {
    pub(super) fn finish(self, observer: &CoreNativeRawSocksObserver, report: &mut CoreNativeRawSocksReport) {
        for pool in self.reality.into_iter().rev() {
            report.listener_tasks.join_reality(pool);
        }
        if let Some(mut auth) = self.auth {
            let result = auth.shutdown();
            observer.update(|s| s.auth = result.snapshot);
            report.auth = Some(result);
        }
    }
}

async fn drain(
    mut frontend: NativeFrontendTaskOwner<()>,
    observer: &CoreNativeRawSocksObserver,
    remaining: Duration,
) -> crate::DrainOutcome {
    let exceeded = tokio::time::timeout(remaining, drain_native_frontend(&mut frontend, observer))
        .await
        .is_err();
    if exceeded {
        frontend.abort_all();
        drain_native_frontend(&mut frontend, observer).await;
    }
    crate::DrainOutcome::from_timed_out(exceeded)
}
