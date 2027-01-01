// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The start future owns the stop transaction even when no packet handle
//! exists yet. Only a successful packet publication ends this responsibility.

use std::io;
use weneed_tun_platform::tun_core::CoreStop;

pub(super) struct PendingActivation {
    stop: CoreStop,
    pub(super) startup: super::TunStartup,
}

impl PendingActivation {
    pub(super) fn new(stop: CoreStop, startup: super::TunStartup) -> Self {
        startup.register(&stop);
        Self { stop, startup }
    }

    pub(super) fn check_running(&self) -> io::Result<()> {
        self.startup.check_pending()?;
        self.stop
            .authority
            .with_local_publication(|| ())
            .map_err(|error| io::Error::new(io::ErrorKind::Interrupted, error))
    }

    pub(super) fn publish(&self) -> io::Result<()> {
        self.startup.publish()
    }
}

impl Drop for PendingActivation {
    fn drop(&mut self) {
        if let Some(stop) = self.startup.cancel_pending(std::time::Instant::now()) {
            stop.request();
        }
    }
}

impl PendingActivation {
    pub(super) async fn finish(
        self,
        mut core: super::TunCore,
        started: tokio::sync::oneshot::Receiver<io::Result<Box<[std::net::SocketAddr]>>>,
        timeout: std::time::Duration,
    ) -> io::Result<super::TunCore> {
        let ready = started
            .await
            .unwrap_or_else(|error| Err(io::Error::other(error)));
        #[cfg(test)]
        if ready.is_ok() {
            self.startup
                .checkpoint(StartupFault::BeforePublication)
                .await;
        }
        let activation = ready.and_then(|addresses| {
            self.publish()?;
            Ok(addresses)
        });
        match activation {
            Ok(addresses) => {
                core.listener_addrs = addresses;
                core.log_runtime.emit_runtime(
                    weneed_config_adapter::NativeLogLevel::Info,
                    "core",
                    "tun core started",
                );
                Ok(core)
            }
            Err(primary) => {
                Err(super::rollback::after_launch(&self.startup, core, primary, timeout).await)
            }
        }
    }
}

#[cfg(test)]
pub(crate) struct StartupPause {
    pub(crate) point: StartupFault,
    pub(crate) reached: tokio::sync::Notify,
    pub(crate) resume: tokio::sync::Notify,
}

#[cfg(test)]
impl StartupPause {
    pub(crate) fn at(point: StartupFault) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            point,
            reached: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
        })
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartupFault {
    Monitor,
    Dns,
    Ingress,
    Rules,
    Clock,
    Resources,
    Certificates,
    Management,
    BeforePackets,
    PacketOwner,
    Listeners,
    HealthChecks,
    TimeZone,
    BeforePublication,
    StopAuthority,
}

#[cfg(test)]
impl StartupFault {
    pub(crate) fn message(self) -> String {
        match self {
            Self::TimeZone => "injected failure after timezone startup".into(),
            Self::BeforePackets => "injected failure before TUN stack start".into(),
            _ => format!("injected TUN startup failure at {self:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use weneed_tun_platform::tun_hooks::{SystemTunRollback, SystemTunRollbackOutcome};

    #[test]
    fn rollback_keeps_the_primary_error_and_secondary_context() {
        let primary = io::Error::new(io::ErrorKind::AddrInUse, "test listener");
        let combined = SystemTunRollback {
            started_at: std::time::Instant::now(),
            outcome: SystemTunRollbackOutcome::Incomplete,
        }
        .attach(primary, Some(io::Error::other("test worker join failed")));
        assert_eq!(combined.kind(), io::ErrorKind::AddrInUse);
        assert!(combined.to_string().contains("test worker join failed"));
        let cause = combined
            .get_ref()
            .and_then(std::error::Error::source)
            .expect("primary cause");
        assert_eq!(cause.to_string(), "test listener");
        assert!(cause.downcast_ref::<io::Error>().is_some());
    }
}
