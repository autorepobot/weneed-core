// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Temporarily quiesce TCP admission during a configuration handoff. Only the
//! accept loop can release or recreate its listening sockets. Established
//! sessions keep their original runtime and account state throughout.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::{mpsc as queue, oneshot};
use weneed_config_adapter::CoreConfigPlan;
use weneed_reality_server_flight::CancellationToken;

use super::{BoundRawInbound, ListenerAdmission};

type Reply = mpsc::SyncSender<io::Result<()>>;
type Rebind = Box<dyn Fn() -> io::Result<Vec<BoundRawInbound>> + Send + Sync>;

#[derive(Clone)]
pub struct AdmissionHandle {
    requests: queue::Sender<PauseRequest>,
    addresses: Arc<[SocketAddr]>,
}

pub struct AdmissionRequests {
    requests: queue::Receiver<PauseRequest>,
    count: usize,
    rebind: Rebind,
}

pub(super) struct PauseRequest {
    release: bool,
    paused: Reply,
    resume: oneshot::Receiver<Reply>,
}

/// If the host unwinds, dropping this sender requests restoration unless the
/// generation is already shutting down. Explicit resume waits for a receipt.
#[must_use]
pub struct PausedAdmission {
    resume: oneshot::Sender<Reply>,
}

fn wait(receipt: &mpsc::Receiver<io::Result<()>>, timeout: Duration) -> io::Result<()> {
    receipt.recv_timeout(timeout).map_err(|error| match error {
        mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe,
        mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
    })?
}

impl AdmissionHandle {
    #[must_use]
    pub fn channel(addresses: Arc<[SocketAddr]>, rebind: Rebind) -> (Self, AdmissionRequests) {
        let (tx, requests) = queue::channel(1);
        let count = addresses.len();
        (
            Self {
                requests: tx,
                addresses,
            },
            AdmissionRequests {
                requests,
                count,
                rebind,
            },
        )
    }

    #[must_use]
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// # Errors
    /// Fails before cutover if the accept loop is busy, stopping or unavailable.
    pub fn pause(&self, release: bool, timeout: Duration) -> io::Result<PausedAdmission> {
        let (paused, ack) = mpsc::sync_channel(1);
        let (resume, decision) = oneshot::channel();
        self.requests
            .try_send(PauseRequest {
                release,
                paused,
                resume: decision,
            })
            .map_err(|error| match error {
                queue::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe,
                queue::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock,
            })?;
        wait(&ack, timeout)?;
        Ok(PausedAdmission { resume })
    }
}

impl PausedAdmission {
    /// # Errors
    /// Reports the original OS bind error or a missing acknowledgement.
    pub fn resume(self, timeout: Duration) -> io::Result<()> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.resume
            .send(tx)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        wait(&rx, timeout)
    }
}

pub(super) async fn next(queue: &mut Option<AdmissionRequests>) -> PauseRequest {
    if let Some(control) = queue
        && let Some(request) = control.requests.recv().await
    {
        return request;
    }
    std::future::pending().await
}

pub(super) trait Listening {
    fn can_pause(&self, count: usize) -> bool;
    fn release(&mut self);
    fn install(&mut self, sockets: Vec<BoundRawInbound>, config: &CoreConfigPlan)
    -> io::Result<()>;
}

impl Listening for Option<TcpListener> {
    fn can_pause(&self, count: usize) -> bool {
        count == 1 && self.is_some()
    }

    fn release(&mut self) {
        *self = None;
    }

    fn install(&mut self, mut sockets: Vec<BoundRawInbound>, _: &CoreConfigPlan) -> io::Result<()> {
        *self = Some(sockets.pop().ok_or(io::ErrorKind::NotConnected)?.listener);
        Ok(())
    }
}

impl Listening for ListenerAdmission {
    fn can_pause(&self, count: usize) -> bool {
        self.can_suspend(count)
    }

    fn release(&mut self) {
        self.stop();
    }

    fn install(
        &mut self,
        sockets: Vec<BoundRawInbound>,
        config: &CoreConfigPlan,
    ) -> io::Result<()> {
        *self = Self::new(sockets, config);
        Ok(())
    }
}

impl PauseRequest {
    pub(super) fn reject(self) {
        drop(self.paused.send(Err(io::ErrorKind::WouldBlock.into())));
    }

    pub(super) async fn apply(
        mut self,
        control: Option<&AdmissionRequests>,
        listeners: &mut impl Listening,
        config: &CoreConfigPlan,
        shutdown: &CancellationToken,
        stop: &CancellationToken,
        accept: &CancellationToken,
    ) -> io::Result<()> {
        let Some(control) = control.filter(|c| listeners.can_pause(c.count)) else {
            self.reject();
            return Ok(());
        };
        if !matches!(
            self.resume.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ) {
            return Ok(());
        }
        if self.release {
            listeners.release();
        }
        // A timeout at the caller closes the decision channel and restores the old
        // bindings. A permanent stop wins over a late or abandoned resume request.
        let acknowledged = self.paused.send(Ok(())).is_ok();
        let reply = tokio::select! {
            biased;
            () = shutdown.cancelled() => return Ok(()),
            () = stop.cancelled() => return Ok(()),
            () = accept.cancelled() => return Ok(()),
            resume = self.resume, if acknowledged => resume.ok(),
            () = std::future::ready(()), if !acknowledged => None,
        };
        let result = if self.release {
            (control.rebind)().and_then(|sockets| {
                if sockets.len() != control.count {
                    return Err(io::ErrorKind::NotConnected.into());
                }
                listeners.install(sockets, config)
            })
        } else {
            Ok(())
        };
        if let Some(reply) = reply {
            // A failed rebind belongs to the reload transaction. If the host
            // received the error, keep serving already admitted sessions.
            if result.is_err() {
                accept.cancel();
            }
            return match reply.send(result) {
                Ok(()) => Ok(()),
                Err(unclaimed) => unclaimed.0,
            };
        }
        result
    }
}
