// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One heartbeat task per active `VMess` datagram carrier. Both halves share
//! this handle. Only the association's writer drives the closing handshake.

use std::io;
use std::sync::Arc;

use tokio::io::{AsyncWrite, AsyncWriteExt as _};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use weneed_protocols::udp_hooks::UdpDispatchError;

use super::io_codecs::VmessWriter;
use crate::vless_raw_io::RawIo;
use crate::ws_transport::{WsClientIo, WsMaintenance};

pub(crate) struct VmessWebSocket {
    owner: WsMaintenance<WsClientIo<RawIo>>,
    driver: Mutex<Option<JoinHandle<()>>>,
}

impl VmessWebSocket {
    pub(super) fn start(owner: WsMaintenance<WsClientIo<RawIo>>) -> Arc<Self> {
        let driver = tokio::spawn(owner.clone());
        Arc::new(Self {
            owner,
            driver: Mutex::new(Some(driver)),
        })
    }

    pub(super) async fn stop_driver(&self) -> Result<(), UdpDispatchError> {
        let mut slot = self.driver.lock().await;
        if let Some(task) = slot.as_mut() {
            task.abort();
            let result = task.await;
            *slot = None;
            if let Err(error) = result
                && !error.is_cancelled()
            {
                return Err(UdpDispatchError::Io(io::ErrorKind::Other));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) async fn driver_joined(&self) -> bool {
        self.driver.lock().await.is_none()
    }

    pub(super) async fn finish<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut VmessWriter<W>,
    ) -> Result<(), UdpDispatchError> {
        let budget = self
            .owner
            .close_budget()
            .ok_or(UdpDispatchError::Io(io::ErrorKind::NotConnected))?;
        let deadline = budget.begin();
        let close = async {
            self.stop_driver().await?;
            if writer.finish_frame.is_some() || !self.owner.peer_close_received() {
                writer.finish_body().await?;
            }
            writer.io.shutdown().await?;
            let mut owner = self.owner.clone();
            let retired = owner.join_retirement().await;
            if let Some(error) = retired.error {
                return Err(error.into());
            }
            if retired.snapshot.protocol_closed_at.is_none()
                || retired.snapshot.retired_at.is_none()
            {
                return Err(UdpDispatchError::Io(io::ErrorKind::UnexpectedEof));
            }
            Ok(())
        };
        tokio::time::timeout_at(deadline.into(), close)
            .await
            .map_err(|_| UdpDispatchError::Io(io::ErrorKind::TimedOut))?
    }
}

impl Drop for VmessWebSocket {
    fn drop(&mut self) {
        // A cancelled opener or partial datagram may drop both halves before
        // normal close. No detached task may retain the underlying transport.
        if let Some(driver) = self.driver.get_mut().take() {
            driver.abort();
        }
    }
}
