// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reconcile a routed datagram if the association stops after completion
//! but before the caller observes its receipt. Only the owner holds this
//! state. The writer still owns exactly one ordinary completion sender.

use super::admission::WriteAdmission;
use super::{CancellationToken, Completion, Receipt, ResultOfSend, Submission};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Default)]
pub(crate) struct Unclaimed(BTreeMap<usize, u64>);

impl Unclaimed {
    #[cfg(feature = "udp-relay")]
    pub(crate) fn take(&mut self, outbound: usize) -> u64 {
        self.0.remove(&outbound).unwrap_or_default()
    }

    #[cfg(feature = "udp-relay")]
    pub(crate) fn into_totals(self) -> impl Iterator<Item = (usize, u64)> {
        self.0.into_iter()
    }
}

pub(crate) struct Routed<'a> {
    mode: Completion,
    unclaimed: Option<&'a mut Unclaimed>,
    admission: Option<&'a Arc<WriteAdmission>>,
}

impl From<Completion> for Routed<'_> {
    fn from(mode: Completion) -> Self {
        Self {
            mode,
            unclaimed: None,
            admission: None,
        }
    }
}

impl<'a> Routed<'a> {
    #[cfg(any(feature = "udp-relay", test))]
    pub(crate) fn metered(unclaimed: &'a mut Unclaimed) -> Self {
        Self {
            mode: Completion::Written,
            unclaimed: Some(unclaimed),
            admission: None,
        }
    }

    #[cfg(feature = "udp-relay")]
    pub(crate) fn with_admission(mut self, admission: &'a Arc<WriteAdmission>) -> Self {
        self.admission = Some(admission);
        self
    }

    pub(crate) fn check(&self) -> ResultOfSend {
        if let Some(watch) = self.admission {
            watch.check()?;
        }
        Ok(())
    }

    pub(crate) fn prepare(self, bytes: Vec<u8>) -> (Submission, RoutedReceipt<'a>) {
        let size = bytes.len() as u64;
        let (mut packet, receipt) = self.mode.prepare(bytes);
        packet.admission = self.admission.cloned();
        (
            packet,
            RoutedReceipt {
                receipt,
                size,
                unclaimed: self.unclaimed,
            },
        )
    }
}

pub(crate) struct RoutedReceipt<'a> {
    receipt: Receipt,
    size: u64,
    unclaimed: Option<&'a mut Unclaimed>,
}

impl RoutedReceipt<'_> {
    pub(crate) async fn wait(self, cancel: &CancellationToken, outbound: usize) -> ResultOfSend {
        let Some(unclaimed) = self.unclaimed else {
            return self.receipt.wait(cancel).await;
        };
        // Fallback does not know its final outbound until after open.
        // Arm only after the writer owns this datagram.
        let mut pending = Pending {
            receipt: self.receipt,
            size: self.size,
            outbound,
            unclaimed,
        };
        pending.receipt.receive(cancel).await
    }
}

struct Pending<'a> {
    receipt: Receipt,
    size: u64,
    outbound: usize,
    unclaimed: &'a mut Unclaimed,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        // A normal receive has already taken the receiver. Cancellation
        // instead closes it first. This cannot poll the send, yield, advance
        // a partial frame or accept a completion published after closure.
        let Some(mut pending) = self.receipt.0.take() else {
            return;
        };
        pending.close();
        if let Ok(Ok(())) = pending.try_recv() {
            let total = self.unclaimed.0.entry(self.outbound).or_default();
            *total = total.saturating_add(self.size);
        }
    }
}

#[cfg(test)]
mod tests;
