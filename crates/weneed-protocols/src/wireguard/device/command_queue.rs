// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The actor owns pending peer work. Neither a cloned command sender nor a
//! queued ticket may keep a stopped device or a peer-edit reservation alive.
use super::handle::DeviceCmd;
use tokio::sync::mpsc;

pub(super) struct CommandQueue {
    pub(super) rx: mpsc::Receiver<DeviceCmd>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pending: std::sync::Arc<edits::PeerInbox>,
}

impl CommandQueue {
    pub(super) fn channel(size: usize) -> (mpsc::Sender<DeviceCmd>, Self) {
        let (sender, commands) = mpsc::channel(size);
        (
            sender,
            Self {
                rx: commands,
                #[cfg(feature = "experimental-vless-raw-async")]
                pending: std::sync::Arc::default(),
            },
        )
    }

    pub(super) async fn recv(&mut self) -> Option<DeviceCmd> {
        self.rx.recv().await
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) use edits::{PeerDelivery, PeerSender};

#[cfg(feature = "experimental-vless-raw-async")]
mod edits {
    use super::super::management::{PeerEditor, PeerWork};
    use super::CommandQueue;
    use std::sync::{Arc, Mutex, Weak};

    // Each entry requires an existing channel permit. At most one more
    // entry can be in transit to the single consumer. Allocate on demand.
    #[derive(Default)]
    pub(super) struct PeerInbox(Mutex<Vec<Option<PeerWork>>>);

    #[derive(Clone)]
    pub(in super::super) struct PeerSender(Weak<PeerInbox>);

    impl CommandQueue {
        pub(in super::super) fn peer_sender(&self) -> PeerSender {
            PeerSender(Arc::downgrade(&self.pending))
        }
    }

    impl PeerSender {
        pub(in super::super) fn register(&self, work: PeerWork) -> Option<PeerDelivery> {
            let inbox = self.0.upgrade()?;
            let mut entries = inbox
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let index = if let Some(index) = entries.iter().position(Option::is_none) {
                entries[index] = Some(work);
                index
            } else {
                let index = entries.len();
                entries.push(Some(work));
                index
            };
            Some(PeerDelivery {
                inbox: self.0.clone(),
                index: Some(index),
            })
        }
    }

    // Single-use ownership. Disarm the ticket before making its slot reusable.
    pub(in super::super) struct PeerDelivery {
        inbox: Weak<PeerInbox>,
        index: Option<usize>,
    }

    impl PeerDelivery {
        fn take(&mut self) -> Option<PeerWork> {
            let index = self.index.take()?;
            let inbox = self.inbox.upgrade()?;
            let mut entries = inbox
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            entries.get_mut(index)?.take()
        }

        pub(in super::super) fn execute(mut self, device: &mut dyn PeerEditor) {
            if let Some(work) = self.take() {
                work(device);
            }
        }
    }

    impl Drop for PeerDelivery {
        fn drop(&mut self) {
            // Releasing a completion can publish an event. Never do so under
            // the inbox lock, including when delivery was canceled.
            drop(self.take());
        }
    }
}
