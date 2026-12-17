// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Registry lifetime and handshake ownership for streams opened inside a carrier.

use crate::socks_async_session::{AsyncSocksSessionEvent, AsyncSocksSessionObserver};
use crate::vless_raw_state::{RawRegistry, SessionRegistration};
use std::sync::Arc;
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-grpc",
    feature = "transport-quic"
))]
use std::sync::Mutex;
use std::time::Instant;

pub(crate) struct ChildSession {
    registration: SessionRegistration,
    admission: Admission,
}

enum Admission {
    #[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc",))]
    Registered,
    #[cfg(any(feature = "transport-grpc", feature = "transport-quic"))]
    Connection(Mutex<crate::raw_server_async_session::RawSessionPermits>),
    #[cfg(any(feature = "transport-xhttp", feature = "transport-mkcp"))]
    Pending(Mutex<Option<tokio::sync::OwnedSemaphorePermit>>),
}

impl ChildSession {
    #[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc",))]
    pub(crate) fn register(registry: &Arc<RawRegistry>) -> Self {
        Self {
            registration: registry.register(),
            admission: Admission::Registered,
        }
    }

    #[cfg(any(feature = "transport-grpc", feature = "transport-quic"))]
    pub(crate) fn with_permits(
        registry: &Arc<RawRegistry>,
        permits: crate::raw_server_async_session::RawSessionPermits,
    ) -> Self {
        Self {
            registration: registry.register(),
            admission: Admission::Connection(Mutex::new(permits)),
        }
    }

    #[cfg(any(feature = "transport-xhttp", feature = "transport-mkcp"))]
    pub(crate) fn with_handshake(
        registry: &Arc<RawRegistry>,
        handshake: tokio::sync::OwnedSemaphorePermit,
    ) -> Self {
        Self {
            registration: registry.register(),
            admission: Admission::Pending(Mutex::new(Some(handshake))),
        }
    }

    fn release_handshake(&self) {
        match &self.admission {
            #[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc",))]
            Admission::Registered => {}
            #[cfg(any(feature = "transport-grpc", feature = "transport-quic"))]
            Admission::Connection(permits) => permits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .release_handshake(),
            #[cfg(any(feature = "transport-xhttp", feature = "transport-mkcp"))]
            Admission::Pending(permit) => {
                let handshake = permit
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                drop(handshake);
            }
        }
    }
}

impl AsyncSocksSessionObserver for ChildSession {
    fn observe(&self, event: AsyncSocksSessionEvent, _at: Instant) {
        if matches!(event, AsyncSocksSessionEvent::HandshakeFinished) {
            self.release_handshake();
        }
    }

    fn core_session_id(&self) -> Option<usize> {
        Some(self.registration.id())
    }
}

#[cfg(all(test, feature = "transport-xhttp"))]
mod tests {
    use super::*;
    use crate::inbound::HandshakeDropGuard;
    use tokio::sync::Semaphore;

    #[test]
    fn finishing_the_handshake_does_not_forget_the_session_or_release_a_second_slot() {
        let registry = Arc::new(RawRegistry::default());
        let pending = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&pending)
            .try_acquire_owned()
            .expect("first admission");
        let session = ChildSession::with_handshake(&registry, permit);
        let guard = HandshakeDropGuard::new(&session);
        let id = session.core_session_id().expect("registered");
        assert_eq!(pending.available_permits(), 0);
        drop(guard);
        let next = Arc::clone(&pending)
            .try_acquire_owned()
            .expect("next admission");
        session.observe(AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
        assert!(registry.get(id).is_some());
        assert_eq!(pending.available_permits(), 0);
        drop(session);
        assert!(registry.is_empty());
        assert_eq!(pending.available_permits(), 0);
        drop(next);
        assert_eq!(pending.available_permits(), 1);
    }
}
