// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Snapshot static limits before the IO split. Only lazy gRPC admission
//! needs a shared, one-time publication from the eventual HTTP/2 parent.
use super::OwnedRawIo;
use weneed_platform_net::RecordPlaintextBudget;

/// A committed outer bypass removes every hint. Inner Direct retains a
/// framed carrier but never introduces an alignment goal on a bare stream.
pub(super) fn retained_hint(
    bypass: Option<&super::RealityDirectControl>,
    direct: Option<&super::EncryptionDirectControl>,
    limit: Option<usize>,
) -> Option<usize> {
    if bypass.is_some_and(super::RealityDirectControl::write_committed) {
        return None;
    }
    if direct.is_some_and(|control| control.snapshot().write_committed) {
        return limit
            .filter(|&size| size < weneed_vless_encryption::MAX_RECORD_PLAINTEXT_LEN)
            .map(|size| size.max(1));
    }
    limit
}

pub(super) enum WriteChunk {
    Fixed(Option<usize>),
    #[cfg(feature = "transport-grpc")]
    Deferred(std::sync::Arc<std::sync::OnceLock<usize>>),
}

impl WriteChunk {
    pub(super) fn capture(io: &mut OwnedRawIo) -> Self {
        let current = io.preferred_write_chunk();
        #[cfg(feature = "transport-grpc")]
        if current.is_none()
            && let Some(slot) = io.inner.as_mut().and_then(opening_budget)
        {
            return Self::Deferred(slot);
        }
        Self::Fixed(current)
    }

    pub(super) fn current(&self) -> Option<usize> {
        match self {
            Self::Fixed(value) => *value,
            #[cfg(feature = "transport-grpc")]
            Self::Deferred(slot) => slot.get().copied(),
        }
    }
}

#[cfg(feature = "transport-grpc")]
fn opening_budget(io: &mut super::RawIo) -> Option<std::sync::Arc<std::sync::OnceLock<usize>>> {
    use super::RawIo;
    match io {
        RawIo::Grpc(stream) => stream.opening_write_chunk(),
        RawIo::Network(network) => opening_budget(&mut network.inner),
        RawIo::Prefixed(stream) => opening_budget(&mut stream.io),
        #[cfg(feature = "transport-legacy-http")]
        RawIo::Http1(stream) => opening_budget(stream.get_mut()),
        _ => None,
    }
}
