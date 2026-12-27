// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Typed retirement evidence shared by the HTTP owner and multiplex pool.

use super::CarrierReuse;

/// Preserve the transport error for diagnostics. An empty carrier is the
/// only owner allowed to interpret this observation as a normal retirement.
#[derive(Debug)]
struct IdleExpiry(std::io::Error);

impl std::fmt::Display for IdleExpiry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for IdleExpiry {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl CarrierReuse {
    #[cfg(feature = "transport-xhttp-h3")]
    pub(crate) fn expired_while_idle(error: std::io::Error) -> std::io::Error {
        std::io::Error::new(error.kind(), IdleExpiry(error))
    }

    #[must_use]
    pub fn is_idle_expiry(error: &std::io::Error) -> bool {
        super::io_error_chain(error).any(<dyn std::error::Error>::is::<IdleExpiry>)
    }
}

#[cfg(all(test, feature = "transport-xhttp-h3"))]
#[test]
fn a_timeout_kind_alone_never_proves_an_idle_expiry() {
    use std::{io, sync::Arc};
    let timeout = io::Error::new(io::ErrorKind::TimedOut, "transport deadline");
    assert!(!CarrierReuse::is_idle_expiry(&timeout));
    let observed = CarrierReuse::expired_while_idle(timeout);
    let wrapped = io::Error::other(Arc::new(observed));
    assert!(CarrierReuse::is_idle_expiry(&wrapped));
    assert!(
        crate::vless_raw_state::io_error_chain(&wrapped).any(|source| {
            source.downcast_ref::<io::Error>().is_some_and(|error| {
                error.kind() == io::ErrorKind::TimedOut && !CarrierReuse::is_idle_expiry(error)
            })
        })
    );
}
