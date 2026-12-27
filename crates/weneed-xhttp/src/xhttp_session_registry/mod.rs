// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use tokio::runtime::Handle;
use weneed_reality_server_flight::CancellationToken;
use weneed_tls_certs::tls_client_auth::ClientPrincipalIdentity;
use weneed_transport_core::{PacketInboxError, PacketInboxLimits, PacketUpAccept};

use crate::xhttp_h2_legacy::{LegacySessionControl, LegacyUploadReader};
use crate::xhttp_mtls_auth::{
    DEFAULT_MAX_RETIRED_SESSION_TOMBSTONES, RetiredSessionRecord, RetiredSessionTombstones,
    XhttpMtlsRequestAuth, current_xhttp_mtls_auth, retired_tombstone_ttl,
};
use crate::xhttp_packet_up_server::{
    ListenerByteBudget, PacketUpServerError, PacketUpServerInbox, PacketUpServerPolicy,
    PacketUpServerReader,
};

const DEFAULT_MAX_SESSIONS: usize = 1_024;
const DEFAULT_MAX_SESSIONS_NZ: NonZeroUsize =
    NonZeroUsize::MIN.saturating_add(DEFAULT_MAX_SESSIONS - 1);
const DEFAULT_MAX_SESSION_ID_BYTES: usize = 4_096;
const DEFAULT_MAX_SESSION_ID_BYTES_NZ: NonZeroUsize =
    NonZeroUsize::MIN.saturating_add(DEFAULT_MAX_SESSION_ID_BYTES - 1);
const DEFAULT_APPLICATION_TRANSITION_TIMEOUT: Duration = Duration::from_secs(30);

mod io_adapters;
mod lifecycle;
mod policy_types;
mod recent;
mod routing_admission;
mod session_state;

#[cfg(test)]
#[path = "../unit_tests/xhttp_registration.rs"]
mod registration_tests;

pub use policy_types::{
    XhttpH2ApplicationPolicy, XhttpH2ApplicationPolicyError, XhttpH2LegacyApplicationBinding,
    XhttpH2LegacySessionLease, XhttpH2UnifiedUploadReader, XhttpSessionRegistry,
    XhttpSessionRegistryError, XhttpSessionRegistryPolicy, xhttp_registry_and_transition_policy,
};
