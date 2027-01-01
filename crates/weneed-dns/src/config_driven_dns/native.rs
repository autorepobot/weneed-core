// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native resolver configuration, selection and execution adapters.

use super::*;

mod answers;
mod cache_probe;
mod clients;
#[cfg(feature = "transport-xhttp-h3")]
pub(super) mod doh3;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub(super) mod doq;
mod dynamic;
mod executor;
mod group;
mod hosts;
pub(super) mod http1;
pub(super) mod https;
mod prepared;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
mod quic;
mod race;
mod request;
mod rules;
mod selection;
mod upstream;
pub(super) use rules::EvaluationTasks;

pub(super) use clients::Client;
pub(super) use prepared::{PreparedNativeDns, prepare_with_quic_limits};
pub(super) use request::{LocalResolverRuntime, NativeLookupCall, NativeRequest};
pub(super) use upstream::DnsRetries;

#[cfg(test)]
mod behavior_tests;
#[cfg(test)]
#[path = "../unit_tests/raw_record_lookup_tests.rs"]
mod raw_record_lookup_tests;
