// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

pub mod http1;
mod endpoint;
mod exchange;
mod pool;

pub use endpoint::{
    DohEndpointRetry, DohFailure, DohHttpResponse, DohPoolBuildError, DohQueryError,
    DohQueryResult, DohRetirementHistory, DohTrustIdentity, DohUriError, MAX_DOH_RESPONSE_BYTES,
    PreparedDohEndpoint, prepare_cleartext_doh_endpoint, prepare_doh_endpoint,
};
pub use exchange::{DohResponseBody, DohSocketContext, build_request, map_platform_failure};
pub use pool::{DohConnectionPool, DohNativeProfile, DohRequestProfile};

#[cfg(test)]
#[path = "../unit_tests/inline/configured_doh_tests.rs"]
mod tests;
