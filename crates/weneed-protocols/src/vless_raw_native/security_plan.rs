// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Trust, ALPN and identity binding for a physical leg. A native QUIC
//! transport owns its own TLS handshake and cannot take a second TLS layer.

use super::physical::Security;
use super::stream_security::StreamSecurity;
use super::tls_client::PreparedTlsClient;
use super::types::VlessRawPrepareError;
use weneed_stream_transport::reality_client::RealityClientConnector;
use crate::{CoreVlessClientConfig, PlatformNetwork};
use std::sync::Arc;
use weneed_config_adapter::{RealityPlan, StreamSecurityPlan};

pub(super) fn reality_alpn(fixed_h1: bool) -> &'static [&'static [u8]] {
    if fixed_h1 {
        &[b"http/1.1"]
    } else {
        &[b"h2", b"http/1.1"]
    }
}

pub(super) struct SecurityPlan<'a> {
    pub(super) client: Option<&'a CoreVlessClientConfig>,
    pub(super) platform: &'a PlatformNetwork,
    pub(super) reality_alpn: &'static [&'static [u8]],
    pub(super) vision: bool,
    pub(super) integrated_tls: bool,
    pub(super) roots: Option<&'a rustls::RootCertStore>,
    #[cfg(feature = "transport-xhttp")]
    pub(super) ech_role: Option<weneed_tls_certs::ech_client::EchPairRole>,
}

impl SecurityPlan<'_> {
    pub(super) fn prepare(
        self,
        security: Option<&StreamSecurityPlan>,
    ) -> Result<Security, VlessRawPrepareError> {
        use VlessRawPrepareError::Unsupported;
        if self.integrated_tls {
            return if matches!(security, Some(StreamSecurityPlan::Tls(_))) {
                Ok(Security::IntegratedTls)
            } else {
                Err(Unsupported("integrated transport requires TLS"))
            };
        }
        self.stream(security).map(Security::Stream)
    }

    pub(super) fn stream(
        self,
        security: Option<&StreamSecurityPlan>,
    ) -> Result<StreamSecurity, VlessRawPrepareError> {
        use VlessRawPrepareError::{Configuration, Unsupported};
        match security {
            None | Some(StreamSecurityPlan::None) => Ok(StreamSecurity::Plain),
            Some(StreamSecurityPlan::Reality(RealityPlan::Client(plan))) => {
                let client = self
                    .client
                    .ok_or(Configuration("Reality client dependencies required"))?;
                let connector = RealityClientConnector::from_plan_with_platform_and_alpn(
                    plan,
                    client.client_version(),
                    Arc::clone(client.crypto_provider()),
                    Arc::clone(client.fallback_verifier()),
                    client.reality_deadlines(),
                    self.platform.clone(),
                    self.reality_alpn,
                )
                .map_err(|_| Configuration("invalid Reality client plan"))?
                .with_vision_flow(self.vision);
                Ok(StreamSecurity::Reality(Arc::new(connector)))
            }
            Some(StreamSecurityPlan::Tls(plan)) => {
                let raw = plan
                    .raw_client()
                    .ok_or(Unsupported("raw TLS client configuration required"))?;
                let prepared = PreparedTlsClient::prepare_with_roots(raw, self.roots)?;
                if self.vision {
                    weneed_tls_certs::raw_tls_config::mark_client_config_vision(&prepared.config);
                }
                #[cfg(feature = "transport-xhttp")]
                let prepared = match self.ech_role {
                    Some(role) => prepared.with_ech_role(role),
                    None => prepared,
                };
                Ok(StreamSecurity::Tls(Arc::new(prepared)))
            }
            Some(StreamSecurityPlan::Reality(_)) => Err(Unsupported(
                "only plaintext, client Reality or ordinary TLS",
            )),
        }
    }
}
