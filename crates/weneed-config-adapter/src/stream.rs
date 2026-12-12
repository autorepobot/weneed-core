// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;

use serde_json::Value;

use crate::{
    GrpcPlan, HttpUpgradePlan, LegacyHttpPlan, MkcpPlan, QuicPlan, RealityPlan, TcpHttpHeaderPlan,
    TlsPlan, WsPlan, XhttpPlan,
};

/// Transport protocol implemented by the current Rust executable boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamNetwork {
    Tcp,
    Xhttp,
    Ws,
    HttpUpgrade,
    Grpc,
    Http1,
    H2,
    Mkcp,
    Quic,
}

impl StreamNetwork {
    #[must_use]
    pub const fn is_legacy_http(self) -> bool {
        matches!(self, Self::Http1 | Self::H2)
    }
}

/// Validated stream security selection.
#[derive(Debug)]
pub enum StreamSecurityPlan {
    None,
    Tls(TlsPlan),
    Reality(RealityPlan),
}

impl StreamSecurityPlan {
    pub(crate) fn clear_server_ktls(&mut self) -> bool {
        match self {
            Self::None | Self::Reality(crate::RealityPlan::Client(_)) => false,
            Self::Tls(tls) => tls.clear_server_ktls(),
            Self::Reality(crate::RealityPlan::Server(server)) => server.clear_ktls(),
        }
    }

    pub(crate) fn reality_server_mut(&mut self) -> Option<&mut crate::RealityServerPlan> {
        match self {
            Self::Reality(crate::RealityPlan::Server(server)) => Some(server),
            Self::None | Self::Tls(_) | Self::Reality(crate::RealityPlan::Client(_)) => None,
        }
    }
}

pub(crate) enum NativeTransport {
    Tcp(Option<TcpHttpHeaderPlan>),
    Ws(WsPlan),
    HttpUpgrade(HttpUpgradePlan),
    Grpc(GrpcPlan),
    Http1(LegacyHttpPlan),
    H2(LegacyHttpPlan),
    Mkcp(MkcpPlan),
    Quic(QuicPlan),
    Xhttp(Box<XhttpPlan>),
}

/// Validated official `streamSettings` plan for the implemented R6 surface.
#[derive(Debug)]
pub struct StreamPlan {
    address: Option<String>,
    port: Option<u16>,
    network: StreamNetwork,
    security: StreamSecurityPlan,
    handshake_timeout_secs: Option<u64>,
    tcp_header: Option<TcpHttpHeaderPlan>,
    xhttp: Option<XhttpPlan>,
    xhttp_download: Option<Box<crate::NativeXhttpDownloadPlan>>,
    ws: Option<WsPlan>,
    grpc: Option<GrpcPlan>,
    http_upgrade: Option<HttpUpgradePlan>,
    legacy_http: Option<LegacyHttpPlan>,
    mkcp: Option<MkcpPlan>,
    quic: Option<QuicPlan>,
    pending_trusted_xff: Option<(Value, String)>,
    explicit_trusted_xff_unix_path: Option<Box<str>>,
    trusted_proxies: Option<Arc<crate::native::SourceList>>,
}

impl StreamPlan {
    pub(crate) fn native(transport: NativeTransport, security: StreamSecurityPlan) -> Self {
        let mut stream = Self {
            address: None,
            port: None,
            network: StreamNetwork::Tcp,
            security,
            handshake_timeout_secs: None,
            tcp_header: None,
            xhttp: None,
            xhttp_download: None,
            ws: None,
            grpc: None,
            http_upgrade: None,
            legacy_http: None,
            mkcp: None,
            quic: None,
            pending_trusted_xff: None,
            explicit_trusted_xff_unix_path: None,
            trusted_proxies: None,
        };
        stream.network = match transport {
            NativeTransport::Tcp(header) => {
                stream.tcp_header = header;
                StreamNetwork::Tcp
            }
            NativeTransport::Ws(plan) => {
                stream.ws = Some(plan);
                StreamNetwork::Ws
            }
            NativeTransport::HttpUpgrade(plan) => {
                stream.http_upgrade = Some(plan);
                StreamNetwork::HttpUpgrade
            }
            NativeTransport::Grpc(plan) => {
                stream.grpc = Some(plan);
                StreamNetwork::Grpc
            }
            NativeTransport::Http1(plan) => {
                stream.legacy_http = Some(plan);
                StreamNetwork::Http1
            }
            NativeTransport::H2(plan) => {
                stream.legacy_http = Some(plan);
                StreamNetwork::H2
            }
            NativeTransport::Mkcp(plan) => {
                stream.mkcp = Some(plan);
                StreamNetwork::Mkcp
            }
            NativeTransport::Quic(plan) => {
                stream.quic = Some(plan);
                StreamNetwork::Quic
            }
            NativeTransport::Xhttp(plan) => {
                stream.xhttp = Some(*plan);
                StreamNetwork::Xhttp
            }
        };
        stream
    }

    #[must_use]
    pub fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }

    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    #[must_use]
    pub const fn network(&self) -> StreamNetwork {
        self.network
    }

    #[must_use]
    pub const fn security(&self) -> &StreamSecurityPlan {
        &self.security
    }

    pub(crate) const fn security_mut(&mut self) -> &mut StreamSecurityPlan {
        &mut self.security
    }

    pub(crate) fn with_handshake_timeout_secs(mut self, secs: Option<u64>) -> Self {
        self.handshake_timeout_secs = secs;
        self
    }

    /// Optional per-security `handshakeTimeoutSecs` override.
    #[must_use]
    pub const fn handshake_timeout_secs(&self) -> Option<u64> {
        self.handshake_timeout_secs
    }

    #[must_use]
    pub const fn xhttp(&self) -> Option<&XhttpPlan> {
        self.xhttp.as_ref()
    }

    #[must_use]
    pub const fn tcp_header(&self) -> Option<&TcpHttpHeaderPlan> {
        self.tcp_header.as_ref()
    }

    pub(crate) fn with_xhttp_download(mut self, download: crate::NativeXhttpDownloadPlan) -> Self {
        self.xhttp_download = Some(Box::new(download));
        self
    }

    #[must_use]
    pub fn xhttp_download(&self) -> Option<&crate::NativeXhttpDownloadPlan> {
        self.xhttp_download.as_deref()
    }

    pub(crate) fn xhttp_mut(&mut self) -> Option<&mut XhttpPlan> {
        self.xhttp.as_mut()
    }

    pub(crate) fn xhttp_download_mut(&mut self) -> Option<&mut crate::NativeXhttpDownloadPlan> {
        self.xhttp_download.as_deref_mut()
    }

    #[must_use]
    pub const fn ws(&self) -> Option<&WsPlan> {
        self.ws.as_ref()
    }

    #[must_use]
    pub const fn http_upgrade(&self) -> Option<&HttpUpgradePlan> {
        self.http_upgrade.as_ref()
    }

    #[must_use]
    pub const fn grpc(&self) -> Option<&GrpcPlan> {
        self.grpc.as_ref()
    }

    #[must_use]
    pub const fn legacy_http(&self) -> Option<&LegacyHttpPlan> {
        self.legacy_http.as_ref()
    }

    #[must_use]
    pub const fn mkcp(&self) -> Option<&MkcpPlan> {
        self.mkcp.as_ref()
    }

    #[must_use]
    pub const fn quic(&self) -> Option<&QuicPlan> {
        self.quic.as_ref()
    }

    pub(crate) fn with_pending_trusted_xff(mut self, raw: Option<(Value, String)>) -> Self {
        self.pending_trusted_xff = raw;
        self
    }

    pub(crate) fn take_pending_trusted_xff(&mut self) -> Option<(Value, String)> {
        self.pending_trusted_xff.take()
    }

    pub(crate) fn set_trusted_proxies(
        &mut self,
        proxies: Option<Arc<crate::native::SourceList>>,
    ) {
        self.trusted_proxies = proxies;
    }

    pub(crate) fn set_explicit_trusted_xff_unix_path(&mut self, path: Option<Box<str>>) {
        self.explicit_trusted_xff_unix_path = path;
    }

    pub(crate) fn explicit_trusted_xff_unix_path(&self) -> Option<&str> {
        self.explicit_trusted_xff_unix_path.as_deref()
    }

    pub(crate) fn strip_unix_trusted_proxies(&mut self) {
        if let Some(ref list) = self.trusted_proxies
            && list.trusts_unix()
        {
            self.trusted_proxies = list.strip_unix().map(Arc::new);
        }
    }

    #[must_use]
    pub fn trusted_proxies(&self) -> Option<&Arc<crate::native::SourceList>> {
        self.trusted_proxies.as_ref()
    }
}
