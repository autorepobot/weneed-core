// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Memory-only adaptation of the original VLESS state machine for raw async IO.
use crate::vless_raw_state::{LiveCounter, LiveGuard};
use std::io::{self, Cursor};
use std::sync::Arc;

use weneed_vless_session::{OutboundRequestSent, OutboundSession, SessionError};
use weneed_vless_wire::{Destination, WireError, decode_response};

use weneed_stream_transport::vless::{PendingPlainVlessOutbound, VlessOutboundRuntime, VlessRuntimeError};

// Existing VLESS v0 response prefix: version, bounded addons length, addons.
const MAX_RESPONSE_PREFIX: usize = 257;

/// Encodes a plain VLESS TCP request header and returns its response validator.
///
/// # Errors
/// Returns [`VlessRuntimeError`] if the runtime does not support native plain flow or header encoding fails.
pub fn request(
    runtime: &VlessOutboundRuntime,
    destination: Destination,
) -> Result<(Vec<u8>, Response), VlessRuntimeError> {
    if !runtime.supports_native_plain() {
        return Err(VlessRuntimeError::UnknownRequestFlow);
    }
    let pending = runtime.send_request(Cursor::new(Vec::new()), destination)?;
    let (pending, _, encoded) = pending.try_split_with(|cursor| {
        Ok::<_, VlessRuntimeError>((io::empty(), io::sink(), cursor.into_inner()))
    })?;
    Ok((
        encoded,
        Response {
            pending: Some(pending),
            prefix: Vec::new(),
            validated: false,
            failed: false,
            allocation: None,
        },
    ))
}

/// Encodes a plain VLESS reverse request header and returns its response validator.
///
/// # Errors
/// Returns [`VlessRuntimeError`] if the runtime does not support native plain flow or header encoding fails.
pub fn request_reverse(
    runtime: &VlessOutboundRuntime,
) -> Result<(Vec<u8>, Response), VlessRuntimeError> {
    if !runtime.supports_native_plain() {
        return Err(VlessRuntimeError::UnknownRequestFlow);
    }
    let pending = runtime.send_reverse_request(Cursor::new(Vec::new()))?;
    let (pending, _, encoded) = pending.try_split_with(|cursor| {
        Ok::<_, VlessRuntimeError>((io::empty(), io::sink(), cursor.into_inner()))
    })?;
    Ok((
        encoded,
        Response {
            pending: Some(pending),
            prefix: Vec::new(),
            validated: false,
            failed: false,
            allocation: None,
        },
    ))
}

/// Encodes a plain VLESS mux request header and returns its response validator.
///
/// # Errors
/// Returns [`VlessRuntimeError`] if the runtime does not support native plain flow or header encoding fails.
pub fn request_mux(
    runtime: &VlessOutboundRuntime,
) -> Result<(Vec<u8>, Response), VlessRuntimeError> {
    if !runtime.supports_native_plain() {
        return Err(VlessRuntimeError::UnknownRequestFlow);
    }
    let pending = runtime.send_mux_request(Cursor::new(Vec::new()))?;
    let (pending, _, encoded) = pending.try_split_with(|cursor| {
        Ok::<_, VlessRuntimeError>((io::empty(), io::sink(), cursor.into_inner()))
    })?;
    Ok((
        encoded,
        Response {
            pending: Some(pending),
            prefix: Vec::new(),
            validated: false,
            failed: false,
            allocation: None,
        },
    ))
}

/// Network bytes are accumulated once. Probing the original pure-memory codec
/// never consumes the session; its original transition runs once when complete.
pub struct Response {
    pending: Option<PendingPlainVlessOutbound<io::Empty>>,
    prefix: Vec<u8>,
    validated: bool,
    failed: bool,
    allocation: Option<LiveGuard>,
}

impl Response {
    /// Attaches a live allocation counter to track the response prefix capacity.
    ///
    /// # Panics
    /// Panics if an allocation counter has already been attached to this response.
    pub fn observe_allocation(&mut self, counter: &Arc<LiveCounter>) {
        assert!(self.allocation.is_none());
        self.allocation = Some(LiveGuard::with_amount(counter, self.prefix.capacity()));
    }
    #[must_use]
    pub const fn validated(&self) -> bool {
        self.validated
    }
    #[cfg(test)]
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.prefix.len()
    }

    /// Consume one protocol byte, never a byte of application payload.
    ///
    /// # Errors
    /// Returns [`VlessRuntimeError`] if already terminal, prefix exceeds bound, or wire validation fails.
    pub fn push(&mut self, byte: u8) -> Result<bool, VlessRuntimeError> {
        if self.validated || self.failed {
            return Err(memory_error(
                io::ErrorKind::InvalidInput,
                "VLESS response transition already terminal",
            ));
        }
        if self.prefix.len() == MAX_RESPONSE_PREFIX {
            self.failed = true;
            return Err(memory_error(
                io::ErrorKind::InvalidData,
                "VLESS response prefix exceeds original bound",
            ));
        }
        self.prefix.push(byte);
        if let Some(allocation) = &mut self.allocation {
            allocation.set_amount(self.prefix.capacity());
        }
        match decode_response(&mut self.prefix.as_slice()) {
            Err(WireError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            Err(error) => {
                self.failed = true;
                self.pending.take();
                Err(SessionError::from(error).into())
            }
            Ok(_) => self.finish(),
        }
    }

    fn finish(&mut self) -> Result<bool, VlessRuntimeError> {
        let pending = self.pending.take().ok_or_else(|| {
            memory_error(io::ErrorKind::InvalidInput, "VLESS response owner absent")
        })?;
        let prefix = std::mem::take(&mut self.prefix);
        let (pending, _, ()) = pending.try_split_with(|_| {
            Ok::<_, VlessRuntimeError>((Cursor::new(prefix), io::sink(), ()))
        })?;
        let result = match pending.read_response() {
            Ok(_) => {
                self.validated = true;
                Ok(true)
            }
            Err(error) => {
                self.failed = true;
                Err(error)
            }
        };
        if let Some(allocation) = &mut self.allocation {
            allocation.set_amount(0);
        }
        result
    }

    pub fn eof(&mut self) -> VlessRuntimeError {
        self.failed = true;
        self.pending.take();
        memory_error(
            io::ErrorKind::UnexpectedEof,
            "peer EOF before complete VLESS response header",
        )
    }
}

/// Encodes the request header in memory and retains the bare session for
/// response validation. Used for Vision/Encryption bodies where the header
/// travels plaintext-before-frames (Vision) or inside encrypted records
/// (Encryption); the pure session validates the plaintext response either way.
///
/// # Errors
/// Returns [`VlessRuntimeError`] if preparing or encoding the VLESS request fails.
pub fn request_prepared(
    runtime: &VlessOutboundRuntime,
    destination: Destination,
) -> Result<(Vec<u8>, PreparedResponse), VlessRuntimeError> {
    let (encoded, session) = runtime.prepare_request_session(destination)?;
    Ok((
        encoded,
        PreparedResponse {
            session: Some(session),
            prefix: Vec::new(),
            validated: false,
            failed: false,
            allocation: None,
        },
    ))
}

/// Encodes a prepared VLESS reverse request header and returns its response validator.
///
/// # Errors
/// Returns [`VlessRuntimeError`] if preparing or encoding the reverse request fails.
pub fn request_reverse_prepared(
    runtime: &VlessOutboundRuntime,
) -> Result<(Vec<u8>, PreparedResponse), VlessRuntimeError> {
    let (encoded, session) = runtime.prepare_reverse_request_session()?;
    Ok((
        encoded,
        PreparedResponse {
            session: Some(session),
            prefix: Vec::new(),
            validated: false,
            failed: false,
            allocation: None,
        },
    ))
}

/// Encodes a prepared VLESS mux request header and returns its response validator.
///
/// # Errors
/// Returns [`VlessRuntimeError`] if preparing or encoding the mux request fails.
pub fn request_mux_prepared(
    runtime: &VlessOutboundRuntime,
) -> Result<(Vec<u8>, PreparedResponse), VlessRuntimeError> {
    let (encoded, session) = runtime.prepare_mux_request_session()?;
    Ok((
        encoded,
        PreparedResponse {
            session: Some(session),
            prefix: Vec::new(),
            validated: false,
            failed: false,
            allocation: None,
        },
    ))
}

/// Encodes a prepared VLESS UDP request header and returns its response validator.
///
/// # Errors
/// Returns [`VlessRuntimeError`] if preparing or encoding the UDP request fails.
pub fn request_udp_prepared(
    runtime: &VlessOutboundRuntime,
    destination: Destination,
) -> Result<(Vec<u8>, PreparedResponse), VlessRuntimeError> {
    let (encoded, session) = runtime.prepare_udp_request_session(destination)?;
    Ok((
        encoded,
        PreparedResponse {
            session: Some(session),
            prefix: Vec::new(),
            validated: false,
            failed: false,
            allocation: None,
        },
    ))
}

/// Session-backed response validator with the same accumulation discipline as
/// Response: one protocol byte at a time, 257-byte bound, terminal EOF,
/// empty-addons rule matching the plain path and both fixed peers.
pub struct PreparedResponse {
    session: Option<OutboundSession<OutboundRequestSent>>,
    prefix: Vec<u8>,
    validated: bool,
    failed: bool,
    allocation: Option<LiveGuard>,
}

impl PreparedResponse {
    /// Attaches a live allocation counter to track the response prefix capacity.
    ///
    /// # Panics
    /// Panics if an allocation counter has already been attached to this response.
    pub fn observe_allocation(&mut self, counter: &Arc<LiveCounter>) {
        assert!(self.allocation.is_none());
        self.allocation = Some(LiveGuard::with_amount(counter, self.prefix.capacity()));
    }
    #[must_use]
    pub const fn validated(&self) -> bool {
        self.validated
    }
    #[cfg(test)]
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.prefix.len()
    }

    /// Consume one decrypted/plaintext protocol byte, never payload.
    ///
    /// # Errors
    /// Returns [`VlessRuntimeError`] if already terminal, prefix exceeds bound, or wire validation fails.
    pub fn push(&mut self, byte: u8) -> Result<bool, VlessRuntimeError> {
        if self.validated || self.failed {
            return Err(memory_error(
                io::ErrorKind::InvalidInput,
                "VLESS response transition already terminal",
            ));
        }
        if self.prefix.len() == MAX_RESPONSE_PREFIX {
            self.failed = true;
            return Err(memory_error(
                io::ErrorKind::InvalidData,
                "VLESS response prefix exceeds original bound",
            ));
        }
        self.prefix.push(byte);
        if let Some(allocation) = &mut self.allocation {
            allocation.set_amount(self.prefix.capacity());
        }
        match decode_response(&mut self.prefix.as_slice()) {
            Err(WireError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            Err(error) => {
                self.failed = true;
                self.session.take();
                Err(SessionError::from(error).into())
            }
            Ok(_) => self.finish(),
        }
    }

    fn finish(&mut self) -> Result<bool, VlessRuntimeError> {
        let session = self.session.take().ok_or_else(|| {
            memory_error(io::ErrorKind::InvalidInput, "VLESS response owner absent")
        })?;
        let prefix = std::mem::take(&mut self.prefix);
        let mut cursor = Cursor::new(prefix);
        let result = match session.read_response(&mut cursor) {
            Ok(established) => {
                let addons = established.response_addons();
                if addons.flow.is_empty() && addons.seed.is_empty() {
                    self.validated = true;
                    Ok(true)
                } else {
                    self.failed = true;
                    Err(VlessRuntimeError::UnexpectedResponseAddons)
                }
            }
            Err(error) => {
                self.failed = true;
                Err(VlessRuntimeError::from(error))
            }
        };
        if let Some(allocation) = &mut self.allocation {
            allocation.set_amount(0);
        }
        result
    }

    pub fn eof(&mut self) -> VlessRuntimeError {
        self.failed = true;
        self.session.take();
        memory_error(
            io::ErrorKind::UnexpectedEof,
            "peer EOF before complete VLESS response header",
        )
    }
}

fn memory_error(kind: io::ErrorKind, message: &'static str) -> VlessRuntimeError {
    SessionError::from(WireError::Io(io::Error::new(kind, message))).into()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};

    /// Builds the fixed plain VLESS outbound test runtime.
    ///
    /// # Panics
    /// Panics if the hardcoded test configuration fails to parse or initialize.
    #[must_use]
    pub fn runtime() -> VlessOutboundRuntime {
        let config = parse_native_config_json(
            r#"{
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{"tag":"socks-in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
                "outbound":[{
                    "tag":"raw",
                    "protocol":"vless",
                    "server":{"address":"127.0.0.1","port":12345},
                    "settings":{"uuid":"00000000-0000-0000-0000-000000000001"},
                    "transport":{"type":"tcp"},
                    "security":{"type":"none"}
                }],
                "route":{"final":"raw"}
            }"#,
        )
        .unwrap();
        let OutboundProtocolPlan::Vless(plan) = config.outbounds()[0].protocol() else {
            panic!("VLESS plan");
        };
        VlessOutboundRuntime::from_plan(plan).unwrap()
    }

    #[must_use]
    pub fn destination() -> Destination {
        Destination {
            address: weneed_vless_wire::Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            port: 1234,
        }
    }

    #[test]
    fn raw_request_matches_vless_tcp_golden_wire() {
        let runtime = runtime();
        let (bytes, _) = request(&runtime, destination()).unwrap();
        assert_eq!(
            bytes,
            [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 4, 210, 1, 127, 0, 0, 1
            ]
        );
    }

    #[test]
    fn fragmented_response_completes_once_without_body_consumption() {
        let (_, mut response) = request(&runtime(), destination()).unwrap();
        assert!(!response.push(0).unwrap());
        assert_eq!(response.buffered_bytes(), 1);
        assert!(!response.validated());
        assert!(response.push(0).unwrap());
        assert!(response.validated());
        assert_eq!(response.buffered_bytes(), 0);
        assert!(response.push(b'a').is_err());
    }

    #[test]
    fn invalid_version_keeps_original_error_priority() {
        let (_, mut response) = request(&runtime(), destination()).unwrap();
        assert!(matches!(
            response.push(1),
            Err(VlessRuntimeError::Session(SessionError::Wire(
                WireError::UnsupportedVersion(1)
            )))
        ));
        assert!(response.push(0).is_err());
    }

    #[test]
    fn truncated_header_is_terminal_and_cannot_resume() {
        let (_, mut response) = request(&runtime(), destination()).unwrap();
        assert!(!response.push(0).unwrap());
        assert!(
            matches!(response.eof(), VlessRuntimeError::Session(SessionError::Wire(WireError::Io(e))) if e.kind()==io::ErrorKind::UnexpectedEof)
        );
        assert!(response.push(0).is_err());
    }

    fn vision_runtime() -> VlessOutboundRuntime {
        let config = parse_native_config_json(
            r#"{
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{"tag":"socks-in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
                "outbound":[{
                    "tag":"raw",
                    "protocol":"vless",
                    "server":{"address":"127.0.0.1","port":12345},
                    "settings":{"uuid":"00000000-0000-0000-0000-000000000001","flow":"vision"},
                    "transport":{"type":"tcp"},
                    "security":{"type":"tls","settings":{"serverName":"vision.test"}}
                }],
                "route":{"final":"raw"}
            }"#,
        )
        .unwrap();
        let OutboundProtocolPlan::Vless(plan) = config.outbounds()[0].protocol() else {
            panic!("VLESS plan");
        };
        VlessOutboundRuntime::from_plan(plan).unwrap()
    }

    #[test]
    fn vision_request_carries_flow_addon_and_plain_header_shape() {
        let runtime = vision_runtime();
        let (bytes, _) = request_prepared(&runtime, destination()).unwrap();
        // Golden wire shape: 16-byte UUID + version 1 + addons length 18
        // (protobuf flow addon) + command/port/address tail, identical to the
        // plain request except for the addons field.
        assert_eq!(&bytes[..17], [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(bytes[17], 18);
        assert_eq!(bytes.len(), 44);
        let text = String::from_utf8_lossy(&bytes[18..36]);
        assert!(text.contains("xtls-rprx-vision"));
        assert_eq!(&bytes[36..], [1, 4, 210, 1, 127, 0, 0, 1]);
    }

    #[test]
    fn prepared_fragmented_response_completes_once_without_body_consumption() {
        let (_, mut response) = request_prepared(&vision_runtime(), destination()).unwrap();
        assert!(!response.push(0).unwrap());
        assert_eq!(response.buffered_bytes(), 1);
        assert!(!response.validated());
        assert!(response.push(0).unwrap());
        assert!(response.validated());
        assert_eq!(response.buffered_bytes(), 0);
        assert!(response.push(b'a').is_err());
    }

    #[test]
    fn prepared_invalid_version_keeps_original_error_priority() {
        let (_, mut response) = request_prepared(&vision_runtime(), destination()).unwrap();
        assert!(matches!(
            response.push(1),
            Err(VlessRuntimeError::Session(SessionError::Wire(
                WireError::UnsupportedVersion(1)
            )))
        ));
        assert!(response.push(0).is_err());
    }

    #[test]
    fn prepared_truncated_header_is_terminal_and_cannot_resume() {
        let (_, mut response) = request_prepared(&vision_runtime(), destination()).unwrap();
        assert!(!response.push(0).unwrap());
        assert!(
            matches!(response.eof(), VlessRuntimeError::Session(SessionError::Wire(WireError::Io(e))) if e.kind()==io::ErrorKind::UnexpectedEof)
        );
        assert!(response.push(0).is_err());
    }

    #[test]
    fn prepared_nonempty_addons_are_rejected() {
        let (_, mut response) = request_prepared(&vision_runtime(), destination()).unwrap();
        let mut header = Vec::new();
        weneed_vless_wire::encode_response(
            &mut header,
            &weneed_vless_wire::HeaderAddons {
                flow: weneed_vless_wire::VISION_FLOW.to_owned(),
                seed: vec![1],
            },
        )
        .unwrap();
        let (last, prefix) = header.split_last().unwrap();
        for byte in prefix {
            assert!(!response.push(*byte).unwrap());
        }
        assert!(matches!(
            response.push(*last),
            Err(VlessRuntimeError::UnexpectedResponseAddons)
        ));
        assert!(!response.validated());
    }

    #[test]
    fn valid_but_unconfigured_addons_do_not_enable_another_body_mode() {
        let (_, mut response) = request(&runtime(), destination()).unwrap();
        let mut header = Vec::new();
        weneed_vless_wire::encode_response(
            &mut header,
            &weneed_vless_wire::HeaderAddons {
                flow: weneed_vless_wire::VISION_FLOW.to_owned(),
                seed: vec![1],
            },
        )
        .unwrap();
        let (last, prefix) = header.split_last().unwrap();
        for byte in prefix {
            assert!(!response.push(*byte).unwrap());
        }
        assert!(matches!(
            response.push(*last),
            Err(VlessRuntimeError::UnexpectedResponseAddons)
        ));
        assert!(!response.validated());
    }
}
