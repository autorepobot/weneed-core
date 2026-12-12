// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Optional first-hard-error labels. No error Display/Debug text or application bytes.
use std::error::Error;
use std::fmt::Write as _;
use std::io;

#[cfg(feature = "experimental-vless-raw-async")]
use crate::SocksRelayDirection;

const MAX_SOURCE_NODES: usize = 12;

pub(crate) fn observe_sync(fact: &crate::SocksRelayIoFact, error: &io::Error) {
    weneed_transport_core::diag_observe::note_lifecycle_event("sync:relay_first_io", || {
        format!(
            "thread={:?};stage={:?};direction={:?};operation={:?};kind={:?};raw={:?};socks_peer={:?};socks_local={:?};caller_cancelled={};relay_aborted={};chain={}",
            std::thread::current().id(),
            fact.stage,
            fact.direction,
            fact.operation,
            fact.kind,
            fact.raw_os_error,
            fact.socks_peer,
            fact.socks_local,
            fact.caller_cancelled,
            fact.relay_aborted,
            source_labels(error),
        )
    });
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) fn observe(direction: SocksRelayDirection, error: &io::Error) {
    weneed_transport_core::diag_observe::note_lifecycle_event(
        "native:relay_first_write_error",
        || format!("direction={direction:?};chain={}", source_labels(error)),
    );
}

fn source_labels(error: &(dyn Error + 'static)) -> String {
    let mut out = String::new();
    let mut node = Some(error);
    for index in 0..MAX_SOURCE_NODES {
        let Some(current) = node else { return out };
        if index != 0 {
            out.push('>');
        }
        if let Some(io) = current.downcast_ref::<io::Error>() {
            let _ = write!(out, "io(kind={:?},raw={:?})", io.kind(), io.raw_os_error());
            // io::Error::source can skip its boxed error. Retain the actual box first.
            node = io.get_ref().map(|inner| inner as &(dyn Error + 'static));
            continue;
        }
        if let Some(h2) = current.downcast_ref::<h2::Error>() {
            let _ = write!(
                out,
                "h2(reason={:?},remote={},reset={},goaway={},io={})",
                h2.reason(),
                h2.is_remote(),
                h2.is_reset(),
                h2.is_go_away(),
                h2.is_io()
            );
            node = h2.get_io().map(|inner| inner as &(dyn Error + 'static));
            continue;
        }
        let label = if let Some(runtime) = current.downcast_ref::<crate::vless::VlessRuntimeError>()
        {
            runtime_label(runtime)
        } else if let Some(session) = current.downcast_ref::<weneed_vless_session::SessionError>() {
            match session {
                weneed_vless_session::SessionError::Wire(_) => "vless_session:wire",
                weneed_vless_session::SessionError::Registry(_) => "vless_session:registry",
                weneed_vless_session::SessionError::UnknownAccount => {
                    "vless_session:unknown_account"
                }
            }
        } else if let Some(wire) = current.downcast_ref::<weneed_vless_wire::WireError>() {
            wire_label(wire)
        } else {
            // The sink formatter holds its observation mutex. Never call an
            // unknown Error implementation's source(), Display or Debug here.
            out.push_str("unknown_type");
            return out;
        };
        out.push_str(label);
        node = current.source();
    }
    if node.is_some() {
        out.push_str(">source_depth_limit");
    }
    out
}

fn runtime_label(error: &crate::vless::VlessRuntimeError) -> &'static str {
    use crate::vless::VlessRuntimeError as E;
    match error {
        E::Session(_) => "vless_runtime:session",
        E::UnsupportedCommand(_) => "vless_runtime:unsupported_command",
        E::MissingDestination => "vless_runtime:missing_destination",
        E::UnknownRequestFlow => "vless_runtime:unknown_flow",
        E::FlowMismatch => "vless_runtime:flow_mismatch",
        E::UnexpectedResponseAddons => "vless_runtime:response_addons",
        E::Encryption(_) => "vless_runtime:encryption",
    }
}

fn wire_label(error: &weneed_vless_wire::WireError) -> &'static str {
    use weneed_vless_wire::WireError as E;
    match error {
        E::Io(_) => "vless_wire:io",
        E::UnsupportedVersion(_) => "vless_wire:unsupported_version",
        E::InvalidCommand(_) => "vless_wire:invalid_command",
        E::MissingDestination => "vless_wire:missing_destination",
        E::UnexpectedDestination => "vless_wire:unexpected_destination",
        E::InvalidAddressType(_) => "vless_wire:invalid_address_type",
        E::EmptyDomain => "vless_wire:empty_domain",
        E::DomainTooLong(_) => "vless_wire:domain_too_long",
        E::InvalidDomain => "vless_wire:invalid_domain",
        E::InvalidUtf8 => "vless_wire:invalid_utf8",
        E::AddonsTooLong(_) => "vless_wire:addons_too_long",
        E::MalformedProtobuf => "vless_wire:malformed_protobuf",
        E::PacketTooLong(_) => "vless_wire:packet_too_long",
        E::AllocationFailed => "vless_wire:allocation_failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_typed_vless_wire_io_and_original_os_code() {
        let error = io::Error::new(
            io::ErrorKind::ConnectionAborted,
            crate::vless::VlessRuntimeError::Session(weneed_vless_session::SessionError::Wire(
                weneed_vless_wire::WireError::Io(io::Error::from_raw_os_error(10054)),
            )),
        );
        let labels = source_labels(&error);
        assert!(labels.contains("vless_runtime:session>vless_session:wire>vless_wire:io>io("));
        assert!(labels.contains("raw=Some(10054)"));
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(error.raw_os_error(), None);
        let inner = error
            .get_ref()
            .unwrap()
            .downcast_ref::<crate::vless::VlessRuntimeError>()
            .unwrap();
        assert!(matches!(inner, crate::vless::VlessRuntimeError::Session(_)));
    }

    struct NeverFormat;
    impl std::fmt::Display for NeverFormat {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("must not format arbitrary error text")
        }
    }
    impl std::fmt::Debug for NeverFormat {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("must not format arbitrary error debug")
        }
    }
    impl Error for NeverFormat {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            panic!("must not call unknown source under the observation lock")
        }
    }

    #[test]
    fn unknown_source_stops_without_source_display_or_debug() {
        let labels = source_labels(&NeverFormat);
        assert_eq!(labels, "unknown_type");
    }

    #[test]
    fn deeply_nested_known_io_chain_obeys_source_limit() {
        let mut error = io::Error::from(io::ErrorKind::UnexpectedEof);
        for _ in 0..(MAX_SOURCE_NODES + 4) {
            error = io::Error::other(error);
        }
        let labels = source_labels(&error);
        assert_eq!(labels.matches("io(kind=").count(), MAX_SOURCE_NODES);
        assert!(labels.ends_with(">source_depth_limit"));
        assert!(!labels.contains("unknown_type"));
        assert!(labels.len() < 1024);
    }

    #[test]
    fn h2_reason_metadata_is_not_invented_as_remote_or_caller_cancellation() {
        let error = io::Error::other(h2::Error::from(h2::Reason::CANCEL));
        let labels = source_labels(&error);
        assert!(
            labels.contains("reason=Some(CANCEL),remote=false,reset=false,goaway=false,io=false")
        );
        assert!(!labels.contains("caller_cancelled"));
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert!(error.get_ref().unwrap().is::<h2::Error>());
    }
}
