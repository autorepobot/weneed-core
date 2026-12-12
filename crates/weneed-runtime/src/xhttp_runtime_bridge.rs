// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Thin runtime bridge delegating `weneed-xhttp` test hooks to `weneed-protocols`.

#[cfg(test)]
pub(crate) use weneed_protocols::tls_bridge::exact_application_proof;

#[cfg(test)]
mod tests {
    use std::io;

    use weneed_xhttp::h2_legacy_reset_test_proof::{ConnectionTrace, bound_io};

    use super::exact_application_proof;

    #[test]
    fn typed_application_source_rejects_message_lookalike_and_wrong_error_path() {
        let trace = ConnectionTrace::new().request(1, "POST");
        let proof = trace
            .poll_reset("controlled.poll_reset", &Ok(h2::Reason::CANCEL), 1)
            .unwrap();
        let establish = |io| {
            crate::XhttpVlessApplicationError::Establish(crate::PlainVlessTcpServiceError::Vless(
                crate::VlessRuntimeError::Session(weneed_vless_session::SessionError::Wire(
                    weneed_vless_wire::WireError::Io(io),
                )),
            ))
        };
        let message = "Legacy XHTTP downlink was cancelled";
        assert!(
            exact_application_proof(&establish(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                message
            )))
            .is_none()
        );
        let typed = bound_io(
            io::ErrorKind::ConnectionAborted,
            message,
            "downlink_cancelled",
            Some(proof.clone()),
        );
        assert_eq!(typed.to_string(), message);
        assert!(exact_application_proof(&establish(typed)).is_some());
        let wrong = crate::XhttpVlessApplicationError::TargetClone(bound_io(
            io::ErrorKind::ConnectionAborted,
            message,
            "downlink_cancelled",
            Some(proof),
        ));
        assert!(exact_application_proof(&wrong).is_none());
    }
}
