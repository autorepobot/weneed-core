// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

const CLEAN_PEM: &str = "-----BEGIN CERTIFICATE-----\nMAcwADAAAwEA\n-----END CERTIFICATE-----\n";

#[test]
fn inline_ca_certs_reject_surrounding_non_pem_text() {
    assert!(matches!(
        validate_pem_certificates_inner(CLEAN_PEM, "$.general.trust.caCerts[0]", false),
        Ok(1)
    ));

    let surrounded_pem = concat!(
        "unrelated text before pem\n",
        "-----BEGIN CERTIFICATE-----\n",
        "MAcwADAAAwEA",
        "\n-----END CERTIFICATE-----\n",
        "unrelated text after pem\n"
    );
    assert!(
        validate_pem_certificates_inner(surrounded_pem, "$.general.trust.caCertFiles[0]", true)
            .is_err()
    );

    let inline_rejected =
        validate_pem_certificates_inner(surrounded_pem, "$.general.trust.caCerts[0]", false)
            .is_err();
    assert!(
        inline_rejected,
        "inline caCerts must reject surrounding non-PEM text"
    );
}

#[test]
fn clean_and_file_bundle_pem_contracts_stay_stable() {
    assert!(matches!(
        validate_pem_certificates_inner(CLEAN_PEM, "$.general.trust.caCerts[0]", false),
        Ok(1)
    ));

    let two_clean_blocks = concat!(
        "-----BEGIN CERTIFICATE-----\nMAcwADAAAwEA\n-----END CERTIFICATE-----\n",
        "\n",
        "-----BEGIN CERTIFICATE-----\nMAcwADAAAwEA\n-----END CERTIFICATE-----\n"
    );
    assert!(matches!(
        validate_pem_certificates_inner(two_clean_blocks, "$.general.trust.caCerts[0]", false),
        Ok(2)
    ));

    let padded_clean_pem = concat!(
        "\n  \n",
        "-----BEGIN CERTIFICATE-----\n",
        "MAcwADAAAwEA\n-----END CERTIFICATE-----\n",
        "\n  \n"
    );
    assert!(matches!(
        validate_pem_certificates_inner(padded_clean_pem, "$.general.trust.caCerts[0]", false),
        Ok(1)
    ));

    assert!(matches!(
        validate_pem_certificates_inner("", "$.general.trust.caCertFiles[0]", true),
        Ok(0)
    ));
    assert!(matches!(
        validate_pem_certificates_inner(
            "# Exported 0 Android user CAs\n\n",
            "$.general.trust.caCertFiles[0]",
            true
        ),
        Ok(0)
    ));
    assert!(matches!(
        validate_pem_certificates_inner(CLEAN_PEM, "$.general.trust.caCertFiles[0]", true),
        Ok(1)
    ));

    assert!(validate_pem_certificates_inner("", "$.general.trust.caCerts[0]", false).is_err());
    assert!(
        validate_pem_certificates_inner(
            "plain non pem text\n",
            "$.general.trust.caCertFiles[0]",
            true
        )
        .is_err()
    );
    assert!(
        validate_pem_certificates_inner(
            "-----BEGIN CERTIFICATE-----\nMAcwADAAAwEA\n",
            "$.general.trust.caCerts[0]",
            false
        )
        .is_err()
    );
    assert!(
        validate_pem_certificates_inner(
            "-----BEGIN CERTIFICATE-----\n@@@invalid@@@\n-----END CERTIFICATE-----\n",
            "$.general.trust.caCerts[0]",
            false
        )
        .is_err()
    );
    assert!(
        validate_pem_certificates_inner(
            "-----END CERTIFICATE-----\n",
            "$.general.trust.caCertFiles[0]",
            true
        )
        .is_err()
    );
}
