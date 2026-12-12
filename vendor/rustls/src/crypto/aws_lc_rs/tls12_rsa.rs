//! TLS1.2 static-RSA client public-key encryption.
//!
//! This is deliberately not a server decrypter. The server role requires a
//! separate fixed-length implicit-rejection interface.

use alloc::vec::Vec;
use alloc::vec;

use aws_lc_rs::rsa::{Pkcs1PublicEncryptingKey, PublicEncryptingKey};
use pki_types::CertificateDer;
use x509_parser::extensions::ParsedExtension;

use crate::error::{CertificateError, Error};

pub(super) fn encrypt_premaster(
    certificate: &CertificateDer<'_>,
    premaster: &[u8; 48],
) -> Result<Vec<u8>, Error> {
    let (remaining, certificate) = x509_parser::parse_x509_certificate(certificate.as_ref())
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    if !remaining.is_empty() {
        return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
    }

    // Chain/EKU/hostname validation has already succeeded. RFC5246 static RSA
    // additionally requires keyEncipherment when KeyUsage is present. The
    // certificate signature algorithm and the SPKI algorithm remain distinct.
    for extension in certificate.extensions() {
        if let ParsedExtension::KeyUsage(usage) = extension.parsed_extension() {
            if !usage.key_encipherment() {
                return Err(Error::InvalidCertificate(CertificateError::InvalidPurpose));
            }
        }
    }

    let public = PublicEncryptingKey::from_der(certificate.public_key().raw)
        .map_err(|_| Error::InvalidCertificate(CertificateError::InvalidPurpose))?;
    let public = Pkcs1PublicEncryptingKey::new(public)
        .map_err(|_| Error::General("cannot initialize TLS1.2 RSA public key".into()))?;
    if premaster.len() > public.max_plaintext_size() {
        return Err(Error::InvalidCertificate(CertificateError::InvalidPurpose));
    }

    let mut ciphertext = vec![0u8; public.ciphertext_size()];
    let written = public
        .encrypt(premaster, &mut ciphertext)
        .map_err(|_| Error::General("TLS1.2 RSA premaster encryption failed".into()))?
        .len();
    ciphertext.truncate(written);
    Ok(ciphertext)
}
