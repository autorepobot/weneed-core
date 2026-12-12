//! Explicit TLS1.2 legacy-profile suites, never default preferences.
//!
//! Static RSA is client-side public-key encryption. Server selection requires
//! the independent TLS-specific decrypter capability. The two 3DES suites use
//! real EDE3-CBC with an 8-byte block/IV and SHA256 TLS1.2 PRF/Finished.

use aws_lc_rs::tls_prf;

use super::tls12::{TLS12_RSA_SCHEMES, Tls12Prf};
use super::tls12_cbc::{AES128_CBC, AES256_CBC, DES_EDE3_CBC};
use crate::crypto::KeyExchangeAlgorithm;
use crate::enums::CipherSuite;
use crate::suites::{CipherSuiteCommon, SupportedCipherSuite};
use crate::tls12::Tls12CipherSuite;

/// Stop new application writes before this many records and send close_notify.
/// Even 511 maximally sized records (including the close) stay below 2^20
/// 3DES blocks: the maximum encrypted body is 16408 bytes = 2051 blocks,
/// so 511 * 2051 = 1,048,061. The production soft limit remains 510.
pub(super) const TDES_RECORD_CLOSE_LIMIT: u64 = 510;
#[cfg(test)]
const TDES_MAX_BLOCKS_PER_RECORD: u64 = 2051;
#[cfg(test)]
const TDES_MAX_BLOCKS_PER_KEY: u64 = 1 << 20;

macro_rules! suite {
    ($name:ident, $algorithm:expr, $kx:ident, $prf:ident, $hash:ident, $limit:expr) => {
        #[doc = concat!("Explicit TLS1.2 legacy compatibility suite `", stringify!($name), "`.")]
        pub static $name: SupportedCipherSuite = SupportedCipherSuite::Tls12(&Tls12CipherSuite {
            common: CipherSuiteCommon {
                suite: CipherSuite::$name,
                hash_provider: &super::hash::$hash,
                confidentiality_limit: $limit,
            },
            kx: KeyExchangeAlgorithm::$kx,
            sign: TLS12_RSA_SCHEMES,
            aead_alg: $algorithm,
            prf_provider: &Tls12Prf(&tls_prf::$prf),
        });
    };
}

suite!(
    TLS_RSA_WITH_AES_128_GCM_SHA256,
    &super::tls12::AES128_GCM,
    RSA,
    P_SHA256,
    SHA256,
    1 << 24
);
suite!(
    TLS_RSA_WITH_AES_256_GCM_SHA384,
    &super::tls12::AES256_GCM,
    RSA,
    P_SHA384,
    SHA384,
    1 << 24
);
suite!(
    TLS_RSA_WITH_AES_128_CBC_SHA,
    &AES128_CBC,
    RSA,
    P_SHA256,
    SHA256,
    1 << 24
);
suite!(
    TLS_RSA_WITH_AES_256_CBC_SHA,
    &AES256_CBC,
    RSA,
    P_SHA256,
    SHA256,
    1 << 24
);
suite!(
    TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
    &DES_EDE3_CBC,
    ECDHE,
    P_SHA256,
    SHA256,
    TDES_RECORD_CLOSE_LIMIT
);
suite!(
    TLS_RSA_WITH_3DES_EDE_CBC_SHA,
    &DES_EDE3_CBC,
    RSA,
    P_SHA256,
    SHA256,
    TDES_RECORD_CLOSE_LIMIT
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tdes_close_threshold_stays_below_nist_block_limit() {
        assert_eq!(TDES_MAX_BLOCKS_PER_KEY, 1_048_576);
        let actual = (TDES_RECORD_CLOSE_LIMIT + 1) * TDES_MAX_BLOCKS_PER_RECORD;
        assert_eq!(actual, 1_048_061);
        assert!(actual < TDES_MAX_BLOCKS_PER_KEY);
    }

    #[test]
    fn all_six_have_distinct_real_ids_and_expected_key_exchange() {
        let expected = [
            (0x009c, KeyExchangeAlgorithm::RSA),
            (0x009d, KeyExchangeAlgorithm::RSA),
            (0x002f, KeyExchangeAlgorithm::RSA),
            (0x0035, KeyExchangeAlgorithm::RSA),
            (0xc012, KeyExchangeAlgorithm::ECDHE),
            (0x000a, KeyExchangeAlgorithm::RSA),
        ];
        for (suite, (id, kx)) in super::super::TLS12_LEGACY_CIPHER_SUITES.iter().zip(expected) {
            let SupportedCipherSuite::Tls12(suite) = suite else {
                panic!("legacy suite must be TLS1.2")
            };
            assert_eq!(u16::from(suite.common.suite), id);
            assert_eq!(suite.kx, kx);
            assert!(!suite.fips());
        }
    }
}
