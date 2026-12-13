// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::{fmt, time::Duration};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use zeroize::Zeroizing;

use crate::ParsedClientHello;

const REALITY_INFO: &[u8] = b"REALITY";
const AUTH_PLAINTEXT_LEN: usize = 16;

/// Connection-independent acceptance policy for Reality authentication.
#[derive(Clone, Eq, PartialEq)]
pub struct RealityServerPolicy {
    allowed_server_names: Vec<String>,
    allowed_short_ids: Vec<[u8; 8]>,
    minimum_client_version: Option<[u8; 3]>,
    maximum_client_version: Option<[u8; 3]>,
    maximum_time_difference: Option<Duration>,
    require_pq_key_exchange: bool,
}

impl fmt::Debug for RealityServerPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityServerPolicy")
            .field(
                "allowed_server_name_count",
                &self.allowed_server_names.len(),
            )
            .field("allowed_short_id_count", &self.allowed_short_ids.len())
            .field("minimum_client_version", &self.minimum_client_version)
            .field("maximum_client_version", &self.maximum_client_version)
            .field("maximum_time_difference", &self.maximum_time_difference)
            .field("require_pq_key_exchange", &self.require_pq_key_exchange)
            .finish()
    }
}

impl RealityServerPolicy {
    /// Creates a policy. Empty server-name or short-ID sets accept no client.
    #[must_use]
    pub fn new(allowed_server_names: Vec<String>, allowed_short_ids: Vec<[u8; 8]>) -> Self {
        Self {
            allowed_server_names,
            allowed_short_ids,
            minimum_client_version: None,
            maximum_client_version: None,
            maximum_time_difference: None,
            require_pq_key_exchange: false,
        }
    }

    /// Restricts the inclusive three-byte Xray client-version interval.
    #[must_use]
    pub fn with_client_version_range(
        mut self,
        minimum: Option<[u8; 3]>,
        maximum: Option<[u8; 3]>,
    ) -> Self {
        self.minimum_client_version = minimum;
        self.maximum_client_version = maximum;
        self
    }

    /// Restricts absolute wall-clock skew. `None` preserves Xray's disabled limit.
    #[must_use]
    pub fn with_maximum_time_difference(mut self, maximum: Option<Duration>) -> Self {
        self.maximum_time_difference = maximum.filter(|duration| !duration.is_zero());
        self
    }

    /// Requires the client's first `ClientHello` to offer an `X25519MLKEM768`
    /// `key_share`; clients lacking it transparently fall back to `dest`.
    #[must_use]
    pub const fn with_require_pq_key_exchange(mut self, require: bool) -> Self {
        self.require_pq_key_exchange = require;
        self
    }

    #[must_use]
    pub const fn require_pq_key_exchange(&self) -> bool {
        self.require_pq_key_exchange
    }

    fn accepts_server_name(&self, server_name: &str) -> bool {
        self.allowed_server_names
            .iter()
            .any(|allowed| allowed == server_name)
    }

    fn accepts(&self, client: &AuthenticatedRealityClient, now_since_unix_epoch: Duration) -> bool {
        if client.reserved != 0 || !self.allowed_short_ids.contains(&client.short_id) {
            return false;
        }
        if self
            .minimum_client_version
            .is_some_and(|minimum| client.client_version < minimum)
            || self
                .maximum_client_version
                .is_some_and(|maximum| client.client_version > maximum)
        {
            return false;
        }
        let client_time = Duration::from_secs(u64::from(client.timestamp));
        self.maximum_time_difference.is_none_or(|maximum| {
            absolute_duration_difference(now_since_unix_epoch, client_time) <= maximum
        })
    }
}

/// Authenticated, policy-accepted Reality metadata for one connection.
pub struct AuthenticatedRealityClient {
    client_version: [u8; 3],
    reserved: u8,
    timestamp: u32,
    short_id: [u8; 8],
    auth_key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for AuthenticatedRealityClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedRealityClient")
            .field("client_version", &self.client_version)
            .field("reserved", &self.reserved)
            .field("timestamp", &self.timestamp)
            .field("short_id", &"[redacted]")
            .field("auth_key", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl AuthenticatedRealityClient {
    #[must_use]
    pub fn client_version(&self) -> [u8; 3] {
        self.client_version
    }

    #[must_use]
    pub fn timestamp(&self) -> u32 {
        self.timestamp
    }

    #[must_use]
    pub fn short_id(&self) -> [u8; 8] {
        self.short_id
    }

    pub(crate) fn auth_key(&self) -> &[u8; 32] {
        &self.auth_key
    }
}

/// A local server-side cryptographic failure, distinct from invalid credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RealityServerAuthError {
    InvalidPrivateKey,
    PublicKeyDerivationFailed,
    KeyAgreementFailed,
    KeyDerivationFailed,
    CipherInitializationFailed,
    InvalidNonce,
}

impl fmt::Display for RealityServerAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPrivateKey => "invalid Reality X25519 private key",
            Self::PublicKeyDerivationFailed => "failed to derive Reality X25519 public key",
            Self::KeyAgreementFailed => "Reality X25519 agreement failed",
            Self::KeyDerivationFailed => "Reality HKDF derivation failed",
            Self::CipherInitializationFailed => "Reality AES-GCM initialization failed",
            Self::InvalidNonce => "Reality ClientHello random produced an invalid nonce",
        })
    }
}

impl std::error::Error for RealityServerAuthError {}

/// Reusable server static key plus immutable authentication policy.
pub struct RealityServerAuthenticator {
    private_key: PrivateKey,
    public_key: [u8; 32],
    policy: RealityServerPolicy,
}

impl fmt::Debug for RealityServerAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityServerAuthenticator")
            .field("key_material", &"[redacted]")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl RealityServerAuthenticator {
    /// Parses one reusable X25519 static key.
    ///
    /// # Errors
    ///
    /// Returns an error when the private key is invalid or its public key cannot be derived.
    pub fn new(
        private_key: &[u8; 32],
        policy: RealityServerPolicy,
    ) -> Result<Self, RealityServerAuthError> {
        let private_key = PrivateKey::from_private_key(&X25519, private_key)
            .map_err(|_| RealityServerAuthError::InvalidPrivateKey)?;
        let public_key = private_key
            .compute_public_key()
            .map_err(|_| RealityServerAuthError::PublicKeyDerivationFailed)?;
        let public_key = public_key
            .as_ref()
            .try_into()
            .map_err(|_| RealityServerAuthError::PublicKeyDerivationFailed)?;
        Ok(Self {
            private_key,
            public_key,
            policy,
        })
    }

    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// Returns whether this authenticator enforces `X25519MLKEM768` PQ key exchange.
    #[must_use]
    pub const fn requires_pq_key_exchange(&self) -> bool {
        self.policy.require_pq_key_exchange()
    }

    /// Decrypts and validates one parsed `ClientHello`.
    ///
    /// `Ok(None)` means normal unauthenticated fallback. It intentionally combines
    /// authentication-tag and policy rejection into one externally indistinguishable result.
    ///
    /// # Errors
    ///
    /// Returns only local cryptographic setup failures.
    pub fn authenticate_at(
        &self,
        client_hello: &ParsedClientHello,
        now_since_unix_epoch: Duration,
    ) -> Result<Option<AuthenticatedRealityClient>, RealityServerAuthError> {
        // Xray gates Reality authentication on the exact configured SNI before
        // attempting session-ID decryption. A mismatch is normal fallback.
        if !self.policy.accepts_server_name(client_hello.server_name()) {
            return Ok(None);
        }
        // When PQ key exchange is required, silently fall back to dest if the
        // first ClientHello lacks an X25519MLKEM768 key_share (never Alert/HRR).
        if self.policy.require_pq_key_exchange && !client_hello.has_x25519_mlkem768_share() {
            return Ok(None);
        }
        let peer = UnparsedPublicKey::new(&X25519, client_hello.x25519_public_key());
        let auth_key = agreement::agree(
            &self.private_key,
            peer,
            RealityServerAuthError::KeyAgreementFailed,
            |shared_secret| derive_auth_key(shared_secret, client_hello.random()),
        )?;

        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, auth_key.as_ref())
                .map_err(|_| RealityServerAuthError::CipherInitializationFailed)?,
        );
        let Some((salt_bytes, nonce_bytes)) = client_hello.random().split_at_checked(20) else {
            return Err(RealityServerAuthError::InvalidNonce);
        };
        let _ = salt_bytes;
        let nonce = Nonce::try_assume_unique_for_key(nonce_bytes)
            .map_err(|_| RealityServerAuthError::InvalidNonce)?;
        let mut ciphertext = Zeroizing::new(client_hello.encrypted_session_id().to_vec());
        let Ok(plaintext) = key.open_in_place(
            nonce,
            Aad::from(client_hello.canonical_aad()),
            &mut ciphertext,
        ) else {
            return Ok(None);
        };
        let Ok([
            v0,
            v1,
            v2,
            reserved,
            t0,
            t1,
            t2,
            t3,
            s0,
            s1,
            s2,
            s3,
            s4,
            s5,
            s6,
            s7,
        ]) = <[u8; AUTH_PLAINTEXT_LEN]>::try_from(plaintext)
        else {
            return Ok(None);
        };
        let client = AuthenticatedRealityClient {
            client_version: [v0, v1, v2],
            reserved,
            timestamp: u32::from_be_bytes([t0, t1, t2, t3]),
            short_id: [s0, s1, s2, s3, s4, s5, s6, s7],
            auth_key,
        };
        Ok(self
            .policy
            .accepts(&client, now_since_unix_epoch)
            .then_some(client))
    }
}

fn absolute_duration_difference(left: Duration, right: Duration) -> Duration {
    left.abs_diff(right)
}

fn derive_auth_key(
    shared_secret: &[u8],
    random: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, RealityServerAuthError> {
    let salt = Salt::new(HKDF_SHA256, random.split_at(20).0);
    let pseudo_random_key = salt.extract(shared_secret);
    let key_material = pseudo_random_key
        .expand(&[REALITY_INFO], &AES_256_GCM)
        .map_err(|_| RealityServerAuthError::KeyDerivationFailed)?;
    let mut auth_key = Zeroizing::new([0u8; 32]);
    key_material
        .fill(auth_key.as_mut())
        .map_err(|_| RealityServerAuthError::KeyDerivationFailed)?;
    Ok(auth_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_debug_reports_count_without_disclosing_short_ids() {
        let policy = RealityServerPolicy::new(
            vec!["example.com".to_owned()],
            vec![[0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4]],
        )
        .with_client_version_range(Some([1, 2, 3]), None)
        .with_maximum_time_difference(Some(Duration::from_millis(60)));

        let debug = format!("{policy:?}");
        assert!(debug.contains("allowed_server_name_count: 1"));
        assert!(debug.contains("allowed_short_id_count: 1"));
        assert!(!debug.contains("222"));
        assert!(!debug.contains("173"));
        assert!(!debug.contains("190"));
        assert!(!debug.contains("239"));
    }
}
