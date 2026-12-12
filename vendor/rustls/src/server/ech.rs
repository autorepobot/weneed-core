use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use crate::crypto::hpke::{EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey};
use crate::enums::{HandshakeType, ProtocolVersion};
use crate::error::{Error, InvalidMessage};
use crate::msgs::base::Payload;
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::ExtensionType;
use crate::msgs::handshake::{
    ClientHelloPayload, EchConfigPayload, EncryptedClientHello, HandshakeMessagePayload,
    HandshakePayload, ServerNamePayload,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::sync::Arc;

/// Observed SNI and ALPN values extracted from an incoming TLS 1.3 handshake with ECH.
///
/// The extension lists and raw hello bodies let tests and diagnostics assert the exact
/// `ClientHelloOuter` / `ClientHelloInner` split produced by a client (RFC 9849 §5.1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerEchObservation {
    /// Server name observed on the plaintext ClientHelloOuter, if any.
    pub outer_sni: Option<alloc::string::String>,
    /// ALPN protocols offered on the plaintext ClientHelloOuter.
    pub outer_alpn: Vec<Vec<u8>>,
    /// Server name recovered from the decrypted ClientHelloInner, if ECH was accepted.
    pub inner_sni: Option<alloc::string::String>,
    /// ALPN protocols recovered from the decrypted ClientHelloInner, if ECH was accepted.
    pub inner_alpn: Vec<Vec<u8>>,
    /// Whether the server accepted and decrypted the ClientHelloInner.
    pub accepted: bool,
    /// Whether this is the second ClientHello sent in response to a HelloRetryRequest.
    pub after_hello_retry_request: bool,
    /// Extension types of the plaintext ClientHelloOuter, in wire order.
    pub outer_extensions: Vec<u16>,
    /// Extension types encoded directly in the decrypted `EncodedClientHelloInner`, in wire
    /// order (the `ech_outer_extensions` marker `0xfd00` appears where it was placed).
    pub encoded_inner_extensions: Vec<u16>,
    /// The `ech_outer_extensions` (`0xfd00`) reference list; empty when absent.
    pub inner_outer_extension_refs: Vec<u16>,
    /// Extension types of the reconstructed ClientHelloInner, in wire order.
    pub inner_extensions: Vec<u16>,
    /// The plaintext ClientHelloOuter handshake body (without the handshake header).
    pub outer_client_hello: Vec<u8>,
    /// The reconstructed ClientHelloInner handshake body (without the handshake header).
    pub inner_client_hello: Vec<u8>,
}

/// A decrypted and reconstructed `ClientHelloInner` plus its HPKE context.
pub(super) struct DecryptedInner {
    pub(super) message: Message<'static>,
    pub(super) opener: Box<dyn HpkeOpener>,
}

/// Minimal server-side ECH decryption and retry configuration for `rustls::ServerConfig`.
pub struct ServerEchConfig {
    /// Parsed ECHConfig used for HPKE key matching and AAD derivation.
    pub config: EchConfigPayload,
    /// HPKE suite matching `config`'s cipher suite.
    pub suite: &'static dyn Hpke,
    /// Server HPKE static private key corresponding to `config`'s public key.
    pub private_key: HpkePrivateKey,
    /// Retry ECHConfigs returned to clients when ECH decryption fails or is skipped.
    pub retry_configs: Vec<EchConfigPayload>,
    /// Optional observer invoked for every ClientHello carrying ECH Outer.
    pub observer: Option<Arc<dyn Fn(&ServerEchObservation) + Send + Sync>>,
}

impl fmt::Debug for ServerEchConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerEchConfig")
            .field("config", &self.config)
            .field("retry_configs_len", &self.retry_configs.len())
            .finish_non_exhaustive()
    }
}

impl ServerEchConfig {
    /// Encode one RFC 9849 v18 `ECHConfigList` from its key ID, HPKE suite, raw public key bytes,
    /// `maximum_name_length`, and ASCII `public_name`.
    pub fn encode_v18_config_list(
        config_id: u8,
        suite: &'static dyn Hpke,
        public_key: &[u8],
        max_name_len: u8,
        public_name: &str,
    ) -> Result<Vec<u8>, Error> {
        let name_bytes = public_name.as_bytes();
        let name_len = u8::try_from(name_bytes.len())
            .map_err(|_| Error::General("ECH public_name too long".into()))?;
        let pk_len = u16::try_from(public_key.len())
            .map_err(|_| Error::General("ECH HPKE public key too long".into()))?;
        let mut contents = Vec::with_capacity(32 + public_key.len() + name_bytes.len());
        contents.push(config_id);
        suite.suite().kem.encode(&mut contents);
        pk_len.encode(&mut contents);
        contents.extend_from_slice(public_key);
        4u16.encode(&mut contents);
        suite.suite().sym.encode(&mut contents);
        contents.push(max_name_len);
        contents.push(name_len);
        contents.extend_from_slice(name_bytes);
        0u16.encode(&mut contents);

        let contents_len = u16::try_from(contents.len())
            .map_err(|_| Error::General("ECHConfigContents too large".into()))?;
        let mut entry = Vec::with_capacity(4 + contents.len());
        0xfe0du16.encode(&mut entry);
        contents_len.encode(&mut entry);
        entry.extend_from_slice(&contents);

        let list_len = u16::try_from(entry.len())
            .map_err(|_| Error::General("ECHConfigList too large".into()))?;
        let mut out = Vec::with_capacity(2 + entry.len());
        list_len.encode(&mut out);
        out.extend_from_slice(&entry);
        Ok(out)
    }

    /// Construct a [`ServerEchConfig`] directly from encoded RFC 9849 `ECHConfigList` wire bytes.
    pub fn from_config_list_bytes(
        config_list: &[u8],
        suite: &'static dyn Hpke,
        private_key: HpkePrivateKey,
        retry_config_list: Option<&[u8]>,
        observer: Option<Arc<dyn Fn(&ServerEchObservation) + Send + Sync>>,
    ) -> Result<Self, Error> {
        let configs = Vec::<EchConfigPayload>::read(&mut Reader::init(config_list))
            .map_err(|_| Error::InvalidMessage(InvalidMessage::InvalidContentType))?;
        let config = configs
            .into_iter()
            .next()
            .ok_or(Error::InvalidMessage(InvalidMessage::InvalidContentType))?;
        let retry_configs = match retry_config_list {
            Some(bytes) => Vec::<EchConfigPayload>::read(&mut Reader::init(bytes))
                .map_err(|_| Error::InvalidMessage(InvalidMessage::InvalidContentType))?,
            None => alloc::vec![config.clone()],
        };
        Ok(Self {
            config,
            suite,
            private_key,
            retry_configs,
            observer,
        })
    }

    /// Inspect an incoming `ClientHello` message and attempt ECH decryption if `ClientHelloOuter`
    /// matches this server's `config_id` and HPKE suite.
    ///
    /// Returns `Ok(Some(..))` on accepted decryption (reconstructing exact expanded wire
    /// `ClientHelloInner` bytes so transcript confirmation matches the client, and retaining the
    /// HPKE context for a second `ClientHello` after HelloRetryRequest), `Ok(None)` when ECH was
    /// rejected (wrong `config_id`/suite or AEAD failure) or not offered in `Outer` form.
    pub(super) fn try_decrypt_outer(
        &self,
        outer_hello: &ClientHelloPayload,
        outer_handshake_encoded: &[u8],
        version: ProtocolVersion,
    ) -> Result<Option<DecryptedInner>, Error> {
        let Some(EncryptedClientHello::Outer(outer_ech)) = &outer_hello.encrypted_client_hello
        else {
            return Ok(None);
        };

        let EchConfigPayload::V18(contents) = &self.config else {
            self.notify_rejected(outer_hello, outer_handshake_encoded, false);
            return Ok(None);
        };
        if outer_ech.config_id != contents.key_config.config_id
            || outer_ech.cipher_suite != self.suite.suite().sym
        {
            self.notify_rejected(outer_hello, outer_handshake_encoded, false);
            return Ok(None);
        }

        let mut hpke_info = Vec::with_capacity(128);
        hpke_info.extend_from_slice(b"tls ech\0");
        self.config.encode(&mut hpke_info);

        let Ok(mut opener) = self.suite.setup_opener(
            &EncapsulatedSecret(outer_ech.enc.0.clone()),
            &hpke_info,
            &self.private_key,
        ) else {
            self.notify_rejected(outer_hello, outer_handshake_encoded, false);
            return Ok(None);
        };

        Ok(self
            .open_and_expand(
                opener.as_mut(),
                outer_hello,
                &outer_ech.payload.0,
                outer_handshake_encoded,
                version,
                false,
            )?
            .map(|message| DecryptedInner { message, opener }))
    }

    /// Decrypt the `ClientHelloOuter` of the second `ClientHello` after a HelloRetryRequest that
    /// accepted ECH (RFC 9849 §7.1.1): the same HPKE context is reused, `enc` must be empty and
    /// `config_id`/cipher suite must be unchanged. Any failure is fatal.
    pub(super) fn decrypt_retry_outer(
        &self,
        opener: &mut dyn HpkeOpener,
        outer_hello: &ClientHelloPayload,
        outer_handshake_encoded: &[u8],
        version: ProtocolVersion,
    ) -> Result<Message<'static>, Error> {
        let Some(EncryptedClientHello::Outer(outer_ech)) = &outer_hello.encrypted_client_hello
        else {
            return Err(Error::PeerMisbehaved(
                crate::error::PeerMisbehaved::EchAcceptanceVariedAfterRetry,
            ));
        };
        let EchConfigPayload::V18(contents) = &self.config else {
            return Err(Error::InvalidMessage(InvalidMessage::InvalidContentType));
        };
        if !outer_ech.enc.0.is_empty()
            || outer_ech.config_id != contents.key_config.config_id
            || outer_ech.cipher_suite != self.suite.suite().sym
        {
            return Err(Error::PeerMisbehaved(
                crate::error::PeerMisbehaved::EchAcceptanceVariedAfterRetry,
            ));
        }
        self.open_and_expand(
            opener,
            outer_hello,
            &outer_ech.payload.0,
            outer_handshake_encoded,
            version,
            true,
        )?
        .ok_or(Error::DecryptError)
    }

    fn open_and_expand(
        &self,
        opener: &mut dyn HpkeOpener,
        outer_hello: &ClientHelloPayload,
        payload: &[u8],
        outer_handshake_encoded: &[u8],
        version: ProtocolVersion,
        after_hello_retry_request: bool,
    ) -> Result<Option<Message<'static>>, Error> {
        let Some(aad) = build_outer_hello_aad(outer_handshake_encoded) else {
            self.notify_rejected(outer_hello, outer_handshake_encoded, after_hello_retry_request);
            return Ok(None);
        };

        let Ok(plaintext) = opener.open(&aad, payload) else {
            self.notify_rejected(outer_hello, outer_handshake_encoded, after_hello_retry_request);
            return Ok(None);
        };

        let Some(expanded) =
            expand_encoded_inner_hello(&plaintext, outer_hello, outer_handshake_encoded)
        else {
            return Err(Error::InvalidMessage(InvalidMessage::InvalidContentType));
        };

        let Ok(parsed_inner) = ClientHelloPayload::read(&mut Reader::init(&expanded.body)) else {
            return Err(Error::InvalidMessage(InvalidMessage::InvalidContentType));
        };
        if !matches!(
            parsed_inner.encrypted_client_hello,
            Some(EncryptedClientHello::Inner)
        ) {
            return Err(Error::InvalidMessage(InvalidMessage::InvalidContentType));
        }

        if let Some(cb) = &self.observer {
            cb(&ServerEchObservation {
                outer_sni: sni_string(outer_hello),
                outer_alpn: alpn_vecs(outer_hello),
                inner_sni: sni_string(&parsed_inner),
                inner_alpn: alpn_vecs(&parsed_inner),
                accepted: true,
                after_hello_retry_request,
                outer_extensions: handshake_extension_types(outer_handshake_encoded),
                encoded_inner_extensions: expanded.encoded_types,
                inner_outer_extension_refs: expanded.outer_refs,
                inner_extensions: body_extension_types(&expanded.body).unwrap_or_default(),
                outer_client_hello: outer_handshake_encoded
                    .get(4..)
                    .unwrap_or_default()
                    .to_vec(),
                inner_client_hello: expanded.body.clone(),
            });
        }

        let inner_body = expanded.body;
        let mut handshake_bytes = Vec::with_capacity(4 + inner_body.len());
        HandshakeType::ClientHello.encode(&mut handshake_bytes);
        let len_u32 = u32::try_from(inner_body.len())
            .map_err(|_| Error::InvalidMessage(InvalidMessage::MessageTooLarge))?;
        handshake_bytes.extend_from_slice(&len_u32.to_be_bytes()[1..]);
        handshake_bytes.extend_from_slice(&inner_body);

        Ok(Some(Message {
            version,
            payload: MessagePayload::Handshake {
                encoded: Payload::Owned(handshake_bytes),
                parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(parsed_inner)),
            },
        }))
    }

    fn notify_rejected(
        &self,
        outer_hello: &ClientHelloPayload,
        outer_handshake_encoded: &[u8],
        after_hello_retry_request: bool,
    ) {
        if let Some(cb) = &self.observer {
            cb(&ServerEchObservation {
                outer_sni: sni_string(outer_hello),
                outer_alpn: alpn_vecs(outer_hello),
                inner_sni: None,
                inner_alpn: Vec::new(),
                accepted: false,
                after_hello_retry_request,
                outer_extensions: handshake_extension_types(outer_handshake_encoded),
                encoded_inner_extensions: Vec::new(),
                inner_outer_extension_refs: Vec::new(),
                inner_extensions: Vec::new(),
                outer_client_hello: outer_handshake_encoded
                    .get(4..)
                    .unwrap_or_default()
                    .to_vec(),
                inner_client_hello: Vec::new(),
            });
        }
    }
}

fn sni_string(hello: &ClientHelloPayload) -> Option<alloc::string::String> {
    match &hello.server_name {
        Some(ServerNamePayload::SingleDnsName(name)) => {
            Some(alloc::string::String::from(name.as_ref()))
        }
        _ => None,
    }
}

fn alpn_vecs(hello: &ClientHelloPayload) -> Vec<Vec<u8>> {
    hello
        .protocols
        .as_ref()
        .map(|list| list.iter().map(|p| p.as_ref().to_vec()).collect())
        .unwrap_or_default()
}

fn find_outer_extensions_range(body: &[u8]) -> Option<(usize, usize)> {
    let mut r = Reader::init(body);
    let _ = u16::read(&mut r).ok()?;
    r.take(32)?;
    let sid_len = usize::from(u8::read(&mut r).ok()?);
    r.take(sid_len)?;
    let cs_len = usize::from(u16::read(&mut r).ok()?);
    r.take(cs_len)?;
    let cm_len = usize::from(u8::read(&mut r).ok()?);
    r.take(cm_len)?;
    if !r.any_left() {
        return None;
    }
    let exts_len = usize::from(u16::read(&mut r).ok()?);
    let exts_start = r.used();
    let exts_end = exts_start.checked_add(exts_len)?;
    if exts_end != body.len() {
        return None;
    }
    Some((exts_start, exts_end))
}

fn build_outer_hello_aad(outer_handshake_encoded: &[u8]) -> Option<Vec<u8>> {
    if outer_handshake_encoded.len() < 4 {
        return None;
    }
    let mut body = outer_handshake_encoded[4..].to_vec();
    let (exts_start, exts_end) = find_outer_extensions_range(&body)?;
    let mut r = Reader::init(&body[exts_start..exts_end]);
    while r.any_left() {
        let typ = ExtensionType::read(&mut r).ok()?;
        let ext_len = usize::from(u16::read(&mut r).ok()?);
        let ext_start = exts_start + r.used();
        r.take(ext_len)?;
        if typ == ExtensionType::EncryptedClientHello {
            let mut er = Reader::init(&body[ext_start..ext_start + ext_len]);
            let ech_type = u8::read(&mut er).ok()?;
            if ech_type != 0 {
                return None;
            }
            let _kdf = u16::read(&mut er).ok()?;
            let _aead = u16::read(&mut er).ok()?;
            let _cfg_id = u8::read(&mut er).ok()?;
            let enc_len = usize::from(u16::read(&mut er).ok()?);
            er.take(enc_len)?;
            let payload_len = usize::from(u16::read(&mut er).ok()?);
            let payload_off = ext_start + er.used();
            if er.used() + payload_len != ext_len {
                return None;
            }
            body[payload_off..payload_off + payload_len].fill(0);
            return Some(body);
        }
    }
    None
}

/// Split a `ClientHello` body's extension block into `(type, full TLV entry)` pairs.
fn body_extension_entries(body: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let (exts_start, exts_end) = find_outer_extensions_range(body)?;
    let block = &body[exts_start..exts_end];
    let mut r = Reader::init(block);
    let mut out = Vec::new();
    while r.any_left() {
        let start = r.used();
        let typ = u16::read(&mut r).ok()?;
        let ext_len = usize::from(u16::read(&mut r).ok()?);
        r.take(ext_len)?;
        out.push((typ, &block[start..r.used()]));
    }
    Some(out)
}

fn body_extension_types(body: &[u8]) -> Option<Vec<u16>> {
    Some(
        body_extension_entries(body)?
            .into_iter()
            .map(|(typ, _)| typ)
            .collect(),
    )
}

fn handshake_extension_types(handshake_encoded: &[u8]) -> Vec<u16> {
    handshake_encoded
        .get(4..)
        .and_then(body_extension_types)
        .unwrap_or_default()
}

struct ExpandedInner {
    body: Vec<u8>,
    encoded_types: Vec<u16>,
    outer_refs: Vec<u16>,
}

/// Reconstruct `ClientHelloInner` from `EncodedClientHelloInner` (RFC 9849 §5.1).
///
/// The single `ech_outer_extensions` marker is replaced in place by the referenced outer
/// extensions. References must exist in `ClientHelloOuter` in the same relative order, may not
/// repeat and may not name `encrypted_client_hello` or the marker itself.
fn expand_encoded_inner_hello(
    plaintext: &[u8],
    outer_hello: &ClientHelloPayload,
    outer_handshake_encoded: &[u8],
) -> Option<ExpandedInner> {
    let outer_entries = body_extension_entries(outer_handshake_encoded.get(4..)?)?;
    let mut r = Reader::init(plaintext);
    let version = u16::read(&mut r).ok()?;
    let random = r.take(32)?;
    let sid_len = u8::read(&mut r).ok()?;
    if sid_len != 0 {
        return None;
    }
    let cs_len = usize::from(u16::read(&mut r).ok()?);
    let cs_bytes = r.take(cs_len)?;
    let cm_len = usize::from(u8::read(&mut r).ok()?);
    let cm_bytes = r.take(cm_len)?;

    let mut exts_out = Vec::new();
    let mut encoded_types = Vec::new();
    let mut outer_refs = Vec::new();
    let mut marker_seen = false;
    if r.any_left() {
        let exts_len = usize::from(u16::read(&mut r).ok()?);
        let mut exts_sub = r.sub(exts_len).ok()?;
        while exts_sub.any_left() {
            let ext_type = ExtensionType::read(&mut exts_sub).ok()?;
            let ext_len = usize::from(u16::read(&mut exts_sub).ok()?);
            let ext_body = exts_sub.take(ext_len)?;
            encoded_types.push(u16::from(ext_type));
            if ext_type == ExtensionType::EncryptedClientHelloOuterExtensions {
                if marker_seen {
                    return None;
                }
                marker_seen = true;
                let mut er = Reader::init(ext_body);
                let compressed = Vec::<ExtensionType>::read(&mut er).ok()?;
                if er.any_left() || compressed.is_empty() {
                    return None;
                }
                let mut cursor = 0;
                for ce in compressed {
                    if matches!(
                        ce,
                        ExtensionType::EncryptedClientHello
                            | ExtensionType::EncryptedClientHelloOuterExtensions
                    ) {
                        return None;
                    }
                    let code = u16::from(ce);
                    let offset = outer_entries[cursor..]
                        .iter()
                        .position(|(typ, _)| *typ == code)?;
                    exts_out.extend_from_slice(outer_entries[cursor + offset].1);
                    cursor += offset + 1;
                    outer_refs.push(code);
                }
            } else {
                ext_type.encode(&mut exts_out);
                u16::try_from(ext_body.len()).ok()?.encode(&mut exts_out);
                exts_out.extend_from_slice(ext_body);
            }
        }
    }

    if !r.rest().iter().all(|&b| b == 0) {
        return None;
    }

    let mut out = Vec::with_capacity(plaintext.len() + 64);
    version.encode(&mut out);
    out.extend_from_slice(random);
    outer_hello.session_id.encode(&mut out);
    u16::try_from(cs_bytes.len()).ok()?.encode(&mut out);
    out.extend_from_slice(cs_bytes);
    u8::try_from(cm_bytes.len()).ok()?.encode(&mut out);
    out.extend_from_slice(cm_bytes);
    u16::try_from(exts_out.len()).ok()?.encode(&mut out);
    out.extend_from_slice(&exts_out);
    Some(ExpandedInner {
        body: out,
        encoded_types,
        outer_refs,
    })
}
