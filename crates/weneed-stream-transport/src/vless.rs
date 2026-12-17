// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, RwLock};

use weneed_config_adapter::{
    ApiNullableUpdate, ApiUserCreateRequest, ApiUserPatchRequest, NativeAccountControl,
    NativeConnectionPolicyPlan, VisionPaddingPlan, VlessFlow, VlessInboundPlan,
    VlessLiveUserInput, VlessOutboundPlan, format_canonical_vless_uuid, validate_vless_live_user,
    validate_vless_live_user_name_and_flow,
};
use weneed_vless_session::{
    Account, AccountRegistry, AuthenticatedAccount, InboundEstablished, InboundRequestAccepted,
    InboundSession, OutboundEstablished, OutboundRequestSent, OutboundSession, RegistryError,
    RequestMetadata, SessionError,
};
use weneed_vless_wire::{Command, Destination, HeaderAddons, VISION_FLOW};
use zeroize::Zeroizing;

use crate::hooks::sha256_bytes;

use crate::vision_direct::VisionDirectIo;
use crate::vless_encryption_handshake::{
    ClientEncryptionRuntime, EncryptionRuntimeError, ServerEncryptionRuntime,
};
use crate::{EncryptedVlessStream, EncryptedVlessStreamBuildError};
use weneed_vless_encryption::HandshakeError;

/// Failure while turning a validated VLESS plan into the TCP runtime.
#[derive(Debug)]
pub enum VlessRuntimeBuildError {
    /// A validated inbound encryption plan could not initialize cryptographic state.
    InvalidInboundEncryption,
    /// The configured inbound flow has no implemented TCP body policy.
    UnsupportedInboundFlow { user_index: usize },
    /// A validated outbound encryption plan could not initialize cryptographic state.
    InvalidOutboundEncryption,
    /// The account registry could not be built without ambiguity.
    Registry(RegistryError),
}

impl fmt::Display for VlessRuntimeBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInboundEncryption => {
                formatter.write_str("invalid VLESS inbound encryption configuration")
            }
            Self::UnsupportedInboundFlow { user_index } => write!(
                formatter,
                "VLESS inbound user {user_index} requires an unimplemented flow"
            ),
            Self::InvalidOutboundEncryption => {
                formatter.write_str("invalid VLESS outbound encryption configuration")
            }
            Self::Registry(error) => write!(formatter, "building VLESS account registry: {error}"),
        }
    }
}

impl Error for VlessRuntimeBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Registry(error) => Some(error),
            Self::InvalidInboundEncryption
            | Self::UnsupportedInboundFlow { .. }
            | Self::InvalidOutboundEncryption => None,
        }
    }
}

impl From<RegistryError> for VlessRuntimeBuildError {
    fn from(error: RegistryError) -> Self {
        Self::Registry(error)
    }
}

/// Redacted failure from the VLESS encryption handshake or record adapter.
#[derive(Debug)]
pub enum VlessEncryptionError {
    Io(io::Error),
    Handshake(HandshakeError),
    Stream(EncryptedVlessStreamBuildError),
    StatePoisoned,
}

impl fmt::Display for VlessEncryptionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "VLESS encryption I/O failed: {error}"),
            Self::Handshake(error) => error.fmt(formatter),
            Self::Stream(error) => error.fmt(formatter),
            Self::StatePoisoned => formatter.write_str("VLESS encryption shared state is poisoned"),
        }
    }
}

impl Error for VlessEncryptionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Handshake(error) => Some(error),
            Self::Stream(error) => Some(error),
            Self::StatePoisoned => None,
        }
    }
}

impl From<EncryptionRuntimeError> for VlessEncryptionError {
    fn from(error: EncryptionRuntimeError) -> Self {
        match error {
            EncryptionRuntimeError::Io(error) => Self::Io(error),
            EncryptionRuntimeError::Handshake(error) => Self::Handshake(error),
            EncryptionRuntimeError::Stream(error) => Self::Stream(error),
            EncryptionRuntimeError::StatePoisoned => Self::StatePoisoned,
        }
    }
}

/// Failure during one consuming TCP VLESS header transition.
#[derive(Debug)]
pub enum VlessRuntimeError {
    /// The lower VLESS header state machine failed.
    Session(SessionError),
    /// Only TCP proxy requests are executable in this runtime slice.
    UnsupportedCommand(Command),
    /// A TCP request reached the runtime without its required destination.
    MissingDestination,
    /// A peer requested a flow unknown to this runtime.
    UnknownRequestFlow,
    /// The authenticated account and request selected different body modes.
    FlowMismatch,
    /// A server selected response addons that are not installed yet.
    UnexpectedResponseAddons,
    /// The configured VLESS encryption handshake or authenticated record layer failed closed.
    Encryption(VlessEncryptionError),
}

impl fmt::Display for VlessRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session(error) => error.fmt(formatter),
            Self::UnsupportedCommand(command) => {
                write!(formatter, "unsupported VLESS runtime command: {command:?}")
            }
            Self::MissingDestination => formatter.write_str("VLESS TCP request has no destination"),
            Self::UnknownRequestFlow => {
                formatter.write_str("VLESS request selected an unknown flow")
            }
            Self::FlowMismatch => {
                formatter.write_str("VLESS request flow does not match the authenticated account")
            }
            Self::UnexpectedResponseAddons => formatter
                .write_str("VLESS response selected addons unsupported by the plain runtime"),
            Self::Encryption(error) => error.fmt(formatter),
        }
    }
}

impl Error for VlessRuntimeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Session(error) => Some(error),
            Self::Encryption(error) => Some(error),
            Self::UnsupportedCommand(_)
            | Self::MissingDestination
            | Self::UnknownRequestFlow
            | Self::FlowMismatch
            | Self::UnexpectedResponseAddons => None,
        }
    }
}

impl From<SessionError> for VlessRuntimeError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

impl From<EncryptionRuntimeError> for VlessRuntimeError {
    fn from(error: EncryptionRuntimeError) -> Self {
        Self::Encryption(error.into())
    }
}

/// VLESS body semantics selected after account authentication.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum VlessBodyMode {
    /// Ordinary unframed VLESS body bytes.
    Plain,
    /// Vision framing keyed by the exact UUID received on this connection.
    Vision { user_id: [u8; 16] },
}

impl fmt::Debug for VlessBodyMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain => formatter.write_str("Plain"),
            Self::Vision { .. } => formatter
                .debug_struct("Vision")
                .field("user_id", &"[redacted]")
                .finish(),
        }
    }
}

/// Plain or authenticated VLESS encryption transport selected by validated configuration.
pub enum VlessTransport<S> {
    Plain(S),
    Encrypted(Box<EncryptedVlessStream<S>>),
}

impl<S> VlessTransport<S> {
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        matches!(self, Self::Encrypted(_))
    }

    #[must_use]
    pub const fn get_ref(&self) -> &S {
        match self {
            Self::Plain(stream) => stream,
            Self::Encrypted(stream) => stream.get_ref(),
        }
    }

    pub const fn get_mut(&mut self) -> &mut S {
        match self {
            Self::Plain(stream) => stream,
            Self::Encrypted(stream) => stream.get_mut(),
        }
    }

    /// Recovers the underlying stream when no encrypted state is buffered.
    ///
    /// # Errors
    ///
    /// Returns the transport unchanged when an encrypted record is still buffered.
    pub fn into_inner(self) -> Result<S, Self> {
        match self {
            Self::Plain(stream) => Ok(stream),
            Self::Encrypted(stream) => (*stream).into_inner().map_err(Self::Encrypted),
        }
    }

    /// Splits the selected transport while preserving encryption state per direction.
    ///
    /// # Errors
    ///
    /// Returns the error produced by `split`.
    pub fn try_split_with<R, W, T, E>(
        self,
        split: impl FnOnce(S) -> Result<(R, W, T), E>,
    ) -> Result<(VlessTransport<R>, VlessTransport<W>, T), E> {
        match self {
            Self::Plain(stream) => {
                let (reader, writer, metadata) = split(stream)?;
                Ok((
                    VlessTransport::Plain(reader),
                    VlessTransport::Plain(writer),
                    metadata,
                ))
            }
            Self::Encrypted(stream) => {
                let (reader, writer, metadata) = (*stream).try_split_with(split)?;
                Ok((
                    VlessTransport::Encrypted(Box::new(reader)),
                    VlessTransport::Encrypted(Box::new(writer)),
                    metadata,
                ))
            }
        }
    }

    pub fn split_with<R, W, T>(
        self,
        split: impl FnOnce(S) -> (R, W, T),
    ) -> (VlessTransport<R>, VlessTransport<W>, T) {
        match self.try_split_with(|stream| Ok::<_, std::convert::Infallible>(split(stream))) {
            Ok(parts) => parts,
            Err(error) => match error {},
        }
    }
}

impl<S: Read> Read for VlessTransport<S> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(output),
            Self::Encrypted(stream) => stream.read(output),
        }
    }
}

impl<S: VisionDirectIo> VisionDirectIo for VlessTransport<S> {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        match self {
            Self::Plain(stream) => stream.direct_capability(),
            Self::Encrypted(stream) => stream.direct_capability(),
        }
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.enter_direct_read(),
            Self::Encrypted(stream) => stream.enter_direct_read(),
        }
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.enter_direct_write(),
            Self::Encrypted(stream) => stream.enter_direct_write(),
        }
    }
}

impl<S: Write> Write for VlessTransport<S> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(input),
            Self::Encrypted(stream) => stream.write(input),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Encrypted(stream) => stream.flush(),
        }
    }
}

impl VlessTransport<crate::reality_client::RealityClientStream> {
    /// Flushes the selected VLESS layer before half-closing Reality uplink.
    ///
    /// # Errors
    ///
    /// Returns the first VLESS flush or Reality write-half close error.
    pub fn close_write(&mut self) -> io::Result<()> {
        self.flush()?;
        self.get_mut().close_write()
    }
}

impl<S> fmt::Debug for VlessTransport<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessTransport")
            .field(
                "kind",
                &if self.is_encrypted() {
                    "encrypted"
                } else {
                    "plain"
                },
            )
            .field("stream", &"[redacted]")
            .finish()
    }
}

const MAX_VLESS_LIVE_ACCOUNTS: usize = 1024;

/// Redacted view of one live VLESS inbound account (never exposes raw UUID).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlessUserView {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub flow: VlessFlow,
    pub control: NativeAccountControl,
}

/// Failure when patching a live VLESS inbound user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VlessPatchError {
    NotFound,
    Validation(String),
}

/// Converts validated closed-interval config `VisionPaddingPlan` to core `PaddingParameters`.
#[must_use]
pub fn vision_padding_params(plan: VisionPaddingPlan) -> weneed_vision_core::PaddingParameters {
    let long_base = plan.long_min_bytes.max(plan.long_threshold_bytes);
    let long_range = plan
        .long_max_bytes
        .saturating_sub(long_base)
        .saturating_add(1)
        .max(1);
    let short_range = plan.short_max_bytes.saturating_add(1).max(1);
    weneed_vision_core::PaddingParameters::new(
        plan.long_threshold_bytes.max(1),
        long_range,
        long_base,
        short_range,
    )
    .unwrap_or_default()
}

#[derive(Clone)]
struct VlessLiveUserEntry {
    id: [u8; 16],
    account_id: Box<str>,
    canonical_uuid: Zeroizing<Box<str>>,
    uuid_sha256: [u8; 32],
    name: Box<str>,
    flow: VlessFlow,
    vision_padding: VisionPaddingPlan,
    control: NativeAccountControl,
}

impl VlessLiveUserEntry {
    fn to_view(&self) -> VlessUserView {
        VlessUserView {
            account_id: self.account_id.clone(),
            name: self.name.clone(),
            flow: self.flow,
            control: self.control.clone(),
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
struct VlessInitialDigest {
    uuid_sha256: [u8; 32],
    name: Box<str>,
    flow: VlessFlow,
    control: NativeAccountControl,
}

struct VlessLiveUserState {
    entries: Vec<VlessLiveUserEntry>,
    initial_snapshot: BTreeMap<Box<str>, VlessInitialDigest>,
    route_id_from_uuid: bool,
    default_flow: Option<VlessFlow>,
    default_vision_padding: VisionPaddingPlan,
    allows_vision: bool,
}

fn find_vless_entry_index(entries: &[VlessLiveUserEntry], id_or_uuid: &str) -> Option<usize> {
    entries
        .iter()
        .position(|entry| entry.account_id.as_ref() == id_or_uuid)
        .or_else(|| {
            entries
                .iter()
                .position(|entry| entry.canonical_uuid.as_ref() == id_or_uuid)
        })
}

type ReverseRevocationCallback = Arc<dyn Fn([u8; 16]) + Send + Sync>;

/// Snapshot entry returned by [`VlessInboundRuntime::snapshot_digest_map`] and
/// [`VlessInboundRuntime::initial_digest_map`].
pub type VlessDigestEntry = (Box<str>, [u8; 32], VlessFlow, NativeAccountControl);

/// Account registry for plain, TLS, and Vision VLESS inbound sessions,
/// supporting zero-restart API account mutations.
#[derive(Clone)]
pub struct VlessInboundRuntime {
    accounts: Arc<AccountRegistry>,
    live_users: Arc<RwLock<VlessLiveUserState>>,
    reverse_user_keys: Arc<RwLock<std::collections::HashSet<[u8; 16]>>>,
    reverse_revocation: Arc<Mutex<Option<ReverseRevocationCallback>>>,
    clock: Option<Arc<weneed_platform_net::ntp_clock::NtpClock>>,
    encryption: Option<ServerEncryptionRuntime>,
    #[cfg(feature = "experimental-vless-raw-async")]
    udp_relay: bool,
}

impl VlessInboundRuntime {
    /// Attach an NTP-adjusted clock for checking account `notBefore` / `expiresAt`.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<weneed_platform_net::ntp_clock::NtpClock>) -> Self {
        self.clock = Some(clock);
        self
    }

    fn verify_user_active(&self, user_id: &[u8; 16]) -> Result<(), VlessRuntimeError> {
        let guard = self
            .live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = guard.entries.iter().find(|entry| &entry.id == user_id) else {
            return Err(VlessRuntimeError::Session(SessionError::UnknownAccount));
        };
        let now_ms = self
            .clock
            .as_ref()
            .map_or_else(weneed_platform_net::ntp_clock::system_now_unix_ms, |clock| clock.now_unix_ms());
        if !entry.control.is_active_at(now_ms) {
            return Err(VlessRuntimeError::Session(SessionError::UnknownAccount));
        }
        Ok(())
    }

    pub fn account_control_for(
        &self,
        user_id: &[u8; 16],
    ) -> Option<(Box<str>, NativeAccountControl)> {
        self.live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .find(|entry| &entry.id == user_id)
            .map(|entry| (entry.account_id.clone(), entry.control.clone()))
    }

    pub fn user_dispatch_meta(
        &self,
        user_id: &[u8; 16],
    ) -> Option<(Box<str>, Box<str>, NativeAccountControl, VlessFlow)> {
        self.live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .find(|entry| &entry.id == user_id)
            .map(|entry| {
                (
                    entry.account_id.clone(),
                    entry.name.clone(),
                    entry.control.clone(),
                    entry.flow,
                )
            })
    }

    pub fn route_id_from_uuid(&self) -> bool {
        self.live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .route_id_from_uuid
    }

    #[must_use]
    pub fn user_vision_padding(&self, user_id: &[u8; 16]) -> VisionPaddingPlan {
        let guard = self
            .live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entries
            .iter()
            .find(|entry| {
                &entry.id == user_id
                    || (guard.route_id_from_uuid
                        && entry.id[..6] == user_id[..6]
                        && entry.id[8..] == user_id[8..])
            })
            .map_or(guard.default_vision_padding, |entry| entry.vision_padding)
    }

    #[must_use]
    pub fn user_vision_padding_params(
        &self,
        user_id: &[u8; 16],
    ) -> weneed_vision_core::PaddingParameters {
        vision_padding_params(self.user_vision_padding(user_id))
    }

    #[must_use]
    pub fn total_user_count(&self) -> usize {
        self.live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }

    #[must_use]
    pub fn enabled_user_count(&self) -> usize {
        self.live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .filter(|entry| entry.control.enabled)
            .count()
    }

    /// Returns whether the inbound default flow or any live user currently uses Vision.
    #[must_use]
    pub fn has_vision_users(&self) -> bool {
        let guard = self
            .live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.default_flow == Some(VlessFlow::Vision)
            || guard
                .entries
                .iter()
                .any(|entry| entry.flow == VlessFlow::Vision)
    }

    #[must_use]
    pub fn list_users(&self) -> Vec<VlessUserView> {
        self.live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .map(VlessLiveUserEntry::to_view)
            .collect()
    }

    #[must_use]
    pub fn get_user(&self, id_or_uuid: &str) -> Option<VlessUserView> {
        let guard = self
            .live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_vless_entry_index(&guard.entries, id_or_uuid)?;
        guard.entries.get(idx).map(VlessLiveUserEntry::to_view)
    }

    #[must_use]
    pub fn get_user_credential(&self, id_or_uuid: &str) -> Option<(VlessUserView, Zeroizing<Box<str>>)> {
        let guard = self
            .live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_vless_entry_index(&guard.entries, id_or_uuid)?;
        let entry = guard.entries.get(idx)?;
        Some((entry.to_view(), entry.canonical_uuid.clone()))
    }

    /// Dynamically adds one VLESS user, enforcing all startup UUID/14-byte/name/flow rules.
    ///
    /// # Errors
    /// Returns a validation error if credential fields are invalid or collide.
    pub fn add_user(
        &self,
        req: &ApiUserCreateRequest,
        policy_plan: &NativeConnectionPolicyPlan,
    ) -> Result<(VlessUserView, Vec<String>), String> {
        if req.username.is_some() || req.password.is_some() {
            return Err("VLESS inbound does not accept username or password".to_owned());
        }
        let Some(raw_uuid) = req.uuid.as_deref() else {
            return Err("missing required field 'uuid'".to_owned());
        };
        let name_str = req.name.as_deref().unwrap_or("");
        let mut guard = self
            .live_users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.entries.len() >= MAX_VLESS_LIVE_ACCOUNTS {
            return Err("account count exceeds runtime limit (1024)".to_owned());
        }
        let existing_ids: Vec<[u8; 16]> = guard.entries.iter().map(|entry| entry.id).collect();
        let validated = validate_vless_live_user(
            &VlessLiveUserInput {
                raw_uuid,
                name: name_str,
                flow: req.flow.as_deref(),
                enabled: req.enabled,
                not_before_unix_ms: req.not_before_unix_ms,
                expires_at_unix_ms: req.expires_at_unix_ms,
                policy: req.policy.as_deref(),
            },
            &existing_ids,
            guard.route_id_from_uuid,
            guard.allows_vision,
            guard.default_flow,
            policy_plan,
        )?;
        let wire_flow = inbound_wire_flow(validated.flow, 0)
            .map_err(|_| "unsupported VLESS flow for inbound".to_owned())?;
        let account = Account::new(validated.id, String::new(), 0, wire_flow.to_owned())
            .with_name(name_str.to_owned());
        self.accounts.add(account).map_err(|e| e.to_string())?;
        let entry = VlessLiveUserEntry {
            id: validated.id,
            account_id: validated.account_id,
            canonical_uuid: validated.canonical_uuid,
            uuid_sha256: sha256_bytes(&validated.id),
            name: Box::from(name_str),
            flow: validated.flow,
            vision_padding: if validated.flow == VlessFlow::Vision {
                guard.default_vision_padding
            } else {
                VisionPaddingPlan::default()
            },
            control: validated.control,
        };
        let view = entry.to_view();
        guard.entries.push(entry);
        Ok((view, validated.warnings))
    }

    /// Patches an existing live VLESS user (`name`, `flow`, `enabled`, `notBefore`, `expiresAt`, `policy`).
    ///
    /// Returns `(updated_view, revoke_sessions, warnings)`.
    ///
    /// # Errors
    /// Returns [`VlessPatchError::NotFound`] or [`VlessPatchError::Validation`].
    #[allow(
        clippy::too_many_lines,
        reason = "Validate and commit live user patch mutations atomically under a single write lock"
    )]
    pub fn patch_user(
        &self,
        id_or_uuid: &str,
        req: &ApiUserPatchRequest,
        policy_plan: &NativeConnectionPolicyPlan,
        now_unix_ms: i64,
    ) -> Result<(VlessUserView, bool, Vec<String>), VlessPatchError> {
        if req.password.is_some() {
            return Err(VlessPatchError::Validation(
                "VLESS inbound does not accept password".to_owned(),
            ));
        }
        let mut guard = self
            .live_users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_vless_entry_index(&guard.entries, id_or_uuid)
            .ok_or(VlessPatchError::NotFound)?;
        let existing_ids: Vec<[u8; 16]> = guard.entries.iter().map(|entry| entry.id).collect();
        let entry = guard.entries.get(idx).ok_or(VlessPatchError::NotFound)?;
        let self_id = entry.id;
        let next_name: Box<str> = Box::from(req.name.as_deref().unwrap_or(entry.name.as_ref()));
        let old_name = entry.name.clone();
        let old_flow = entry.flow;
        let old_control = entry.control.clone();
        let mut warnings = Vec::new();
        let next_flow_opt = validate_vless_live_user_name_and_flow(
            &next_name,
            self_id,
            &existing_ids,
            req.flow.as_deref(),
            guard.allows_vision,
            &mut warnings,
        )
        .map_err(VlessPatchError::Validation)?;
        let next_flow = next_flow_opt.unwrap_or(old_flow);

        let mut next_control = old_control.clone();
        if let Some(enabled) = req.enabled {
            next_control.enabled = enabled;
        }
        match req.not_before_unix_ms {
            ApiNullableUpdate::Omitted => {}
            ApiNullableUpdate::Clear => next_control.not_before_unix_ms = None,
            ApiNullableUpdate::Set(ts) => next_control.not_before_unix_ms = Some(ts),
        }
        match req.expires_at_unix_ms {
            ApiNullableUpdate::Omitted => {}
            ApiNullableUpdate::Clear => next_control.expires_at_unix_ms = None,
            ApiNullableUpdate::Set(ts) => next_control.expires_at_unix_ms = Some(ts),
        }
        match &req.policy {
            ApiNullableUpdate::Omitted => {}
            ApiNullableUpdate::Clear => next_control.policy = None,
            ApiNullableUpdate::Set(pol) => {
                if pol.is_empty() || policy_plan.profile(pol).is_none() {
                    return Err(VlessPatchError::Validation(format!(
                        "unknown connectionPolicy profile '{pol}'"
                    )));
                }
                next_control.policy = Some(Box::from(pol.as_str()));
            }
        }
        if let (Some(nb), Some(exp)) = (
            next_control.not_before_unix_ms,
            next_control.expires_at_unix_ms,
        ) && exp <= nb
        {
            return Err(VlessPatchError::Validation(
                "account expiresAt must be strictly after notBefore".to_owned(),
            ));
        }

        let flow_changed = next_flow != old_flow;
        let name_changed = next_name != old_name;
        let policy_changed = next_control.policy != old_control.policy;
        let was_active = old_control.is_active_at(now_unix_ms);
        let now_active = next_control.is_active_at(now_unix_ms);

        if flow_changed || name_changed {
            let wire_flow = inbound_wire_flow(next_flow, 0)
                .map_err(|_| VlessPatchError::Validation("unsupported VLESS flow".to_owned()))?;
            let account = Account::new(self_id, String::new(), 0, wire_flow.to_owned())
                .with_name(next_name.as_ref().to_owned());
            self.accounts
                .upsert(account)
                .map_err(|e| VlessPatchError::Validation(e.to_string()))?;
        }

        let default_vision_padding = guard.default_vision_padding;
        let entry_mut = guard.entries.get_mut(idx).ok_or(VlessPatchError::NotFound)?;
        entry_mut.name = next_name;
        entry_mut.flow = next_flow;
        if flow_changed {
            entry_mut.vision_padding = if next_flow == VlessFlow::Vision {
                default_vision_padding
            } else {
                VisionPaddingPlan::default()
            };
        }
        entry_mut.control = next_control;
        let view = entry_mut.to_view();
        let revoke_sessions = (was_active && !now_active) || flow_changed || policy_changed;
        let hook = if revoke_sessions {
            self.reverse_revocation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        } else {
            None
        };
        drop(guard);
        if let Some(cb) = hook {
            cb(self_id);
        }
        Ok((view, revoke_sessions, warnings))
    }

    /// Deletes a live VLESS account from both live metadata and the authentication registry.
    pub fn delete_user(&self, id_or_uuid: &str) -> Option<Box<str>> {
        let mut guard = self
            .live_users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_vless_entry_index(&guard.entries, id_or_uuid)?;
        let removed = guard.entries.remove(idx);
        let _ = self.accounts.remove_by_id(removed.id);
        let _ = self
            .reverse_user_keys
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&removed.id);
        if let Some(cb) = self
            .reverse_revocation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            cb(removed.id);
        }
        Some(removed.account_id)
    }

    #[must_use]
    pub fn is_reverse_user(&self, user_id: &[u8; 16]) -> bool {
        self.reverse_user_keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(user_id)
    }

    #[must_use]
    pub fn reverse_bound_user_id(&self, id_or_uuid: &str) -> Option<[u8; 16]> {
        let guard = self
            .live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_vless_entry_index(&guard.entries, id_or_uuid)?;
        let uid = guard.entries.get(idx)?.id;
        drop(guard);
        self.is_reverse_user(&uid).then_some(uid)
    }

    pub fn set_reverse_revocation_hook(
        &self,
        hook: Arc<dyn Fn([u8; 16]) + Send + Sync>,
    ) {
        *self
            .reverse_revocation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    pub fn kick_reverse_user(&self, id_or_uuid: &str) {
        let uid = {
            let guard = self
                .live_users
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            find_vless_entry_index(&guard.entries, id_or_uuid)
                .and_then(|idx| guard.entries.get(idx).map(|entry| entry.id))
        };
        if let Some(uid) = uid
            && let Some(cb) = self
                .reverse_revocation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        {
            cb(uid);
        }
    }

    pub fn snapshot_digest_map(&self) -> BTreeMap<Box<str>, VlessDigestEntry> {
        let guard = self
            .live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.account_id.clone(),
                    (
                        entry.name.clone(),
                        entry.uuid_sha256,
                        entry.flow,
                        entry.control.clone(),
                    ),
                )
            })
            .collect()
    }

    pub fn initial_digest_map(&self) -> BTreeMap<Box<str>, VlessDigestEntry> {
        let guard = self
            .live_users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .initial_snapshot
            .iter()
            .map(|(id, init)| {
                (
                    id.clone(),
                    (
                        init.name.clone(),
                        init.uuid_sha256,
                        init.flow,
                        init.control.clone(),
                    ),
                )
            })
            .collect()
    }

    /// Returns whether accepted streams perform VLESS encryption decryption.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.encryption.is_some()
    }

    /// Builds the runtime without retaining raw configuration credentials in debug output.
    ///
    /// # Errors
    ///
    /// Rejects invalid encryption state, unknown flows, or account-index
    /// collisions before any connection can be accepted.
    pub fn from_plan(plan: &VlessInboundPlan) -> Result<Self, VlessRuntimeBuildError> {
        let encryption = ServerEncryptionRuntime::from_plan(plan.decryption())
            .map_err(|_| VlessRuntimeBuildError::InvalidInboundEncryption)?;
        let accounts = Arc::new(if plan.uses_exact_uuid() {
            AccountRegistry::with_exact_ids()
        } else {
            AccountRegistry::new()
        });
        let mut entries = Vec::with_capacity(plan.users().len());
        let mut initial_snapshot = BTreeMap::new();
        for (user_index, user) in plan.users().iter().enumerate() {
            let flow = inbound_wire_flow(user.flow(), user_index)?;
            let name = user.name();
            let account = Account::new(
                user.id(),
                if name.is_some() { String::new() } else { user.email().to_owned() },
                user.level(),
                flow.to_owned(),
            );
            let account = if let Some(name) = name { account.with_name(name.to_owned()) } else { account };
            accounts.add(account)?;
            let display_name: Box<str> = name.unwrap_or_else(|| user.email()).into();
            let account_id: Box<str> = user.account_id().into();
            let uuid_sha256 = sha256_bytes(&user.id());
            let control = user.control().clone();
            initial_snapshot.insert(
                account_id.clone(),
                VlessInitialDigest {
                    uuid_sha256,
                    name: display_name.clone(),
                    flow: user.flow(),
                    control: control.clone(),
                },
            );
            entries.push(VlessLiveUserEntry {
                id: user.id(),
                account_id,
                canonical_uuid: Zeroizing::new(format_canonical_vless_uuid(&user.id()).into_boxed_str()),
                uuid_sha256,
                name: display_name,
                flow: user.flow(),
                vision_padding: user.vision_padding(),
                control,
            });
        }
        let live_users = Arc::new(RwLock::new(VlessLiveUserState {
            entries,
            initial_snapshot,
            route_id_from_uuid: plan.route_id_from_uuid(),
            default_flow: plan.default_flow(),
            default_vision_padding: plan.default_vision_padding(),
            allows_vision: plan.allows_vision(),
        }));
        let reverse_user_keys = Arc::new(RwLock::new(
            plan.reverse_user_keys().iter().copied().collect(),
        ));
        Ok(Self {
            accounts,
            live_users,
            reverse_user_keys,
            reverse_revocation: Arc::new(Mutex::new(None)),
            clock: None,
            encryption,
            #[cfg(feature = "experimental-vless-raw-async")]
            udp_relay: plan.udp_relay(),
        })
    }

    /// Reads and authenticates one request without sending its response yet.
    ///
    /// This boundary lets routing and destination dialing succeed before the
    /// caller tells the client that the proxy stream is established.
    ///
    /// # Errors
    ///
    /// Returns a VLESS wire/authentication error, or rejects every command and
    /// addon shape outside the implemented plain-TCP body semantics.
    pub fn accept<S: Read + Write>(
        &self,
        stream: S,
    ) -> Result<AcceptedVlessInbound<S>, VlessRuntimeError> {
        let mut stream = if let Some(encryption) = &self.encryption {
            VlessTransport::Encrypted(Box::new(encryption.handshake(stream)?))
        } else {
            VlessTransport::Plain(stream)
        };
        let session = InboundSession::new().read_request(&mut stream, &self.accounts)?;
        let user_id = session.authenticated().account().user_id();
        self.verify_user_active(&user_id)?;
        validate_request(session.request(), false, false, self.is_reverse_user(&user_id))?;
        let body_mode = inbound_body_mode(&session)?;
        let vision_padding = self.user_vision_padding(&user_id);
        Ok(AcceptedVlessInbound {
            stream,
            session,
            body_mode,
            vision_padding,
        })
    }

    /// Reads and authenticates one request from an already-filled buffer
    /// without performing any stream I/O. The shared async server engine
    /// fills the buffer through its runtime; the caller's slice advances
    /// past the header and bytes after it belong to the body. Exactly one
    /// header parser exists: this delegates to the same session codec.
    ///
    /// # Errors
    /// Returns the same typed failures as [`Self::accept`] together with the
    /// stream so the caller can keep filling the buffer after a truncated
    /// header. The async engine supports only plaintext transports; inbounds
    /// configured with encryption are rejected at engine selection.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn accept_buffered<S>(
        &self,
        stream: S,
        buffered: &mut &[u8],
        allow_udp: bool,
    ) -> Result<AcceptedVlessInbound<S>, (VlessRuntimeError, S)> {
        self.accept_buffered_native(stream, buffered, allow_udp, false)
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    /// # Errors
    ///
    /// Returns an error variant if validation, state transition, or transport execution fails.
    pub fn accept_buffered_native<S>(
        &self,
        stream: S,
        buffered: &mut &[u8],
        allow_udp: bool,
        allow_mux: bool,
    ) -> Result<AcceptedVlessInbound<S>, (VlessRuntimeError, S)> {
        match self.accept_slice_native(buffered, allow_udp, allow_mux) {
            Ok((session, body_mode)) => {
                let user_id = session.authenticated().account().user_id();
                let vision_padding = self.user_vision_padding(&user_id);
                Ok(AcceptedVlessInbound::new_plain(stream, session, body_mode)
                    .with_vision_padding(vision_padding))
            }
            Err(error) => Err((error, stream)),
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    /// # Errors
    ///
    /// Returns `VlessRuntimeError` if validation, state transition, or transport execution fails.
    pub fn accept_slice_native(
        &self,
        buffered: &mut &[u8],
        allow_udp: bool,
        allow_mux: bool,
    ) -> Result<(InboundSession<InboundRequestAccepted>, VlessBodyMode), VlessRuntimeError> {
        if self.encryption.is_some() {
            return Err(VlessRuntimeError::Session(SessionError::Wire(
                weneed_vless_wire::WireError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "async VLESS engine requires a plaintext transport",
                )),
            )));
        }
        let session = InboundSession::new().read_request(buffered, &self.accounts)?;
        let user_id = session.authenticated().account().user_id();
        self.verify_user_active(&user_id)?;
        validate_request(
            session.request(),
            allow_udp && self.udp_relay,
            allow_mux,
            self.is_reverse_user(&user_id),
        )?;
        let body_mode = inbound_body_mode(&session)?;
        Ok((session, body_mode))
    }

    /// Shared server encryption runtime for the async encrypted driver;
    /// `None` on plaintext inbounds (engine selection gates the branch).
    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub const fn server_encryption(&self) -> Option<&ServerEncryptionRuntime> {
        self.encryption.as_ref()
    }

    /// Reads and authenticates one request from already-decrypted plaintext
    /// after the async encryption handshake committed. The caller's slice
    /// advances past the header; bytes after it belong to the body. Exactly
    /// one header parser exists: this delegates to the same session codec as
    /// [`Self::accept`] and [`Self::accept_buffered`].
    ///
    /// # Errors
    /// Same typed failures as [`Self::accept`]; an inbound without
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
    pub fn accept_decrypted(
        &self,
        buffered: &mut &[u8],
    ) -> Result<DecryptedVlessRequest, VlessRuntimeError> {
        self.accept_decrypted_with_options(buffered, false, false)
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    /// # Errors
    ///
    /// Returns `VlessRuntimeError` if validation, state transition, or transport execution fails.
    pub fn accept_decrypted_with_options(
        &self,
        buffered: &mut &[u8],
        allow_udp: bool,
        allow_mux: bool,
    ) -> Result<DecryptedVlessRequest, VlessRuntimeError> {
        if self.encryption.is_none() {
            return Err(VlessRuntimeError::Session(SessionError::Wire(
                weneed_vless_wire::WireError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "decrypted VLESS accept requires an encryption-configured inbound",
                )),
            )));
        }
        let session = InboundSession::new().read_request(buffered, &self.accounts)?;
        let user_id = session.authenticated().account().user_id();
        self.verify_user_active(&user_id)?;
        validate_request(
            session.request(),
            allow_udp && self.udp_relay,
            allow_mux,
            self.is_reverse_user(&user_id),
        )?;
        let body_mode = inbound_body_mode(&session)?;
        let vision_padding = self.user_vision_padding(&user_id);
        Ok(DecryptedVlessRequest {
            session,
            body_mode,
            vision_padding,
        })
    }
}

/// Authenticated inbound VLESS request whose response has not been sent.
pub struct AcceptedVlessInbound<S> {
    stream: VlessTransport<S>,
    session: InboundSession<InboundRequestAccepted>,
    body_mode: VlessBodyMode,
    vision_padding: VisionPaddingPlan,
}

impl<S> AcceptedVlessInbound<S> {
    #[cfg(feature = "experimental-vless-raw-async")]
    pub const fn new_plain(
        stream: S,
        session: InboundSession<InboundRequestAccepted>,
        body_mode: VlessBodyMode,
    ) -> Self {
        Self {
            stream: VlessTransport::Plain(stream),
            session,
            body_mode,
            vision_padding: VisionPaddingPlan {
                long_threshold_bytes: 900,
                long_min_bytes: 900,
                long_max_bytes: 1400,
                short_max_bytes: 256,
            },
        }
    }

    #[must_use]
    pub const fn with_vision_padding(mut self, vision_padding: VisionPaddingPlan) -> Self {
        self.vision_padding = vision_padding;
        self
    }

    #[must_use]
    pub const fn vision_padding(&self) -> VisionPaddingPlan {
        self.vision_padding
    }

    /// Returns the matched account without raw credential bytes.
    #[must_use]
    pub const fn authenticated(&self) -> &AuthenticatedAccount {
        self.session.authenticated()
    }

    /// Returns the validated TCP destination and header metadata.
    #[must_use]
    pub const fn request(&self) -> &RequestMetadata {
        self.session.request()
    }

    /// Returns the authorized body policy for this connection.
    #[must_use]
    pub const fn body_mode(&self) -> VlessBodyMode {
        self.body_mode
    }
}

impl<S: Write> AcceptedVlessInbound<S> {
    /// Sends the empty VLESS response only after caller-side dispatch.
    ///
    /// # Errors
    ///
    /// Returns a terminal VLESS header write error. Partial output is never
    /// retried by this object.
    pub fn send_response(mut self) -> Result<EstablishedVlessInbound<S>, VlessRuntimeError> {
        let session = self
            .session
            .send_response(&mut self.stream, HeaderAddons::default())?;
        Ok(EstablishedVlessInbound {
            stream: self.stream,
            session,
            body_mode: self.body_mode,
            vision_padding: self.vision_padding,
        })
    }
}

impl<S> AcceptedVlessInbound<S> {
    /// Writes the empty VLESS response into an external writer instead of the
    /// session stream; the shared async engine then flushes those bytes
    /// through its runtime. Same ordering and partial-write semantics as
    /// [`Self::send_response`].
    ///
    /// # Errors
    /// Returns a terminal VLESS header write error. Partial output is never
    /// retried by this object.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn send_response_to<W: Write>(
        self,
        writer: &mut W,
    ) -> Result<EstablishedVlessInbound<S>, VlessRuntimeError> {
        let session = self.session.send_response(writer, HeaderAddons::default())?;
        Ok(EstablishedVlessInbound {
            stream: self.stream,
            session,
            body_mode: self.body_mode,
            vision_padding: self.vision_padding,
        })
    }
}

/// Authenticated inbound request decrypted by the async encryption driver.
/// The response is written through the caller's encrypted record codec; the
/// body bytes stream through the session's own split halves, so this request
/// carries no transport. Produced only by
/// [`VlessInboundRuntime::accept_decrypted_with_options`].
#[cfg(feature = "experimental-vless-raw-async")]
pub struct DecryptedVlessRequest {
    session: InboundSession<InboundRequestAccepted>,
    body_mode: VlessBodyMode,
    vision_padding: VisionPaddingPlan,
}

#[cfg(feature = "experimental-vless-raw-async")]
impl DecryptedVlessRequest {
    #[must_use]
    pub const fn authenticated(&self) -> &AuthenticatedAccount {
        self.session.authenticated()
    }

    /// Returns the validated TCP destination and header metadata.
    #[must_use]
    pub const fn request(&self) -> &RequestMetadata {
        self.session.request()
    }

    /// Returns the authorized body policy for this connection.
    #[must_use]
    pub const fn body_mode(&self) -> VlessBodyMode {
        self.body_mode
    }

    #[must_use]
    pub const fn vision_padding(&self) -> VisionPaddingPlan {
        self.vision_padding
    }

    /// Writes the empty VLESS response into the encrypted record codec. Same
    /// ordering and partial-write semantics as
    /// [`AcceptedVlessInbound::send_response_to`]; the caller drains the
    /// codec through the async transport afterwards.
    ///
    /// # Errors
    /// Returns a terminal VLESS header encode error.
    pub fn send_response_to<W: Write>(
        self,
        writer: &mut W,
    ) -> Result<(), VlessRuntimeError> {
        self.session.send_response(writer, HeaderAddons::default())?;
        Ok(())
    }
}

/// Established inbound VLESS body stream and its authorized body policy.
pub struct EstablishedVlessInbound<S> {
    stream: VlessTransport<S>,
    session: InboundSession<InboundEstablished>,
    body_mode: VlessBodyMode,
    vision_padding: VisionPaddingPlan,
}

impl<S> EstablishedVlessInbound<S> {
    #[must_use]
    pub const fn authenticated(&self) -> &AuthenticatedAccount {
        self.session.authenticated()
    }

    #[must_use]
    pub const fn request(&self) -> &RequestMetadata {
        self.session.request()
    }

    #[must_use]
    pub const fn body_mode(&self) -> VlessBodyMode {
        self.body_mode
    }

    #[must_use]
    pub const fn vision_padding(&self) -> VisionPaddingPlan {
        self.vision_padding
    }

    #[must_use]
    pub fn into_inner(self) -> VlessTransport<S> {
        self.stream
    }
}

impl<S: Read> Read for EstablishedVlessInbound<S> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        self.stream.read(output)
    }
}

impl<S: Write> Write for EstablishedVlessInbound<S> {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        self.stream.write(input)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

impl<S: VisionDirectIo> VisionDirectIo for EstablishedVlessInbound<S> {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        self.stream.direct_capability()
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        self.stream.enter_direct_read()
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        self.stream.enter_direct_write()
    }
}

/// Immutable account for plain or Vision VLESS outbound sessions.
#[derive(Clone)]
pub struct VlessOutboundRuntime {
    account: Arc<Account>,
    encryption: Option<ClientEncryptionRuntime>,
    tcp_relay: bool,
    vision_padding: VisionPaddingPlan,
}

impl VlessOutboundRuntime {
    #[must_use]
    pub const fn tcp_relay(&self) -> bool {
        self.tcp_relay
    }

    #[must_use]
    pub const fn vision_padding(&self) -> VisionPaddingPlan {
        self.vision_padding
    }

    #[must_use]
    pub fn vision_padding_params(&self) -> weneed_vision_core::PaddingParameters {
        vision_padding_params(self.vision_padding)
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn supports_native_plain(&self) -> bool {
        self.encryption.is_none() && outbound_body_mode(&self.account) == VlessBodyMode::Plain
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn supports_native_body(&self) -> bool {
        outbound_body_mode(&self.account) == VlessBodyMode::Plain
    }

    /// Builds an outbound account and its optional shared encryption state.
    ///
    /// # Errors
    ///
    /// Rejects invalid cryptographic state before any network I/O.
    pub fn from_plan(plan: &VlessOutboundPlan) -> Result<Self, VlessRuntimeBuildError> {
        let encryption = ClientEncryptionRuntime::from_plan(plan.user().encryption())
            .map_err(|_| VlessRuntimeBuildError::InvalidOutboundEncryption)?;
        let flow = outbound_wire_flow(plan.user().flow());
        Ok(Self {
            account: Arc::new(Account::new(
                plan.user().id(),
                plan.user().email().to_owned(),
                plan.user().level(),
                flow.to_owned(),
            )),
            encryption,
            tcp_relay: plan.tcp_relay(),
            vision_padding: plan.vision_padding(),
        })
    }

    /// Sends one TCP request header and retains the stream for response.
    ///
    /// # Errors
    ///
    /// Returns a terminal VLESS request-write error. Partial output is never
    /// retried by this object.
    pub fn send_request<S: Read + Write>(
        &self,
        stream: S,
        destination: Destination,
    ) -> Result<PendingPlainVlessOutbound<S>, VlessRuntimeError> {
        let mut stream = if let Some(encryption) = &self.encryption {
            VlessTransport::Encrypted(Box::new(encryption.handshake(stream)?))
        } else {
            VlessTransport::Plain(stream)
        };
        let request = RequestMetadata::new(
            Command::Tcp,
            Some(destination),
            HeaderAddons {
                flow: self.account.flow().to_owned(),
                seed: Vec::new(),
            },
        );
        let session =
            OutboundSession::new(Arc::clone(&self.account), request).send_request(&mut stream)?;
        Ok(PendingPlainVlessOutbound { stream, session })
    }

    /// Encodes one TCP request header in memory and retains the session for
    /// response validation. No transport is selected and no encryption
    /// handshake runs; the raw async client drives both phases itself.
    ///
    /// # Errors
    ///
    /// Returns a terminal VLESS request-encode error. The header bytes are
    /// produced exactly once.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn send_reverse_request<S: Read + Write>(
        &self,
        stream: S,
    ) -> Result<PendingPlainVlessOutbound<S>, VlessRuntimeError> {
        let mut stream = if let Some(encryption) = &self.encryption {
            VlessTransport::Encrypted(Box::new(encryption.handshake(stream)?))
        } else {
            VlessTransport::Plain(stream)
        };
        let request = RequestMetadata::new(
            Command::Reverse,
            None,
            HeaderAddons {
                flow: self.account.flow().to_owned(),
                seed: Vec::new(),
            },
        );
        let session =
            OutboundSession::new(Arc::clone(&self.account), request).send_request(&mut stream)?;
        Ok(PendingPlainVlessOutbound { stream, session })
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    /// # Errors
    ///
    /// Returns `VlessRuntimeError` if validation, state transition, or transport execution fails.
    pub fn prepare_request_session(
        &self,
        destination: Destination,
    ) -> Result<(Vec<u8>, OutboundSession<OutboundRequestSent>), VlessRuntimeError> {
        let request = RequestMetadata::new(
            Command::Tcp,
            Some(destination),
            HeaderAddons {
                flow: self.account.flow().to_owned(),
                seed: Vec::new(),
            },
        );
        let mut buffer = io::Cursor::new(Vec::new());
        let session =
            OutboundSession::new(Arc::clone(&self.account), request).send_request(&mut buffer)?;
        Ok((buffer.into_inner(), session))
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    /// # Errors
    ///
    /// Returns `VlessRuntimeError` if validation, state transition, or transport execution fails.
    pub fn send_mux_request<S: Read + Write>(
        &self,
        stream: S,
    ) -> Result<PendingPlainVlessOutbound<S>, VlessRuntimeError> {
        let mut stream = if let Some(encryption) = &self.encryption {
            VlessTransport::Encrypted(Box::new(encryption.handshake(stream)?))
        } else {
            VlessTransport::Plain(stream)
        };
        let request = RequestMetadata::new(Command::Mux, None, HeaderAddons::default());
        let session =
            OutboundSession::new(Arc::clone(&self.account), request).send_request(&mut stream)?;
        Ok(PendingPlainVlessOutbound { stream, session })
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    /// # Errors
    ///
    /// Returns `VlessRuntimeError` if validation, state transition, or transport execution fails.
    pub fn prepare_reverse_request_session(
        &self,
    ) -> Result<(Vec<u8>, OutboundSession<OutboundRequestSent>), VlessRuntimeError> {
        let request = RequestMetadata::new(
            Command::Reverse,
            None,
            HeaderAddons {
                flow: self.account.flow().to_owned(),
                seed: Vec::new(),
            },
        );
        let mut buffer = io::Cursor::new(Vec::new());
        let session =
            OutboundSession::new(Arc::clone(&self.account), request).send_request(&mut buffer)?;
        Ok((buffer.into_inner(), session))
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    /// # Errors
    ///
    /// Returns `VlessRuntimeError` if validation, state transition, or transport execution fails.
    pub fn prepare_mux_request_session(
        &self,
    ) -> Result<(Vec<u8>, OutboundSession<OutboundRequestSent>), VlessRuntimeError> {
        let request = RequestMetadata::new(
            Command::Mux,
            None,
            HeaderAddons {
                flow: self.account.flow().to_owned(),
                seed: Vec::new(),
            },
        );
        let mut buffer = io::Cursor::new(Vec::new());
        let session =
            OutboundSession::new(Arc::clone(&self.account), request).send_request(&mut buffer)?;
        Ok((buffer.into_inner(), session))
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    /// # Errors
    ///
    /// Returns `VlessRuntimeError` if validation, state transition, or transport execution fails.
    pub fn prepare_udp_request_session(
        &self,
        destination: Destination,
    ) -> Result<(Vec<u8>, OutboundSession<OutboundRequestSent>), VlessRuntimeError> {
        let request = RequestMetadata::new(Command::Udp, Some(destination), HeaderAddons::default());
        let mut buffer = io::Cursor::new(Vec::new());
        let session =
            OutboundSession::new(Arc::clone(&self.account), request).send_request(&mut buffer)?;
        Ok((buffer.into_inner(), session))
    }

    /// Shared client encryption runtime for the raw async handshake driver.
    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn encryption(&self) -> Option<&ClientEncryptionRuntime> {
        self.encryption.as_ref()
    }

    /// Configured outbound body policy (Plain or Vision) for raw wiring.
    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn raw_body_mode(&self) -> VlessBodyMode {
        outbound_body_mode(&self.account)
    }
}

/// Outbound request sent exactly once and awaiting its VLESS response header.
pub struct PendingPlainVlessOutbound<S> {
    stream: VlessTransport<S>,
    session: OutboundSession<OutboundRequestSent>,
}

impl<S> PendingPlainVlessOutbound<S> {

    #[must_use]
    pub const fn request(&self) -> &RequestMetadata {
        self.session.request()
    }

    /// Returns the configured outbound body policy.
    #[must_use]
    pub fn body_mode(&self) -> VlessBodyMode {
        outbound_body_mode(self.session.account())
    }

    /// Splits a sent request into its sole response owner and independent
    /// upload owner, preserving directional encryption state.
    ///
    /// # Errors
    ///
    /// Returns the splitter's terminal error. Neither the request nor any
    /// payload is replayed after a partial split or transport failure.
    pub fn try_split_with<R, W, T, E>(
        self,
        split: impl FnOnce(S) -> Result<(R, W, T), E>,
    ) -> Result<(PendingPlainVlessOutbound<R>, VlessTransport<W>, T), E> {
        let (reader, writer, metadata) = self.stream.try_split_with(split)?;
        Ok((
            PendingPlainVlessOutbound {
                stream: reader,
                session: self.session,
            },
            writer,
            metadata,
        ))
    }
}

impl<S: Read> PendingPlainVlessOutbound<S> {
    /// Reads one response and rejects addons whose body semantics are absent.
    ///
    /// # Errors
    ///
    /// Returns a terminal VLESS response-read error or an unsupported-addon
    /// error. Partial input is never retried by this object.
    pub fn read_response(mut self) -> Result<EstablishedPlainVlessOutbound<S>, VlessRuntimeError> {
        let session = self.session.read_response(&mut self.stream)?;
        if !addons_are_empty(session.response_addons()) {
            return Err(VlessRuntimeError::UnexpectedResponseAddons);
        }
        Ok(EstablishedPlainVlessOutbound {
            stream: self.stream,
            session,
        })
    }
}

impl<S: Write> Write for PendingPlainVlessOutbound<S> {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        self.stream.write(input)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

impl<S: VisionDirectIo> VisionDirectIo for PendingPlainVlessOutbound<S> {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        self.stream.direct_capability()
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        self.stream.enter_direct_read()
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        self.stream.enter_direct_write()
    }
}

/// Established outbound plain-VLESS body stream.
pub struct EstablishedPlainVlessOutbound<S> {
    stream: VlessTransport<S>,
    session: OutboundSession<OutboundEstablished>,
}

impl<S> EstablishedPlainVlessOutbound<S> {
    #[must_use]
    pub const fn request(&self) -> &RequestMetadata {
        self.session.request()
    }

    /// Returns the configured outbound body policy.
    #[must_use]
    pub fn body_mode(&self) -> VlessBodyMode {
        outbound_body_mode(self.session.account())
    }

    #[must_use]
    pub fn into_inner(self) -> VlessTransport<S> {
        self.stream
    }
}

impl<S: Read> Read for EstablishedPlainVlessOutbound<S> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        self.stream.read(output)
    }
}

impl<S: Write> Write for EstablishedPlainVlessOutbound<S> {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        self.stream.write(input)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

impl<S: VisionDirectIo> VisionDirectIo for EstablishedPlainVlessOutbound<S> {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        self.stream.direct_capability()
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        self.stream.enter_direct_read()
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        self.stream.enter_direct_write()
    }
}

fn validate_request(
    request: &RequestMetadata,
    allow_udp: bool,
    allow_mux: bool,
    is_reverse_user: bool,
) -> Result<(), VlessRuntimeError> {
    if is_reverse_user {
        if request.command() != Command::Reverse {
            return Err(VlessRuntimeError::UnsupportedCommand(request.command()));
        }
        if request.destination().is_some() {
            return Err(VlessRuntimeError::MissingDestination);
        }
        return Ok(());
    }
    if request.command() == Command::Mux {
        if !allow_mux {
            return Err(VlessRuntimeError::UnsupportedCommand(Command::Mux));
        }
        if request.destination().is_some() {
            return Err(VlessRuntimeError::MissingDestination);
        }
        return Ok(());
    }
    if request.command() != Command::Tcp && !(allow_udp && request.command() == Command::Udp) {
        return Err(VlessRuntimeError::UnsupportedCommand(request.command()));
    }
    if request.destination().is_none() {
        return Err(VlessRuntimeError::MissingDestination);
    }
    Ok(())
}

fn inbound_wire_flow(
    flow: VlessFlow,
    user_index: usize,
) -> Result<&'static str, VlessRuntimeBuildError> {
    match flow {
        VlessFlow::None => Ok(""),
        VlessFlow::Vision => Ok(VISION_FLOW),
        VlessFlow::VisionUdp443 => {
            Err(VlessRuntimeBuildError::UnsupportedInboundFlow { user_index })
        }
    }
}

fn outbound_wire_flow(flow: VlessFlow) -> &'static str {
    match flow {
        VlessFlow::None => "",
        VlessFlow::Vision | VlessFlow::VisionUdp443 => VISION_FLOW,
    }
}

fn inbound_body_mode(
    session: &InboundSession<InboundRequestAccepted>,
) -> Result<VlessBodyMode, VlessRuntimeError> {
    let account_flow = session.authenticated().account().flow();
    let request_flow = session.request().addons().flow.as_str();
    let command = session.request().command();
    // VLESS wire authorization checks `Flow` only. Its bounded, decoded `Seed` field does not
    // select or alter the current Vision body implementation.
    match request_flow {
        "" if account_flow.is_empty() => Ok(VlessBodyMode::Plain),
        "" if account_flow == VISION_FLOW => {
            let is_packet_addr = session.request().destination().is_some_and(|dest| {
                matches!(
                    &dest.address,
                    weneed_vless_wire::Address::Domain(dom)
                        if dom.eq_ignore_ascii_case("sp.packet-addr.v2fly.arpa")
                )
            });
            match command {
                Command::Mux => Ok(VlessBodyMode::Plain),
                Command::Udp if !is_packet_addr => Ok(VlessBodyMode::Plain),
                _ => Err(VlessRuntimeError::FlowMismatch),
            }
        }
        VISION_FLOW if account_flow == VISION_FLOW => {
            if command == Command::Udp {
                return Err(VlessRuntimeError::FlowMismatch);
            }
            Ok(VlessBodyMode::Vision {
                user_id: session.authenticated().sent_user_id(),
            })
        }
        "" | VISION_FLOW => Err(VlessRuntimeError::FlowMismatch),
        _ => Err(VlessRuntimeError::UnknownRequestFlow),
    }
}

fn outbound_body_mode(account: &Arc<Account>) -> VlessBodyMode {
    if account.flow() == VISION_FLOW {
        VlessBodyMode::Vision {
            user_id: account.user_id(),
        }
    } else {
        VlessBodyMode::Plain
    }
}

fn addons_are_empty(addons: &HeaderAddons) -> bool {
    addons.flow.is_empty() && addons.seed.is_empty()
}

/// Backward-compatible name retained for the earlier plain-only checkpoint.
pub type PlainVlessInboundRuntime = VlessInboundRuntime;
/// Backward-compatible name retained for the earlier plain-only checkpoint.
pub type AcceptedPlainVlessInbound<S> = AcceptedVlessInbound<S>;
/// Backward-compatible name retained for the earlier plain-only checkpoint.
pub type EstablishedPlainVlessInbound<S> = EstablishedVlessInbound<S>;
/// Backward-compatible name retained for the earlier plain-only checkpoint.
pub type PlainVlessOutboundRuntime = VlessOutboundRuntime;

#[cfg(test)]
#[path = "unit_tests/inline/vless_tests.rs"]
mod tests;
