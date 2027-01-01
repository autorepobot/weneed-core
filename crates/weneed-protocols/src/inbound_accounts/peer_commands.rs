// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Validated peer requests. Device confirmation owns publication and event delivery.
use std::sync::Arc;

#[cfg(feature = "experimental-vless-raw-async")]
use weneed_config_adapter::{
    ApiNullableUpdate, validate_wireguard_live_peer_create, validate_wireguard_live_peer_patch,
};
use weneed_config_adapter::{ApiUserCreateRequest, ApiUserPatchRequest};

#[cfg(feature = "experimental-vless-raw-async")]
use super::WireguardPeerView;
use super::{
    EndpointPeerDeleteResult, EndpointPeerMutationResult, InboundAccountError,
    InboundAccountManager,
};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::wireguard::endpoint_runtime::{PeerCommandError, PreparedPeerEdit, RECEIPT_TIMEOUT};

#[cfg(feature = "experimental-vless-raw-async")]
impl From<PeerCommandError> for InboundAccountError {
    fn from(value: PeerCommandError) -> Self {
        match value {
            PeerCommandError::Busy => Self::DeviceBusy,
            PeerCommandError::Unavailable => Self::DeviceUnavailable,
            PeerCommandError::Rejected(reason) => Self::DeviceRejected(reason),
            PeerCommandError::TimedOut => Self::DeviceTimedOut,
            PeerCommandError::ReceiptLost => Self::DeviceReceiptLost,
            PeerCommandError::Superseded => Self::PeerOwnerChanged,
            PeerCommandError::Validation(reason) => Self::Validation(reason),
            PeerCommandError::NotFound => Self::UserNotFound,
        }
    }
}

/// An unsubmitted change. Keeping this object alive reserves one endpoint edit slot.
#[must_use]
pub struct EndpointPeerCommand<T> {
    #[cfg(feature = "experimental-vless-raw-async")]
    edit: PreparedPeerEdit,
    #[cfg(feature = "experimental-vless-raw-async")]
    finish: Box<dyn FnOnce(usize) -> T + Send>,
    #[cfg(not(feature = "experimental-vless-raw-async"))]
    unavailable: std::marker::PhantomData<fn() -> T>,
}

impl<T: Send + 'static> EndpointPeerCommand<T> {
    /// Recheck authority when the actor dequeues the command, then publish once.
    /// The caller's wait may end before the device finishes.
    ///
    /// # Errors
    /// Reports admission, authority, execution or confirmation failures separately.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub async fn execute<G>(
        self,
        authorize: impl FnOnce() -> Option<G> + Send + 'static,
    ) -> Result<(u64, bool, T), InboundAccountError>
    where
        G: Fn() -> (u64, bool),
    {
        self.execute_with(authorize, || std::convert::identity)
            .await?
    }

    /// Install a completion callback only once the local device has reserved
    /// a command slot. Its lifetime is independent of the response future.
    ///
    /// # Errors
    /// Failure before admission, an expired wait, or a lost result.
    pub async fn execute_with<G, F, R>(
        self,
        authorize: impl FnOnce() -> Option<G> + Send + 'static,
        accepted: impl FnOnce() -> F,
    ) -> Result<R, InboundAccountError>
    where
        G: Fn() -> (u64, bool),
        F: FnOnce(Result<(u64, bool, T), InboundAccountError>) -> R + Send + 'static,
        R: Send + 'static,
    {
        self.queue_with(authorize, accepted)?.await
    }

    /// Queue the edit synchronously and return a bounded wait for its result.
    /// Dropping this wait leaves the device's completion handler in charge.
    ///
    /// # Errors
    /// Rejects an edit before acceptance if no device command slot is available.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn queue_with<G, F, R>(
        self,
        authorize: impl FnOnce() -> Option<G> + Send + 'static,
        accepted: impl FnOnce() -> F,
    ) -> Result<impl Future<Output = Result<R, InboundAccountError>> + Send, InboundAccountError>
    where
        G: Fn() -> (u64, bool),
        F: FnOnce(Result<(u64, bool, T), InboundAccountError>) -> R + Send + 'static,
        R: Send + 'static,
    {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        self.edit.dispatch(
            move || authorize().ok_or(PeerCommandError::Superseded),
            move || {
                let complete = accepted();
                move |executed| {
                    let outcome = executed.map(|(commit, kicked)| {
                        // Expose the version before business event notification.
                        let (version, dirty) = commit();
                        let result = (self.finish)(kicked);
                        drop(commit);
                        (version, dirty, result)
                    });
                    let reply = complete(outcome.map_err(Into::into));
                    if sender.send(reply).is_err() {
                        // Disconnects do not revoke a completed local operation.
                    }
                }
            },
        )?;
        let deadline = tokio::time::Instant::now() + RECEIPT_TIMEOUT;
        Ok(async move {
            match tokio::time::timeout_at(deadline, receiver).await {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(_)) => Err(InboundAccountError::DeviceReceiptLost),
                Err(_) => Err(InboundAccountError::DeviceTimedOut),
            }
        })
    }

    /// The disabled device backend cannot claim a generation or submit work.
    #[cfg(not(feature = "experimental-vless-raw-async"))]
    pub fn execute<G>(
        self,
        _authorize: impl FnOnce() -> Option<G> + Send + 'static,
    ) -> std::future::Ready<Result<(u64, bool, T), InboundAccountError>>
    where
        G: Fn() -> (u64, bool),
    {
        std::future::ready(Err(InboundAccountError::Unsupported(
            "WireGuard runtime unavailable",
        )))
    }

    /// The disabled backend never reserves a device slot.
    ///
    /// # Errors
    /// Always returns an unsupported-operation error.
    #[cfg(not(feature = "experimental-vless-raw-async"))]
    pub fn queue_with<G, F, R>(
        self,
        _authorize: impl FnOnce() -> Option<G> + Send + 'static,
        _accepted: impl FnOnce() -> F,
    ) -> Result<std::future::Ready<Result<R, InboundAccountError>>, InboundAccountError>
    where
        G: Fn() -> (u64, bool),
        F: FnOnce(Result<(u64, bool, T), InboundAccountError>) -> R + Send + 'static,
        R: Send + 'static,
    {
        Err(InboundAccountError::Unsupported("WireGuard runtime unavailable"))
    }
}

type PeerKickReceipt = (&'static str, Box<str>, usize);

impl InboundAccountManager {
    /// # Errors
    /// Rejects an unavailable device or invalid new peer before submission.
    pub fn prepare_endpoint_create(
        self: &Arc<Self>,
        tag: &str,
        req: &ApiUserCreateRequest,
    ) -> Result<EndpointPeerCommand<EndpointPeerMutationResult>, InboundAccountError> {
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let rt = self.get_endpoint(tag)?;
            let slot = rt.reserve_edit()?;
            let (peer, warnings) = validate_wireguard_live_peer_create(
                req,
                rt.plan(),
                &rt.list_live_peers(),
                &self.connection_policy,
            )
            .map_err(InboundAccountError::Validation)?;
            let view = WireguardPeerView::from_plan(&peer);
            let manager = Arc::clone(self);
            let tag: Box<str> = tag.into();
            Ok(EndpointPeerCommand {
                edit: slot.add(peer)?,
                finish: Box::new(move |_| {
                    manager.publish_endpoint_mutation(
                        "create",
                        &tag,
                        "wireguard",
                        Some(&view.account_id),
                    );
                    EndpointPeerMutationResult {
                        tag,
                        endpoint_type: "wireguard",
                        peer: view,
                        kicked_sessions: 0,
                        warnings,
                    }
                }),
            })
        }
        #[cfg(not(feature = "experimental-vless-raw-async"))]
        unavailable(tag, req)
    }

    /// # Errors
    /// Rejects invalid changes, unknown peers and unavailable devices.
    pub fn prepare_endpoint_patch(
        self: &Arc<Self>,
        tag: &str,
        id: &str,
        req: &ApiUserPatchRequest,
    ) -> Result<EndpointPeerCommand<EndpointPeerMutationResult>, InboundAccountError> {
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let rt = self.get_endpoint(tag)?;
            let slot = rt.reserve_edit()?;
            let existing = rt.list_live_peers();
            // The endpoint snapshot is unique and sorted by account ID.
            // A display name may equal another peer's ID.
            let idx = existing
                .binary_search_by(|peer| peer.account_id.as_ref().cmp(id))
                .map_err(|_| InboundAccountError::UserNotFound)?;
            let (updated, warnings) = validate_wireguard_live_peer_patch(
                req,
                rt.plan(),
                idx,
                &existing,
                &self.connection_policy,
            )
            .map_err(InboundAccountError::Validation)?;
            let revoke = !matches!(req.pre_shared_key, ApiNullableUpdate::Omitted)
                || !updated.control.is_active_at(self.now_ms())
                || req.allowed_ips.is_some();
            let view = WireguardPeerView::from_plan(&updated);
            let manager = Arc::clone(self);
            let tag: Box<str> = tag.into();
            Ok(EndpointPeerCommand {
                edit: slot.patch(&existing[idx].account_id, updated, revoke)?,
                finish: Box::new(move |kicked_sessions| {
                    manager.publish_endpoint_mutation(
                        "update",
                        &tag,
                        "wireguard",
                        Some(&view.account_id),
                    );
                    EndpointPeerMutationResult {
                        tag,
                        endpoint_type: "wireguard",
                        peer: view,
                        kicked_sessions,
                        warnings,
                    }
                }),
            })
        }
        #[cfg(not(feature = "experimental-vless-raw-async"))]
        unavailable(tag, (id, req))
    }

    /// # Errors
    /// Rejects an unavailable device or unknown peer.
    pub fn prepare_endpoint_delete(
        self: &Arc<Self>,
        tag: &str,
        id: &str,
    ) -> Result<EndpointPeerCommand<EndpointPeerDeleteResult>, InboundAccountError> {
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let rt = Arc::clone(self.get_endpoint(tag)?);
            let slot = rt.reserve_edit()?;
            let account_id = rt
                .find_peer_by_account_id(id)
                .ok_or(InboundAccountError::UserNotFound)?
                .account_id;
            let manager = Arc::clone(self);
            let tag: Box<str> = tag.into();
            Ok(EndpointPeerCommand {
                edit: slot.remove(&account_id),
                finish: Box::new(move |kicked_sessions| {
                    manager.publish_endpoint_mutation(
                        "delete",
                        &tag,
                        "wireguard",
                        Some(&account_id),
                    );
                    EndpointPeerDeleteResult {
                        tag,
                        endpoint_type: "wireguard",
                        account_id,
                        remaining_peers: rt.total_peer_count(),
                        kicked_sessions,
                    }
                }),
            })
        }
        #[cfg(not(feature = "experimental-vless-raw-async"))]
        unavailable(tag, id)
    }

    /// # Errors
    /// Rejects an unavailable device or unknown peer.
    pub fn prepare_endpoint_kick(
        self: &Arc<Self>,
        tag: &str,
        id: &str,
    ) -> Result<EndpointPeerCommand<PeerKickReceipt>, InboundAccountError> {
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let rt = self.get_endpoint(tag)?;
            let (account_id, edit) = rt.prepare_peer_kick(id)?;
            let manager = Arc::clone(self);
            let tag: Box<str> = tag.into();
            Ok(EndpointPeerCommand {
                edit,
                finish: Box::new(move |kicked| {
                    manager.publish_endpoint_mutation("kick", &tag, "wireguard", Some(&account_id));
                    ("wireguard", account_id, kicked)
                }),
            })
        }
        #[cfg(not(feature = "experimental-vless-raw-async"))]
        unavailable(tag, id)
    }
}

#[cfg(not(feature = "experimental-vless-raw-async"))]
fn unavailable<T, A>(
    tag: &str,
    _arguments: A,
) -> Result<EndpointPeerCommand<T>, InboundAccountError> {
    Err(InboundAccountError::EndpointNotFound(tag.into()))
}
