// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Authenticated identities, shared by routing, name resolution and accounting.

/// Protocol of the frontend that admitted a business flow or DNS question.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InboundProtocol {
    Http,
    Socks,
    Mixed,
    Vless,
    Vmess,
    VlessReverse,
    AnyTls,
    Hysteria2,
    Tuic,
    Nowhere,
    NowhereEgress,
    HysteriaRealm,
    Trojan,
    Shadowsocks,
    Direct,
    Dns,
    Redirect,
    Tproxy,
    Tun,
    Wireguard,
}

/// Identity of the logical inbound that supplies the application metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundIdentity {
    tag: Box<str>,
    protocol: InboundProtocol,
}

impl InboundIdentity {
    #[must_use]
    pub fn new(tag: impl Into<Box<str>>, protocol: InboundProtocol) -> Self {
        Self {
            tag: tag.into(),
            protocol,
        }
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub const fn protocol(&self) -> InboundProtocol {
        self.protocol
    }
}

/// Origin of an authenticated account whose stable ID is already computed.
/// This value travels with the account even before attachment to a listener.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum AccountProtocol {
    AnyTls,
    Hysteria2,
    Nowhere,
    Trojan,
    Shadowsocks,
    Wireguard,
}

impl AccountProtocol {
    /// Stable namespace used to keep identical IDs from different protocols apart.
    #[must_use]
    pub const fn namespace(self) -> &'static str {
        match self {
            Self::AnyTls => "anytls",
            Self::Hysteria2 => "hy2",
            Self::Nowhere => "nowhere",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "ss",
            Self::Wireguard => "wg",
        }
    }
}

/// One representation for both borrowed ingress metadata and owned cross-task data.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub enum AuthenticatedUser<S> {
    Username(S),
    Vless {
        uuid: [u8; 16],
        name: S,
    },
    Vmess {
        uuid: [u8; 16],
        name: S,
    },
    Tuic {
        uuid: [u8; 16],
        name: S,
    },
    Account {
        protocol: AccountProtocol,
        account_id: S,
        name: S,
    },
}

impl<S> std::fmt::Debug for AuthenticatedUser<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::Username(_) => "username",
            Self::Vless { .. } => "vless",
            Self::Vmess { .. } => "vmess",
            Self::Tuic { .. } => "tuic",
            Self::Account { protocol, .. } => protocol.namespace(),
        };
        f.debug_struct("AuthenticatedUser")
            .field("kind", &label)
            .finish_non_exhaustive()
    }
}

/// Verified application metadata borrowed by a decision.
pub type InboundUser<'a> = AuthenticatedUser<&'a str>;
/// Owned account metadata for cross-task dispatch.
pub type OwnedInboundUser = AuthenticatedUser<Box<str>>;

impl<S> AuthenticatedUser<S> {
    fn map_strings<'a, T>(&'a self, convert: impl Fn(&'a S) -> T) -> AuthenticatedUser<T> {
        match self {
            Self::Username(user) => AuthenticatedUser::Username(convert(user)),
            Self::Vless { uuid, name } => AuthenticatedUser::Vless {
                uuid: *uuid,
                name: convert(name),
            },
            Self::Vmess { uuid, name } => AuthenticatedUser::Vmess {
                uuid: *uuid,
                name: convert(name),
            },
            Self::Tuic { uuid, name } => AuthenticatedUser::Tuic {
                uuid: *uuid,
                name: convert(name),
            },
            Self::Account {
                protocol,
                account_id,
                name,
            } => AuthenticatedUser::Account {
                protocol: *protocol,
                account_id: convert(account_id),
                name: convert(name),
            },
        }
    }
}

impl OwnedInboundUser {
    #[must_use]
    pub fn as_borrowed(&self) -> InboundUser<'_> {
        self.map_strings(Box::as_ref)
    }

    #[must_use]
    pub fn from_borrowed(user: InboundUser<'_>) -> Self {
        user.map_strings(|value| Box::from(*value))
    }
}

/// Authenticated account and optional independent routing metadata for one ingress.
/// A route identifier is never substituted for the stable account key.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct InboundPrincipal {
    pub user: Option<OwnedInboundUser>,
    pub route_id: Option<u16>,
}

impl InboundPrincipal {
    #[must_use]
    pub const fn authenticated(user: OwnedInboundUser) -> Self {
        Self {
            user: Some(user),
            route_id: None,
        }
    }

    #[must_use]
    pub fn username(username: Option<Box<str>>) -> Self {
        Self {
            user: username.map(OwnedInboundUser::Username),
            route_id: None,
        }
    }

    #[must_use]
    pub const fn with_route_id(mut self, route_id: Option<u16>) -> Self {
        self.route_id = route_id;
        self
    }
}

/// A configured account matcher and its optional canonical UUID interpretation.
#[derive(Clone, Eq, PartialEq)]
pub struct InboundUserRule {
    value: Box<str>,
    uuid: Option<[u8; 16]>,
}

impl InboundUserRule {
    #[must_use]
    pub fn new(value: impl Into<Box<str>>, uuid: Option<[u8; 16]>) -> Self {
        Self {
            value: value.into(),
            uuid,
        }
    }

    pub(crate) fn matches(&self, user: InboundUser<'_>) -> bool {
        match user {
            InboundUser::Username(username) => self.value.as_ref() == username,
            InboundUser::Vless { uuid, name }
            | InboundUser::Vmess { uuid, name }
            | InboundUser::Tuic { uuid, name } => match self.uuid {
                Some(expected) => uuid == expected,
                None => !name.is_empty() && self.value.as_ref() == name,
            },
            InboundUser::Account { name, .. } => !name.is_empty() && self.value.as_ref() == name,
        }
    }
}

impl std::fmt::Debug for InboundUserRule {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InboundUserRule")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_round_trip_preserves_protocol_and_omits_sensitive_debug_fields() {
        for protocol in [
            AccountProtocol::AnyTls,
            AccountProtocol::Hysteria2,
            AccountProtocol::Nowhere,
            AccountProtocol::Trojan,
            AccountProtocol::Shadowsocks,
            AccountProtocol::Wireguard,
        ] {
            let user = InboundUser::Account {
                protocol,
                account_id: "internal-id",
                name: "same-name",
            };
            let owned = OwnedInboundUser::from_borrowed(user);
            assert_eq!(owned.as_borrowed(), user);
            let diagnostic = format!("{owned:?}");
            assert!(diagnostic.contains(protocol.namespace()));
            assert!(!diagnostic.contains("internal-id"));
            assert!(!diagnostic.contains("same-name"));
        }
    }

    #[test]
    fn routing_ids_and_account_ids_have_independent_storage() {
        let user = InboundUser::Vless {
            uuid: [177; 16],
            name: "sensitive",
        };
        let principal = InboundPrincipal::authenticated(OwnedInboundUser::from_borrowed(user))
            .with_route_id(Some(12));
        assert_eq!(principal.route_id, Some(12));
        assert_eq!(
            principal.user.as_ref().map(OwnedInboundUser::as_borrowed),
            Some(user)
        );
        let diagnostic = format!("{principal:?}");
        assert!(!diagnostic.contains("sensitive"));
        assert!(!diagnostic.contains("177"));
    }
}
