// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use crate::RegistryError;

const ROUTE_OFFSET: usize = 6;

/// The two VLESS UUID bytes carried separately as the dynamic route value.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct RouteToken([u8; 2]);

impl RouteToken {
    /// Creates a token from its exact wire bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 2]) -> Self {
        Self(bytes)
    }

    /// Returns the exact wire bytes.
    #[must_use]
    pub const fn bytes(self) -> [u8; 2] {
        self.0
    }

    /// Returns the network-order integer used by the VLESS route context.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        u16::from_be_bytes(self.0)
    }
}

impl From<u16> for RouteToken {
    fn from(value: u16) -> Self {
        Self(value.to_be_bytes())
    }
}

impl fmt::Debug for RouteToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RouteToken([redacted])")
    }
}

/// Immutable VLESS account metadata needed before later feature-policy slices.
pub struct Account {
    user_id: [u8; 16],
    email: String,
    name: Option<String>,
    level: u32,
    flow: String,
}

impl Account {
    /// Creates account metadata without applying later flow/body policy.
    #[must_use]
    pub fn new(user_id: [u8; 16], email: String, level: u32, flow: String) -> Self {
        Self {
            user_id,
            email,
            name: None,
            level,
            flow,
        }
    }

    /// Returns the configured UUID bytes used by an outbound client.
    #[must_use]
    pub const fn user_id(&self) -> [u8; 16] {
        self.user_id
    }

    /// Returns the administrative email exactly as configured.
    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Attaches a display name independently of the administrative email index.
    #[must_use]
    pub fn with_name(mut self, name: String) -> Self {
        self.name = Some(name);
        self
    }

    /// Returns the display name for native account policy.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Returns the policy level for later adapters.
    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
    }

    /// Returns the configured flow without enforcing later data-plane policy.
    #[must_use]
    pub fn flow(&self) -> &str {
        &self.flow
    }

    pub(crate) fn lookup_id(&self) -> [u8; 16] {
        mask_user_id(self.user_id)
    }

    pub(crate) fn default_route_token(&self) -> RouteToken {
        RouteToken([self.user_id[ROUTE_OFFSET], self.user_id[ROUTE_OFFSET + 1]])
    }

    pub(crate) fn sent_user_id(&self, route_token: RouteToken) -> [u8; 16] {
        let mut user_id = self.lookup_id();
        user_id[ROUTE_OFFSET..ROUTE_OFFSET + 2].copy_from_slice(&route_token.0);
        user_id
    }
}

impl fmt::Debug for Account {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Account")
            .field("user_id", &"[redacted]")
            .field(
                "email",
                &if self.email.is_empty() {
                    "[empty]"
                } else {
                    "[redacted]"
                },
            )
            .field(
                "name",
                &if self.name.is_some() {
                    "[redacted]"
                } else {
                    "[none]"
                },
            )
            .field("level", &self.level)
            .field("flow", &self.flow)
            .finish()
    }
}

/// An authenticated account paired with the route bytes received on the wire.
#[derive(Clone)]
pub struct AuthenticatedAccount {
    account: Arc<Account>,
    route_token: RouteToken,
}

impl AuthenticatedAccount {
    /// Returns the immutable matched account.
    #[must_use]
    pub fn account(&self) -> &Arc<Account> {
        &self.account
    }

    /// Returns the exact route token received from the client.
    #[must_use]
    pub const fn route_token(&self) -> RouteToken {
        self.route_token
    }

    /// Reconstructs the exact received UUID for later compatible consumers.
    #[must_use]
    pub fn sent_user_id(&self) -> [u8; 16] {
        self.account.sent_user_id(self.route_token)
    }
}

impl fmt::Debug for AuthenticatedAccount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthenticatedAccount")
            .field("account", &self.account)
            .field("route_token", &self.route_token)
            .finish()
    }
}

#[derive(Default)]
struct AccountIndexes {
    by_id: HashMap<[u8; 16], Arc<Account>>,
    by_email: HashMap<String, [u8; 16]>,
}

/// Atomically indexed in-memory VLESS accounts.
#[derive(Default)]
pub struct AccountRegistry {
    indexes: RwLock<AccountIndexes>,
    exact_ids: bool,
}

impl AccountRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a registry that authenticates all 16 bytes of each UUID.
    #[must_use]
    pub fn with_exact_ids() -> Self {
        Self { exact_ids: true, ..Self::default() }
    }

    fn index_key(&self, user_id: [u8; 16]) -> [u8; 16] {
        if self.exact_ids { user_id } else { mask_user_id(user_id) }
    }

    /// Adds one account after checking both indexes without partial mutation.
    ///
    /// # Errors
    ///
    /// Returns a collision error without changing either index, or
    /// [`RegistryError::Poisoned`] if registry state cannot be trusted.
    pub fn add(&self, account: Account) -> Result<Arc<Account>, RegistryError> {
        let lookup_id = self.index_key(account.user_id());
        let email_key = normalize_email(account.email());
        let mut indexes = self.indexes.write().map_err(|_| RegistryError::Poisoned)?;

        if indexes.by_id.contains_key(&lookup_id) {
            return Err(RegistryError::DuplicateUserId);
        }
        if !email_key.is_empty() && indexes.by_email.contains_key(&email_key) {
            return Err(RegistryError::DuplicateEmail);
        }

        let account = Arc::new(account);
        indexes.by_id.insert(lookup_id, Arc::clone(&account));
        if !email_key.is_empty() {
            indexes.by_email.insert(email_key, lookup_id);
        }
        Ok(account)
    }

    /// Inserts or updates one account by its UUID lookup key, updating the email index cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::DuplicateEmail`] if a different account already owns the non-empty
    /// email, or [`RegistryError::Poisoned`] if registry state cannot be trusted.
    pub fn upsert(&self, account: Account) -> Result<Arc<Account>, RegistryError> {
        let lookup_id = self.index_key(account.user_id());
        let email_key = normalize_email(account.email());
        let mut indexes = self.indexes.write().map_err(|_| RegistryError::Poisoned)?;

        if !email_key.is_empty()
            && let Some(existing_id) = indexes.by_email.get(&email_key)
            && *existing_id != lookup_id
        {
            return Err(RegistryError::DuplicateEmail);
        }
        if let Some(previous) = indexes.by_id.get(&lookup_id) {
            let prev_email = normalize_email(previous.email());
            if !prev_email.is_empty() && prev_email != email_key {
                let _ = indexes.by_email.remove(&prev_email);
            }
        }

        let account = Arc::new(account);
        indexes.by_id.insert(lookup_id, Arc::clone(&account));
        if !email_key.is_empty() {
            indexes.by_email.insert(email_key, lookup_id);
        }
        Ok(account)
    }

    /// Authenticates the received UUID using this registry's matching mode.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Poisoned`] if registry state cannot be trusted.
    pub fn lookup_sent_id(
        &self,
        sent_user_id: [u8; 16],
    ) -> Result<Option<AuthenticatedAccount>, RegistryError> {
        let route_token = RouteToken([sent_user_id[ROUTE_OFFSET], sent_user_id[ROUTE_OFFSET + 1]]);
        let lookup_id = self.index_key(sent_user_id);
        let indexes = self.indexes.read().map_err(|_| RegistryError::Poisoned)?;
        Ok(indexes
            .by_id
            .get(&lookup_id)
            .cloned()
            .map(|account| AuthenticatedAccount {
                account,
                route_token,
            }))
    }

    /// Looks up a non-empty email with Unicode lowercase normalization.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Poisoned`] if registry state cannot be trusted,
    /// or [`RegistryError::InconsistentIndexes`] if an invariant was violated.
    pub fn lookup_by_email(&self, email: &str) -> Result<Option<Arc<Account>>, RegistryError> {
        let email_key = normalize_email(email);
        if email_key.is_empty() {
            return Ok(None);
        }
        let indexes = self.indexes.read().map_err(|_| RegistryError::Poisoned)?;
        let Some(lookup_id) = indexes.by_email.get(&email_key) else {
            return Ok(None);
        };
        indexes
            .by_id
            .get(lookup_id)
            .cloned()
            .map(Some)
            .ok_or(RegistryError::InconsistentIndexes)
    }

    /// Removes a user through the compatible non-empty-email path.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty or unknown email, poisoned state, or an
    /// internal index invariant violation. No mutation occurs before all index
    /// references have been validated.
    pub fn remove_by_email(&self, email: &str) -> Result<Arc<Account>, RegistryError> {
        let email_key = normalize_email(email);
        if email_key.is_empty() {
            return Err(RegistryError::EmptyEmail);
        }
        let mut indexes = self.indexes.write().map_err(|_| RegistryError::Poisoned)?;
        let lookup_id = *indexes
            .by_email
            .get(&email_key)
            .ok_or(RegistryError::NotFound)?;
        remove_locked(&mut indexes, lookup_id)
    }

    /// Removes a user by any configured or received form of its UUID.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown ID, poisoned state, or an internal index
    /// invariant violation. No mutation occurs before both indexes agree.
    pub fn remove_by_id(&self, user_id: [u8; 16]) -> Result<Arc<Account>, RegistryError> {
        let mut indexes = self.indexes.write().map_err(|_| RegistryError::Poisoned)?;
        remove_locked(&mut indexes, self.index_key(user_id))
    }

    /// Returns all accounts in deterministic authentication-key order.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Poisoned`] if registry state cannot be trusted.
    pub fn accounts(&self) -> Result<Vec<Arc<Account>>, RegistryError> {
        let indexes = self.indexes.read().map_err(|_| RegistryError::Poisoned)?;
        let mut accounts = indexes
            .by_id
            .iter()
            .map(|(user_id, account)| (*user_id, Arc::clone(account)))
            .collect::<Vec<_>>();
        drop(indexes);
        accounts.sort_unstable_by_key(|(user_id, _)| *user_id);
        Ok(accounts.into_iter().map(|(_, account)| account).collect())
    }

    /// Returns the number of UUID-indexed accounts, including empty emails.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Poisoned`] if registry state cannot be trusted.
    pub fn len(&self) -> Result<usize, RegistryError> {
        let indexes = self.indexes.read().map_err(|_| RegistryError::Poisoned)?;
        Ok(indexes.by_id.len())
    }

    /// Reports whether no accounts are registered.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Poisoned`] if registry state cannot be trusted.
    pub fn is_empty(&self) -> Result<bool, RegistryError> {
        self.len().map(|length| length == 0)
    }
}

fn remove_locked(
    indexes: &mut AccountIndexes,
    lookup_id: [u8; 16],
) -> Result<Arc<Account>, RegistryError> {
    let account = indexes
        .by_id
        .get(&lookup_id)
        .cloned()
        .ok_or(RegistryError::NotFound)?;
    let email_key = normalize_email(account.email());
    if !email_key.is_empty() && indexes.by_email.get(&email_key).copied() != Some(lookup_id) {
        return Err(RegistryError::InconsistentIndexes);
    }

    let removed = indexes
        .by_id
        .remove(&lookup_id)
        .ok_or(RegistryError::InconsistentIndexes)?;
    if !email_key.is_empty() {
        let removed_email = indexes.by_email.remove(&email_key);
        if removed_email != Some(lookup_id) {
            return Err(RegistryError::InconsistentIndexes);
        }
    }
    Ok(removed)
}

fn mask_user_id(mut user_id: [u8; 16]) -> [u8; 16] {
    user_id[ROUTE_OFFSET] = 0;
    user_id[ROUTE_OFFSET + 1] = 0;
    user_id
}

fn normalize_email(email: &str) -> String {
    email.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    const ID: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];

    fn account(user_id: [u8; 16], email: &str) -> Account {
        Account::new(user_id, email.to_owned(), 3, "xtls-rprx-vision".to_owned())
    }

    #[test]
    fn every_route_token_matches_one_masked_account() {
        let registry = AccountRegistry::new();
        let stored = registry.add(account(ID, "route@example.com")).unwrap();
        for value in u16::MIN..=u16::MAX {
            let token = RouteToken::from(value);
            let sent = stored.sent_user_id(token);
            let matched = registry.lookup_sent_id(sent).unwrap().unwrap();
            assert!(Arc::ptr_eq(matched.account(), &stored));
            assert_eq!(matched.route_token(), token);
            assert_eq!(matched.sent_user_id(), sent);
        }
    }

    #[test]
    fn duplicate_checks_do_not_partially_reserve_the_other_index() {
        let registry = AccountRegistry::new();
        registry.add(account(ID, "One@Example.com")).unwrap();

        let mut colliding_id = ID;
        colliding_id[6] ^= 0xff;
        colliding_id[7] ^= 0xff;
        assert!(matches!(
            registry.add(account(colliding_id, "two@example.com")),
            Err(RegistryError::DuplicateUserId)
        ));

        let mut second_id = ID;
        second_id[5] ^= 1;
        let second = registry.add(account(second_id, "two@example.com")).unwrap();
        assert_eq!(second.email(), "two@example.com");

        let mut third_id = ID;
        third_id[5] ^= 2;
        assert!(matches!(
            registry.add(account(third_id, "ONE@example.COM")),
            Err(RegistryError::DuplicateEmail)
        ));
        let third = registry
            .add(account(third_id, "three@example.com"))
            .unwrap();
        assert_eq!(third.email(), "three@example.com");
    }

    #[test]
    fn empty_email_accounts_are_counted_listed_and_removable_by_id() {
        let registry = AccountRegistry::new();
        let stored = registry.add(account(ID, "")).unwrap();
        assert_eq!(registry.len().unwrap(), 1);
        assert!(Arc::ptr_eq(&registry.accounts().unwrap()[0], &stored));
        assert!(registry.lookup_by_email("").unwrap().is_none());
        assert!(matches!(
            registry.remove_by_email(""),
            Err(RegistryError::EmptyEmail)
        ));
        assert!(Arc::ptr_eq(&registry.remove_by_id(ID).unwrap(), &stored));
        assert!(registry.is_empty().unwrap());
    }

    #[test]
    fn remove_updates_both_indexes_atomically() {
        let registry = AccountRegistry::new();
        let stored = registry.add(account(ID, "Mixed@Example.com")).unwrap();
        assert!(Arc::ptr_eq(
            &registry
                .lookup_by_email("mixed@example.COM")
                .unwrap()
                .unwrap(),
            &stored
        ));
        assert!(Arc::ptr_eq(
            &registry.remove_by_email("MIXED@example.com").unwrap(),
            &stored
        ));
        assert!(registry.lookup_sent_id(ID).unwrap().is_none());
        assert!(
            registry
                .lookup_by_email("mixed@example.com")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn debug_and_errors_do_not_disclose_credentials_or_email() {
        let private_account = account(ID, "private@example.com");
        let debug = format!("{private_account:?}");
        assert!(!debug.contains("001122"));
        assert!(!debug.contains("private@example.com"));

        let registry = AccountRegistry::new();
        registry.add(private_account).unwrap();
        let error = registry
            .add(account(ID, "private@example.com"))
            .unwrap_err();
        assert!(!format!("{error:?} {error}").contains("private@example.com"));
    }

    #[test]
    fn poisoned_registry_fails_closed() {
        let registry = Arc::new(AccountRegistry::new());
        let clone = Arc::clone(&registry);
        let _ = thread::spawn(move || {
            let _guard = clone.indexes.write().unwrap();
            panic!("poison registry for test");
        })
        .join();

        assert_eq!(registry.len(), Err(RegistryError::Poisoned));
        assert!(matches!(
            registry.lookup_sent_id(ID),
            Err(RegistryError::Poisoned)
        ));
        assert!(matches!(
            registry.add(account(ID, "new@example.com")),
            Err(RegistryError::Poisoned)
        ));
    }

    #[test]
    fn concurrent_add_lookup_and_remove_remains_consistent() {
        let registry = Arc::new(AccountRegistry::new());
        let mut workers = Vec::new();
        for worker in 0u8..8 {
            let registry = Arc::clone(&registry);
            workers.push(thread::spawn(move || {
                for item in 0u8..64 {
                    let mut user_id = ID;
                    user_id[0] = worker;
                    user_id[1] = item;
                    let email = format!("{worker}-{item}@example.com");
                    let stored = registry.add(account(user_id, &email)).unwrap();
                    let matched = registry.lookup_sent_id(user_id).unwrap().unwrap();
                    assert!(Arc::ptr_eq(matched.account(), &stored));
                    assert!(Arc::ptr_eq(
                        &registry.lookup_by_email(&email).unwrap().unwrap(),
                        &stored
                    ));
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(registry.len().unwrap(), 512);

        let accounts = registry.accounts().unwrap();
        for account in accounts {
            registry.remove_by_id(account.user_id()).unwrap();
        }
        assert!(registry.is_empty().unwrap());
    }
}
