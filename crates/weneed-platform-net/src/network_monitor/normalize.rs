// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded network state reconciliation. Complete replaces, Partial merges,
//! Unknown retains facts but cannot publish. Only a current view is retained.
use super::{Completeness, FactScope, Observation, ScopeSnapshot};
#[cfg(any(windows, test))]
use crate::NetworkAdmissionError;
use crate::{
    ConfirmedBindingLoss, NetworkInterfaceIdentity, NetworkPath, NetworkSourceError,
    NetworkSourceSnapshot, PathId,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Default)]
pub struct NetworkFactReducer {
    epoch: u64,
    sequence: u64,
    scopes: BTreeMap<FactScope, ScopeSnapshot>,
    complete_scopes: BTreeSet<FactScope>,
    fixed: Option<FixedIpv4Selection>,
    follow: Option<FollowSystemIpv4Selection>,
}

#[derive(Clone)]
struct FixedIpv4Selection {
    identity: NetworkInterfaceIdentity,
    local: Ipv4Addr,
    interface_usable: bool,
    address_usable: bool,
    confirmed_loss: Option<ConfirmedBindingLoss>,
}

#[derive(Clone)]
struct FollowSystemIpv4Selection {
    tun_interface_indices: Vec<u32>,
    default_ipv4: Option<PathId>,
    paths: BTreeMap<PathId, NetworkPath>,
    // A source-wide allocator makes an evicted/reappearing identity fresh
    // without retaining every interface that has ever existed.
    next_incarnation: u64,
    confirmed_losses: Vec<ConfirmedBindingLoss>,
}

impl NetworkFactReducer {
    #[cfg(test)]
    pub(super) fn follow_system_ipv4(
        &mut self,
        tun_interface_index: u32,
    ) -> Result<(), NetworkAdmissionError> {
        self.follow_system_ipv4_excluding(&[tun_interface_index])
    }

    #[cfg(any(windows, test))]
    pub(super) fn follow_system_ipv4_excluding(
        &mut self,
        tun_interface_indices: &[u32],
    ) -> Result<(), NetworkAdmissionError> {
        if tun_interface_indices.is_empty()
            || tun_interface_indices
                .iter()
                .any(|&idx| idx == 0 || idx > 0x00ff_ffff)
            || self.fixed.is_some()
            || self.follow.is_some()
        {
            return Err(NetworkAdmissionError::InvalidSource);
        }
        self.follow = Some(FollowSystemIpv4Selection {
            tun_interface_indices: tun_interface_indices.to_vec(),
            default_ipv4: None,
            paths: BTreeMap::new(),
            next_incarnation: 0,
            confirmed_losses: Vec::new(),
        });
        Ok(())
    }

    #[cfg(any(windows, test))]
    pub(super) fn selection_knowledge_required(&self) -> bool {
        self.follow.is_some()
    }

    #[cfg(any(windows, test))]
    pub(super) fn selected_path(&self) -> Option<NetworkPath> {
        self.follow.as_ref().and_then(|follow| {
            follow
                .default_ipv4
                .and_then(|id| follow.paths.get(&id))
                .cloned()
        })
    }

    /// Pins an actual, currently usable interface/address pair from a complete
    /// native observation. No index lookup is repeated to silently repin it.
    #[cfg(any(windows, test))]
    pub(super) fn pin_fixed_ipv4(
        &mut self,
        interface_index: u32,
        local: Ipv4Addr,
    ) -> Result<NetworkInterfaceIdentity, NetworkAdmissionError> {
        if interface_index == 0
            || interface_index > 0x00ff_ffff
            || local.is_unspecified()
            || local.is_multicast()
            || local.is_broadcast()
            || self.fixed.is_some()
        {
            return Err(NetworkAdmissionError::InvalidSource);
        }
        let interfaces = self
            .scopes
            .get(&FactScope::Interface)
            .filter(|scope| scope.completeness == Completeness::Complete)
            .ok_or(NetworkAdmissionError::Source(
                NetworkSourceError::Incomplete,
            ))?;
        let mut matching = interfaces.facts.values().filter(|fact| {
            fact.get("if_index")
                .and_then(|value| value.parse::<u32>().ok())
                == Some(interface_index)
        });
        let interface = matching
            .next()
            .ok_or(NetworkAdmissionError::FixedInterfaceUnavailable)?;
        if matching.next().is_some() {
            return Err(NetworkAdmissionError::InvalidSource);
        }
        if interface.get("oper_status").map(String::as_str) != Some("1") {
            return Err(NetworkAdmissionError::FixedInterfaceUnavailable);
        }
        let luid = parse_luid(interface).map_err(|_| NetworkAdmissionError::InvalidSource)?;
        let guid = interface
            .get("guid")
            .filter(|guid| valid_guid(guid))
            .ok_or(NetworkAdmissionError::InvalidSource)?
            .to_ascii_lowercase();
        if luid == 0 {
            return Err(NetworkAdmissionError::InvalidSource);
        }
        let (snapshot, _) = normalize(&self.scopes, self.epoch, self.sequence, None)
            .map_err(|_| NetworkAdmissionError::InvalidSource)?;
        if !snapshot
            .paths
            .iter()
            .any(|path| path.id == PathId(luid) && path.available && path_has_address(path, local))
        {
            return Err(NetworkAdmissionError::FixedSourceAddressUnavailable);
        }
        let identity = NetworkInterfaceIdentity {
            interface_index,
            luid,
            guid,
            incarnation: 1,
            source_epoch: self.epoch,
        };
        self.fixed = Some(FixedIpv4Selection {
            identity: identity.clone(),
            local,
            interface_usable: true,
            address_usable: true,
            confirmed_loss: None,
        });
        Ok(identity)
    }

    #[cfg(any(windows, test))]
    pub(super) fn fixed_identity(&self) -> Option<NetworkInterfaceIdentity> {
        self.fixed.as_ref().map(|fixed| fixed.identity.clone())
    }

    #[cfg(any(windows, test))]
    pub(super) fn confirmed_binding_loss(&self) -> Option<ConfirmedBindingLoss> {
        self.follow.as_ref().map_or_else(
            || {
                self.fixed
                    .as_ref()
                    .and_then(|fixed| fixed.confirmed_loss.clone())
            },
            |follow| follow.confirmed_losses.first().cloned(),
        )
    }

    #[cfg(any(windows, test))]
    pub(super) fn confirmed_binding_losses(&self) -> Vec<ConfirmedBindingLoss> {
        self.follow.as_ref().map_or_else(
            || self.confirmed_binding_loss().into_iter().collect(),
            |follow| follow.confirmed_losses.clone(),
        )
    }

    // Trust each queried scope only for facts it actually establishes. A
    // different Unknown scope can suppress publication without erasing a
    // confirmed break in this interface/source binding's continuity.
    fn record_fixed_binding_knowledge(
        &mut self,
        scope: &ScopeSnapshot,
    ) -> Result<(), NetworkSourceError> {
        if scope.completeness == Completeness::Unknown {
            return Ok(());
        }
        let Some(fixed) = &mut self.fixed else {
            return Ok(());
        };
        match scope.scope {
            FactScope::Interface => {
                for (key, interface) in &scope.facts {
                    validate_fixed_interface_fact(key, interface)?;
                }
                let selected = scope
                    .facts
                    .get(&format!("luid:{:016x}", fixed.identity.luid));
                let conflict = scope.facts.values().any(|interface| {
                    interface
                        .get("if_index")
                        .and_then(|index| index.parse::<u32>().ok())
                        == Some(fixed.identity.interface_index)
                        && !matches_interface_identity(interface, &fixed.identity)
                });
                if conflict {
                    fixed.interface_usable = false;
                } else if let Some(interface) = selected {
                    fixed.interface_usable = matches_interface_identity(interface, &fixed.identity)
                        && interface.get("oper_status").map(String::as_str) == Some("1");
                } else if scope.completeness == Completeness::Complete {
                    fixed.interface_usable = false;
                }
            }
            FactScope::Address => {
                let mut matched = false;
                let mut usable = true;
                for address in scope
                    .facts
                    .values()
                    .filter(|address| address.get("family").map(String::as_str) == Some("2"))
                {
                    let luid = parse_luid(address).map_err(|_| NetworkSourceError::Invalid)?;
                    if luid != fixed.identity.luid {
                        continue;
                    }
                    let actual = address
                        .get("address")
                        .and_then(|address| address.parse::<Ipv4Addr>().ok())
                        .ok_or(NetworkSourceError::Invalid)?;
                    if actual != fixed.local {
                        continue;
                    }
                    matched = true;
                    let dad = address
                        .get("dad_state")
                        .and_then(|dad| dad.parse::<u32>().ok())
                        .ok_or(NetworkSourceError::Invalid)?;
                    let valid = match address.get("valid_lifetime_nonzero").map(String::as_str) {
                        None | Some("true") => true,
                        Some("false") => false,
                        Some(_) => return Err(NetworkSourceError::Invalid),
                    };
                    usable &= matches!(dad, 3 | 4) && valid;
                }
                if matched {
                    fixed.address_usable = usable;
                } else if scope.completeness == Completeness::Complete {
                    fixed.address_usable = false;
                }
            }
            _ => {}
        }
        if !fixed.interface_usable || !fixed.address_usable {
            fixed
                .confirmed_loss
                .get_or_insert_with(|| ConfirmedBindingLoss {
                    interface_identity: fixed.identity.clone(),
                    local_address: fixed.local,
                    source_epoch: self.epoch,
                    observed_sequence: self.sequence,
                });
        }
        Ok(())
    }

    fn record_follow_binding_knowledge(
        &mut self,
        scope: &ScopeSnapshot,
    ) -> Result<(), NetworkSourceError> {
        if scope.completeness == Completeness::Unknown {
            return Ok(());
        }
        let Some(follow) = &mut self.follow else {
            return Ok(());
        };
        let previous_paths = follow.paths.clone();
        match scope.scope {
            FactScope::Interface => {
                for (key, interface) in &scope.facts {
                    validate_fixed_interface_fact(key, interface)?;
                }
                for path in previous_paths.values() {
                    let Some(identity) = path.interface_identity() else {
                        return Err(NetworkSourceError::Invalid);
                    };
                    let selected = scope.facts.get(&format!("luid:{:016x}", identity.luid));
                    let conflict = scope.facts.values().any(|interface| {
                        interface
                            .get("if_index")
                            .and_then(|index| index.parse::<u32>().ok())
                            == Some(identity.interface_index)
                            && !matches_interface_identity(interface, identity)
                    });
                    let lost = conflict
                        || selected.is_some_and(|interface| {
                            !matches_interface_identity(interface, identity)
                                || interface.get("oper_status").map(String::as_str) != Some("1")
                        })
                        || selected.is_none() && scope.completeness == Completeness::Complete;
                    if lost {
                        for address in binding_addresses(path) {
                            record_follow_loss(follow, path, address, self.epoch, self.sequence)?;
                        }
                    }
                }
            }
            FactScope::Address => {
                let mut address_usability = BTreeMap::<(u64, Ipv4Addr), bool>::new();
                for address in scope
                    .facts
                    .values()
                    .filter(|address| address.get("family").map(String::as_str) == Some("2"))
                {
                    let luid = parse_luid(address).map_err(|_| NetworkSourceError::Invalid)?;
                    let actual = address
                        .get("address")
                        .and_then(|address| address.parse::<Ipv4Addr>().ok())
                        .ok_or(NetworkSourceError::Invalid)?;
                    let dad = address
                        .get("dad_state")
                        .and_then(|dad| dad.parse::<u32>().ok())
                        .ok_or(NetworkSourceError::Invalid)?;
                    let valid = match address.get("valid_lifetime_nonzero").map(String::as_str) {
                        None | Some("true") => true,
                        Some("false") => false,
                        Some(_) => return Err(NetworkSourceError::Invalid),
                    };
                    let usable = matches!(dad, 3 | 4) && valid;
                    address_usability
                        .entry((luid, actual))
                        .and_modify(|current| *current &= usable)
                        .or_insert(usable);
                }
                for path in previous_paths.values() {
                    for address in binding_addresses(path) {
                        let identity = path
                            .interface_identity()
                            .ok_or(NetworkSourceError::Invalid)?;
                        let matches = address_usability.get(&(identity.luid, address));
                        if matches == Some(&false)
                            || matches.is_none() && scope.completeness == Completeness::Complete
                        {
                            record_follow_loss(follow, path, address, self.epoch, self.sequence)?;
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Applies one serialized observation. State contains no event history.
    /// # Errors
    /// Rejects late epochs/sequences, Unknown required scopes, or missing full
    /// baseline; overflow recovery requires all scopes Complete in this query.
    pub fn apply(
        &mut self,
        observation: Observation,
        require_complete: bool,
    ) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        let mut staged = self.clone();
        let mut merged = false;
        let result = staged.apply_inner(observation, require_complete, &mut merged);
        // Unknown and incomplete baseline observations retain knowledge. Invalid
        // syntax, duplicates, or capacity failure never poison a later update.
        if result.is_ok() || merged && !matches!(result, Err(NetworkSourceError::Invalid)) {
            *self = staged;
        }
        result
    }

    fn apply_inner(
        &mut self,
        observation: Observation,
        require_complete: bool,
        merged: &mut bool,
    ) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        if observation.epoch == 0
            || observation.sequence == 0
            || observation.epoch < self.epoch
            || (observation.epoch == self.epoch && observation.sequence <= self.sequence)
        {
            return Err(NetworkSourceError::Invalid);
        }
        if observation.epoch > self.epoch {
            self.scopes.clear();
            self.complete_scopes.clear();
            self.epoch = observation.epoch;
        }
        self.sequence = observation.sequence;
        if let Some(follow) = &mut self.follow {
            follow.confirmed_losses.clear();
        }
        let required = [
            FactScope::Interface,
            FactScope::Address,
            FactScope::Route,
            FactScope::Resolver,
        ];
        let complete_observation = required.iter().all(|required| {
            observation.scopes.iter().any(|scope| {
                scope.scope == *required && scope.completeness == Completeness::Complete
            })
        });
        let mut seen = BTreeSet::new();
        for scope in observation.scopes {
            if !seen.insert(scope.scope) {
                return Err(NetworkSourceError::Invalid);
            }
            self.record_fixed_binding_knowledge(&scope)?;
            self.record_follow_binding_knowledge(&scope)?;
            self.merge_scope(scope)?;
        }
        *merged = true;
        if required.iter().any(|required| {
            self.scopes
                .get(required)
                .is_some_and(|scope| scope.completeness == Completeness::Unknown)
        }) {
            return Err(NetworkSourceError::Unknown);
        }
        if required
            .iter()
            .any(|required| !self.complete_scopes.contains(required))
        {
            return Err(NetworkSourceError::Incomplete);
        }
        if require_complete && !complete_observation {
            return Err(NetworkSourceError::Discontinuous);
        }
        let follow_options = self
            .follow
            .as_ref()
            .map(|follow| (follow.tun_interface_indices.as_slice(), true));
        let snapshot = normalize(&self.scopes, self.epoch, self.sequence, follow_options)
            .map(|(snapshot, _)| snapshot)
            .map_err(|_| NetworkSourceError::Invalid)?;
        self.project_fixed_ipv4(snapshot)
    }

    fn project_fixed_ipv4(
        &mut self,
        mut snapshot: NetworkSourceSnapshot,
    ) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        if let Some(fixed) = &mut self.fixed {
            let selected = self.scopes.get(&FactScope::Interface).and_then(|scope| {
                scope
                    .facts
                    .get(&format!("luid:{:016x}", fixed.identity.luid))
            });
            // Partial observations cannot prove deletion of the old LUID, but
            // a positively observed different identity using its index makes
            // that old binding unsafe even while both facts remain retained.
            let index_conflict = self.scopes.get(&FactScope::Interface).is_some_and(|scope| {
                scope.facts.values().any(|interface| {
                    interface
                        .get("if_index")
                        .and_then(|value| value.parse::<u32>().ok())
                        == Some(fixed.identity.interface_index)
                        && !matches_interface_identity(interface, &fixed.identity)
                })
            });
            let present = !index_conflict
                && selected.is_some_and(|interface| {
                    matches_interface_identity(interface, &fixed.identity)
                });
            let available = present
                && fixed.interface_usable
                && fixed.address_usable
                && snapshot.paths.iter().any(|path| {
                    path.id == PathId(fixed.identity.luid)
                        && path.available
                        && path_has_address(path, fixed.local)
                });
            if available && fixed.confirmed_loss.is_some() {
                fixed.identity.incarnation = fixed
                    .identity
                    .incarnation
                    .checked_add(1)
                    .ok_or(NetworkSourceError::Invalid)?;
                fixed.confirmed_loss = None;
            }
            fixed.identity.source_epoch = self.epoch;
            let path = NetworkPath::new(PathId(fixed.identity.luid), Some(fixed.local.into()))
                .with_available(available)
                .with_interface_identity(fixed.identity.clone());
            snapshot.default_ipv4 = available.then_some(path.id);
            snapshot.paths = vec![path];
            let resolvers = self
                .scopes
                .get(&FactScope::Resolver)
                .map_or_else(BTreeMap::new, |scope| {
                    scope
                        .facts
                        .iter()
                        .filter(|(_, fact)| parse_luid(fact).ok() == Some(fixed.identity.luid))
                        .map(|(key, fact)| (key.clone(), fact.clone()))
                        .collect()
                });
            snapshot.resolver_view = hash_resolver(&resolvers);
        }
        if self.follow.is_some() {
            self.project_follow_system_ipv4(snapshot)
        } else {
            Ok(snapshot)
        }
    }
    fn project_follow_system_ipv4(
        &mut self,
        mut snapshot: NetworkSourceSnapshot,
    ) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        let epoch = self.epoch;
        let follow = self.follow.as_mut().ok_or(NetworkSourceError::Invalid)?;
        let mut bindings = 0_usize;
        for path in &snapshot.paths {
            bindings = bindings.saturating_add(binding_addresses(path).len());
            if bindings > crate::network_authority::MAX_CONFIRMED_BINDING_LOSSES {
                // Every admitted binding must fit in one atomic negative-fact
                // batch, including an observation that loses all interfaces.
                return Err(NetworkSourceError::Incomplete);
            }
        }
        let mut projected = BTreeMap::new();
        for path in snapshot.paths.drain(..) {
            let mut identity = path
                .interface_identity()
                .cloned()
                .ok_or(NetworkSourceError::Invalid)?;
            let retained = follow.paths.get(&path.id).filter(|previous| {
                previous
                    .interface_identity()
                    .is_some_and(|previous_identity| {
                        previous_identity.interface_index == identity.interface_index
                            && previous_identity.guid.eq_ignore_ascii_case(&identity.guid)
                            && previous_identity.source_epoch == epoch
                    })
                    && (previous.available || !path.available)
            });
            identity.incarnation = if let Some(previous) = retained {
                previous
                    .interface_identity()
                    .ok_or(NetworkSourceError::Invalid)?
                    .incarnation
            } else {
                follow.next_incarnation = follow
                    .next_incarnation
                    .checked_add(1)
                    .ok_or(NetworkSourceError::Incomplete)?;
                follow.next_incarnation
            };
            identity.source_epoch = epoch;
            projected.insert(path.id, path.with_interface_identity(identity));
        }
        follow.paths = projected;
        follow.default_ipv4 = snapshot.default_ipv4;
        snapshot.paths = follow.paths.values().cloned().collect();
        let selected_luid = snapshot.default_ipv4.map(|id| id.0);
        let resolvers = self
            .scopes
            .get(&FactScope::Resolver)
            .map_or_else(BTreeMap::new, |scope| {
                scope
                    .facts
                    .iter()
                    .filter(|(_, fact)| {
                        selected_luid.is_some_and(|luid| parse_luid(fact).ok() == Some(luid))
                    })
                    .map(|(key, fact)| (key.clone(), fact.clone()))
                    .collect()
            });
        snapshot.resolver_view = hash_resolver(&resolvers);
        Ok(snapshot)
    }

    fn merge_scope(&mut self, mut scope: ScopeSnapshot) -> Result<(), NetworkSourceError> {
        const MAX_SCOPE_FACTS: usize = 65_536;
        if scope.scope == FactScope::Selection {
            return Ok(());
        }
        if scope.facts.len() > MAX_SCOPE_FACTS {
            return Err(NetworkSourceError::Incomplete);
        }
        match scope.completeness {
            Completeness::Complete => {
                self.complete_scopes.insert(scope.scope);
            }
            Completeness::Partial => {
                let mut facts = self
                    .scopes
                    .get(&scope.scope)
                    .map_or_else(BTreeMap::new, |previous| previous.facts.clone());
                let added = scope
                    .facts
                    .keys()
                    .filter(|key| !facts.contains_key(*key))
                    .count();
                if facts.len().saturating_add(added) > MAX_SCOPE_FACTS {
                    return Err(NetworkSourceError::Incomplete);
                }
                facts.append(&mut scope.facts);
                scope.facts = facts;
            }
            Completeness::Unknown => {
                scope.facts = self
                    .scopes
                    .get(&scope.scope)
                    .map_or_else(BTreeMap::new, |previous| previous.facts.clone());
            }
        }
        self.scopes.insert(scope.scope, scope);
        Ok(())
    }
}

fn binding_addresses(path: &NetworkPath) -> Vec<Ipv4Addr> {
    std::iter::once(path.local_address)
        .chain(path.additional_local_addresses().iter().copied().map(Some))
        .filter_map(|address| match address {
            Some(IpAddr::V4(address)) => Some(address),
            _ => None,
        })
        .collect()
}

fn record_follow_loss(
    follow: &mut FollowSystemIpv4Selection,
    path: &NetworkPath,
    address: Ipv4Addr,
    source_epoch: u64,
    observed_sequence: u64,
) -> Result<(), NetworkSourceError> {
    let identity = path
        .interface_identity()
        .ok_or(NetworkSourceError::Invalid)?;
    if !follow
        .confirmed_losses
        .iter()
        .any(|loss| loss.interface_identity.luid == identity.luid && loss.local_address == address)
    {
        if follow.confirmed_losses.len() >= crate::network_authority::MAX_CONFIRMED_BINDING_LOSSES {
            return Err(NetworkSourceError::Incomplete);
        }
        follow.confirmed_losses.push(ConfirmedBindingLoss {
            interface_identity: identity.clone(),
            local_address: address,
            source_epoch,
            observed_sequence,
        });
    }
    // Keep a confirmed break across an unpublished Unknown/Discontinuous
    // observation. Only current bindings are retained; there is no tombstone
    // table of every past interface. A later restoration gets a fresh stamp.
    if let Some(previous) = follow.paths.get_mut(&path.id)
        && previous.interface_identity() == Some(identity)
    {
        previous.remove_binding_address(address);
    }
    Ok(())
}

fn path_has_address(path: &NetworkPath, address: Ipv4Addr) -> bool {
    path.local_address == Some(address.into())
        || path.additional_local_addresses().contains(&address.into())
}

fn matches_interface_identity(
    interface: &BTreeMap<String, String>,
    identity: &NetworkInterfaceIdentity,
) -> bool {
    interface
        .get("if_index")
        .and_then(|value| value.parse::<u32>().ok())
        == Some(identity.interface_index)
        && interface
            .get("guid")
            .is_some_and(|guid| guid.eq_ignore_ascii_case(&identity.guid))
        && parse_luid(interface).ok() == Some(identity.luid)
}

fn validate_fixed_interface_fact(
    key: &str,
    interface: &BTreeMap<String, String>,
) -> Result<(), NetworkSourceError> {
    let luid = parse_luid(interface).map_err(|_| NetworkSourceError::Invalid)?;
    let index = interface
        .get("if_index")
        .and_then(|index| index.parse::<u32>().ok());
    let guid = interface.get("guid").filter(|guid| valid_guid(guid));
    let status = interface
        .get("oper_status")
        .and_then(|status| status.parse::<u32>().ok());
    if luid == 0
        || key != format!("luid:{luid:016x}")
        || index.is_none()
        || guid.is_none()
        || !status.is_some_and(|status| (1..=7).contains(&status))
    {
        return Err(NetworkSourceError::Invalid);
    }
    Ok(())
}

fn valid_guid(guid: &str) -> bool {
    guid.len() == 36
        && guid.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}
#[allow(
    clippy::too_many_lines,
    reason = "Bounded fact normalization, self-TUN exclusion and path identity projection share one deterministic pass"
)]
fn normalize(
    scopes: &BTreeMap<FactScope, ScopeSnapshot>,
    source_epoch: u64,
    accepted_sequence: u64,
    follow_options: Option<(&[u32], bool)>,
) -> Result<(NetworkSourceSnapshot, usize), String> {
    let complete = scopes
        .values()
        .filter(|scope| scope.scope != FactScope::Selection)
        .all(|scope| scope.completeness != Completeness::Unknown);
    if !complete {
        return Err("one or more network enumeration scopes are Unknown".into());
    }
    let by_scope = |wanted| {
        scopes
            .get(&wanted)
            .map(|scope| &scope.facts)
            .cloned()
            .unwrap_or_default()
    };
    let mut interfaces = by_scope(FactScope::Interface);
    let (excluded_indices, identities_required) = follow_options.unwrap_or((&[][..], false));
    let excluded_luids = interfaces
        .values()
        .filter(|fact| {
            fact.get("if_index")
                .and_then(|index| index.parse::<u32>().ok())
                .is_some_and(|index| excluded_indices.contains(&index))
        })
        .map(parse_luid)
        .collect::<Result<BTreeSet<_>, _>>()?;
    interfaces = without_excluded_luids(interfaces, &excluded_luids)?;
    let addresses = without_excluded_luids(by_scope(FactScope::Address), &excluded_luids)?;
    let routes = without_excluded_luids(by_scope(FactScope::Route), &excluded_luids)?;
    let resolvers = without_excluded_luids(by_scope(FactScope::Resolver), &excluded_luids)?;

    let mut conflicting_luids = BTreeSet::new();
    if identities_required {
        let mut index_owners = BTreeMap::new();
        for (key, interface) in &interfaces {
            validate_fixed_interface_fact(key, interface)
                .map_err(|_| "invalid FollowSystem interface identity".to_owned())?;
            let index = interface["if_index"]
                .parse::<u32>()
                .map_err(|_| "invalid FollowSystem interface index".to_owned())?;
            let luid = parse_luid(interface)?;
            if let Some(previous) = index_owners.insert(index, luid)
                && previous != luid
            {
                // Partial keeps omitted old facts, but a positively observed
                // new owner of their index cannot make either retained
                // identity a safe choice until the conflict is reconciled.
                conflicting_luids.insert(previous);
                conflicting_luids.insert(luid);
            }
        }
    }

    let mut candidates = BTreeMap::<u64, Vec<(bool, bool, String, Ipv4Addr)>>::new();
    let mut candidates_v6 = BTreeMap::<u64, Vec<(bool, bool, String, Ipv6Addr)>>::new();
    for (key, fact) in &addresses {
        let family = fact.get("family").map(String::as_str);
        if !matches!(family, Some("2" | "23")) {
            continue;
        }
        let luid = parse_luid(fact)?;
        let raw_addr = fact
            .get("address")
            .ok_or_else(|| "interface address fact has no address".to_owned())?;
        let status = interfaces
            .get(&format!("luid:{luid:016x}"))
            .and_then(|interface| interface.get("oper_status"))
            .map(String::as_str);
        let dad_state = fact
            .get("dad_state")
            .ok_or_else(|| "address has no DAD state".to_owned())?
            .parse::<u32>()
            .map_err(|error| format!("DAD state parse failed: {error}"))?;
        let valid_lifetime = match fact.get("valid_lifetime_nonzero").map(String::as_str) {
            // Earlier injected network observations did not carry this fact.
            None | Some("true") => true,
            Some("false") => false,
            Some(_) => return Err("invalid address lifetime-validity fact".into()),
        };
        let usable = matches!(dad_state, 3 | 4) && valid_lifetime;
        let unavailable = !(status == Some("1") && usable) || conflicting_luids.contains(&luid);
        if family == Some("2") {
            let address = raw_addr
                .parse::<Ipv4Addr>()
                .map_err(|error| format!("interface IPv4 parse failed: {error}"))?;
            if address.is_unspecified() {
                continue;
            }
            candidates.entry(luid).or_default().push((
                unavailable,
                dad_state != 4,
                key.clone(),
                address,
            ));
        } else {
            let address = raw_addr
                .parse::<Ipv6Addr>()
                .map_err(|error| format!("interface IPv6 parse failed: {error}"))?;
            if address.is_unspecified()
                || address.is_multicast()
                || address.is_unicast_link_local()
            {
                continue;
            }
            candidates_v6.entry(luid).or_default().push((
                unavailable,
                dad_state != 4,
                key.clone(),
                address,
            ));
        }
    }
    let mut paths = Vec::new();
    for (luid, mut addresses) in candidates {
        if identities_required {
            // A complete interface removal can precede an address refresh.
            // Retained address facts do not invent a new interface identity.
            if !interfaces.contains_key(&format!("luid:{luid:016x}")) {
                continue;
            }
            addresses = deduplicate_ip_candidates(addresses);
        }
        addresses.sort();
        let (unavailable, _, _, address) = addresses.remove(0);
        let mut additional_addresses: Vec<IpAddr> = addresses
            .into_iter()
            .filter_map(|(unavailable, _, _, address)| {
                (!unavailable).then_some(IpAddr::V4(address))
            })
            .collect();
        if let Some(mut v6_addrs) = candidates_v6.remove(&luid) {
            if identities_required {
                v6_addrs = deduplicate_ip_candidates(v6_addrs);
            }
            v6_addrs.sort();
            additional_addresses.extend(
                v6_addrs
                    .into_iter()
                    .filter_map(|(unavailable, _, _, addr)| {
                        (!unavailable).then_some(IpAddr::V6(addr))
                    }),
            );
        }
        let path = NetworkPath::new(PathId(luid), Some(IpAddr::V4(address)))
            .with_available(!unavailable)
            .with_additional_local_addresses(additional_addresses);
        let path = if identities_required {
            path.with_interface_identity(interface_identity(
                interfaces
                    .get(&format!("luid:{luid:016x}"))
                    .ok_or_else(|| "FollowSystem path lacks interface identity".to_owned())?,
                source_epoch,
            )?)
        } else {
            path
        };
        paths.push(path);
    }
    let default = default_route(&routes, &interfaces, &paths)?;
    let resolver_view = hash_resolver(&resolvers);
    let path_count = paths.len();
    Ok((
        NetworkSourceSnapshot {
            source_epoch,
            accepted_sequence,
            default_ipv4: default,
            paths,
            resolver_view,
        },
        path_count,
    ))
}

fn deduplicate_ip_candidates<T: Ord>(
    entries: Vec<(bool, bool, String, T)>,
) -> Vec<(bool, bool, String, T)> {
    let mut unique = BTreeMap::<T, (bool, bool, String)>::new();
    for (unavailable, deprecated, key, address) in entries {
        unique
            .entry(address)
            .and_modify(|state| {
                state.0 |= unavailable;
                state.1 &= deprecated;
                if key < state.2 {
                    state.2.clone_from(&key);
                }
            })
            .or_insert((unavailable, deprecated, key));
    }
    unique
        .into_iter()
        .map(|(address, (unavailable, deprecated, key))| {
            (unavailable, deprecated, key, address)
        })
        .collect()
}

fn default_route(
    routes: &BTreeMap<String, BTreeMap<String, String>>,
    interfaces: &BTreeMap<String, BTreeMap<String, String>>,
    paths: &[NetworkPath],
) -> Result<Option<PathId>, String> {
    let mut defaults = Vec::new();
    for (key, fact) in routes {
        if fact.get("destination").map(String::as_str) != Some("0.0.0.0")
            || fact.get("destination_prefix_length").map(String::as_str) != Some("0")
        {
            continue;
        }
        let luid = parse_luid(fact)?;
        if !paths
            .iter()
            .any(|path| path.id == PathId(luid) && path.available)
        {
            continue;
        }
        let metric = fact
            .get("metric")
            .ok_or_else(|| "default route fact has no metric".to_owned())?
            .parse::<u32>()
            .map_err(|error| format!("route metric parse failed: {error}"))?;
        let interface_metric = interfaces
            .get(&format!("luid:{luid:016x}"))
            .and_then(|interface| interface.get("ipv4_metric"))
            .ok_or_else(|| "default route interface has no IPv4 metric".to_owned())?
            .parse::<u32>()
            .map_err(|error| format!("interface metric parse failed: {error}"))?;
        defaults.push((
            u64::from(metric) + u64::from(interface_metric),
            key.clone(),
            luid,
        ));
    }
    defaults.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.cmp(&right.1))
            .then_with(|| left.2.cmp(&right.2))
    });
    Ok(defaults.first().map(|(_, _, luid)| PathId(*luid)))
}

fn without_excluded_luids(
    facts: BTreeMap<String, BTreeMap<String, String>>,
    excluded: &BTreeSet<u64>,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, String> {
    if excluded.is_empty() {
        return Ok(facts);
    }
    let mut retained = BTreeMap::new();
    for (key, fact) in facts {
        if !excluded.contains(&parse_luid(&fact)?) {
            retained.insert(key, fact);
        }
    }
    Ok(retained)
}

fn interface_identity(
    fact: &BTreeMap<String, String>,
    source_epoch: u64,
) -> Result<NetworkInterfaceIdentity, String> {
    let luid = parse_luid(fact)?;
    let interface_index = fact
        .get("if_index")
        .and_then(|index| index.parse::<u32>().ok())
        .filter(|index| *index != 0 && *index <= 0x00ff_ffff)
        .ok_or_else(|| "invalid FollowSystem interface index".to_owned())?;
    let guid = fact
        .get("guid")
        .filter(|guid| valid_guid(guid))
        .ok_or_else(|| "invalid FollowSystem interface GUID".to_owned())?
        .to_ascii_lowercase();
    if luid == 0 {
        return Err("invalid FollowSystem LUID".into());
    }
    Ok(NetworkInterfaceIdentity {
        interface_index,
        luid,
        guid,
        incarnation: 1,
        source_epoch,
    })
}

fn parse_luid(fact: &BTreeMap<String, String>) -> Result<u64, String> {
    u64::from_str_radix(
        fact.get("luid")
            .ok_or_else(|| "interface fact has no LUID".to_owned())?,
        16,
    )
    .map_err(|error| format!("interface LUID parse failed: {error}"))
}

fn hash_resolver(facts: &BTreeMap<String, BTreeMap<String, String>>) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for (key, fact) in facts {
        for byte in key.bytes().chain([0xff]) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        for (name, value) in fact {
            for byte in name
                .bytes()
                .chain([0xfe])
                .chain(value.bytes())
                .chain([0xff])
            {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    hash
}

#[cfg(test)]
#[path = "../unit_tests/inline/network_monitor_normalize_tests.rs"]
mod tests;
