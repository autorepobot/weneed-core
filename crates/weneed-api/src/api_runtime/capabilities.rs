// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Type availability is fixed when the runtime builds the bridge. A request
//! reads only its own listener policy and current host callback selection.
//! No configured node, credential, socket address or probe result belongs here.
use super::ApiEndpointState;
use std::sync::OnceLock;
use weneed_config_adapter::TunHostPlatform;
use weneed_config_adapter::creation::{self, Condition, CreationType, Requirement};

mod json;
mod operations;

pub(super) use operations::{Availability, Entry};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum Answer {
    Unknown = 0,
    Yes = 1,
    No = 2,
    NotApplicable = 3,
}

impl From<bool> for Answer {
    fn from(value: bool) -> Self {
        if value { Self::Yes } else { Self::No }
    }
}

impl Answer {
    fn both(self, other: Self) -> Self {
        match (self, other) {
            (Self::No, _) | (_, Self::No) => Self::No,
            (Self::Yes, Self::Yes) => Self::Yes,
            _ => Self::Unknown,
        }
    }
}

pub(super) struct Operation {
    pub(super) name: &'static str,
    pub(super) supported: Answer,
    pub(super) available: Answer,
    pub(super) permitted: Answer,
}

impl Operation {
    fn absent(name: &'static str) -> Self {
        Self {
            name,
            supported: Answer::No,
            available: Answer::NotApplicable,
            permitted: Answer::NotApplicable,
        }
    }
}

pub(super) struct Transport {
    pub(super) name: &'static str,
    pub(super) supported: Answer,
    pub(super) security: &'static [&'static str],
    pub(super) conditions: Box<[OptionLimit]>,
}

pub(super) struct OptionLimit {
    pub(super) spec: Condition,
    pub(super) supported: Answer,
}

pub(super) struct ObjectType {
    pub(super) name: &'static str,
    pub(super) supported: Answer,
    pub(super) built_in: bool,
    pub(super) transports: Box<[Transport]>,
    pub(super) conditions: Box<[OptionLimit]>,
    pub(super) platforms: Box<[&'static str]>,
}

pub(super) struct BuildCatalog {
    wireguard: Answer,
    pub(super) json_types: OnceLock<String>,
    pub(super) proto_types: OnceLock<Vec<u8>>,
    pub(super) inbounds: Box<[ObjectType]>,
    pub(super) outbounds: Box<[ObjectType]>,
    pub(super) groups: Box<[ObjectType]>,
    pub(super) endpoints: Box<[ObjectType]>,
}

fn platform_name(platform: TunHostPlatform) -> &'static str {
    match platform {
        TunHostPlatform::Linux => "linux",
        TunHostPlatform::Android => "android",
        TunHostPlatform::Windows => "windows",
        TunHostPlatform::MacOs => "macos",
        TunHostPlatform::FreeBsd => "freebsd",
        TunHostPlatform::Ios => "ios",
        TunHostPlatform::Other => "other",
    }
}

impl BuildCatalog {
    pub(super) fn new(support: Option<fn(Requirement) -> bool>) -> Self {
        let ask = |requirement| support.map_or(Answer::Unknown, |f| f(requirement).into());
        let resolve = |spec: Condition, supported: Answer| OptionLimit {
            supported: supported.both(ask(spec.requirement)),
            spec,
        };
        let types = |entries: &[CreationType], inbound: bool| {
            entries
                .iter()
                .map(|entry| {
                    let supported = ask(entry.requirement);
                    let transports = entry
                        .carriers
                        .iter()
                        .map(|transport| {
                            let carrier = supported.both(ask(transport.requirement));
                            Transport {
                                name: transport.name,
                                supported: carrier,
                                security: transport.security,
                                conditions: transport
                                    .conditions(inbound)
                                    .into_iter()
                                    .map(|spec| resolve(spec, carrier))
                                    .collect(),
                            }
                        })
                        .collect();
                    ObjectType {
                        name: entry.name,
                        supported,
                        built_in: entry.built_in,
                        transports,
                        conditions: entry
                            .conditions(inbound, support)
                            .iter()
                            .copied()
                            .map(|spec| resolve(spec, supported))
                            .collect(),
                        platforms: entry
                            .requirement
                            .platforms()
                            .iter()
                            .copied()
                            .map(platform_name)
                            .collect(),
                    }
                })
                .collect()
        };
        Self {
            wireguard: ask(creation::WIREGUARD_TYPE.requirement),
            json_types: OnceLock::new(),
            proto_types: OnceLock::new(),
            inbounds: types(creation::INBOUNDS, true),
            outbounds: types(creation::OUTBOUNDS, false),
            groups: types(creation::GROUPS, false),
            endpoints: types(creation::ENDPOINTS, false),
        }
    }
}

pub(super) struct Snapshot<'a> {
    pub(super) types: &'a BuildCatalog,
    entry: Entry,
    availability: Availability,
}

impl<'a> Snapshot<'a> {
    pub(super) fn capture(listener: &'a ApiEndpointState) -> Self {
        // Supporting a JSON type does not expose a standalone creation API.
        // The admission checks on actual operations remain authoritative.
        Self {
            types: &listener.bridge.catalog,
            entry: Entry::of(listener),
            availability: listener.bridge.availability(),
        }
    }

    pub(super) fn operations(&self) -> impl Iterator<Item = Operation> {
        operations::catalog(self.entry, self.availability, self.types)
    }
}
