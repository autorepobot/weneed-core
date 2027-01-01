// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Separate candidate discovery from exact Wintun ownership verification.
use crate::ordinal::OrdinalName;
use crate::{AdapterIdentity, CreateOptions, CreationReceipt};
use std::io;

#[cfg(test)]
mod tests;

pub(crate) fn require_available(
    inventory: &[AdapterIdentity],
    options: &CreateOptions,
) -> io::Result<()> {
    let requested = OrdinalName::encode(&options.name)?;
    for item in inventory {
        if item.guid == options.guid || requested.matches(&OrdinalName::encode(&item.name)?)? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "requested TUN identity already exists",
            ));
        }
    }
    Ok(())
}

fn matches_receipt(item: &AdapterIdentity, receipt: &CreationReceipt) -> bool {
    item.guid == receipt.guid
        && item.name == receipt.name
        && item.luid == receipt.luid
        && item.interface_index == receipt.interface_index
}

pub(crate) fn owned_adapter_present(
    inventory: &[AdapterIdentity],
    receipt: &CreationReceipt,
) -> io::Result<bool> {
    let requested = OrdinalName::encode(&receipt.name)?;
    let mut found = false;
    for item in inventory {
        if item.guid != receipt.guid && !requested.matches(&OrdinalName::encode(&item.name)?)? {
            continue;
        }
        if found || !matches_receipt(item, receipt) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "recovered adapter identity is ambiguous or changed",
            ));
        }
        found = true;
    }
    Ok(found)
}
