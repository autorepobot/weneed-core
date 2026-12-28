// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Compare mutations against a flat prefix list. The model uses ordinary
//! masks and scans every prefix, independently of Patricia traversal.

use super::{AllowedIpsTable, RadixNode, WgCidr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug)]
enum Action {
    Add,
    Replace,
    Abandon,
    Remove,
}

type Rows = Vec<(WgCidr, u32)>;

fn mask(rule: WgCidr) -> Option<WgCidr> {
    match rule {
        WgCidr::V4 { network, prefix } if prefix <= 32 => Some(WgCidr::V4 {
            network: if prefix == 0 {
                0
            } else {
                network & (u32::MAX << (32 - prefix))
            },
            prefix,
        }),
        WgCidr::V6 { network, prefix } if prefix <= 128 => Some(WgCidr::V6 {
            network: if prefix == 0 {
                0
            } else {
                network & (u128::MAX << (128 - prefix))
            },
            prefix,
        }),
        _ => None,
    }
}

fn best(rows: &[(WgCidr, u32)], ip: IpAddr) -> Option<u32> {
    rows.iter()
        .filter_map(|&(rule, id)| {
            let (hit, width) = match (rule, ip) {
                (WgCidr::V4 { network, prefix }, IpAddr::V4(ip)) => {
                    let addr = u32::from_be_bytes(ip.octets());
                    (
                        prefix == 0 || (network >> (32 - prefix)) == (addr >> (32 - prefix)),
                        prefix,
                    )
                }
                (WgCidr::V6 { network, prefix }, IpAddr::V6(ip)) => {
                    let addr = u128::from_be_bytes(ip.octets());
                    (
                        prefix == 0 || (network >> (128 - prefix)) == (addr >> (128 - prefix)),
                        prefix,
                    )
                }
                _ => return None,
            };
            hit.then_some((width, id))
        })
        .max_by_key(|&(width, _)| width)
        .map(|(_, id)| id)
}

fn collect(node: Option<&RadixNode>, ipv6: bool, rows: &mut Rows) -> Result<(), String> {
    let Some(node) = node else { return Ok(()) };
    let prefix = u8::try_from(node.prefix).map_err(|e| e.to_string())?;
    assert!(prefix <= if ipv6 { 128 } else { 32 });
    if let Some(id) = node.peer_id {
        let rule = if ipv6 {
            WgCidr::V6 {
                network: node.bits,
                prefix,
            }
        } else {
            let network = u32::try_from(node.bits >> 96).map_err(|e| e.to_string())?;
            assert_eq!(node.bits, u128::from(network) << 96);
            WgCidr::V4 { network, prefix }
        };
        assert_eq!(mask(rule), Some(rule));
        rows.push((rule, id));
    } else {
        assert!(node.left.is_some() && node.right.is_some());
    }
    for child in [node.left.as_deref(), node.right.as_deref()]
        .into_iter()
        .flatten()
    {
        assert!(node.prefix < child.prefix);
        collect(Some(child), ipv6, rows)?;
    }
    Ok(())
}

fn verify(table: &AllowedIpsTable, rows: &[(WgCidr, u32)], extra: &[WgCidr]) -> Result<(), String> {
    let mut observed = Vec::new();
    collect(table.v4_root.as_deref(), false, &mut observed)?;
    collect(table.v6_root.as_deref(), true, &mut observed)?;
    observed.sort_unstable();
    assert_eq!(observed.as_slice(), rows);
    let cases = rows
        .iter()
        .map(|&(rule, _)| rule)
        .chain(extra.iter().copied());
    for item in cases {
        let address = match item {
            WgCidr::V4 { network, .. } => IpAddr::V4(Ipv4Addr::from(network.to_be_bytes())),
            WgCidr::V6 { network, .. } => IpAddr::V6(Ipv6Addr::from(network.to_be_bytes())),
        };
        let expected = best(rows, address);
        assert_eq!(table.lookup(address), expected, "lookup for {address}");
        if let Some(owner) = expected {
            assert!(table.allows_source(owner, address));
            assert!(!table.allows_source(owner + 1, address));
        }
    }
    Ok(())
}

#[derive(Default)]
struct Model {
    table: AllowedIpsTable,
    rows: Rows,
    rejected: usize,
    committed: usize,
}

impl Model {
    fn apply(&mut self, action: Action, peer: u32, input: &[WgCidr]) -> Result<(), String> {
        let mut probes: Vec<_> = self.rows.iter().map(|&(rule, _)| rule).collect();
        probes.extend_from_slice(input);
        let mut normalized: Vec<_> = input.iter().filter_map(|&p| mask(p)).collect();
        let valid = normalized.len() == input.len() && !input.is_empty();
        normalized.sort_unstable();
        normalized.dedup();
        let collision = self
            .rows
            .iter()
            .any(|&(rule, owner)| owner != peer && normalized.contains(&rule));
        let expected = valid && !collision;
        match action {
            Action::Remove => {
                self.table.remove_peer(peer);
                self.rows.retain(|&(_, owner)| owner != peer);
            }
            Action::Add => {
                let inserted = self.table.insert_peer_cidrs(peer, input);
                assert_eq!(inserted.is_ok(), expected, "{action:?} {peer}: {input:?}");
                if let Ok(actual) = inserted {
                    assert_eq!(actual, normalized);
                    self.rows
                        .extend(actual.into_iter().map(|rule| (rule, peer)));
                }
            }
            Action::Replace | Action::Abandon => {
                let result = self.table.prepare_replacement(peer, input);
                assert_eq!(result.is_ok(), expected, "{action:?} {peer}: {input:?}");
                if let Ok(pending) = result {
                    if matches!(action, Action::Replace) {
                        pending.commit();
                        self.rows.retain(|&(_, owner)| owner != peer);
                        self.rows
                            .extend(normalized.into_iter().map(|rule| (rule, peer)));
                        self.committed += 1;
                    } else {
                        drop(pending);
                    }
                }
            }
        }
        if !expected && !matches!(action, Action::Remove) {
            self.rejected += 1;
        }
        self.rows.sort_unstable();
        self.rows.dedup();
        verify(&self.table, &self.rows, &probes)
    }
}

fn v4(network: u32, prefix: u8) -> WgCidr {
    WgCidr::V4 { network, prefix }
}

fn v6(network: u128, prefix: u8) -> WgCidr {
    WgCidr::V6 { network, prefix }
}

#[test]
fn dropping_a_prepared_change_or_rejecting_a_batch_preserves_both_families() -> Result<(), String> {
    let mut model = Model::default();
    let network = 0x2001_0db8_u128 << 96;
    let host = [v4(0xc000_0207, 32), v6(network | 7, 128)];
    let parent = [v4(0xc000_0200, 24), v6(network, 64)];
    model.apply(Action::Add, 1, &host)?;
    model.apply(Action::Add, 2, &[v4(1, 0), v6(7, 0)])?;
    model.apply(Action::Add, 3, &parent)?;
    model.apply(Action::Abandon, 3, &[v4(0xc000_0200, 25), v6(network, 96)])?;
    model.apply(Action::Replace, 3, &[v4(0xcb00_7100, 24), host[1]])?;
    model.apply(
        Action::Replace,
        3,
        &[v6(network | 3, 127), v4(0xc000_0200, 33)],
    )?;
    model.apply(Action::Replace, 3, &[v4(0xcb00_7100, 24), v6(network, 129)])?;
    model.apply(Action::Replace, 3, &[])?;
    model.apply(Action::Add, 3, &[v6(network, 80), host[0]])?;
    model.apply(
        Action::Replace,
        3,
        &[parent[0], parent[0], v6(network | 1, 80)],
    )?;
    model.apply(Action::Remove, 1, &host)?;
    model.apply(Action::Remove, 3, &parent)?;
    model.apply(Action::Remove, 2, &host)?;
    assert_eq!(model.rejected, 5);
    assert_eq!(model.committed, 1);
    assert_eq!(model.table.lookup(Ipv4Addr::LOCALHOST.into()), None);
    assert_eq!(model.table.lookup(Ipv6Addr::LOCALHOST.into()), None);
    Ok(())
}

#[test]
fn deterministic_dual_stack_changes_match_a_flat_longest_prefix_model() -> Result<(), String> {
    let mut model = Model::default();
    let widths4 = [0, 1, 4, 8, 12, 16, 20, 24, 25, 29, 31, 32];
    let widths6 = [0, 1, 7, 8, 32, 48, 63, 64, 96, 113, 127, 128];
    let mut state = 0x7f40_31a5_u32;
    for index in 0..1024_usize {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let peer = (state >> 12) % 19 + 1;
        let bytes = state.to_be_bytes();
        let low = state & 0x0000_ffff;
        let four = v4(
            0xc000_0000 | low,
            widths4[usize::from(bytes[0]) % widths4.len()],
        );
        let six = v6(
            (0x2001_0db8_u128 << 96) | u128::from(low),
            widths6[usize::from(bytes[1]) % widths6.len()],
        );
        let action = match index % 10 {
            0 | 1 => Action::Add,
            2 => Action::Abandon,
            3 | 4 => Action::Remove,
            _ => Action::Replace,
        };
        let mut batch = vec![four, six, four];
        if index.is_multiple_of(7)
            && let Some(&(taken, _)) = model.rows.iter().find(|&&(_, owner)| owner != peer)
        {
            batch.push(taken);
        }
        if index.is_multiple_of(29) {
            batch.push(v6(1, 129));
        }
        model.apply(action, peer, &batch)?;
        verify(
            &model.table,
            &model.rows,
            &[v4(state, 32), v6(u128::from(state) << 80, 128)],
        )?;
    }
    assert_eq!(
        (model.rejected, model.committed, model.rows.len()),
        (595, 145, 26)
    );
    Ok(())
}

#[test]
fn individual_and_batched_insertions_validate_raw_prefixes() -> Result<(), String> {
    let mut table = AllowedIpsTable::new();
    assert!(table.insert_cidr(v4(0, 33), 1).is_err());
    assert!(table.insert_cidr(v6(0, 129), 1).is_err());
    let canonical = v4(0xc000_0200, 24);
    let inserted = table.insert_peer_cidrs(1, &[v4(0xc000_0201, 24), v4(0xc000_027e, 24)])?;
    assert_eq!(inserted, vec![canonical]);
    assert!(table.insert_cidr(v4(0xc000_02fe, 24), 2).is_err());
    verify(&table, &[(canonical, 1)], &[v4(0xc000_02ff, 32)])
}
