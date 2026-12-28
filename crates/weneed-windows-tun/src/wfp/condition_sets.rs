// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Resolve alternatives before passing a conjunction to the native filter writer.

use super::{FWP_MATCH_EQUAL, FwpmFilterCondition0, io};

fn same_field(left: &FwpmFilterCondition0, right: &FwpmFilterCondition0) -> bool {
    let a = &left.field_key;
    let b = &right.field_key;
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

// Builders use equality conditions for alternatives such as TCP/UDP,
// DNS ports, ICMP types and address prefixes. Emit each choice separately so
// that WFP never has to interpret multiple values for the same field.
pub(super) fn visit(
    conditions: &[FwpmFilterCondition0],
    mut emit: impl FnMut(&[FwpmFilterCondition0]) -> io::Result<()>,
) -> io::Result<()> {
    if !conditions.iter().enumerate().any(|(index, item)| {
        conditions[..index]
            .iter()
            .any(|prev| same_field(prev, item))
    }) {
        return emit(conditions);
    }
    let mut fields: Vec<Vec<FwpmFilterCondition0>> = Vec::new();
    for &item in conditions {
        if let Some(group) = fields.iter_mut().find(|group| same_field(&group[0], &item)) {
            if group[0].match_type != FWP_MATCH_EQUAL || item.match_type != FWP_MATCH_EQUAL {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "WFP alternatives must use equality",
                ));
            }
            group.push(item);
        } else {
            fields.push(vec![item]);
        }
    }
    expand(&fields, &mut Vec::with_capacity(fields.len()), &mut emit)
}

fn expand(
    rest: &[Vec<FwpmFilterCondition0>],
    selected: &mut Vec<FwpmFilterCondition0>,
    emit: &mut impl FnMut(&[FwpmFilterCondition0]) -> io::Result<()>,
) -> io::Result<()> {
    let Some((choices, tail)) = rest.split_first() else {
        return emit(selected);
    };
    // Depth is the number of distinct fields in a rule, independent of the
    // number of prefixes. All arena references live through the callback.
    for choice in choices {
        selected.push(*choice);
        expand(tail, selected, emit)?;
        selected.pop();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::visit;

    #[test]
    fn interleaved_fields_still_form_distinct_protocol_choices() {
        let input = [
            cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                usize::from(IPPROTO_TCP),
            ),
            cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 853),
            cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                usize::from(IPPROTO_UDP),
            ),
        ];
        let mut pairs = Vec::new();
        visit(&input, |set| {
            assert_eq!(set.len(), 2);
            pairs.push((set[0].condition_value.value, set[1].condition_value.value));
            Ok(())
        })
        .expect("interleaved alternatives");
        assert_eq!(pairs, [(6, 853), (17, 853)]);
    }

    #[test]
    fn rejected_filter_aborts_the_open_transaction_before_closing() {
        use std::cell::Cell;

        thread_local! {
            static EVENTS: Cell<u32> = const { Cell::new(0) };
        }
        extern "system" fn abort(_: *mut c_void) -> u32 {
            EVENTS.with(|cell| cell.set(cell.get().saturating_mul(10).saturating_add(1)));
            NO_ERROR
        }
        extern "system" fn close(_: *mut c_void) -> u32 {
            EVENTS.with(|cell| cell.set(cell.get().saturating_mul(10).saturating_add(2)));
            NO_ERROR
        }

        let on_abort: FwpmTransactionAbort0Fn = abort;
        let on_close: FwpmEngineClose0Fn = close;
        let mut token = 0_u8;
        let engine = std::ptr::from_mut(&mut token).cast();
        let run = |begin: bool, reject: bool| -> io::Result<()> {
            let mut guard = TxGuard {
                engine,
                abort: &on_abort,
                close: &on_close,
                in_txn: begin,
                committed: false,
            };
            if !begin {
                return Err(io::Error::other("begin failed"));
            }
            let mut calls = 0;
            let input = NDP_ICMPV6_TYPES
                .map(|ty| cond(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, usize::from(ty)));
            visit(&input, |_| {
                calls += 1;
                if reject && calls == 2 {
                    Err(io::Error::other("filter failed"))
                } else {
                    Ok(())
                }
            })?;
            guard.committed = true;
            Ok(())
        };
        EVENTS.with(|cell| cell.set(0));
        assert!(run(false, false).is_err());
        assert_eq!(EVENTS.with(|cell| cell.replace(0)), 2);
        assert_eq!(
            run(true, true).expect_err("rejected filter").to_string(),
            "filter failed"
        );
        assert_eq!(EVENTS.with(|cell| cell.replace(0)), 12);
        run(true, false).expect("commit transfers the handle");
        assert_eq!(EVENTS.with(Cell::get), 0);
    }

    #[test]
    fn dns_protocol_alternatives_are_independent_conjunctions() {
        let mut arena = WfpArena::default();
        let mut source = Vec::new();
        let rule = WfpLeakRuleKind::TcpAndUdp {
            ports: Some((53, 53)),
        };
        assert!(push_rule_block_conds(rule, false, &mut source, &mut arena).is_some());
        let mut alternatives = Vec::new();
        visit(&source, |set| {
            alternatives.push(
                set.iter()
                    .map(|item| item.condition_value.value)
                    .collect::<Vec<_>>(),
            );
            Ok(())
        })
        .expect("plan DNS filter");
        assert_eq!(
            alternatives,
            [
                vec![usize::from(IPPROTO_TCP), 53],
                vec![usize::from(IPPROTO_UDP), 53]
            ]
        );
    }

    #[test]
    fn local_link_ports_and_prefixes_keep_the_user_condition() {
        let mut arena = WfpArena::default();
        let mut source = vec![
            cond(FWPM_CONDITION_ALE_USER_ID, FWP_SECURITY_DESCRIPTOR_TYPE, 7),
            cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 5353),
            cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 5355),
        ];
        push_remote_v6_prefixes(&mut source, &mut arena, &LAN_IPV6_PREFIXES);
        let mut expected = Vec::new();
        for port in [5353, 5355] {
            for prefix in &source[3..] {
                expected.push(vec![7, port, prefix.condition_value.value]);
            }
        }
        let mut actual = Vec::new();
        visit(&source, |set| {
            actual.push(
                set.iter()
                    .map(|item| item.condition_value.value)
                    .collect::<Vec<_>>(),
            );
            Ok(())
        })
        .expect("plan local-link filters");
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected);
    }

    #[test]
    fn empty_policy_emits_once_and_a_failed_alternative_stops_the_batch() {
        let mut calls = 0;
        visit(&[], |set| {
            assert!(set.is_empty());
            calls += 1;
            Ok(())
        })
        .expect("plan unconditional filter");
        assert_eq!(calls, 1);
        let conditions = NDP_ICMPV6_TYPES
            .map(|ty| cond(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, usize::from(ty)));
        let mut calls = 0;
        let result = visit(&conditions, |_| {
            calls += 1;
            if calls == 2 {
                Err(io::Error::other("planned write failed"))
            } else {
                Ok(())
            }
        });
        assert_eq!(
            result.expect_err("propagate rejected filter").to_string(),
            "planned write failed"
        );
        assert_eq!(calls, 2);
    }

    #[test]
    fn range_and_interfaces_survive_prefix_expansion() {
        let mut arena = WfpArena::default();
        let mut input = vec![
            cond(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, 5),
            cond(FWPM_CONDITION_IP_ARRIVAL_INTERFACE, FWP_UINT64, 5),
        ];
        push_ports(&mut input, &mut arena, Some((1000, 2000)));
        push_remote_prefixes(&mut input, &mut arena, &LAN_IPV4_PREFIXES);
        let mut calls = 0;
        visit(&input, |set| {
            assert_eq!(set.len(), 4);
            assert!(super::same_field(&set[0], &input[0]));
            assert!(super::same_field(&set[1], &input[1]));
            assert_eq!(set[2].match_type, FWP_MATCH_RANGE);
            assert_eq!(set[2].condition_value.value, input[2].condition_value.value);
            assert_eq!(
                set[3].condition_value.value,
                input[3 + calls].condition_value.value
            );
            calls += 1;
            Ok(())
        })
        .expect("expand remote networks");
        assert_eq!(calls, LAN_IPV4_PREFIXES.len());
    }

    #[test]
    fn a_range_and_equality_on_one_field_do_not_become_alternatives() {
        let mut arena = WfpArena::default();
        let mut source = Vec::new();
        push_ports(&mut source, &mut arena, Some((1000, 2000)));
        push_ports(&mut source, &mut arena, Some((3000, 3000)));
        let error = visit(&source, |_| panic!("ambiguous plan reached the writer"))
            .expect_err("only equality alternatives are supported");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn all_ndp_types_keep_the_protocol_and_code() {
        let mut input = vec![cond(
            FWPM_CONDITION_IP_PROTOCOL,
            FWP_UINT8,
            usize::from(IPPROTO_ICMPV6),
        )];
        input.extend(
            NDP_ICMPV6_TYPES
                .map(|ty| cond(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, usize::from(ty))),
        );
        input.push(cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 0));
        let mut types = Vec::new();
        visit(&input, |set| {
            assert_eq!(set.len(), 3);
            assert_eq!(set[0].condition_value.value, usize::from(IPPROTO_ICMPV6));
            types.push(set[1].condition_value.value);
            assert_eq!(set[2].condition_value.value, 0);
            Ok(())
        })
        .expect("plan IPv6 control traffic");
        assert_eq!(types, NDP_ICMPV6_TYPES.map(usize::from));
    }
}
