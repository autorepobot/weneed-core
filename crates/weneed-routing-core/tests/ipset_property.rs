// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use weneed_routing_core::{Condition, IpInterval, IpSet};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).expect("n fits u64"))
            .expect("modulo fits usize")
    }
}

fn v4_addr(n: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(n))
}

fn v6_addr(n: u128) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(n))
}

fn gen_interval(rng: &mut Rng, ipv4: bool, seeds: &mut Vec<IpAddr>) -> IpInterval {
    let (a, b): (u128, u128) = if ipv4 {
        let special = [
            0_u32,
            1,
            127,
            255,
            65535,
            65536,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_fff0,
            u32::MAX - 1,
            u32::MAX,
        ];
        let x = if rng.below(3) == 0 {
            special[rng.below(special.len())]
        } else {
            u32::try_from(rng.next() >> 32).expect("shifted value fits u32")
        };
        let y = if rng.below(2) == 0 {
            x.saturating_add(u32::try_from(rng.below(256)).expect("small bound fits u32"))
        } else {
            special[rng.below(special.len())]
        };
        (u128::from(x.min(y)), u128::from(x.max(y)))
    } else {
        let special: [u128; 12] = [
            0,
            1,
            1u128 << 64,
            (0xffff_u128 << 32) - 1,
            0xffff_u128 << 32,
            (0xffff_u128 << 32) | 0x0102_0304,
            (0xffff_u128 << 32) | u128::from(u32::MAX),
            (0xffff_u128 << 32) + (1u128 << 32),
            u128::MAX - 256,
            u128::MAX - 1,
            u128::MAX,
            0x2001_0db8_u128 << 112,
        ];
        let x = if rng.below(2) == 0 {
            special[rng.below(special.len())]
        } else {
            (u128::from(rng.next())) | (u128::from(rng.next()) << 64)
        };
        let y = if rng.below(2) == 0 {
            x.saturating_add(rng.below(512) as u128)
        } else {
            special[rng.below(special.len())]
        };
        (x.min(y), x.max(y))
    };
    let s = if ipv4 {
        v4_addr(u32::try_from(a).expect("ipv4 fits u32"))
    } else {
        v6_addr(a)
    };
    let e = if ipv4 {
        v4_addr(u32::try_from(b).expect("ipv4 fits u32"))
    } else {
        v6_addr(b)
    };
    // IpInterval::new rejects endpoint pairs whose canonical families differ (native V6 vs
    // IPv4-mapped V6); project any crossing pair into the mapped block so both canonicalize to V4.
    let (s, e) = match (s.to_canonical().is_ipv4(), e.to_canonical().is_ipv4()) {
        (true, false) => (s, v6_addr((0xffff_u128 << 32) | u128::from(u32::MAX))),
        (false, true) => (v6_addr(0xffff_u128 << 32), e),
        (true, true) | (false, false) => (s, e),
    };
    seeds.push(s);
    seeds.push(e);
    IpInterval::new(s, e).expect("valid canonical-family interval from ordered endpoints")
}

fn gen_condition(rng: &mut Rng, depth: usize, seeds: &mut Vec<IpAddr>) -> Condition {
    if depth == 0 || rng.below(4) == 0 {
        let n = 1 + rng.below(3);
        let mut ivs = Vec::new();
        for _ in 0..n {
            let is_v4 = rng.below(2) == 0;
            ivs.push(gen_interval(rng, is_v4, seeds));
        }
        return Condition::TargetIp(ivs.into_boxed_slice());
    }
    match rng.below(4) {
        0 => Condition::Not(Box::new(gen_condition(rng, depth - 1, seeds))),
        1 => {
            let k = rng.below(4);
            let v: Vec<Condition> = (0..k)
                .map(|_| gen_condition(rng, depth - 1, seeds))
                .collect();
            Condition::All(v.into_boxed_slice())
        }
        2 => {
            let k = rng.below(4);
            let v: Vec<Condition> = (0..k)
                .map(|_| gen_condition(rng, depth - 1, seeds))
                .collect();
            Condition::Any(v.into_boxed_slice())
        }
        _ => {
            let n = 1 + rng.below(2);
            let mut ivs = Vec::new();
            for _ in 0..n {
                let is_v4 = rng.below(2) == 0;
                ivs.push(gen_interval(rng, is_v4, seeds));
            }
            Condition::TargetIp(ivs.into_boxed_slice())
        }
    }
}

fn oracle_ip_only(cond: &Condition, ip: IpAddr) -> bool {
    match cond {
        Condition::TargetIp(ivs) => ivs.iter().any(|iv| iv.contains(ip)),
        Condition::Not(inner) => !oracle_ip_only(inner, ip),
        Condition::All(items) => items.iter().all(|c| oracle_ip_only(c, ip)),
        Condition::Any(items) => items.iter().any(|c| oracle_ip_only(c, ip)),
        other => panic!("unexpected non-ip condition in oracle: {other:?}"),
    }
}

fn neighbors(ip: IpAddr) -> Vec<IpAddr> {
    match ip {
        IpAddr::V4(v) => {
            let n = u32::from(v);
            let mut out = Vec::new();
            for d in [-1_i64, 0, 1] {
                let m = u32::try_from((i64::from(n) + d).clamp(0, i64::from(u32::MAX)))
                    .expect("clamped fits u32");
                out.push(v4_addr(m));
                let mapped = IpAddr::V6(Ipv6Addr::from((0xffff_u128 << 32) | u128::from(m)));
                out.push(mapped);
            }
            out
        }
        IpAddr::V6(v) => {
            let n = u128::from(v);
            let mut out = Vec::new();
            for d in [-1_i128, 0, 1] {
                let m = match d.cmp(&0) {
                    std::cmp::Ordering::Less => n.saturating_sub(1),
                    std::cmp::Ordering::Greater => n.saturating_add(1),
                    std::cmp::Ordering::Equal => n,
                };
                out.push(v6_addr(m));
            }
            out
        }
    }
}

#[test]
fn ipset_algebra_and_membership_match_pointwise_oracle() {
    let mut rng = Rng(0xfeed_face_cafe_1234);
    let mut total_point_checks = 0_usize;

    for case in 0..400 {
        let mut seeds = vec![
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::from(u128::MAX)),
            IpAddr::V6("::ffff:0.0.0.0".parse().expect("v6")),
            IpAddr::V6("::ffff:255.255.255.255".parse().expect("v6")),
            IpAddr::V6("::ffff:0:0".parse().expect("v6")),
        ];
        let a_cond = gen_condition(&mut rng, 4, &mut seeds);
        let b_cond = gen_condition(&mut rng, 4, &mut seeds);

        let mut probes = Vec::new();
        for s in &seeds {
            probes.extend(neighbors(*s));
        }
        for _ in 0..500 {
            probes.push(v4_addr(
                u32::try_from(rng.next() >> 32).expect("shifted value fits u32"),
            ));
            probes.push(v6_addr(
                u128::from(rng.next()) | ((u128::from(rng.next())) << 64),
            ));
        }

        let a =
            IpSet::from_condition(&a_cond).expect("supported ip-only condition must materialize");
        let b =
            IpSet::from_condition(&b_cond).expect("supported ip-only condition must materialize");

        for ip in &probes {
            let ea = oracle_ip_only(&a_cond, *ip);
            let eb = oracle_ip_only(&b_cond, *ip);
            assert_eq!(
                a.contains(*ip),
                ea,
                "IpSet A mismatch case={case} ip={ip} cond={a_cond:?}"
            );
            assert_eq!(b.contains(*ip), eb, "IpSet B mismatch case={case} ip={ip}");

            let union = a.union_with(&b);
            assert_eq!(
                union.contains(*ip),
                ea || eb,
                "union membership mismatch at {ip}"
            );

            let diff = a.difference(&b);
            assert_eq!(
                diff.contains(*ip),
                ea && !eb,
                "difference membership mismatch at {ip}"
            );
            total_point_checks += 4;
        }

        assert_eq!(a.union_with(&a), a, "union idempotence failed");
        assert!(a.difference(&a).is_empty(), "A minus A must be empty");
        assert_eq!(
            a.is_subset_of(&b),
            a.difference(&b).is_empty(),
            "subset iff difference empty failed"
        );
        assert!(a.is_subset_of(&a));
        assert!(IpSet::default().is_subset_of(&a));
        assert_eq!(a.difference(&IpSet::default()), a);

        let ab = a.union_with(&b);
        let ba = b.union_with(&a);
        assert!(ab == ba, "union commutativity structural equality failed");
        assert_eq!(
            ab.canonical_hash(),
            ba.canonical_hash(),
            "canonical hash must match equal sets"
        );

        let not_a_cond = Condition::Not(Box::new(a_cond.clone()));
        let not_a = IpSet::from_condition(&not_a_cond).expect("not condition materializes");
        for ip in &probes {
            assert_eq!(
                not_a.contains(*ip),
                !a.contains(*ip),
                "complement mismatch at {ip}"
            );
        }
    }
    println!("ipset pointwise checks: {total_point_checks}");
}
