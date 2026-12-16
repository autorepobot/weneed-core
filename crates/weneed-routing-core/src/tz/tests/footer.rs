// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{CompiledTimeZone, RouteTime, TimeWindowRule, TzifZone, days_from_civil};

struct Sample<'a> {
    version: u8,
    types: &'a [(i32, bool, &'a str)],
    transitions: &'a [(i64, u8)],
    leaps: &'a [(i64, i32)],
    standard: &'a [u8],
    ut: &'a [u8],
    footer: &'a str,
}

impl<'a> Sample<'a> {
    fn new(footer: &'a str) -> Self {
        Self {
            version: b'2',
            types: &[(0, false, "UTC")],
            transitions: &[],
            leaps: &[],
            standard: &[],
            ut: &[],
            footer,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut data = Vec::new();
        let mut header = b"TZif".to_vec();
        header.push(self.version);
        header.resize(20, 0);
        data.extend_from_slice(&header);
        for n in [0_u32, 0, 0, 0, 1, 1] {
            data.extend_from_slice(&n.to_be_bytes());
        }
        data.extend_from_slice(&[0; 7]);
        data.extend_from_slice(&header);
        let name_bytes = self.types.iter().map(|(_, _, name)| name.len() + 1).sum();
        for count in [
            self.ut.len(),
            self.standard.len(),
            self.leaps.len(),
            self.transitions.len(),
            self.types.len(),
            name_bytes,
        ] {
            data.extend_from_slice(&u32::try_from(count).expect("sample count").to_be_bytes());
        }
        for (at, _) in self.transitions {
            data.extend_from_slice(&at.to_be_bytes());
        }
        data.extend(self.transitions.iter().map(|&(_, kind)| kind));
        let mut names = Vec::new();
        for &(offset, dst, name) in self.types {
            data.extend_from_slice(&offset.to_be_bytes());
            data.push(u8::from(dst));
            data.push(u8::try_from(names.len()).expect("designation index"));
            names.extend_from_slice(name.as_bytes());
            names.push(0);
        }
        data.extend(names);
        for (at, correction) in self.leaps {
            data.extend_from_slice(&at.to_be_bytes());
            data.extend_from_slice(&correction.to_be_bytes());
        }
        data.extend_from_slice(self.standard);
        data.extend_from_slice(self.ut);
        data.push(b'\n');
        data.extend_from_slice(self.footer.as_bytes());
        data.push(b'\n');
        data
    }
}

#[test]
fn factory_and_seasonal_unknown_designations_do_not_match_utc() {
    let factory = include_bytes!("../../../data/fixtures/factory_2026f.tzif");
    let window = TimeWindowRule::parse(None, "00:00", "01:00", None).expect("local rule");
    for hint in [None, Some("Etc/UTC"), Some("Asia/Tokyo")] {
        let zone = CompiledTimeZone::from_tzif(factory, hint).expect("IANA Factory");
        assert_eq!(zone.offset_secs_at(0), None);
        assert_eq!(window.matches_at(RouteTime::new(0, Some(&zone))), None);
    }
    for (footer, winter, summer) in [
        ("UTC0<-00>-1,M3.2.0,M11.1.0", Some(0), None),
        ("<-00>0DST-1,M3.2.0,M11.1.0", None, Some(3600)),
    ] {
        let data = Sample::new(footer).encode();
        let zone = CompiledTimeZone::from_tzif(&data, Some("Asia/Tokyo")).expect("seasonal zone");
        assert_eq!(zone.offset_secs_at(0), winter);
        assert_eq!(
            zone.offset_secs_at(days_from_civil(2026, 7, 1) * 86_400),
            summer
        );
    }
}

#[test]
fn supplements_fill_truncated_ends_but_preserve_unknown_intervals() {
    let mut sample = Sample::new("");
    sample.types = &[(0, false, "-00"), (0, false, "UTC")];
    sample.transitions = &[(1, 1), (10, 0), (20, 1), (30, 0)];
    let zone = CompiledTimeZone::from_tzif(&sample.encode(), Some("Asia/Tokyo"))
        .expect("partial file with an unknown interval");
    for (at, expected) in [
        (0, Some(32_400)),
        (1, Some(0)),
        (10, None),
        (19, None),
        (20, Some(0)),
        (29, Some(0)),
        (30, Some(32_400)),
    ] {
        assert_eq!(zone.offset_secs_at(at), expected, "second {at}");
    }
    sample.transitions = &[];
    let unknown = CompiledTimeZone::from_tzif(&sample.encode(), Some("Etc/UTC"))
        .expect("no transitions and unspecified type zero");
    assert_eq!(unknown.offset_secs_at(0), None);
}

#[test]
fn v2_keeps_quoted_names_and_unsigned_transition_hours_only() {
    for footer in ["<+08>-8", "<-03>3", "AAA-1BBB,M3.1.0/0,M11.1.0/24:59:59"] {
        TzifZone::parse(&Sample::new(footer).encode()).expect("portable footer");
    }
    for footer in [
        "STD0DST,M3.1.0/-1,M11.1.0",
        "STD0DST,M3.1.0,M11.1.0/+1",
        "EST5EDT,0/0,J365/25",
        "STD0DST,J1/-167:59:59,J365/167:59:59",
    ] {
        let mut sample = Sample::new(footer);
        assert!(TzifZone::parse(&sample.encode()).is_err(), "{footer}");
        for version in *b"34" {
            sample.version = version;
            TzifZone::parse(&sample.encode()).expect("extended hours");
        }
        CompiledTimeZone::from_posix(footer).expect("host extension");
    }
    for footer in ["STD0DST,J1/-168,J365/1", "STD0DST,J1/0,J365/168"] {
        let sample = Sample {
            version: b'3',
            ..Sample::new(footer)
        };
        assert!(TzifZone::parse(&sample.encode()).is_err());
    }
}

#[test]
fn ut_indicators_require_corresponding_standard_indicators() {
    let mut sample = Sample::new("UTC0");
    sample.types = &[(0, false, "UTC"), (3600, true, "DST")];
    sample.ut = &[0, 1];
    assert!(TzifZone::parse(&sample.encode()).is_err());
    sample.standard = &[1, 0];
    assert!(TzifZone::parse(&sample.encode()).is_err());
    sample.standard = &[0, 1];
    TzifZone::parse(&sample.encode()).expect("UT and wall time");
    sample.ut = &[0, 0];
    TzifZone::parse(&sample.encode()).expect("standard and wall time");
    sample.standard = &[];
    TzifZone::parse(&sample.encode()).expect("implicit wall time");
    sample.ut = &[2, 0];
    assert!(TzifZone::parse(&sample.encode()).is_err());
}

#[test]
fn last_type_includes_offset_daylight_flag_and_unquoted_name() {
    let mut sample = Sample::new("UTC0");
    sample.transitions = &[(1000, 0)];
    TzifZone::parse(&sample.encode()).expect("matching type");
    for entry in [(60, false, "UTC"), (0, true, "UTC"), (0, false, "GMT")] {
        let types = [entry];
        let mismatch = Sample {
            types: &types,
            ..sample
        };
        assert!(TzifZone::parse(&mismatch.encode()).is_err(), "{entry:?}");
    }
    sample.types = &[(3600, true, "+01")];
    sample.footer = "XXX-2<+01>-1,0/0,J365/23";
    TzifZone::parse(&sample.encode()).expect("permanent negative DST keeps its type");
    sample.types = &[(0, true, "DST")];
    sample.footer = "STD0DST0,M10.1.0,M3.1.0";
    TzifZone::parse(&sample.encode()).expect("same offset, distinct daylight type");
    sample.types = &[(0, false, "GMT")];
    sample.footer = "UTC0";
    sample.transitions = &[];
    TzifZone::parse(&sample.encode()).expect("no last type to compare");
}

#[test]
fn validate_the_final_transition_after_leap_normalization() {
    // The stored transition falls exactly at the POSIX spring boundary,
    // but the positive leap places it one second earlier on the routing clock.
    let mut sample = Sample::new("EST5EDT,M3.2.0,M11.1.0");
    sample.types = &[(-18_000, false, "EST"), (-14_400, true, "EDT")];
    sample.leaps = &[(78_796_800, 1)];
    sample.transitions = &[(1_710_054_000, 0)];
    let zone = TzifZone::parse(&sample.encode()).expect("last transition precedes spring");
    assert_eq!(zone.offset_secs_at(1_710_053_999), Some(-18_000));
    assert_eq!(zone.offset_secs_at(1_710_054_000), Some(-14_400));
    sample.transitions = &[(1_710_054_000, 1)];
    assert!(TzifZone::parse(&sample.encode()).is_err());
    sample.leaps = &[(78_796_799, -1)];
    sample.transitions = &[(1_710_053_999, 1)];
    TzifZone::parse(&sample.encode()).expect("negative leap reaches spring exactly");
}
