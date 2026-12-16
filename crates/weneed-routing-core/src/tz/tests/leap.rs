// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::tz::leap::normalize;

// Public-domain TZif from Debian tzdata_2025b-0+deb12u1_all.deb.
// The right/ file ends on 2025-12-28 with an empty footer.
const RIGHT: &[u8] = include_bytes!("../../../data/fixtures/new_york_right_2025b.tzif");

fn expiry_fixture() -> Vec<u8> {
    let mut blob = RIGHT.to_vec();
    let second = blob
        .windows(5)
        .rposition(|block| block == b"TZif2")
        .expect("second header");
    blob[4] = b'4';
    blob[second + 4] = b'4';
    let count = second + 28;
    assert_eq!(&blob[count..count + 4], &27_u32.to_be_bytes());
    blob[count..count + 4].copy_from_slice(&28_u32.to_be_bytes());
    let last = [
        1_483_228_826_i64.to_be_bytes().as_slice(),
        &27_i32.to_be_bytes(),
    ]
    .concat();
    let end = blob
        .windows(12)
        .rposition(|row| row == last)
        .expect("last leap")
        + 12;
    let expiry = [
        1_735_689_627_i64.to_be_bytes().as_slice(),
        &27_i32.to_be_bytes(),
    ]
    .concat();
    blob.splice(end..end, expiry);
    blob
}

#[test]
fn right_transitions_are_posix_aligned_in_both_directions() {
    let fixture = expiry_fixture();
    for data in [RIGHT, fixture.as_slice()] {
        let zone = CompiledTimeZone::from_tzif(data, None).expect("valid right zone");
        let window = TimeWindowRule::parse(None, "03:00", "03:01", None).expect("local window");
        for (second, matches) in [
            (1_710_053_999, false),
            (1_710_054_000, true),
            (1_710_054_026, true),
            (1_710_054_059, true),
            (1_710_054_060, false),
        ] {
            assert_eq!(
                window.matches_at(RouteTime::new(second * 1000, Some(&zone))),
                Some(matches)
            );
        }
        assert_eq!(zone.offset_secs_at(1_730_613_599), Some(-14_400));
        assert_eq!(zone.offset_secs_at(1_730_613_600), Some(-18_000));
    }
    let expired = CompiledTimeZone::from_tzif(&fixture, None).expect("v4 expiration");
    assert_eq!(expired.offset_secs_at(1_735_689_599), Some(-18_000));
    assert_eq!(expired.offset_secs_at(1_735_689_600), None);
}

#[test]
fn partial_data_uses_known_zone_only_when_necessary() {
    let anonymous = CompiledTimeZone::from_tzif(RIGHT, None).expect("partial TZif");
    let summer = days_from_civil(2026, 7, 1) * 86_400;
    assert_eq!(anonymous.offset_secs_at(1_766_879_999), Some(-18_000));
    assert_eq!(anonymous.offset_secs_at(1_766_880_000), None);
    assert_eq!(anonymous.offset_secs_at(summer), None);
    let known = CompiledTimeZone::from_tzif(RIGHT, Some("America/New_York")).expect("supplement");
    assert_eq!(known.offset_secs_at(summer), Some(-14_400));
    for name in ["right/America/New_York", "posix/America/New_York"] {
        assert!(TimeZoneSpec::parse(name).is_err());
    }
    let mut invalid = RIGHT[..RIGHT.len() - 2].to_vec();
    invalid.extend_from_slice(b"\ninvalid\n");
    assert!(TzifZone::parse(&invalid).is_err());
    for footer in ["<X>3", "XYZ1:3", "UTC0\0", "XYZ0DST,M3.2.0"] {
        let mut blob = RIGHT[..RIGHT.len() - 2].to_vec();
        blob.extend_from_slice(format!("\n{footer}\n").as_bytes());
        assert!(TzifZone::parse(&blob).is_err(), "{footer:?}");
    }
    assert!(TzifZone::parse(&RIGHT[..RIGHT.len() - 2]).is_err());
}

fn records(values: &[(i64, i32)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (second, delta) in values {
        bytes.extend_from_slice(&second.to_be_bytes());
        bytes.extend_from_slice(&delta.to_be_bytes());
    }
    bytes
}

#[test]
fn v4_zero_first_correction_is_a_truncated_negative_leap() {
    let midnight = 78_796_800;
    let first = records(&[(midnight, 0)]);
    let mut transitions = [midnight + 60];
    let coverage = normalize(&mut transitions, b'4', &first, true).expect("v4 zero correction");
    assert_eq!(coverage.start, Some(midnight));
    assert_eq!(coverage.end, None);
    assert_eq!(transitions, [midnight + 60]);
    assert!(normalize(&mut [midnight - 1], b'4', &first, true).is_err());
    for version in [0, b'2', b'3'] {
        assert!(normalize(&mut [], version, &first, true).is_err());
    }
    let expires = records(&[(midnight, 0), (midnight + 3600, 0)]);
    let bounds = normalize(&mut [], b'4', &expires, true).expect("v4 zero and expiration");
    assert_eq!(bounds.start, Some(midnight));
    assert_eq!(bounds.end, Some(midnight + 3600));
    assert!(normalize(&mut [], b'4', &records(&[(midnight + 1, 0)]), true).is_err());
}

#[test]
fn truncated_v4_file_distinguishes_an_initial_zero_from_zero_expiration() {
    // The first retained leap deletes a second, returning the cumulative
    // correction to zero. A later zero is an expiration marker.
    let start = 78_796_800_i64;
    let mut data = b"TZif4".to_vec();
    data.resize(20, 0);
    for count in [0_u32, 0, 0, 0, 1, 1] {
        data.extend_from_slice(&count.to_be_bytes());
    }
    data.extend_from_slice(&[0; 7]);
    data.extend_from_slice(b"TZif4");
    data.extend_from_slice(&[0; 15]);
    for count in [0_u32, 0, 2, 1, 2, 8] {
        data.extend_from_slice(&count.to_be_bytes());
    }
    data.extend_from_slice(&(start + 60).to_be_bytes());
    data.push(1);
    data.extend_from_slice(&[0; 6]);
    data.extend_from_slice(&[0, 0, 0, 0, 0, 4]);
    data.extend_from_slice(b"-00\0UTC\0");
    data.extend_from_slice(&records(&[(start, 0), (start + 3600, 0)]));
    data.extend_from_slice(b"\nUTC0\n");
    let zone = CompiledTimeZone::from_tzif(&data, None).expect("v4 truncated data");
    assert_eq!(zone.offset_secs_at(start - 1), None);
    assert_eq!(zone.offset_secs_at(start + 59), None);
    assert_eq!(zone.offset_secs_at(start + 60), Some(0));
    assert_eq!(zone.offset_secs_at(start + 3599), Some(0));
    assert_eq!(zone.offset_secs_at(start + 3600), None);
}

#[test]
fn signed_corrections_truncation_and_invalid_order() {
    let boundary = 78_796_800;
    let negative = records(&[(boundary - 1, -1)]);
    let mut times = [boundary - 2, boundary - 1];
    normalize(&mut times, b'3', &negative, true).expect("negative leap");
    assert_eq!(times, [boundary - 2, boundary]);
    assert!(normalize(&mut [i64::MAX], b'3', &negative, true).is_err());
    let truncated = records(&[(boundary + 2, 3)]);
    assert!(normalize(&mut [], b'2', &truncated, true).is_err());
    let coverage = normalize(&mut [boundary + 4], b'4', &truncated, true).expect("truncated start");
    assert_eq!(coverage.start, Some(boundary - 1));
    assert!(normalize(&mut [boundary], b'4', &truncated, true).is_err());
    assert!(
        normalize(
            &mut [boundary - 1, boundary],
            b'2',
            &records(&[(boundary, 1)]),
            true
        )
        .is_err()
    );
    for rows in [
        vec![(boundary, 1), (boundary, 2)],
        vec![(boundary, 1), (boundary + 2, 3)],
        vec![(boundary + 1, 1)],
        vec![(boundary, 1), (boundary + 1, 1)],
    ] {
        assert!(normalize(&mut [], b'2', &records(&rows), true).is_err());
    }
}
