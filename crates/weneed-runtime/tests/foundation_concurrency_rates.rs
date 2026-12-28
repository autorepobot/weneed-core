// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Arithmetic only. Exercise the accepted round limit without allocating payload buffers.

#[path = "../benches/foundation_concurrency/rates.rs"]
mod rates;

#[test]
fn maximum_round_reports_four_gibibytes_in_each_direction() {
    let totals = rates::per_second_milli(std::iter::repeat_n(1_048_576, 4_096), 1_000_000);
    assert_eq!(totals, (4_096_000, 8_192_000));
}

#[test]
fn byte_summation_is_independent_of_pointer_width() {
    let sizes = [usize::MAX, 1];
    let bytes = usize::MAX as u128 + 1;
    let expected = bytes * 2_000 / (1024 * 1024);
    assert_eq!(
        rates::per_second_milli(sizes.into_iter(), 1_000_000),
        (2_000, expected)
    );
}

#[test]
fn only_completed_sessions_contribute_and_sub_microsecond_rounds_use_the_floor() {
    assert_eq!(rates::per_second_milli(std::iter::empty(), 0), (0, 0));
    let sizes = [1_024, 2_048, 1_024];
    assert_eq!(
        rates::per_second_milli(sizes.into_iter(), 0),
        (3_000_000_000, 7_812_500)
    );
    assert_eq!(
        rates::per_second_milli(sizes.into_iter(), 50_000),
        (60_000, 156)
    );
}
