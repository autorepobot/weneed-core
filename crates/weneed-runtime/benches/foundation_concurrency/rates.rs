// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Convert completed echoes into session and bidirectional application rates.

pub(super) fn per_second_milli(
    completed_bytes: impl ExactSizeIterator<Item = usize>,
    elapsed_micros: u128,
) -> (u128, u128) {
    let elapsed_micros = elapsed_micros.max(1);
    let sessions = completed_bytes.len() as u128;
    // 4,096 successful 1 MiB echoes total 2^32 bytes in one direction.
    // Widen each length before summing, including on 32-bit targets.
    let successful_bytes = completed_bytes.map(|bytes| bytes as u128).sum::<u128>();
    let sessions_per_second_milli = sessions.saturating_mul(1_000_000_000) / elapsed_micros;
    let application_mib_per_second_milli =
        successful_bytes.saturating_mul(2_000_000_000) / elapsed_micros / (1024 * 1024);
    (sessions_per_second_milli, application_mib_per_second_milli)
}
