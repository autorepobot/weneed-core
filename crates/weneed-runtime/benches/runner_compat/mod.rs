// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Standard libtest runner-argument compatibility for the `harness = false`
//! benchmark targets in this package (audit finding G-04).
//!
//! `cargo test --all-targets` executes every bench binary directly and
//! forwards whatever follows `--` (for example `--list`). The benches keep
//! their own measurement arguments; this module strips and interprets the
//! standard libtest surface so the binaries answer `--list` like ordinary
//! test binaries while registered measurement invocations stay byte-identical.

/// Standard runner switches recognized across the custom-harness benches.
#[derive(Default)]
pub(crate) struct StandardArgs {
    /// `true` when `--list` was supplied.
    pub(crate) list: bool,
    /// `true` when `--format terse` was supplied.
    pub(crate) terse: bool,
    /// `true` when `--exact` name matching was requested.
    pub(crate) exact: bool,
    /// Positional name filters, applied to `--list` like libtest does.
    pub(crate) filters: Vec<String>,
    /// `--skip` exclusions.
    pub(crate) skips: Vec<String>,
}

impl StandardArgs {
    /// Reports whether `name` survives the libtest filter/skip selection.
    fn selected(&self, name: &str) -> bool {
        let included =
            self.filters.is_empty() || self.filters.iter().any(|filter| self.matches(name, filter));
        let excluded = self.skips.iter().any(|skip| self.matches(name, skip));
        included && !excluded
    }

    fn matches(&self, name: &str, pattern: &str) -> bool {
        if self.exact {
            name == pattern
        } else {
            name.contains(pattern)
        }
    }
}

/// libtest flags that are accepted and ignored.
const IGNORED_FLAGS: &[&str] = &[
    "--bench",
    "--ensure-time",
    "--exclude-should-panic",
    "--force-run-in-process",
    "--ignored",
    "--include-ignored",
    "--nocapture",
    "--panic-abort-tests",
    "--quiet",
    "-q",
    "--report-time",
    "--show-output",
    "--shuffle",
    "--test",
];

/// libtest options that take (and here discard) a value.
const DISCARDED_VALUE_OPTIONS: &[&str] =
    &["--color", "--logfile", "--shuffle-seed", "--test-threads"];

/// Splits `arguments` (argv without the program name) into the standard
/// libtest surface and the remainder meant for the bench's own parser.
///
/// `value_options` mirrors the bench-specific options that take a separate
/// value token; they are forwarded to the remainder together with that value,
/// exactly as the bench parser would see them today. Unknown options are
/// rejected with the same `unknown argument` wording the bench parsers use,
/// unless `permit_unknown` holds (for legacy benchmark harnesses that ignore
/// unknown arguments), in which case they are forwarded to the remainder.
pub(crate) fn extract(
    arguments: &[String],
    value_options: &[&str],
    permit_unknown: bool,
) -> Result<(StandardArgs, Vec<String>), String> {
    let mut standard = StandardArgs::default();
    let mut remainder = Vec::new();
    let mut index = 0;
    let mut positional_only = false;
    while index < arguments.len() {
        let argument = &arguments[index];
        index += 1;
        if positional_only {
            standard.filters.push(argument.clone());
            continue;
        }
        if argument == "--" {
            positional_only = true;
            continue;
        }
        let (name, inline_value) = match argument.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ => (argument.as_str(), None),
        };
        if !name.starts_with('-') {
            standard.filters.push(argument.clone());
            continue;
        }
        match name {
            "--list" if inline_value.is_none() => standard.list = true,
            "--exact" if inline_value.is_none() => standard.exact = true,
            "--format" => {
                standard.terse = take_value(arguments, &mut index, inline_value, name)? == "terse";
            }
            "--skip" => {
                let value = take_value(arguments, &mut index, inline_value, name)?;
                standard.skips.push(value.to_owned());
            }
            _ if DISCARDED_VALUE_OPTIONS.contains(&name) => {
                take_value(arguments, &mut index, inline_value, name)?;
            }
            _ if inline_value.is_none() && IGNORED_FLAGS.contains(&name) => {}
            _ if inline_value.is_none() && value_options.contains(&name) => {
                remainder.push(argument.clone());
                if let Some(value) = arguments.get(index) {
                    // Forward the value untouched; the bench parser validates
                    // it (and reports a missing value) exactly as before.
                    remainder.push(value.clone());
                    index += 1;
                }
            }
            _ if permit_unknown => remainder.push(argument.clone()),
            _ => return Err(format!("unknown argument: {argument}")),
        }
    }
    Ok((standard, remainder))
}

/// Returns the value of a standard option, consuming the next token when the
/// `--name value` form was used instead of `--name=value`.
fn take_value<'a>(
    arguments: &'a [String],
    index: &mut usize,
    inline_value: Option<&'a str>,
    name: &str,
) -> Result<&'a str, String> {
    if let Some(value) = inline_value {
        return Ok(value);
    }
    let Some(value) = arguments.get(*index) else {
        return Err(format!("missing value after {name}"));
    };
    *index += 1;
    Ok(value)
}

/// Prints a libtest-style `--list` report for the benchmark `entries`.
pub(crate) fn print_listing(entries: &[&str], standard: &StandardArgs) {
    let selected: Vec<&str> = entries
        .iter()
        .copied()
        .filter(|entry| standard.selected(entry))
        .collect();
    for entry in &selected {
        if standard.terse {
            println!("{entry}");
        } else {
            println!("{entry}: benchmark");
        }
    }
    if !standard.terse {
        let count = selected.len();
        println!(
            "\n0 tests, {count} {}",
            if count == 1 {
                "benchmark"
            } else {
                "benchmarks"
            }
        );
    }
}
