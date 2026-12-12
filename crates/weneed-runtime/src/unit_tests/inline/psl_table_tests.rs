// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::path::{Path, PathBuf};

use aws_lc_rs::digest::{SHA256, digest as sha256_digest};
use weneed_config_adapter::NativePublicSuffixScope;
use weneed_routing_core::DomainName;

use super::psl_table::{
    PSL_DAT_SHA256, PSL_ICANN_RULE_COUNT, PSL_PRIVATE_RULE_COUNT, PSL_TOTAL_RULE_COUNT,
    PSL_UPSTREAM_COMMIT, PSL_UPSTREAM_COMMIT_DATE, etld_plus_one_ascii, lookup_public_suffix,
    static_table_footprint, verify_internal_invariants,
};

fn tools_data_path(file_name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/data")
        .join(file_name)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn parse_js_arg(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed == "null" {
        None
    } else {
        Some(
            trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or_else(|| panic!("unexpected test_psl.txt argument syntax: {raw:?}")),
        )
    }
}

#[derive(Default)]
struct OfficialSuiteStats {
    total_vectors: usize,
    valid_non_null_vectors: usize,
    valid_null_vectors: usize,
    invalid_hostname_vectors: usize,
    private_vectors_in_suite: usize,
}

fn assert_official_vector(
    line_no: usize,
    input: Option<&str>,
    expected: Option<&str>,
    stats: &mut OfficialSuiteStats,
) {
    stats.total_vectors += 1;

    let Some(input_str) = input else {
        assert!(expected.is_none());
        for scope in [NativePublicSuffixScope::All, NativePublicSuffixScope::Icann] {
            assert_eq!(lookup_public_suffix("", scope), ("", false));
            assert_eq!(etld_plus_one_ascii("", scope), "");
        }
        return;
    };

    let Ok(domain) = DomainName::from_hostname(input_str) else {
        assert!(
            expected.is_none(),
            "test_psl.txt line {line_no} expected {expected:?} for invalid hostname {input_str:?}"
        );
        stats.invalid_hostname_vectors += 1;
        let lowered = input_str.to_ascii_lowercase();
        for scope in [NativePublicSuffixScope::All, NativePublicSuffixScope::Icann] {
            assert_eq!(etld_plus_one_ascii(&lowered, scope), lowered);
        }
        return;
    };

    let ascii = domain.as_str();
    let (all_suffix, all_is_icann) = lookup_public_suffix(ascii, NativePublicSuffixScope::All);
    let all_etld1 = etld_plus_one_ascii(ascii, NativePublicSuffixScope::All);
    assert!(
        !all_etld1.is_empty(),
        "etld_plus_one_ascii(All) must never return empty string for {ascii:?}"
    );

    if let Some(exp_str) = expected {
        stats.valid_non_null_vectors += 1;
        let exp_domain = DomainName::from_hostname(exp_str).unwrap_or_else(|err| {
            panic!("expected hostname {exp_str:?} failed UTS#46 normalization: {err:?}")
        });
        let exp_ascii = exp_domain.as_str();
        assert_eq!(
            all_etld1, exp_ascii,
            "All scope mismatch at test_psl.txt line {line_no} for input {input_str:?} (ascii={ascii:?})"
        );
        assert!(
            all_suffix.len() < exp_ascii.len() && exp_ascii.ends_with(all_suffix),
            "All suffix {all_suffix:?} must be strict suffix of eTLD+1 {exp_ascii:?}"
        );
    } else {
        stats.valid_null_vectors += 1;
        let is_single_label = !ascii.contains('.');
        let is_bare_suffix = all_suffix == ascii;
        assert!(
            is_single_label || is_bare_suffix,
            "test_psl.txt line {line_no} expects null for {input_str:?} (ascii={ascii:?}), \
             but suffix was {all_suffix:?}"
        );
        assert_eq!(
            all_etld1, ascii,
            "bare suffix / single label must return itself in All scope for {ascii:?}"
        );
    }

    let (icann_suffix, icann_is_icann) =
        lookup_public_suffix(ascii, NativePublicSuffixScope::Icann);
    let icann_etld1 = etld_plus_one_ascii(ascii, NativePublicSuffixScope::Icann);
    assert!(
        !icann_etld1.is_empty(),
        "etld_plus_one_ascii(Icann) must never return empty string for {ascii:?}"
    );

    let is_private_suffix = !all_is_icann && all_suffix.contains('.');
    if is_private_suffix {
        stats.private_vectors_in_suite += 1;
        assert_eq!(all_suffix, "uk.com");
        assert_eq!((icann_suffix, icann_is_icann), ("com", true));
        assert_eq!(icann_etld1, "uk.com");
    } else {
        assert_eq!(
            (icann_suffix, icann_is_icann),
            (all_suffix, all_is_icann),
            "Icann scope must match All scope for non-private vector {input_str:?}"
        );
        assert_eq!(
            icann_etld1, all_etld1,
            "Icann eTLD+1 must match All eTLD+1 for non-private vector {input_str:?}"
        );
    }
}

fn verify_dat_rule_against_uts46(line_no: usize, token: &str, is_icann: bool) {
    let probe = "weneed-psl-probe-0";
    let is_exception = token.starts_with('!');
    let body = token.strip_prefix('!').unwrap_or(token);

    let concrete_suffix_utf8: String = body
        .split('.')
        .map(|lbl| if lbl == "*" { probe } else { lbl })
        .collect::<Vec<_>>()
        .join(".");
    let probe_host_utf8 = format!("{probe}.{concrete_suffix_utf8}");

    let probe_domain = DomainName::from_hostname(&probe_host_utf8).unwrap_or_else(|err| {
        panic!(
            "DomainName::from_hostname rejected PSL rule {token:?} (line {line_no}, probe={probe_host_utf8:?}): {err:?}"
        )
    });
    let probe_ascii = probe_domain.as_str();

    let expected_suffix_utf8 = if is_exception {
        concrete_suffix_utf8
            .split_once('.')
            .map_or(concrete_suffix_utf8.as_str(), |(_, rest)| rest)
    } else {
        concrete_suffix_utf8.as_str()
    };
    let expected_suffix_domain =
        DomainName::from_hostname(expected_suffix_utf8).unwrap_or_else(|err| {
            panic!(
                "DomainName::from_hostname rejected expected suffix {expected_suffix_utf8:?} \
                 for rule {token:?} (line {line_no}): {err:?}"
            )
        });
    let expected_suffix_ascii = expected_suffix_domain.as_str();

    let (got_suffix, got_icann) = lookup_public_suffix(probe_ascii, NativePublicSuffixScope::All);
    assert_eq!(
        (got_suffix, got_icann),
        (expected_suffix_ascii, is_icann),
        "All scope mismatch for PSL rule {token:?} (line {line_no}, probe_ascii={probe_ascii:?})"
    );

    let expected_etld1 = if is_exception {
        let exc_domain = DomainName::from_hostname(&concrete_suffix_utf8).unwrap_or_else(|err| {
            panic!("DomainName::from_hostname failed for exception {concrete_suffix_utf8:?}: {err:?}")
        });
        exc_domain.as_str().to_owned()
    } else {
        probe_ascii.to_owned()
    };
    assert_eq!(
        etld_plus_one_ascii(probe_ascii, NativePublicSuffixScope::All),
        expected_etld1,
        "All eTLD+1 mismatch for PSL rule {token:?} (line {line_no})"
    );

    let (icann_suffix, icann_flag) =
        lookup_public_suffix(probe_ascii, NativePublicSuffixScope::Icann);
    if is_icann {
        assert_eq!(
            (icann_suffix, icann_flag),
            (expected_suffix_ascii, true),
            "Icann scope mismatch for ICANN rule {token:?} (line {line_no})"
        );
    } else {
        assert!(
            icann_suffix != expected_suffix_ascii || icann_flag,
            "Icann scope leaked Private rule {token:?} (line {line_no}, probe_ascii={probe_ascii:?}): \
             got=({icann_suffix:?}, {icann_flag})"
        );
    }
}

#[test]
fn psl_table_internal_invariants_metadata_and_static_footprint() {
    const {
        assert!(PSL_ICANN_RULE_COUNT > 5_000);
        assert!(PSL_PRIVATE_RULE_COUNT > 2_000);
        assert!(PSL_ICANN_RULE_COUNT + PSL_PRIVATE_RULE_COUNT == PSL_TOTAL_RULE_COUNT);
    }

    verify_internal_invariants().expect("psl_table internal invariants must hold");

    let dat_bytes = std::fs::read(tools_data_path("public_suffix_list.dat"))
        .expect("tools/data/public_suffix_list.dat must exist");
    assert!(
        !dat_bytes.contains(&b'\r'),
        "public_suffix_list.dat must be pure LF"
    );
    let actual_dat_sha = hex_lower(sha256_digest(&SHA256, &dat_bytes).as_ref());
    assert_eq!(actual_dat_sha, PSL_DAT_SHA256);

    let meta_bytes = std::fs::read(tools_data_path("public_suffix_list.meta.json"))
        .expect("tools/data/public_suffix_list.meta.json must exist");
    assert!(
        !meta_bytes.contains(&b'\r'),
        "public_suffix_list.meta.json must be pure LF"
    );
    let meta: serde_json::Value =
        serde_json::from_slice(&meta_bytes).expect("meta.json must be valid JSON");

    assert_eq!(meta["license"], "MPL-2.0");
    assert_eq!(meta["upstream_commit"], PSL_UPSTREAM_COMMIT);
    assert_eq!(meta["upstream_commit_date"], PSL_UPSTREAM_COMMIT_DATE);
    assert_eq!(meta["dat_sha256"], PSL_DAT_SHA256);
    assert_eq!(meta["rule_counts"]["icann"], PSL_ICANN_RULE_COUNT);
    assert_eq!(meta["rule_counts"]["private"], PSL_PRIVATE_RULE_COUNT);
    assert_eq!(meta["rule_counts"]["total"], PSL_TOTAL_RULE_COUNT);

    let test_psl_bytes = std::fs::read(tools_data_path("test_psl.txt"))
        .expect("tools/data/test_psl.txt must exist");
    assert!(
        !test_psl_bytes.contains(&b'\r'),
        "test_psl.txt must be pure LF"
    );
    let actual_test_sha = hex_lower(sha256_digest(&SHA256, &test_psl_bytes).as_ref());
    assert_eq!(meta["test_psl_sha256"], actual_test_sha);

    let fp = static_table_footprint();
    assert_eq!(meta["table_stats"]["text_bytes"], fp.text_bytes);
    assert_eq!(meta["table_stats"]["nodes_bytes"], fp.nodes_bytes);
    assert_eq!(
        meta["table_stats"]["child_parents_bytes"],
        fp.child_parents_bytes
    );
    assert_eq!(
        meta["table_stats"]["child_offsets_bytes"],
        fp.child_offsets_bytes
    );
    assert_eq!(meta["table_stats"]["total_static_bytes"], fp.total_bytes);
    assert_eq!(meta["table_stats"]["num_tld"], fp.num_tld);
    assert_eq!(meta["table_stats"]["num_nodes"], fp.num_nodes);
    assert_eq!(
        meta["table_stats"]["num_internal_nodes"],
        fp.num_internal_nodes
    );

    // Compact zero-relocation budget target (~75-95 KB total static footprint).
    assert!(
        (60_000..=98_000).contains(&fp.total_bytes),
        "unexpected PSL static table footprint: {} bytes (text={}, nodes={}, parents={}, offsets={})",
        fp.total_bytes,
        fp.text_bytes,
        fp.nodes_bytes,
        fp.child_parents_bytes,
        fp.child_offsets_bytes,
    );
}

#[test]
fn psl_table_executes_all_official_test_psl_vectors() {
    let raw = std::fs::read_to_string(tools_data_path("test_psl.txt"))
        .expect("tools/data/test_psl.txt must be readable UTF-8");
    let mut stats = OfficialSuiteStats::default();

    for (line_idx, raw_line) in raw.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let inner = line
            .strip_prefix("checkPublicSuffix(")
            .and_then(|s| s.strip_suffix(");"))
            .unwrap_or_else(|| {
                panic!(
                    "unrecognized active line {} in test_psl.txt: {line:?}",
                    line_idx + 1
                )
            });
        let (lhs, rhs) = inner
            .split_once(',')
            .unwrap_or_else(|| panic!("missing comma in test_psl.txt line {}", line_idx + 1));
        assert_official_vector(line_idx + 1, parse_js_arg(lhs), parse_js_arg(rhs), &mut stats);
    }

    assert!(
        stats.total_vectors >= 75,
        "expected full test_psl.txt suite, got {}",
        stats.total_vectors
    );
    assert!(stats.valid_non_null_vectors >= 50);
    assert!(stats.valid_null_vectors >= 15);
    assert_eq!(stats.invalid_hostname_vectors, 4);
    assert_eq!(stats.private_vectors_in_suite, 4);
}

#[test]
fn psl_table_handles_icann_tlds_wildcards_exceptions_unknown_and_idn() {
    let icann_cases = [
        ("example.com", "com", true, "example.com"),
        ("a.b.example.com", "com", true, "example.com"),
        ("www.example.co.uk", "co.uk", true, "example.co.uk"),
        ("sub.site.com.cn", "com.cn", true, "site.com.cn"),
        ("portal.qld.gov.au", "qld.gov.au", true, "portal.qld.gov.au"),
        ("school.nsw.edu.au", "nsw.edu.au", true, "school.nsw.edu.au"),
        ("portal.nsw.gov.au", "gov.au", true, "nsw.gov.au"),
        ("a.b.ide.kyoto.jp", "ide.kyoto.jp", true, "b.ide.kyoto.jp"),
        ("a.test.k12.ak.us", "k12.ak.us", true, "test.k12.ak.us"),
        ("ck", "ck", false, "ck"),
        ("test.ck", "test.ck", true, "test.ck"),
        ("a.test.ck", "test.ck", true, "a.test.ck"),
        ("www.ck", "ck", true, "www.ck"),
        ("sub.www.ck", "ck", true, "www.ck"),
        ("kobe.jp", "jp", true, "kobe.jp"),
        ("c.kobe.jp", "c.kobe.jp", true, "c.kobe.jp"),
        ("b.c.kobe.jp", "c.kobe.jp", true, "b.c.kobe.jp"),
        ("city.kobe.jp", "kobe.jp", true, "city.kobe.jp"),
        ("www.city.kobe.jp", "kobe.jp", true, "city.kobe.jp"),
        ("city.kawasaki.jp", "kawasaki.jp", true, "city.kawasaki.jp"),
        ("a.city.kawasaki.jp", "kawasaki.jp", true, "city.kawasaki.jp"),
        ("foo.kawasaki.jp", "foo.kawasaki.jp", true, "foo.kawasaki.jp"),
        ("a.foo.kawasaki.jp", "foo.kawasaki.jp", true, "a.foo.kawasaki.jp"),
        ("mm", "mm", false, "mm"),
        ("c.mm", "c.mm", true, "c.mm"),
        ("b.c.mm", "c.mm", true, "b.c.mm"),
    ];
    for (host, exp_suf, exp_icann, exp_etld1) in icann_cases {
        for scope in [NativePublicSuffixScope::All, NativePublicSuffixScope::Icann] {
            assert_eq!(
                lookup_public_suffix(host, scope),
                (exp_suf, exp_icann),
                "{host} ({scope:?})"
            );
            assert_eq!(etld_plus_one_ascii(host, scope), exp_etld1, "{host} ({scope:?})");
        }
    }

    for scope in [NativePublicSuffixScope::All, NativePublicSuffixScope::Icann] {
        assert_eq!(lookup_public_suffix("a.b.corp", scope), ("corp", false));
        assert_eq!(etld_plus_one_ascii("a.b.corp", scope), "b.corp");
        assert_eq!(lookup_public_suffix("localhost", scope), ("localhost", false));
        assert_eq!(etld_plus_one_ascii("localhost", scope), "localhost");
        assert_eq!(lookup_public_suffix("nas", scope), ("nas", false));
        assert_eq!(etld_plus_one_ascii("nas", scope), "nas");
        assert_eq!(etld_plus_one_ascii("co.uk", scope), "co.uk");
        assert_eq!(etld_plus_one_ascii("com.cn", scope), "com.cn");
        assert_eq!(etld_plus_one_ascii("com", scope), "com");
    }

    let idn_cases = [
        ("食狮.公司.cn", "xn--85x722f.xn--55qx5d.cn", "xn--55qx5d.cn", true),
        ("www.食狮.中国", "xn--85x722f.xn--fiqs8s", "xn--fiqs8s", true),
        ("пример.рф", "xn--e1afmkfd.xn--p1ai", "xn--p1ai", true),
        ("sub.straße.de", "xn--strae-oqa.de", "de", true),
        ("sub.βόλος.gr", "xn--nxasmm1c.gr", "gr", true),
    ];
    for (raw_host, exp_etld1, exp_suf, exp_icann) in idn_cases {
        let domain = DomainName::from_hostname(raw_host)
            .unwrap_or_else(|err| panic!("DomainName::from_hostname failed for {raw_host}: {err:?}"));
        let ascii = domain.as_str();
        assert_eq!(
            lookup_public_suffix(ascii, NativePublicSuffixScope::All),
            (exp_suf, exp_icann)
        );
        assert_eq!(etld_plus_one_ascii(ascii, NativePublicSuffixScope::All), exp_etld1);
    }
}

type DualScopeCase = (&'static str, (&'static str, bool, &'static str), (&'static str, bool, &'static str));

const PRIVATE_VS_ICANN_CASES: &[DualScopeCase] = &[
    (
        "github.io",
        ("github.io", false, "github.io"),
        ("io", true, "github.io"),
    ),
    (
        "a.github.io",
        ("github.io", false, "a.github.io"),
        ("io", true, "github.io"),
    ),
    (
        "sub.b.github.io",
        ("github.io", false, "b.github.io"),
        ("io", true, "github.io"),
    ),
    (
        "bucket.s3.amazonaws.com",
        ("s3.amazonaws.com", false, "bucket.s3.amazonaws.com"),
        ("com", true, "amazonaws.com"),
    ),
    (
        "d111111abcdef8.cloudfront.net",
        ("cloudfront.net", false, "d111111abcdef8.cloudfront.net"),
        ("net", true, "cloudfront.net"),
    ),
    (
        "host.us-east-1.compute.amazonaws.com",
        (
            "us-east-1.compute.amazonaws.com",
            false,
            "host.us-east-1.compute.amazonaws.com",
        ),
        ("com", true, "amazonaws.com"),
    ),
    (
        "host.cn-north-1.compute.amazonaws.com.cn",
        (
            "cn-north-1.compute.amazonaws.com.cn",
            false,
            "host.cn-north-1.compute.amazonaws.com.cn",
        ),
        ("com.cn", true, "amazonaws.com.cn"),
    ),
    // Nested sibling wildcard + literal children:
    //   *.cloud.int.apple + *.r.cloud.int.apple + *.us-east-1.r.cloud.int.apple
    (
        "r.cloud.int.apple",
        ("r.cloud.int.apple", false, "r.cloud.int.apple"),
        ("apple", true, "int.apple"),
    ),
    (
        "x.r.cloud.int.apple",
        ("x.r.cloud.int.apple", false, "x.r.cloud.int.apple"),
        ("apple", true, "int.apple"),
    ),
    (
        "app.x.r.cloud.int.apple",
        ("x.r.cloud.int.apple", false, "app.x.r.cloud.int.apple"),
        ("apple", true, "int.apple"),
    ),
    (
        "us-east-1.r.cloud.int.apple",
        ("us-east-1.r.cloud.int.apple", false, "us-east-1.r.cloud.int.apple"),
        ("apple", true, "int.apple"),
    ),
    (
        "svc.node.us-east-1.r.cloud.int.apple",
        (
            "node.us-east-1.r.cloud.int.apple",
            false,
            "svc.node.us-east-1.r.cloud.int.apple",
        ),
        ("apple", true, "int.apple"),
    ),
    (
        "mtls.run.app",
        ("mtls.run.app", false, "mtls.run.app"),
        ("app", true, "run.app"),
    ),
    (
        "svc.tenant.mtls.run.app",
        ("tenant.mtls.run.app", false, "svc.tenant.mtls.run.app"),
        ("app", true, "run.app"),
    ),
];

#[test]
fn psl_table_handles_private_suffixes_wildcards_and_strict_icann_isolation() {
    for &(host, (all_suf, all_icann, all_etld1), (ic_suf, ic_icann, ic_etld1)) in
        PRIVATE_VS_ICANN_CASES
    {
        assert_eq!(
            lookup_public_suffix(host, NativePublicSuffixScope::All),
            (all_suf, all_icann),
            "All lookup failed for {host}"
        );
        assert_eq!(
            etld_plus_one_ascii(host, NativePublicSuffixScope::All),
            all_etld1,
            "All eTLD+1 failed for {host}"
        );
        assert_eq!(
            lookup_public_suffix(host, NativePublicSuffixScope::Icann),
            (ic_suf, ic_icann),
            "Icann lookup failed for {host}"
        );
        assert_eq!(
            etld_plus_one_ascii(host, NativePublicSuffixScope::Icann),
            ic_etld1,
            "Icann eTLD+1 failed for {host}"
        );
    }
}

#[test]
fn psl_table_cross_checks_all_rules_and_100_percent_non_ascii_idn_against_uts46() {
    let dat = std::fs::read_to_string(tools_data_path("public_suffix_list.dat"))
        .expect("tools/data/public_suffix_list.dat must be readable UTF-8");

    let mut in_icann = false;
    let mut in_private = false;
    let mut icann_checked = 0usize;
    let mut private_checked = 0usize;
    let mut non_ascii_checked = 0usize;

    for (line_idx, raw_line) in dat.lines().enumerate() {
        let line = raw_line.trim();
        if line.contains("===BEGIN ICANN DOMAINS===") {
            in_icann = true;
            in_private = false;
            continue;
        }
        if line.contains("===END ICANN DOMAINS===") {
            in_icann = false;
            continue;
        }
        if line.contains("===BEGIN PRIVATE DOMAINS===") {
            in_private = true;
            in_icann = false;
            continue;
        }
        if line.contains("===END PRIVATE DOMAINS===") {
            in_private = false;
            continue;
        }
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        assert!(
            in_icann ^ in_private,
            "rule outside ICANN/PRIVATE section at line {}: {line:?}",
            line_idx + 1
        );

        let token = line.split_whitespace().next().unwrap_or(line);
        verify_dat_rule_against_uts46(line_idx + 1, token, in_icann);

        if in_icann {
            icann_checked += 1;
        } else {
            private_checked += 1;
        }
        if !token.is_ascii() {
            non_ascii_checked += 1;
        }
    }

    assert_eq!(icann_checked, PSL_ICANN_RULE_COUNT);
    assert_eq!(private_checked, PSL_PRIVATE_RULE_COUNT);
    assert_eq!(icann_checked + private_checked, PSL_TOTAL_RULE_COUNT);
    assert!(
        non_ascii_checked >= 400,
        "expected full non-ASCII rule cross-check, checked {non_ascii_checked}"
    );
}
