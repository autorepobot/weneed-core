// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;

use weneed_routing_core::{DomainTrie, DomainTrieKind};

const PREFIX_LABEL: u8 = b'\r';
const ROOT_LABEL: u8 = b'\n';
const ANY_LABEL: u8 = b'*';
const SUFFIX_LABEL: u8 = b'\x08';

#[derive(Default, Clone, Debug)]
struct RefSet {
    leaves: Vec<u64>,
    label_bitmap: Vec<u64>,
    labels: Vec<u8>,
}

fn set_bit(bm: &mut Vec<u64>, i: usize) {
    if bm.len() <= i / 64 {
        bm.resize(i / 64 + 1, 0);
    }
    bm[i / 64] |= 1_u64 << (i % 64);
}

fn get_bit(bm: &[u64], i: usize) -> bool {
    (bm[i / 64] >> (i % 64)) & 1 != 0
}

fn ones_before(bm: &[u64], i: usize) -> usize {
    let full = i / 64;
    let rem = i % 64;
    let mut count: usize = bm[..full].iter().map(|w| w.count_ones() as usize).sum();
    if full < bm.len() && rem > 0 {
        count += (bm[full] & ((1_u64 << rem) - 1)).count_ones() as usize;
    }
    count
}

fn count_zeros(bm: &[u64], i: usize) -> usize {
    i - ones_before(bm, i)
}

fn select_ith_one(bm: &[u64], k: usize) -> usize {
    let mut rem = k;
    for (wi, &word) in bm.iter().enumerate() {
        let mut w = word;
        while w != 0 {
            let tz = w.trailing_zeros() as usize;
            if rem == 0 {
                return wi * 64 + tz;
            }
            w &= w - 1;
            rem -= 1;
        }
    }
    panic!("select out of range k={k}");
}

fn next_node_bm(ss: &RefSet, bm_idx: usize) -> (usize, usize) {
    let next_node = count_zeros(&ss.label_bitmap, bm_idx + 1);
    let next_bm = select_ith_one(&ss.label_bitmap, next_node - 1) + 1;
    (next_node, next_bm)
}

fn reverse_bytes(s: &str) -> Vec<u8> {
    s.chars().rev().collect::<String>().into_bytes()
}

fn new_succinct_set(keys: &[String]) -> RefSet {
    let mut sorted: Vec<String> = keys.to_vec();
    sorted.sort();
    sorted.dedup();
    assert!(!sorted.is_empty(), "keys must not be empty");
    let key_bytes: Vec<&[u8]> = sorted.iter().map(String::as_bytes).collect();
    let mut ss = RefSet::default();
    let mut l_idx = 0_usize;
    let mut queue: Vec<(usize, usize, usize)> = vec![(0, key_bytes.len(), 0)];
    let mut i = 0_usize;
    while i < queue.len() {
        let (mut s, e, col) = queue[i];
        if col == key_bytes[s].len() {
            s += 1;
            set_bit(&mut ss.leaves, i);
        }
        let mut j = s;
        while j < e {
            let frm = j;
            while j < e && key_bytes[j][col] == key_bytes[frm][col] {
                j += 1;
            }
            queue.push((frm, j, col + 1));
            ss.labels.push(key_bytes[frm][col]);
            if ss.label_bitmap.len() <= l_idx / 64 {
                ss.label_bitmap.resize(l_idx / 64 + 1, 0);
            }
            l_idx += 1;
        }
        set_bit(&mut ss.label_bitmap, l_idx);
        l_idx += 1;
        i += 1;
    }
    ss
}

fn ref_domain_has(ss: &RefSet, key: &[u8]) -> bool {
    let mut node_id = 0_usize;
    let mut bm_idx = 0_usize;
    for &current_char in key {
        loop {
            if get_bit(&ss.label_bitmap, bm_idx) {
                return false;
            }
            let next_label = ss.labels[bm_idx - node_id];
            if next_label == PREFIX_LABEL {
                return true;
            }
            if next_label == ROOT_LABEL {
                let (next_node_id, _) = next_node_bm(ss, bm_idx);
                let has_next = get_bit(&ss.leaves, next_node_id);
                if current_char == b'.' && has_next {
                    return true;
                }
            }
            if next_label == current_char {
                break;
            }
            bm_idx += 1;
        }
        let (n, b) = next_node_bm(ss, bm_idx);
        node_id = n;
        bm_idx = b;
    }
    if get_bit(&ss.leaves, node_id) {
        return true;
    }
    loop {
        if get_bit(&ss.label_bitmap, bm_idx) {
            return false;
        }
        let next_label = ss.labels[bm_idx - node_id];
        if next_label == PREFIX_LABEL || next_label == ROOT_LABEL {
            return true;
        }
        bm_idx += 1;
    }
}

fn ref_domain_match(ss: &RefSet, domain: &str) -> bool {
    ref_domain_has(ss, &reverse_bytes(domain))
}

fn build_singbox_trie(exact: &[String], suffix: &[String]) -> (RefSet, DomainTrie) {
    // Mirrors sagernet/sing NewMatcher key encoding (non-legacy SRS >= 2 and legacy v1 variants tested separately).
    let mut domain_list: Vec<String> = Vec::new();
    for d in suffix {
        if d.starts_with('.') {
            let tagged = format!("{PREFIX}{d}", PREFIX = char::from(PREFIX_LABEL));
            domain_list.push(String::from_utf8(reverse_bytes(&tagged)).expect("utf8"));
        } else {
            let tagged = format!("{ROOT}{d}", ROOT = char::from(ROOT_LABEL));
            domain_list.push(String::from_utf8(reverse_bytes(&tagged)).expect("utf8"));
        }
    }
    for d in exact {
        domain_list.push(String::from_utf8(reverse_bytes(d)).expect("utf8"));
    }
    domain_list.sort();
    domain_list.dedup();
    assert!(!domain_list.is_empty(), "domain_list must not be empty");
    let ss = new_succinct_set(&domain_list);
    let trie = DomainTrie::new(
        DomainTrieKind::Singbox,
        ss.leaves.clone().into_boxed_slice(),
        ss.label_bitmap.clone().into_boxed_slice(),
        ss.labels.clone().into_boxed_slice(),
    )
    .expect("upstream singbox succinct set must validate in DomainTrie");
    (ss, trie)
}

fn ref_adguard_has(
    ss: &RefSet,
    key: &[u8],
    node_id: usize,
    bm_idx: usize,
    depth: usize,
    failed: &mut HashSet<(usize, usize, usize, usize)>,
) -> bool {
    if depth > 100 {
        return false;
    }
    let state = (node_id, key.as_ptr() as usize, key.len(), depth);
    if failed.contains(&state) {
        return false;
    }
    let ok = ref_adguard_has_inner(ss, key, node_id, bm_idx, depth, failed);
    if !ok {
        failed.insert(state);
    }
    ok
}

fn ref_adguard_has_inner(
    ss: &RefSet,
    key: &[u8],
    mut node_id: usize,
    mut bm_idx: usize,
    depth: usize,
    failed: &mut HashSet<(usize, usize, usize, usize)>,
) -> bool {
    let key_len = key.len();
    for i in 0..key_len {
        let current_char = key[i];
        loop {
            if get_bit(&ss.label_bitmap, bm_idx) {
                return false;
            }
            let next_label = ss.labels[bm_idx - node_id];
            if next_label == PREFIX_LABEL {
                return true;
            }
            if next_label == ROOT_LABEL {
                let (next_node_id, _) = next_node_bm(ss, bm_idx);
                let has_next = get_bit(&ss.leaves, next_node_id);
                if current_char == b'.' && has_next {
                    return true;
                }
            }
            if next_label == current_char {
                break;
            }
            if next_label == ANY_LABEL || next_label == SUFFIX_LABEL {
                let (next_node_id, next_bm_idx) = next_node_bm(ss, bm_idx);
                if ref_adguard_has(ss, &key[i..], next_node_id, next_bm_idx, depth + 1, failed) {
                    return true;
                }
                for j in (i + 1)..=key_len {
                    if ref_adguard_has(ss, &key[j..], next_node_id, next_bm_idx, depth + 1, failed)
                    {
                        return true;
                    }
                }
            }
            bm_idx += 1;
        }
        let (n, b) = next_node_bm(ss, bm_idx);
        node_id = n;
        bm_idx = b;
    }
    if get_bit(&ss.leaves, node_id) {
        return true;
    }
    loop {
        if get_bit(&ss.label_bitmap, bm_idx) {
            return false;
        }
        let next_label = ss.labels[bm_idx - node_id];
        if next_label == PREFIX_LABEL || next_label == ROOT_LABEL || next_label == SUFFIX_LABEL {
            return true;
        }
        if next_label == ANY_LABEL {
            let (next_node_id, next_bm_idx) = next_node_bm(ss, bm_idx);
            return ref_adguard_has(
                ss,
                &key[key_len..],
                next_node_id,
                next_bm_idx,
                depth + 1,
                failed,
            );
        }
        bm_idx += 1;
    }
}

fn ref_adguard_has_top(ss: &RefSet, key: &[u8]) -> bool {
    ref_adguard_has(ss, key, 0, 0, 0, &mut HashSet::new())
}

fn ref_adguard_match(ss: &RefSet, domain: &str) -> bool {
    let key = reverse_bytes(domain);
    if ref_adguard_has_top(ss, &key) {
        return true;
    }
    let mut offset = 0_usize;
    loop {
        let suffix = &key[offset..];
        let mut tagged = Vec::with_capacity(suffix.len() + 1);
        tagged.push(SUFFIX_LABEL);
        tagged.extend_from_slice(suffix);
        if ref_adguard_has_top(ss, &tagged) {
            return true;
        }
        let Some(sep) = suffix.iter().position(|&b| b == b'.') else {
            return false;
        };
        offset += sep + 1;
    }
}

fn build_adguard_rule_key(rule_line: &str) -> String {
    let mut r = rule_line.to_string();
    let mut is_suffix = false;
    let mut has_start = false;
    let mut has_end = false;
    if let Some(rest) = r.strip_prefix("||") {
        r = rest.to_owned();
        is_suffix = true;
    } else if let Some(rest) = r.strip_prefix('|') {
        r = rest.to_owned();
        has_start = true;
    }
    if let Some(rest) = r.strip_suffix('^') {
        r = rest.to_owned();
        has_end = true;
    }
    if is_suffix {
        r = format!("{}{r}", char::from(ROOT_LABEL));
    } else if !has_start {
        r = format!("{}{r}", char::from(PREFIX_LABEL));
    }
    if !has_end {
        r = r.strip_suffix('.').unwrap_or(&r).to_owned();
        r.push(char::from(SUFFIX_LABEL));
    }
    String::from_utf8(reverse_bytes(&r)).expect("utf8")
}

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

fn make_domain(rng: &mut Rng, labels: &[&str], min_l: usize, max_l: usize) -> String {
    let n = min_l + rng.below(max_l - min_l + 1);
    let mut parts = Vec::new();
    for _ in 0..n {
        parts.push(labels[rng.below(labels.len())]);
    }
    parts.join(".")
}

#[test]
fn singbox_trie_matches_upstream_reference_on_large_corpus() {
    let labels = [
        "com",
        "net",
        "org",
        "cn",
        "jp",
        "example",
        "sub",
        "ads",
        "analytics",
        "cdn",
        "www",
        "a",
        "b",
        "api",
        "static",
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut total_checks = 0_usize;

    let fixed_exact = vec![
        "example.com".to_string(),
        "sub.example.com".to_string(),
        "www.cn".to_string(),
    ];
    let fixed_suffix = vec![
        "example.com".to_string(),
        "google.com".to_string(),
        ".youtube.com".to_string(),
        ".a.b".to_string(),
        "cn".to_string(),
    ];
    let mut corpora = vec![(fixed_exact, fixed_suffix)];

    for _ in 0..120 {
        let mut exact = Vec::new();
        let mut suffix = Vec::new();
        for _ in 0..=rng.below(15) {
            exact.push(make_domain(&mut rng, &labels, 1, 4));
        }
        for _ in 0..=rng.below(15) {
            let d = make_domain(&mut rng, &labels, 1, 4);
            if rng.below(3) == 0 {
                suffix.push(format!(".{d}"));
            } else {
                suffix.push(d);
            }
        }
        corpora.push((exact, suffix));
    }

    for (exact, suffix) in &corpora {
        let (ss, trie) = build_singbox_trie(exact, suffix);
        let mut candidates: Vec<String> = Vec::new();
        candidates.extend(exact.iter().cloned());
        for s in suffix {
            candidates.push(s.trim_start_matches('.').to_string());
            candidates.push(format!("sub.{s}").trim_start_matches("sub..").to_string());
            candidates.push(format!("not{s}"));
            candidates.push(format!("{s}.extra.net"));
        }
        for _ in 0..600 {
            candidates.push(make_domain(&mut rng, &labels, 1, 6));
        }
        for cand in &candidates {
            let expected = ref_domain_match(&ss, cand);
            let actual = trie.contains(cand);
            assert_eq!(
                actual, expected,
                "singbox mismatch domain={cand:?} exact={exact:?} suffix={suffix:?}"
            );
            total_checks += 1;
        }
    }
    assert!(total_checks > 50_000);
    println!("singbox differential checks: {total_checks}");
}

#[test]
fn adguard_trie_matches_upstream_reference_on_large_corpus() {
    let rule_pool = [
        "||example.com^",
        "||ads.example.com^",
        "||example.com/banner*",
        "||example.com/*.js^",
        "||ad*.example.org^",
        "|exact.test^",
        "|http://direct.test/path^",
        "unanchored.test^",
        "||track.net^",
        "||track.net/scripts/",
        "*.wild.test^",
        "||*.wild.org^",
        "|prefix.test",
        "bare.test",
        "||sub.domain.co.uk^",
        "||co.uk^",
        "||a^",
        "||a.com|",
    ];
    let cand_pool = [
        "example.com",
        "www.example.com",
        "sub.example.com",
        "ads.example.com",
        "ads.example.com/banner1",
        "http://example.com/banner99",
        "https://ads.example.com/banner.js",
        "ad123.example.org",
        "ad.example.org",
        "exact.test",
        "sub.exact.test",
        "http://direct.test/path",
        "http://direct.test/pathy",
        "unanchored.test",
        "myunanchored.test",
        "track.net",
        "track.net/scripts/",
        "track.net/scripts/app.js",
        "a.b.wild.test",
        "wild.test",
        "a.wild.org",
        "wild.org",
        "prefix.test",
        "prefix.test/more",
        "bare.test",
        "bare.test/x",
        "sub.domain.co.uk",
        "domain.co.uk",
        "co.uk",
        "notco.uk",
        "a",
        "ba",
        "a.com",
        "a.com|",
        "a.com/path",
    ];

    let mut rng = Rng(0x1234_5678_9abc_def1);
    let mut total_checks = 0_usize;

    for round in 0..60 {
        let mut keys = Vec::new();
        let count = if round == 0 {
            rule_pool.len()
        } else {
            3 + rng.below(15)
        };
        for _ in 0..count {
            let line = rule_pool[rng.below(rule_pool.len())];
            keys.push(build_adguard_rule_key(line));
        }
        keys.sort();
        keys.dedup();
        let ss = new_succinct_set(&keys);
        let trie = DomainTrie::new(
            DomainTrieKind::AdGuard,
            ss.leaves.clone().into_boxed_slice(),
            ss.label_bitmap.clone().into_boxed_slice(),
            ss.labels.clone().into_boxed_slice(),
        )
        .expect("upstream adguard succinct set must validate in DomainTrie");

        for cand in &cand_pool {
            let expected = ref_adguard_match(&ss, cand);
            let actual = trie.contains(cand);
            assert_eq!(
                actual, expected,
                "adguard mismatch round={round} domain={cand:?} keys={keys:?}"
            );
            total_checks += 1;
        }
    }
    println!("adguard differential checks: {total_checks}");
}
