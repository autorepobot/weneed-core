// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn first_archive_selection_survives_atomic_replacement_and_rule_retirement() {
    let root = Fixture::new();
    let keys = [("Test/First", 0), ("Test/Second", 1)];
    let path = root.write("tzdata", &archive(&keys, &[zone(EAST), zone(WEST)]));
    let mut first = database(vec![path.clone()]);
    let initial = first.named("Test/First").expect("old configuration");
    let replacement = root.write("replacement", &archive(&keys, &[zone(WEST), zone(EAST)]));
    fs::rename(replacement, &path).expect("atomic package switch");
    // This ID has never been looked up and does not share the cached payload.
    let later = first.named("Test/Second").expect("old unread span");
    assert_eq!(later.offset_secs_at(SAMPLE), Some(-14_400));
    assert!(Arc::ptr_eq(
        &initial,
        &first.named("Test/First").expect("hit")
    ));
    let mut next = database(vec![path]);
    let updated = next.named("Test/First").expect("fresh configuration");
    assert_eq!(updated.offset_secs_at(SAMPLE), Some(-14_400));
    assert_eq!(
        next.host_zone("Test/Second")
            .expect("new host sample")
            .offset_secs_at(SAMPLE),
        Some(32_400)
    );
    drop(first);
    drop(next);
    assert_eq!(initial.offset_secs_at(SAMPLE), Some(32_400));
    assert_eq!(later.offset_secs_at(SAMPLE), Some(-14_400));
    assert_eq!(updated.offset_secs_at(SAMPLE), Some(-14_400));
}

#[test]
fn unavailable_sources_are_retried_only_by_the_next_generation() {
    let root = Fixture::new();
    let file = root.0.join("late");
    let mut db = database(vec![file.clone()]);
    assert!(db.named("Test/Zone").is_err());
    root.write("late", &single(EAST));
    assert!(db.named("Test/Zone").is_err());
    assert_eq!(
        database(vec![file])
            .named("Test/Zone")
            .expect("next generation")
            .offset_secs_at(0),
        Some(32_400)
    );
}

#[test]
fn identical_complete_payloads_share_a_decoded_zone_and_no_open_file() {
    let root = Fixture::new();
    let file = root.write(
        "aliases",
        &archive(&[("Test/A", 0), ("Test/B", 0)], &[zone(EAST)]),
    );
    let mut db = database(vec![file.clone()]);
    let first = db.named("Test/A").expect("primary");
    fs::OpenOptions::new()
        .write(true)
        .open(file)
        .expect("open for truncation")
        .set_len(0)
        .expect("truncate");
    let alias = db.named("Test/B").expect("cached alias");
    assert!(Arc::ptr_eq(&first, &alias));
    assert_eq!(db.zones.len(), 2);
    drop(db);
    assert_eq!(Arc::strong_count(&first), 2);
    assert_eq!(alias.offset_secs_at(SAMPLE), Some(32_400));
}

#[test]
fn shared_partial_payload_keeps_name_specific_supplements() {
    let root = Fixture::new();
    let archive = root.write("aliases", &archive(&[(WEST, 0), (EAST, 0)], &[RIGHT]));
    let mut catalog = Catalog {
        paths: Some(vec![archive.clone()]),
        ..Catalog::default()
    };
    let west = catalog.named(WEST).expect("first supplement");
    fs::OpenOptions::new()
        .write(true)
        .open(archive)
        .expect("open partial archive")
        .set_len(0)
        .expect("second alias must use only the cached table");
    let east = catalog.named(EAST).expect("other supplement");
    for sample in [&west, &east] {
        assert_eq!(sample.offset_secs_at(1_710_054_000), Some(-14_400));
    }
    assert_eq!(west.offset_secs_at(SAMPLE), Some(-14_400));
    assert_eq!(east.offset_secs_at(SAMPLE), Some(32_400));
    assert!(!Arc::ptr_eq(&west, &east));
}

#[test]
fn host_prefixes_resolve_but_explicit_unknown_is_never_substituted() {
    let root = Fixture::new();
    let file = root.write("unknown", &archive(&[("Test/Zone", 0)], &[FACTORY]));
    let mut db = database(vec![file]);
    for id in ["right/Test/Zone", "posix/Test/Zone"] {
        assert!(db.named(id).is_err());
        assert_eq!(
            db.host_zone(id)
                .expect("host-only name")
                .offset_secs_at(SAMPLE),
            None
        );
    }
    assert_eq!(
        db.named("Test/Zone")
            .expect("valid placeholder")
            .offset_secs_at(SAMPLE),
        None
    );
}

#[test]
fn short_read_does_not_reopen_the_path_or_mutate_an_older_snapshot() {
    let root = Fixture::new();
    let path = root.write(
        "partial",
        &archive(&[("Test/A", 0), ("Test/B", 1)], &[zone(EAST), zone(WEST)]),
    );
    let mut db = database(vec![path.clone()]);
    let earlier = db.named("Test/A").expect("first valid payload");
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("open for truncation")
        .set_len(1)
        .expect("truncate");
    let fresh = root.write("fresh", &archive(&[("Test/B", 0)], &[zone(EAST)]));
    fs::rename(fresh, path).expect("replace truncated file");
    assert!(db.named("Test/B").is_err());
    assert_eq!(earlier.offset_secs_at(SAMPLE), Some(32_400));
}

#[test]
fn growing_a_pinned_file_cannot_mix_updated_bytes_with_its_original_index() {
    let root = Fixture::new();
    let original = archive(&[("Test/A", 0), ("Test/B", 1)], &[zone(EAST), zone(WEST)]);
    let file = root.write("growing", &original);
    let mut db = database(vec![file.clone()]);
    let earlier = db.named("Test/A").expect("decoded snapshot");
    // Both spans still fit. A short-read check alone would miss this change.
    fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .expect("open for extension")
        .set_len(original.len() as u64 + 1)
        .expect("extend the file");
    let error = db
        .named("Test/B")
        .expect_err("detect in-place modification");
    assert!(error.contains("changed in place"), "{error}");
    assert_eq!(earlier.offset_secs_at(SAMPLE), Some(32_400));
    let mut next = database(vec![file]);
    assert_eq!(
        next.named("Test/B")
            .expect("fresh index")
            .offset_secs_at(SAMPLE),
        Some(-14_400)
    );
}

#[test]
fn parallel_host_queries_use_distinct_positions_in_one_archive() {
    let root = Fixture::new();
    let path = root.write(
        "parallel",
        &archive(&[("Test/A", 0), ("Test/B", 1)], &[zone(EAST), zone(WEST)]),
    );
    let db = database(vec![path]);
    let start = std::sync::Barrier::new(6);
    std::thread::scope(|scope| {
        for n in 0..6 {
            let (gate, reader) = (&start, &db);
            scope.spawn(move || {
                gate.wait();
                for i in 0..32 {
                    let (name, expected) = if (n + i) % 2 == 0 {
                        ("Test/A", 32_400)
                    } else {
                        ("Test/B", -14_400)
                    };
                    assert_eq!(
                        reader
                            .host_zone(name)
                            .expect("concurrent zone")
                            .offset_secs_at(SAMPLE),
                        Some(expected)
                    );
                }
            });
        }
    });
}
