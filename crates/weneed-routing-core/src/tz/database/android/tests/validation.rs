// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn parse(bytes: &[u8]) -> io::Result<Index> {
    Index::read(&mut Cursor::new(bytes), bytes.len() as u64)
}

#[test]
fn index_only_reads_header_and_rows_and_supports_padded_sections() {
    let entries = [("A", 0), ("Ab", 1), ("B", 1), ("Z", 0)];
    let mut sample = archive(&entries, &[zone(EAST), zone(WEST)]);
    let start = 24 + entries.len() * 52;
    let end = sample.len();
    sample.splice(24..24, [0; 8]);
    write_number(&mut sample, 12, 32);
    write_number(&mut sample, 16, start + 8);
    write_number(&mut sample, 20, end + 8);
    sample.extend_from_slice(b"trailing zone.tab data");
    // A reader with no payload bytes must still be able to build the index.
    let mut reader = Cursor::new(&sample[..start + 8]);
    let index = Index::read(&mut reader, sample.len() as u64).expect("bounded index");
    assert_eq!(reader.position(), (start + 8) as u64);
    assert_eq!(index.find("A"), index.find("Z"));
    assert_eq!(index.find("Ab"), index.find("B"));
    assert_ne!(index.find("A"), index.find("B"));
    assert_eq!(index.find("A").expect("first").offset, 240);
    for name in [
        "",
        "a",
        "AB",
        "Aa",
        "Zebra",
        "01234567890123456789012345678901234567890",
    ] {
        assert!(index.find(name).is_none(), "{name}");
    }
    let id = "0123456789012345678901234567890123456789";
    assert!(
        parse(&archive(&[(id, 0)], &[zone(EAST)]))
            .expect("40-byte field")
            .find(id)
            .is_some()
    );
}

#[test]
fn reject_bad_headers_sizes_and_short_indexes_before_reading_payloads() {
    let valid = single(EAST);
    for (position, value) in [(0, 0), (6, 255), (11, 1)] {
        let mut bad = valid.clone();
        bad[position] = value;
        assert!(parse(&bad).is_err());
    }
    for (position, n) in [
        (12, 23),
        (12, 76),
        (12, 77),
        (16, 75),
        (20, 76),
        (20, valid.len() + 1),
        (16, u32::MAX as usize),
    ] {
        let mut bad = valid.clone();
        write_number(&mut bad, position, n);
        assert!(parse(&bad).is_err(), "{position} {n}");
    }
    for size in [0, 23, 24, 75] {
        let mut short = Cursor::new(&valid[..size]);
        assert!(
            matches!(Index::read(&mut short, valid.len() as u64), Err(e) if e.kind()==io::ErrorKind::UnexpectedEof)
        );
    }
    let mut oversized = valid;
    write_number(&mut oversized, 16, 24 + 4097 * 52);
    write_number(&mut oversized, 20, 24 + 4097 * 52 + 128);
    let mut reader = Cursor::new(oversized);
    assert!(
        matches!(Index::read(&mut reader,1<<24),Err(e) if e.kind()==io::ErrorKind::InvalidData)
    );
    assert_eq!(reader.position(), 24);
}

#[test]
fn reject_invalid_duplicate_and_unsorted_ids_across_the_entire_table() {
    for other in [
        "", "A", "0", "..", "B/../C", "B//C", "B\\C", "B\0bad", "B.X",
    ] {
        assert!(
            parse(&archive(&[("A", 0), (other, 0)], &[zone(EAST)])).is_err(),
            "{other:?}"
        );
    }
    let mut bad = single(EAST);
    bad[24] = 0xff;
    assert!(parse(&bad).is_err());
}

#[test]
fn all_entries_are_bounded_by_the_data_section_not_the_file_size() {
    let mut valid = archive(&[("A", 0), ("B", 1)], &[zone(EAST), zone(WEST)]);
    valid.extend_from_slice(&[0; 128]);
    let start = 24 + 52 + 40;
    for (at, value) in [
        (start, 1),
        (start, 0),
        (start, u32::MAX as usize),
        (start + 4, 43),
        (start + 4, zone(WEST).len() + 1),
        (start + 4, u32::MAX as usize),
    ] {
        let mut bad = valid.clone();
        write_number(&mut bad, at, value);
        assert!(parse(&bad).is_err(), "{at} {value}");
    }
    let mut too_large = single(EAST);
    write_number(&mut too_large, 20, 3 * 1024 * 1024);
    write_number(&mut too_large, 68, 2 * 1024 * 1024 + 1);
    assert!(Index::read(&mut Cursor::new(too_large), 3 * 1024 * 1024).is_err());
}

#[test]
fn malformed_zone_bytes_do_not_poison_other_entries_or_fabricate_utc() {
    let root = Fixture::new();
    let bytes = archive(
        &[(EAST, 0), ("Test/Bad", 0), ("Test/Good", 1)],
        &[&[0; 64], zone(WEST)],
    );
    let file = root.write("valid-index", &bytes);
    let mut db = database(vec![file]);
    assert!(db.named("Test/Bad").is_err());
    assert_eq!(
        db.named("Test/Good")
            .expect("unrelated entry")
            .offset_secs_at(SAMPLE),
        Some(-14_400)
    );
    assert_eq!(
        db.named(EAST)
            .expect("embedded fallback")
            .offset_secs_at(SAMPLE),
        Some(32_400)
    );
    assert_eq!(
        db.host_zone(EAST)
            .expect("host fallback")
            .offset_secs_at(SAMPLE),
        Some(32_400)
    );
    assert!(
        db.named("Test/Bad").is_err(),
        "the embedded fallback must not leak to an alias"
    );
}

#[test]
fn oversized_file_is_rejected_without_allocating_an_archive_buffer() {
    let root = Fixture::new();
    let path = root.write("oversized", &single(EAST));
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("open fixture")
        .set_len(16 * 1024 * 1024 + 1)
        .expect("extend file");
    assert!(matches!(Archive::open(&path),Err(e) if e.kind()==io::ErrorKind::InvalidData));
}
