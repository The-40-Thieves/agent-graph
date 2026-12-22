//! THE-2060: the quarantine is bounded and deduplicated, a damaged mirror chunk is rewritten
//! on the next capture, and a transcript caught mid-write is not counted as malformed.

use std::fs;
use std::time::Duration;

use agent_graph_core::adapters::read_jsonl_records;
use agent_graph_core::mirror::{
    capture_file, chunk_path, list_quarantine, prune_quarantine, quarantine_dir, quarantine_file,
    verify_snapshot,
};
use agent_graph_core::model::Emit;
use tempfile::tempdir;

const LONG_AGO: Duration = Duration::from_secs(3650 * 24 * 3600);

fn read_lines(body: &[u8]) -> (Emit, usize) {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.jsonl");
    fs::write(&path, body).unwrap();
    let mut emit = Emit::default();
    let mut records = 0usize;
    read_jsonl_records(&path, &mut emit, |_, _| records += 1).unwrap();
    (emit, records)
}

#[test]
fn a_partial_last_line_is_not_a_bad_line() {
    let (emit, records) = read_lines(b"{\"a\":1}\n{\"b\":2}\n{\"c\":");
    assert_eq!(records, 2);
    assert_eq!(emit.bad_lines, 0);
}

#[test]
fn a_complete_unterminated_last_line_still_parses() {
    let (emit, records) = read_lines(b"{\"a\":1}\n{\"b\":2}");
    assert_eq!(records, 2);
    assert_eq!(emit.bad_lines, 0);
}

#[test]
fn a_malformed_terminated_line_is_still_counted() {
    let (emit, records) = read_lines(b"{\"a\":1}\nnot json\n{\"b\":2}\n");
    assert_eq!(records, 2);
    assert_eq!(emit.bad_lines, 1);
}

#[test]
fn the_same_bytes_are_quarantined_once() {
    let out = tempdir().unwrap();
    let src_dir = tempdir().unwrap();
    let a = src_dir.path().join("a.jsonl");
    let b = src_dir.path().join("b.jsonl");
    fs::write(&a, b"broken\n").unwrap();
    fs::write(&b, b"broken\n").unwrap();

    let first = quarantine_file(out.path(), &a, "input", "malformed").unwrap();
    let again = quarantine_file(out.path(), &a, "input", "malformed").unwrap();
    let other_path = quarantine_file(out.path(), &b, "input", "malformed").unwrap();
    assert_eq!(first.id, again.id);
    assert_eq!(first.id, other_path.id);
    assert_eq!(list_quarantine(out.path()).unwrap().len(), 1);

    fs::write(&b, b"broken differently\n").unwrap();
    let different = quarantine_file(out.path(), &b, "input", "malformed").unwrap();
    assert_ne!(first.id, different.id);
    assert_eq!(list_quarantine(out.path()).unwrap().len(), 2);
}

#[test]
fn prune_keeps_within_the_entry_cap_and_keeps_the_newest() {
    let out = tempdir().unwrap();
    let src_dir = tempdir().unwrap();
    let mut ids = Vec::new();
    for i in 0..5 {
        let p = src_dir.path().join(format!("f{i}.jsonl"));
        fs::write(&p, format!("bad {i}\n")).unwrap();
        ids.push(
            quarantine_file(out.path(), &p, "input", "malformed")
                .unwrap()
                .id,
        );
        // Stamps are second-resolution at worst; ids carry the order either way.
        std::thread::sleep(Duration::from_millis(20));
    }
    let removed = prune_quarantine(out.path(), 2, u64::MAX, LONG_AGO).unwrap();
    assert_eq!(removed, 3);
    let left: Vec<String> = list_quarantine(out.path())
        .unwrap()
        .into_iter()
        .map(|e| e.id)
        .collect();
    assert_eq!(left.len(), 2);
    assert!(
        left.contains(ids.last().unwrap()),
        "the newest entry is kept"
    );
}

#[test]
fn prune_respects_the_byte_cap_but_never_removes_the_last_entry() {
    let out = tempdir().unwrap();
    let src_dir = tempdir().unwrap();
    for i in 0..3 {
        let p = src_dir.path().join(format!("f{i}.jsonl"));
        fs::write(&p, vec![b'x' + i as u8; 1000]).unwrap();
        quarantine_file(out.path(), &p, "input", "malformed").unwrap();
        std::thread::sleep(Duration::from_millis(20));
    }
    prune_quarantine(out.path(), usize::MAX, 1, LONG_AGO).unwrap();
    assert_eq!(list_quarantine(out.path()).unwrap().len(), 1);
    assert!(quarantine_dir(out.path()).exists());
}

#[test]
fn a_damaged_chunk_is_rewritten_on_the_next_capture() {
    let out = tempdir().unwrap();
    let src_dir = tempdir().unwrap();
    let body: Vec<u8> = (0..20_000u32)
        .flat_map(|i| format!("{{\"i\":{i}}}\n").into_bytes())
        .collect();
    let first = src_dir.path().join("first.jsonl");
    fs::write(&first, &body).unwrap();
    let (entry, _) = capture_file(out.path(), "claude", &first, &[]).unwrap();
    assert!(!entry.chunks.is_empty());

    // Damage one stored chunk: valid zstd of the wrong bytes would also do, garbage is enough.
    let damaged = chunk_path(out.path(), &entry.chunks[0]).unwrap();
    fs::write(&damaged, b"not a chunk").unwrap();
    assert!(verify_snapshot(out.path(), &entry).is_err());

    // Capturing the same bytes from another path reaches the same chunk and must repair it.
    let second = src_dir.path().join("second.jsonl");
    fs::write(&second, &body).unwrap();
    capture_file(out.path(), "claude", &second, &[]).unwrap();
    verify_snapshot(out.path(), &entry).unwrap();
}

#[test]
fn an_expired_item_is_pruned_even_when_its_bytes_come_back() {
    let out = tempdir().unwrap();
    let src_dir = tempdir().unwrap();
    let x = src_dir.path().join("x.jsonl");
    let y = src_dir.path().join("y.jsonl");
    fs::write(&x, b"bad x\n").unwrap();
    fs::write(&y, b"bad y\n").unwrap();
    let old = quarantine_file(out.path(), &x, "input", "malformed").unwrap();
    quarantine_file(out.path(), &y, "input", "malformed").unwrap();

    // Age the first item past the retention window.
    let meta_path = quarantine_dir(out.path()).join(&old.id).join("meta.json");
    let mut meta: serde_json::Value =
        serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
    meta["quarantined_at"] = serde_json::Value::from("2020-01-01T00:00:00+00:00");
    fs::write(&meta_path, serde_json::to_vec_pretty(&meta).unwrap()).unwrap();

    let again = quarantine_file(out.path(), &x, "input", "malformed").unwrap();
    assert_ne!(
        again.id, old.id,
        "the expired item is pruned, not handed back"
    );
    assert!(!quarantine_dir(out.path()).join(&old.id).exists());
    let left = list_quarantine(out.path()).unwrap();
    assert_eq!(left.len(), 2);
    assert!(left.iter().all(|e| !e.quarantined_at.starts_with("2020")));
}

#[test]
fn seeing_the_same_bytes_again_renews_the_stamp() {
    let out = tempdir().unwrap();
    let src_dir = tempdir().unwrap();
    let x = src_dir.path().join("x.jsonl");
    fs::write(&x, b"bad x\n").unwrap();
    let first = quarantine_file(out.path(), &x, "input", "malformed").unwrap();
    let meta_path = quarantine_dir(out.path()).join(&first.id).join("meta.json");
    let mut meta: serde_json::Value =
        serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
    meta["quarantined_at"] = serde_json::Value::from("2026-01-01T00:00:00+00:00");
    fs::write(&meta_path, serde_json::to_vec_pretty(&meta).unwrap()).unwrap();

    let again = quarantine_file(out.path(), &x, "input", "malformed").unwrap();
    assert_eq!(again.id, first.id);
    assert_ne!(again.quarantined_at, "2026-01-01T00:00:00+00:00");
    assert_eq!(
        list_quarantine(out.path()).unwrap()[0].quarantined_at,
        again.quarantined_at
    );
}
