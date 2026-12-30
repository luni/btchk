//! `--batch` directory verification: scan ordering, error isolation,
//! aggregation semantics, exit codes and json composition.

mod common;

use common::{PIECE, btchk, tmpdir};

/// Write a single-file torrent plus payload under a chosen stem:
/// `<stem>.torrent` referencing `<stem>.bin` - each batch member needs
/// its own payload name, real layouts never share one file.
fn batch_torrent(dir: &std::path::Path, stem: &str, content: &[u8], corrupt: bool) {
    let payload_name = format!("{stem}.bin");
    let (torrent, payload) = common::single_file(dir, &payload_name, content, PIECE);
    std::fs::rename(&torrent, dir.join(format!("{stem}.torrent"))).unwrap();
    if corrupt {
        let mut bad = content.to_vec();
        bad[10] ^= 0xff;
        std::fs::write(&payload, &bad).unwrap();
    }
}

#[test]
fn batch_verifies_all_and_aggregates_success() {
    let dir = tmpdir();
    batch_torrent(dir.path(), "a", &vec![1u8; 40_000], false);
    batch_torrent(dir.path(), "b", &vec![2u8; 40_000], false);
    let outcome = btchk(dir.path(), ["--batch", "."]);
    assert_eq!(outcome.code, 0, "stderr: {}", outcome.stderr);
    assert!(outcome.stdout.contains("batch: 2/2 verified"));
}

#[test]
fn batch_isolates_corruption_and_failure_exit() {
    let dir = tmpdir();
    batch_torrent(dir.path(), "good", &vec![1u8; 40_000], false);
    batch_torrent(dir.path(), "bad", &vec![2u8; 40_000], true);
    let outcome = btchk(dir.path(), ["--batch", ".", "--continue-on-error"]);
    assert_eq!(outcome.code, 1);
    assert!(outcome.stdout.contains("batch: 1/2 verified"));
}

#[test]
fn batch_malformed_torrent_does_not_stop_others() {
    let dir = tmpdir();
    batch_torrent(dir.path(), "a", &vec![1u8; 40_000], false);
    std::fs::write(dir.path().join("zzz.torrent"), b"garbage").unwrap();
    batch_torrent(dir.path(), "m", &vec![3u8; 40_000], false);
    let outcome = btchk(dir.path(), ["--batch", ".", "--continue-on-error"]);
    assert_eq!(outcome.code, 1);
    // all three headers appear in sorted order - nothing aborted early
    let sep = std::path::MAIN_SEPARATOR;
    let positions: Vec<_> = [
        format!("== .{sep}a.torrent"),
        format!("== .{sep}m.torrent"),
        format!("== .{sep}zzz.torrent"),
    ]
    .iter()
    .map(|h| outcome.stdout.find(h.as_str()))
    .collect();
    assert!(
        positions.iter().all(Option::is_some),
        "stdout: {}",
        outcome.stdout
    );
    assert!(positions[0] < positions[1] && positions[1] < positions[2]);
    assert!(outcome.stdout.contains("batch: 2/3 verified"));
}

#[test]
fn batch_empty_directory_errors() {
    let dir = tmpdir();
    let outcome = btchk(dir.path(), ["--batch", "."]);
    assert_eq!(outcome.code, 1);
    assert!(outcome.stderr.contains("No torrent files found"));
}

#[test]
fn batch_missing_directory_errors() {
    let dir = tmpdir();
    let outcome = btchk(dir.path(), ["--batch", "no-such-dir"]);
    assert_eq!(outcome.code, 1);
    assert!(outcome.stderr.contains("is not a directory"));
}

#[test]
fn batch_rejects_path_override() {
    let dir = tmpdir();
    let outcome = btchk(dir.path(), ["--batch", ".", "extra-path"]);
    assert_eq!(outcome.code, 2, "conflict must be a usage error");
}

#[test]
fn batch_json_composition() {
    let dir = tmpdir();
    batch_torrent(dir.path(), "ok", &vec![1u8; 40_000], false);
    batch_torrent(dir.path(), "bad", &vec![2u8; 40_000], true);
    std::fs::write(dir.path().join("broken.torrent"), b"garbage").unwrap();
    let outcome = btchk(
        dir.path(),
        ["--batch", ".", "--json", "--continue-on-error"],
    );
    assert_eq!(outcome.code, 1);
    let doc: serde_json::Value = serde_json::from_str(&outcome.stdout).unwrap();
    assert_eq!(doc["schema"], 1);
    assert_eq!(doc["batch"]["torrents_total"], 3);
    assert_eq!(doc["batch"]["torrents_ok"], 1);
    let results = doc["batch"]["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    // sorted order: bad, broken, ok
    assert_eq!(results[0]["result"]["success"], false);
    assert!(results[1]["error"]["message"].is_string());
    assert_eq!(
        results[1]["error"]["torrent_file"].as_str().unwrap(),
        format!(".{}broken.torrent", std::path::MAIN_SEPARATOR)
    );
    assert_eq!(results[2]["result"]["success"], true);
    // no human headers leaked into the json document
    assert!(!outcome.stdout.contains("== "));
}

#[test]
fn batch_matches_uppercase_extension() {
    let dir = tmpdir();
    batch_torrent(dir.path(), "upper", &vec![1u8; 40_000], false);
    // rename to the uppercase form common on Windows-origin files
    std::fs::rename(
        dir.path().join("upper.torrent"),
        dir.path().join("upper.TORRENT"),
    )
    .unwrap();
    let outcome = btchk(dir.path(), ["--batch", "."]);
    assert_eq!(outcome.code, 0, "stderr: {}", outcome.stderr);
    assert!(outcome.stdout.contains("batch: 1/1 verified"));
}
