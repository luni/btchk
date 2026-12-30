//! Machine-readable output schema (`--json`). Versioned at 1; additive
//! changes only within a version. stdout carries the document, stderr
//! keeps human diagnostics.

use serde::Serialize;

use crate::metainfo::MetaInfo;
use crate::verify::VerificationReport;

#[derive(Serialize)]
pub struct Tool {
    pub name: &'static str,
    pub version: &'static str,
}

#[derive(Serialize)]
pub struct Torrent {
    pub file: String,
    pub name: String,
    /// Bittorrent format version: 1 or 2. Hybrids report 1, matching
    /// the inventory they verify through.
    pub format_version: u8,
    pub multi_file: bool,
    pub piece_length: u64,
    pub total_length: u64,
    pub pieces: usize,
    pub files: usize,
}

#[derive(Serialize)]
pub struct Pieces {
    pub total: usize,
    pub verified: usize,
    pub skipped_missing: usize,
    pub mismatched: usize,
    pub repaired: usize,
}

#[derive(Serialize)]
pub struct Bytes {
    pub logical: u64,
    pub physical: u64,
}

#[derive(Serialize)]
pub struct SizeMismatch {
    pub path: String,
    pub expected: u64,
    pub actual: u64,
}

#[derive(Serialize)]
pub struct Files {
    pub missing: Vec<String>,
    pub nonregular: Vec<String>,
    pub size_mismatched: Vec<SizeMismatch>,
    pub marked_incomplete: Vec<String>,
}

#[derive(Serialize)]
pub struct Orphans {
    pub listed: Vec<String>,
    pub ambiguous: Vec<String>,
    pub deleted: usize,
    pub failed: usize,
    /// False when parts of the tree could not be scanned - results partial.
    pub complete: bool,
}

#[derive(Serialize)]
pub struct Outcome {
    pub success: bool,
    /// Whether mutations were simulated only. Without this a consumer
    /// cannot tell whether `deleted`/`marked_incomplete` actually happened.
    pub dry_run: bool,
    pub pieces: Pieces,
    pub bytes: Bytes,
    pub mismatched_pieces: Vec<usize>,
    pub files: Files,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orphans: Option<Orphans>,
}

#[derive(Serialize)]
pub struct Document {
    pub schema: u32,
    pub tool: Tool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub torrent: Option<Torrent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Outcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorObj>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch: Option<Batch>,
}

#[derive(Serialize)]
pub struct ErrorObj {
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub torrent_file: Option<String>,
}

#[derive(Serialize)]
pub struct Batch {
    pub directory: String,
    pub torrents_total: usize,
    pub torrents_ok: usize,
    pub results: Vec<Document>,
}

/// Filesystem paths can be non-UTF8 (orphan scans especially); the
/// machine schema stays valid UTF-8 json by lossy conversion.
fn lossy(p: &std::path::Path) -> String {
    p.to_string_lossy().into_owned()
}

fn lossy_all(paths: &[std::path::PathBuf]) -> Vec<String> {
    paths.iter().map(|p| lossy(p)).collect()
}

fn tool() -> Tool {
    Tool {
        name: "btchk",
        version: env!("CARGO_PKG_VERSION"),
    }
}

pub fn torrent_section(torrent_file: &std::path::Path, meta: &MetaInfo) -> Torrent {
    // v1 pieces tile the concatenated stream and arrive as a hash list;
    // v2 pieces are per-file and enumerated from the file geometry.
    let pieces = if meta.version == crate::metainfo::TorrentVersion::V2 {
        meta.files
            .iter()
            .map(|f| f.length.div_ceil(meta.piece_length) as usize)
            .sum()
    } else {
        meta.piece_hashes.len()
    };
    Torrent {
        file: lossy(torrent_file),
        name: meta.name.clone(),
        format_version: match meta.version {
            crate::metainfo::TorrentVersion::V1 => 1,
            crate::metainfo::TorrentVersion::V2 => 2,
        },
        multi_file: meta.multi_file,
        piece_length: meta.piece_length,
        total_length: meta.total_length,
        pieces,
        files: meta.files.len(),
    }
}

/// Document for a completed verification run.
pub fn verification_document(
    torrent_file: &std::path::Path,
    meta: &MetaInfo,
    report: &VerificationReport,
    dry_run: bool,
) -> Document {
    Document {
        schema: 1,
        tool: tool(),
        torrent: Some(torrent_section(torrent_file, meta)),
        result: Some(Outcome {
            success: report.success,
            dry_run,
            pieces: Pieces {
                total: report.pieces_total,
                verified: report.pieces_verified,
                skipped_missing: report.pieces_skipped_missing,
                mismatched: report.pieces_mismatched,
                repaired: report.pieces_repaired,
            },
            bytes: Bytes {
                logical: report.logical_bytes,
                physical: report.physical_bytes,
            },
            mismatched_pieces: report.mismatched_pieces.clone(),
            files: Files {
                missing: lossy_all(&report.missing_files),
                nonregular: lossy_all(&report.nonregular_files),
                size_mismatched: report
                    .size_mismatched_files
                    .iter()
                    .map(|(path, expected, actual)| SizeMismatch {
                        path: lossy(path),
                        expected: *expected,
                        actual: *actual,
                    })
                    .collect(),
                marked_incomplete: lossy_all(&report.marked_files),
            },
            orphans: report.orphans.as_ref().map(|o| Orphans {
                listed: lossy_all(&o.orphans),
                ambiguous: lossy_all(&o.ambiguous),
                deleted: o.deleted,
                failed: o.failed,
                complete: o.complete,
            }),
        }),
        error: None,
        batch: None,
    }
}

/// Document for a failure before verification could start.
pub fn error_document(message: &str) -> Document {
    error_document_for(None, message)
}

/// Error document attributed to a specific torrent file - batch consumers
/// need to tell failures apart.
pub fn error_document_for(torrent_file: Option<&std::path::Path>, message: &str) -> Document {
    Document {
        schema: 1,
        tool: tool(),
        torrent: None,
        result: None,
        error: Some(ErrorObj {
            message: message.to_string(),
            torrent_file: torrent_file.map(lossy),
        }),
        batch: None,
    }
}

pub fn batch_document(directory: &std::path::Path, results: Vec<Document>) -> Document {
    let torrents_ok = results
        .iter()
        .filter(|d| d.result.as_ref().map(|r| r.success).unwrap_or(false))
        .count();
    let torrents_total = results.len();
    Document {
        schema: 1,
        tool: tool(),
        torrent: None,
        result: None,
        error: None,
        batch: Some(Batch {
            directory: lossy(directory),
            torrents_total,
            torrents_ok,
            results,
        }),
    }
}

pub fn print(doc: &Document) {
    // serde_json serialization of this fixed schema cannot fail.
    println!(
        "{}",
        serde_json::to_string(doc).expect("json serialization of fixed schema")
    );
}
