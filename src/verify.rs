//! Sequential verification driver mirroring the Python CLI's control flow.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::IoMode;
use crate::error::{BtchkError, Result};
use crate::io::{Digest, EngineInput, FileCache, PieceHasher, build_engine, read_up_to};
use crate::layout::{Contribution, FileSpan, contributions_at, physical_length};
use crate::merkle;
use crate::metainfo::{EntryKind, TorrentVersion, parse_metainfo};
use crate::model::{FileState, PayloadFile, ResolvedFile, TorrentContext, build_context};
use crate::orphans::{self};
use crate::paths::{ensure_within_directory, path_exists, path_is_regular_file, prefixed_path};
use crate::progress::Reporter;
use crate::repair;

const READ_CHUNK: usize = 1 << 20;
const MAX_DISPLAY_FILENAME_LENGTH: usize = 20;
const HANDLE_CACHE_LIMIT: usize = 64;

pub const DEFAULT_INCOMPLETE_PREFIX: &str = "incomplete.";

#[derive(Debug, Clone)]
pub struct VerificationOptions {
    pub list_orphans: bool,
    pub delete_orphans: bool,
    pub continue_on_error: bool,
    pub mark_incomplete_prefix: Option<String>,
    pub incomplete_prefix: Option<String>,
    pub restore_incomplete: bool,
    pub dry_run: bool,
    pub overwrite_empty_pieces: bool,
    pub jobs: usize,
    pub io_mode: IoMode,
    pub io_profile: crate::profile::IoProfile,
}

impl Default for VerificationOptions {
    fn default() -> Self {
        Self {
            list_orphans: false,
            delete_orphans: false,
            continue_on_error: false,
            mark_incomplete_prefix: None,
            incomplete_prefix: None,
            restore_incomplete: false,
            dry_run: false,
            overwrite_empty_pieces: false,
            jobs: 1,
            io_mode: IoMode::Auto,
            io_profile: crate::profile::IoProfile::Auto,
        }
    }
}

#[derive(Debug, Default)]
pub struct VerificationReport {
    pub success: bool,
    pub pieces_total: usize,
    pub pieces_verified: usize,
    pub pieces_skipped_missing: usize,
    pub pieces_mismatched: usize,
    pub pieces_repaired: usize,
    pub missing_files: Vec<PathBuf>,
    pub nonregular_files: Vec<PathBuf>,
    pub marked_files: Vec<PathBuf>,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    /// Indices of pieces whose digest mismatched, in piece order.
    pub mismatched_pieces: Vec<usize>,
    /// (path, expected size, actual size) from the initial size check.
    pub size_mismatched_files: Vec<(PathBuf, u64, u64)>,
    /// Structured orphan scan outcome; only present in orphan mode.
    pub orphans: Option<crate::orphans::OrphanReport>,
}

/// Load and validate the torrent, then build the verification context.
pub fn prepare(torrent_path: &Path, alt_path: Option<&Path>) -> Result<TorrentContext> {
    if !torrent_path.is_file() {
        return Err(BtchkError::TorrentNotFound(torrent_path.to_path_buf()));
    }
    let data = fs::read(torrent_path).map_err(|source| BtchkError::TorrentRead {
        path: torrent_path.to_path_buf(),
        source,
    })?;
    let meta = parse_metainfo(&data)?;
    build_context(meta, torrent_path, alt_path)
}

/// Verify a prepared context. Emits diagnostics through `reporter`.
pub fn verify_prepared(
    ctx: &TorrentContext,
    options: &VerificationOptions,
    reporter: &mut dyn Reporter,
) -> Result<VerificationReport> {
    // Piece geometry differs fundamentally between versions: v1 pieces
    // tile the concatenated file stream, v2 pieces never cross files and
    // tile a virtual stream where every file starts piece-aligned. The
    // aligned layout makes both geometries computable by the same
    // contribution machinery once totals are shaped per version.
    let (total_pieces, stream_length) = piece_geometry(ctx);
    let mut report = VerificationReport {
        pieces_total: total_pieces,
        ..Default::default()
    };

    if options.list_orphans || options.delete_orphans {
        let prefixes = incomplete_prefixes(&effective_lookup_prefix(options));
        let (ok, orphan_report) = orphans::run_orphan_mode(
            ctx,
            &ctx.torrent_path,
            options.delete_orphans,
            options.dry_run,
            &prefixes,
            reporter,
        )?;
        report.success = ok;
        report.orphans = Some(orphan_report);
        return Ok(report);
    }

    let lookup_prefix = effective_lookup_prefix(options);
    validate_incomplete_prefix(&lookup_prefix)?;
    if let Some(prefix) = &options.mark_incomplete_prefix {
        validate_incomplete_prefix(prefix)?;
    }
    let prefixes = incomplete_prefixes(&lookup_prefix);

    let (resolved, substitutions) = resolve_payload_files(ctx, &prefixes)?;

    // Presence and regular-file checks before any hashing.
    let missing: Vec<usize> = resolved
        .iter()
        .filter(|f| f.state == FileState::Missing)
        .map(|f| f.index)
        .collect();
    report.missing_files = missing
        .iter()
        .map(|&i| resolved[i].declared_path.clone())
        .collect();
    if !missing.is_empty() {
        reporter.message("\nError: The following files are missing:");
        for &i in &missing {
            reporter.message(&format!("  - {}", resolved[i].declared_path.display()));
        }
        if !options.continue_on_error {
            reporter.finish();
            return Ok(report);
        }
        reporter.message("\nContinuing despite missing files (--continue-on-error).");
    }

    let nonregular: Vec<usize> = resolved
        .iter()
        .filter(|f| f.state == FileState::NotRegular)
        .map(|f| f.index)
        .collect();
    report.nonregular_files = nonregular
        .iter()
        .map(|&i| resolved[i].declared_path.clone())
        .collect();
    if !nonregular.is_empty() {
        reporter.message("\nError: The following paths are not regular files:");
        for &i in &nonregular {
            reporter.message(&format!("  - {}", resolved[i].path.display()));
        }
        if !options.continue_on_error {
            reporter.finish();
            return Ok(report);
        }
        reporter.message("\nContinuing despite non-regular files.");
    }

    let mut renamed: HashSet<PathBuf> = HashSet::new();
    let mut marked: HashSet<PathBuf> = HashSet::new();
    let skipped: HashSet<usize> = missing.iter().chain(&nonregular).copied().collect();

    let size_mismatches = collect_size_mismatches(ctx, &resolved, &skipped);
    report.size_mismatched_files = size_mismatches
        .iter()
        .map(|(index, expected, actual)| {
            (resolved[*index].declared_path.clone(), *expected, *actual)
        })
        .collect();
    if !size_mismatches.is_empty() {
        reporter.message("\nError: The following files have incorrect sizes:");
        for (index, expected, actual) in &size_mismatches {
            reporter.message(&format!(
                "  - {}: expected {}, found {}",
                resolved[*index].path.display(),
                human_readable_size(*expected),
                human_readable_size(*actual)
            ));
        }
        if !options.continue_on_error && !options.overwrite_empty_pieces {
            if let Some(prefix) = &options.mark_incomplete_prefix {
                for (index, _, _) in &size_mismatches {
                    if repair::mark_file_incomplete(
                        &resolved[*index].path,
                        prefix,
                        &mut renamed,
                        options.dry_run,
                        reporter,
                    ) {
                        marked.insert(resolved[*index].path.clone());
                    }
                }
            }
            report.marked_files = marked.iter().cloned().collect();
            reporter.finish();
            return Ok(report);
        }
        reporter.message("\nContinuing despite file size mismatches.");
    }

    // Piece verification through the selected I/O engine. Readers never
    // mutate payload; writes stay here in the coordinator.
    let spans: Vec<FileSpan> = ctx.files.iter().map(FileSpan::from).collect();
    let mut contributions: Vec<Contribution> = Vec::new();
    // v2 verification references in piece order: piece-layer entries for
    // files larger than one piece, pieces root for small files. Widths
    // travel along because repair needs them for zero-piece references.
    let v2_refs = build_v2_refs(ctx, total_pieces);
    // Storage profile resolution: explicit --io-mode wins; otherwise the
    // profile (auto-detected from the backing device of the data root)
    // picks the reader. Detection only runs when it can influence the choice.
    let (effective_io_mode, origin) = match options.io_mode {
        IoMode::Auto => {
            let profile = options.io_profile.resolve(&[ctx.root.as_path()]);
            let mode = profile.default_io_mode(options.jobs);
            let resolved = format!("{profile:?}").to_lowercase();
            let origin = match options.io_profile {
                crate::profile::IoProfile::Auto => format!("profile=auto->{resolved}"),
                _ => format!("profile={resolved}"),
            };
            (mode, origin)
        }
        explicit => (explicit, "explicit --io-mode".to_string()),
    };
    eprintln!(
        "io: reader={} jobs={} {}",
        format!("{effective_io_mode:?}").to_lowercase(),
        options.jobs,
        origin
    );
    let mut engine = build_engine(
        effective_io_mode,
        options.jobs,
        &EngineInput {
            files: &ctx.files,
            resolved: &resolved,
            piece_length: ctx.meta.piece_length,
            total_length: stream_length,
            total_pieces,
            version: ctx.meta.version,
        },
    )?;

    // Synchronous re-read state for post-repair checks only.
    let mut cache = FileCache::new(HANDLE_CACHE_LIMIT);
    let mut chunk = vec![0u8; READ_CHUNK];
    let mut hasher = PieceHasher::new(ctx.meta.version);
    let mut zero_cache: HashMap<(u64, usize), Digest> = HashMap::new();
    let mut reported: HashSet<PathBuf> = HashSet::new();
    let mut failed = false;

    for index in 0..total_pieces {
        let (expected, width) = piece_reference(ctx, &v2_refs, index);
        // The same geometry function the engines dispatch on: progress,
        // skip logic and repair targeting can never diverge from what
        // was actually hashed. v1's contiguous layout and v2's aligned
        // layout both resolve through it correctly.
        contributions_at(
            &spans,
            ctx.meta.piece_length,
            stream_length,
            total_pieces,
            index,
            &mut contributions,
        );
        // Real byte count of the piece, not grid coverage: v2 alignment
        // gaps are part of the virtual stream but carry no data, and the
        // zero-repair reference must hash the content length exactly.
        // v1 contributions tile every piece fully, so this is identical
        // to grid coverage there.
        let size: u64 = contributions.iter().map(|c| c.len).sum();
        report.logical_bytes += size;
        report.physical_bytes += physical_length(&contributions);
        reporter.advance(physical_length(&contributions));
        update_current_file(&ctx.files, &contributions, reporter);

        if options.continue_on_error
            && contributions
                .iter()
                .any(|c| skipped.contains(&c.file_index))
        {
            report.pieces_skipped_missing += 1;
            continue;
        }

        let digest = engine.digest(index, &contributions)?;
        if digest == expected {
            report.pieces_verified += 1;
            continue;
        }

        let mut actual = digest;
        if options.overwrite_empty_pieces
            && zero_reference(size, width, ctx.meta.version, &mut zero_cache) == expected
        {
            // All in-flight reads are disjoint from this piece's range, but
            // quiesce anyway so no reader touches data during the write.
            engine.quiesce()?;
            reporter.message(&format!(
                "\nOverwriting piece {index} with zeros (should be empty but contains data)"
            ));
            let wrote = repair::write_zero_contributions(
                &contributions,
                &resolved,
                options.dry_run,
                reporter,
            );
            if wrote && !options.dry_run {
                hasher.reset();
                match hash_contributions(
                    &contributions,
                    &resolved,
                    &mut cache,
                    &mut hasher,
                    &mut chunk,
                ) {
                    Ok(()) => {
                        let repaired = hasher.finish(width);
                        if repaired == expected {
                            reporter.message(&format!(
                                "Piece {index} successfully overwritten and verified"
                            ));
                            report.pieces_repaired += 1;
                            continue;
                        }
                        reporter.message(&format!(
                            "Piece {index} overwrite failed - hash still doesn't match"
                        ));
                        actual = repaired;
                    }
                    Err(e) => {
                        reporter.message(&format!(
                            "Error re-reading piece {index} after overwrite: {e}"
                        ));
                    }
                }
            }
        }

        report_mismatch(
            &MismatchContext {
                index,
                expected: &expected,
                actual: &actual,
                contributions: &contributions,
                resolved: &resolved,
                options,
            },
            &mut reported,
            &mut renamed,
            &mut marked,
            reporter,
        );
        report.pieces_mismatched += 1;
        report.mismatched_pieces.push(index);
        failed = true;
        if !options.continue_on_error {
            break;
        }
    }

    // Python emits "Expected X but processed Y" only when iteration
    // completes with a generator/declared-length discrepancy. This port
    // always assembles full logical pieces, so a completed loop sums to
    // exactly total_length and an aborted loop is explained by the error
    // that caused it - the check would only ever fire spuriously after
    // a hash-mismatch abort.

    // The final size re-check is deliberately silent: initial mismatches
    // were already reported, and python has no equivalent output. It is
    // still load-bearing for the exit code - without it a file whose tail
    // reads back as zeros would pass hashing despite the wrong size.
    let final_mismatches = collect_size_mismatches(ctx, &resolved, &skipped);
    if !final_mismatches.is_empty() {
        if let Some(prefix) = &options.mark_incomplete_prefix {
            for (index, _, _) in &final_mismatches {
                if repair::mark_file_incomplete(
                    &resolved[*index].path,
                    prefix,
                    &mut renamed,
                    options.dry_run,
                    reporter,
                ) {
                    marked.insert(resolved[*index].path.clone());
                }
            }
        }
    }

    report.success =
        !failed && missing.is_empty() && nonregular.is_empty() && final_mismatches.is_empty();
    report.marked_files = marked.into_iter().collect();

    if report.success && options.restore_incomplete {
        repair::restore_incomplete_files(&substitutions, options.dry_run, reporter);
    }

    reporter.finish();
    Ok(report)
}

/// Convenience wrapper: prepare then verify.
pub fn verify_torrent(
    torrent_path: &Path,
    alt_path: Option<&Path>,
    options: &VerificationOptions,
    reporter: &mut dyn Reporter,
) -> Result<VerificationReport> {
    let ctx = prepare(torrent_path, alt_path)?;
    verify_prepared(&ctx, options, reporter)
}

/// Effective lookup prefix: --incomplete-prefix, else the marking prefix,
/// else "incomplete.".
fn effective_lookup_prefix(options: &VerificationOptions) -> String {
    options
        .incomplete_prefix
        .clone()
        .or_else(|| options.mark_incomplete_prefix.clone())
        .unwrap_or_else(|| DEFAULT_INCOMPLETE_PREFIX.to_string())
}

/// Candidate prefixes for incomplete files: the configured prefix followed
/// by the "incomplete." fallback, deduplicated.
pub fn incomplete_prefixes(prefix: &str) -> Vec<String> {
    let mut out = vec![prefix.to_string()];
    if prefix != DEFAULT_INCOMPLETE_PREFIX {
        out.push(DEFAULT_INCOMPLETE_PREFIX.to_string());
    }
    out
}

/// Stricter than Python: also rejects ':' (alternate streams) and "." / ".."
/// as a prefix, which would create ambiguous or unsafe names.
pub fn validate_incomplete_prefix(prefix: &str) -> Result<()> {
    if prefix.is_empty()
        || prefix.contains('/')
        || prefix.contains('\\')
        || prefix.contains('\0')
        || prefix.contains(':')
        || prefix == "."
        || prefix == ".."
    {
        return Err(BtchkError::InvalidIncompletePrefix);
    }
    Ok(())
}

/// `(resolved_path, original_path)` pairs recorded for `--restore-incomplete`.
type Substitutions = Vec<(PathBuf, PathBuf)>;

/// Resolve each payload file to its effective path, substituting the first
/// existing incomplete-prefixed sibling when the original is absent.
fn resolve_payload_files(
    ctx: &TorrentContext,
    prefixes: &[String],
) -> Result<(Vec<ResolvedFile>, Substitutions)> {
    let mut resolved = Vec::with_capacity(ctx.files.len());
    let mut substitutions = Vec::new();
    let declared: HashMap<&Path, usize> = ctx
        .files
        .iter()
        .map(|f| (f.declared_path.as_path(), f.index))
        .collect();

    for file in &ctx.files {
        if file.is_padding() {
            resolved.push(ResolvedFile {
                index: file.index,
                declared_path: file.declared_path.clone(),
                path: file.declared_path.clone(),
                state: FileState::Present,
            });
            continue;
        }
        let path = &file.declared_path;
        if path_exists(path)? {
            let state = if path_is_regular_file(path)? {
                FileState::Present
            } else {
                FileState::NotRegular
            };
            resolved.push(ResolvedFile {
                index: file.index,
                declared_path: path.clone(),
                path: path.clone(),
                state,
            });
            continue;
        }
        // Rust yields an empty parent for bare names; Python's parent is ".".
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        if path_exists(&parent)? {
            // Same shape requirement as the original: a directory or fifo
            // named like the incomplete variant is not a substitute.
            let candidate = prefixes
                .iter()
                .filter_map(|p| prefixed_path(path, p))
                .find(|c| path_is_regular_file(c).unwrap_or(false));
            if let Some(candidate) = candidate {
                // The substitute must stay inside the declared parent and must
                // not alias another declared file.
                ensure_within_directory(&candidate, &parent)?;
                if let Some(&other) = declared.get(candidate.as_path()) {
                    if other != file.index {
                        return Err(BtchkError::Operation(format!(
                            "ambiguous incomplete-file mapping: {} aliases declared file {}",
                            candidate.display(),
                            ctx.files[other].declared_path.display()
                        )));
                    }
                }
                resolved.push(ResolvedFile {
                    index: file.index,
                    declared_path: path.clone(),
                    path: candidate.clone(),
                    state: FileState::Substituted,
                });
                substitutions.push((candidate, path.clone()));
                continue;
            }
        }
        resolved.push(ResolvedFile {
            index: file.index,
            declared_path: path.clone(),
            path: path.clone(),
            state: FileState::Missing,
        });
    }
    Ok((resolved, substitutions))
}

/// Collect `(index, expected, actual)` size mismatches on present files.
fn collect_size_mismatches(
    ctx: &TorrentContext,
    resolved: &[ResolvedFile],
    skipped: &HashSet<usize>,
) -> Vec<(usize, u64, u64)> {
    let mut mismatches = Vec::new();
    for (file, rf) in ctx.files.iter().zip(resolved.iter()) {
        if file.is_padding() || skipped.contains(&file.index) {
            continue;
        }
        let Ok(meta) = fs::metadata(&rf.path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if meta.len() != file.length {
            mismatches.push((file.index, file.length, meta.len()));
        }
    }
    mismatches
}

/// Piece count and virtual stream length, shaped per version: v1 tiles
/// the concatenated file stream; v2 tiles a stream where every file
/// starts piece-aligned, so its length is the furthest aligned end.
fn piece_geometry(ctx: &TorrentContext) -> (usize, u64) {
    match ctx.meta.version {
        TorrentVersion::V1 => (ctx.meta.piece_hashes.len(), ctx.meta.total_length),
        TorrentVersion::V2 => {
            let pieces: u64 = ctx
                .files
                .iter()
                .map(|f| f.length.div_ceil(ctx.meta.piece_length))
                .sum();
            let stream = ctx
                .files
                .iter()
                .map(|f| f.offset + f.length)
                .max()
                .unwrap_or(0);
            (pieces as usize, stream)
        }
    }
}

/// v2 verification references in piece order, paired with the leaf width
/// of each piece's merkle tree. Empty for v1. Parse-time validation
/// guarantees the pieces roots and layers exist exactly where required.
fn build_v2_refs(ctx: &TorrentContext, total_pieces: usize) -> Vec<([u8; 32], usize)> {
    if ctx.meta.version != TorrentVersion::V2 {
        return Vec::new();
    }
    let width = merkle::piece_width(ctx.meta.piece_length);
    let mut refs = Vec::with_capacity(total_pieces);
    for spec in &ctx.meta.files {
        if spec.length > ctx.meta.piece_length {
            let layer = spec.piece_layer.as_ref().expect("layer validated at parse");
            for hash in layer {
                refs.push((*hash, width));
            }
        } else if spec.length > 0 {
            let root = spec.pieces_root.expect("root validated at parse");
            refs.push((root, merkle::file_width(spec.length)));
        }
    }
    debug_assert_eq!(
        refs.len(),
        total_pieces,
        "reference table must cover exactly the piece space"
    );
    refs
}

/// The hash a piece must match plus its tree width: the torrent's piece
/// hashes for v1, the per-file layer/root references for v2.
fn piece_reference(
    ctx: &TorrentContext,
    v2_refs: &[([u8; 32], usize)],
    index: usize,
) -> (Digest, usize) {
    match ctx.meta.version {
        TorrentVersion::V1 => (Digest::V1(ctx.meta.piece_hashes[index]), 0),
        TorrentVersion::V2 => {
            let (hash, width) = v2_refs[index];
            (Digest::V2(hash), width)
        }
    }
}

/// The digest a piece of `size` zero bytes would produce - the reference
/// for overwrite-with-zeros repair. Width only matters for v2 merkle
/// trees; the cache key carries it because same-sized pieces of
/// different files can have different widths.
fn zero_reference(
    size: u64,
    width: usize,
    version: TorrentVersion,
    cache: &mut HashMap<(u64, usize), Digest>,
) -> Digest {
    if let Some(digest) = cache.get(&(size, width)) {
        return *digest;
    }
    let mut hasher = PieceHasher::new(version);
    hasher.feed_zeros(size);
    let digest = hasher.finish(width);
    cache.insert((size, width), digest);
    digest
}

fn hex_digest(digest: &Digest) -> String {
    match digest {
        Digest::V1(hash) => hex(hash),
        Digest::V2(hash) => hex(hash),
    }
}

/// Feed a piece's contributions into the hasher. Padding and unreadable
/// tails contribute zeros; real I/O errors propagate.
fn hash_contributions(
    contributions: &[Contribution],
    resolved: &[ResolvedFile],
    cache: &mut FileCache,
    hasher: &mut PieceHasher,
    chunk: &mut [u8],
) -> Result<()> {
    for c in contributions {
        if c.len == 0 {
            continue;
        }
        let file = &resolved[c.file_index];
        if c.kind == EntryKind::Padding || file.state == FileState::Missing {
            hasher.feed_zeros(c.len);
            continue;
        }
        let handle = cache.get(&file.path)?;
        feed_file_range(handle, &file.path, c.file_offset, c.len, hasher, chunk)?;
    }
    Ok(())
}

fn feed_file_range(
    handle: &std::fs::File,
    path: &Path,
    offset: u64,
    len: u64,
    hasher: &mut PieceHasher,
    chunk: &mut [u8],
) -> Result<()> {
    let mut done = 0u64;
    while done < len {
        let want = ((len - done) as usize).min(chunk.len());
        let got = read_up_to(handle, &mut chunk[..want], offset + done)
            .map_err(|source| BtchkError::read(path, source))?;
        if got == 0 {
            // Truncated file: the unread remainder contributes zeros.
            hasher.feed_zeros(len - done);
            break;
        }
        hasher.feed(&chunk[..got]);
        done += got as u64;
        if (got as u64) < want as u64 {
            hasher.feed_zeros(len - done);
            break;
        }
    }
    Ok(())
}

/// All inputs needed to report and mark one hash mismatch.
struct MismatchContext<'a> {
    index: usize,
    expected: &'a Digest,
    actual: &'a Digest,
    contributions: &'a [Contribution],
    resolved: &'a [ResolvedFile],
    options: &'a VerificationOptions,
}

fn report_mismatch(
    ctx: &MismatchContext<'_>,
    reported: &mut HashSet<PathBuf>,
    renamed: &mut HashSet<PathBuf>,
    marked: &mut HashSet<PathBuf>,
    reporter: &mut dyn Reporter,
) {
    let mut newly: Vec<PathBuf> = Vec::new();
    for c in ctx.contributions {
        if c.kind != EntryKind::Payload {
            continue;
        }
        let path = ctx.resolved[c.file_index].path.clone();
        if !reported.contains(&path) && !newly.contains(&path) {
            newly.push(path);
        }
    }
    if !newly.is_empty() {
        reporter.message(&format!("\nError: Hash mismatch at piece {}", ctx.index));
        if newly.len() == 1 {
            reporter.message(&format!(
                "Potentially corrupted file: {}",
                newly[0].display()
            ));
        } else {
            reporter.message("Piece spans multiple files; potentially corrupted files:");
            for path in &newly {
                reporter.message(&format!("  - {}", path.display()));
            }
        }
        if let Some(prefix) = &ctx.options.mark_incomplete_prefix {
            for path in &newly {
                if repair::mark_file_incomplete(
                    path,
                    prefix,
                    renamed,
                    ctx.options.dry_run,
                    reporter,
                ) {
                    marked.insert(path.clone());
                }
            }
        }
        reporter.message(&format!("Expected hash: {}", hex_digest(ctx.expected)));
        reporter.message(&format!("Actual hash:   {}", hex_digest(ctx.actual)));
    }
    for c in ctx.contributions {
        if c.kind == EntryKind::Payload {
            reported.insert(ctx.resolved[c.file_index].path.clone());
        }
    }
}

fn update_current_file(
    files: &[PayloadFile],
    contributions: &[Contribution],
    reporter: &mut dyn Reporter,
) {
    let Some(last) = contributions.last() else {
        reporter.set_current_file("");
        return;
    };
    let mut name = files[last.file_index]
        .components
        .last()
        .cloned()
        .unwrap_or_default();
    if name.chars().count() > MAX_DISPLAY_FILENAME_LENGTH {
        // Byte-slicing would panic mid-codepoint on multi-byte names.
        let truncated: String = name.chars().take(MAX_DISPLAY_FILENAME_LENGTH).collect();
        name = format!("{truncated}...");
    }
    reporter.set_current_file(&name);
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Same formatting algorithm as the Python reference.
pub fn human_readable_size(size: u64) -> String {
    let mut value = size as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if value.abs() < 1024.0 {
            return format!("{value:3.1} {unit}");
        }
        value /= 1024.0;
    }
    format!("{value:.1} PB")
}
