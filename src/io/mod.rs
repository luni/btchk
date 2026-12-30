//! Reader implementations for piece hashing. All modes are bounded and
//! ordered: workers never mutate payload data.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha1::{Digest as _, Sha1};

use crate::cli::IoMode;
use crate::error::{BtchkError, Result};
use crate::layout::Contribution;
use crate::metainfo::{EntryKind, SHA1_LEN};
use crate::model::{FileState, PayloadFile, ResolvedFile};

mod buffered;
mod pipeline;
mod readers;

/// Piece digest: SHA-1 for v1, SHA-256 merkle root for v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    V1([u8; SHA1_LEN]),
    V2([u8; crate::merkle::HASH_LEN]),
}

/// v1 comparisons read naturally: `digest == *expected` against the
/// torrent's piece hash entries. Cross-version equality is always false,
/// which is correct - a v1 hash can never satisfy a v2 reference.
impl PartialEq<[u8; SHA1_LEN]> for Digest {
    fn eq(&self, other: &[u8; SHA1_LEN]) -> bool {
        matches!(self, Digest::V1(d) if d == other)
    }
}

impl PartialEq<[u8; crate::merkle::HASH_LEN]> for Digest {
    fn eq(&self, other: &[u8; crate::merkle::HASH_LEN]) -> bool {
        matches!(self, Digest::V2(d) if d == other)
    }
}

/// Reads and hashes piece `index` in dispatch order; commits results in
/// piece order. `quiesce` pauses all readers so the coordinator can mutate
/// payload data safely.
pub trait PieceEngine {
    fn digest(&mut self, index: usize, contributions: &[Contribution]) -> Result<Digest>;
    /// Wait until every dispatched piece's reads have finished. Results
    /// already collected stay committed; nothing is discarded.
    fn quiesce(&mut self) -> Result<()>;
}

/// Everything an engine needs at construction: the file table, resolved
/// paths and states, plus piece geometry.
pub struct EngineInput<'a> {
    pub files: &'a [PayloadFile],
    pub resolved: &'a [ResolvedFile],
    pub piece_length: u64,
    pub total_length: u64,
    pub total_pieces: usize,
    pub version: crate::metainfo::TorrentVersion,
}

/// Build the engine for an I/O mode. Unsupported modes fail explicitly.
pub fn build_engine(
    mode: IoMode,
    jobs: usize,
    input: &EngineInput<'_>,
) -> Result<Box<dyn PieceEngine>> {
    let mode = match mode {
        // Benchmarked on the dedicated host: parallel scales to ~7 GiB/s
        // while buffered's single reader saturates near 3.5 GiB/s; at one
        // job buffered's reader+hasher pair still wins slightly.
        IoMode::Auto if jobs > 1 => IoMode::Parallel,
        IoMode::Auto => IoMode::Buffered,
        other => other,
    };
    match mode {
        IoMode::Auto => unreachable!("auto resolves above"),
        IoMode::Buffered => Ok(Box::new(buffered::BufferedEngine::new(jobs, input)?)),
        IoMode::Parallel => Ok(Box::new(readers::PositionedEngine::new(jobs, input)?)),
        IoMode::Mmap => Ok(Box::new(readers::MmapEngine::new(jobs, input)?)),
        IoMode::Direct => Ok(Box::new(readers::DirectEngine::new(jobs, input)?)),
    }
}

/// Read as many bytes as possible at `offset` into `buf`.
/// Returns the number of bytes actually read (short at EOF).
#[cfg(unix)]
pub fn read_up_to(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        match file.read_at(&mut buf[done..], offset + done as u64) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

#[cfg(windows)]
pub fn read_up_to(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        match file.seek_read(&mut buf[done..], offset + done as u64) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

#[cfg(not(any(unix, windows)))]
pub fn read_up_to(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::io::{Read, Seek, SeekFrom};
    let mut clone = file.try_clone()?;
    clone.seek(SeekFrom::Start(offset))?;
    let mut done = 0usize;
    while done < buf.len() {
        match clone.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Best-effort eviction of a consumed range from the page cache.
/// Verification reads every byte exactly once; the cached copies are dead
/// weight that evicts useful data. Linux: posix_fadvise(DONTNEED). Errors
/// are ignored deliberately - a failed hint must never fail verification.
/// No-op on other platforms (macOS fcntl F_NOCACHE and Windows
/// FILE_FLAG_NO_BUFFERING at open time are possible follow-ups).
#[cfg(target_os = "linux")]
pub fn evict_cached(file: &File, offset: u64, len: u64) {
    // POSIX: len == 0 means "to end of file", not an empty range - never
    // let a caller evict more than they meant.
    if len == 0 {
        return;
    }
    use std::os::unix::io::AsRawFd;
    unsafe {
        libc::posix_fadvise(
            file.as_raw_fd(),
            offset as libc::off_t,
            len as libc::off_t,
            libc::POSIX_FADV_DONTNEED,
        );
    }
}

/// Best-effort eviction of a consumed range from the page cache.
/// No-op outside Linux; see the Linux implementation.
#[cfg(not(target_os = "linux"))]
pub fn evict_cached(file: &File, offset: u64, len: u64) {
    let _ = (file, offset, len);
}

/// Bounded cache of read-only file handles keyed by path. Evicts the
/// least recently used entry; pieces spanning more files than the
/// capacity re-open handles instead of thrashing the whole cache.
pub struct FileCache {
    files: HashMap<PathBuf, File>,
    order: std::collections::VecDeque<PathBuf>,
    capacity: usize,
}

impl FileCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            files: HashMap::new(),
            order: std::collections::VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    pub fn get(&mut self, path: &Path) -> Result<&File> {
        if self.files.contains_key(path) {
            // Touch: move to the back of the LRU order. The scan is
            // linear but the capacity is small.
            if let Some(pos) = self.order.iter().position(|p| p == path) {
                if let Some(p) = self.order.remove(pos) {
                    self.order.push_back(p);
                }
            }
        } else {
            if self.files.len() >= self.capacity {
                if let Some(oldest) = self.order.pop_front() {
                    self.files.remove(&oldest);
                }
            }
            let file = File::open(path).map_err(|source| BtchkError::read(path, source))?;
            self.files.insert(path.to_path_buf(), file);
            self.order.push_back(path.to_path_buf());
        }
        Ok(self.files.get(path).unwrap())
    }
}

/// Number of payload-file handles the shared cache keeps open. Bounded
/// well below common per-process descriptor limits (256 on macOS): big
/// multi-file torrents must not fail verification just because the
/// metadata lists more files than the limit allows.
const SHARED_HANDLE_CACHE_LIMIT: usize = 128;

/// Bounded lazy cache of read-only payload handles shared across workers.
/// Files open on first use; eviction drops the cache's `Arc` while a
/// reader still using its own clone keeps the file alive. Poisoning is
/// non-fatal: cache operations never leave inconsistent state behind.
pub struct SharedFileCache {
    inner: std::sync::Mutex<CacheInner>,
    flags: i32,
}

struct CacheInner {
    files: HashMap<usize, Arc<File>>,
    order: std::collections::VecDeque<usize>,
}

impl SharedFileCache {
    fn new(flags: i32) -> Self {
        Self {
            inner: std::sync::Mutex::new(CacheInner {
                files: HashMap::new(),
                order: std::collections::VecDeque::new(),
            }),
            flags,
        }
    }

    fn get(&self, index: usize, path: &Path) -> Result<Arc<File>> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(file) = inner.files.get(&index) {
            let file = file.clone();
            if let Some(pos) = inner.order.iter().position(|i| *i == index) {
                if let Some(i) = inner.order.remove(pos) {
                    inner.order.push_back(i);
                }
            }
            return Ok(file);
        }
        let file = Arc::new(open_with_flags(path, self.flags).map_err(|source| {
            if self.flags != 0 && is_unsupported(&source) {
                BtchkError::Unsupported(format!(
                    "requested I/O mode is not supported for {}: {source}",
                    path.display()
                ))
            } else {
                BtchkError::read(path, source)
            }
        })?);
        while inner.files.len() >= SHARED_HANDLE_CACHE_LIMIT {
            let Some(oldest) = inner.order.pop_front() else {
                break;
            };
            inner.files.remove(&oldest);
        }
        inner.files.insert(index, file.clone());
        inner.order.push_back(index);
        Ok(file)
    }
}

fn open_with_flags(path: &Path, custom_flags: i32) -> io::Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    if custom_flags != 0 {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(custom_flags);
    }
    // No custom flags exist on non-unix targets.
    #[cfg(not(unix))]
    let _ = custom_flags;
    options.open(path)
}

/// Whether an I/O error means the requested mode cannot work here.
#[cfg(target_os = "linux")]
fn is_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS)
    ) || err.kind() == io::ErrorKind::Unsupported
}

#[cfg(not(target_os = "linux"))]
fn is_unsupported(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::Unsupported
}

/// SHA-1 state plus reusable scratch shared by worker implementations.
enum HasherCore {
    V1(Sha1),
    V2(crate::merkle::MerkleHasher),
}

/// Piece-level hasher hiding the version difference: flat SHA-1 for v1,
/// SHA-256 merkle trees for v2. Feeding is identical either way - the
/// versions diverge only at finish, where v2 pads zero leaves up to the
/// piece's tree width instead of hashing them as data.
pub struct PieceHasher {
    core: HasherCore,
    zeros: Vec<u8>,
}

impl PieceHasher {
    pub fn new(version: crate::metainfo::TorrentVersion) -> Self {
        let core = match version {
            crate::metainfo::TorrentVersion::V1 => HasherCore::V1(Sha1::new()),
            crate::metainfo::TorrentVersion::V2 => {
                HasherCore::V2(crate::merkle::MerkleHasher::new())
            }
        };
        Self {
            core,
            zeros: vec![0u8; 1 << 20],
        }
    }

    /// Feed zero bytes as data. Unreadable or truncated ranges hash as
    /// zeros in both versions - the digest mismatches either way, which
    /// is the correct outcome for content that cannot be read.
    pub fn feed_zeros(&mut self, mut len: u64) {
        while len > 0 {
            let take = len.min(self.zeros.len() as u64) as usize;
            let zeros = &self.zeros[..take];
            match &mut self.core {
                HasherCore::V1(hasher) => hasher.update(zeros),
                HasherCore::V2(merkle) => merkle.feed(zeros),
            }
            len -= take as u64;
        }
    }

    pub fn feed(&mut self, data: &[u8]) {
        match &mut self.core {
            HasherCore::V1(hasher) => hasher.update(data),
            HasherCore::V2(merkle) => merkle.feed(data),
        }
    }

    /// Drop any partial piece state so the next hash starts empty.
    /// Called at the start of every piece: a piece that failed mid-way
    /// must not leak bytes into the next digest.
    pub fn reset(&mut self) {
        match &mut self.core {
            HasherCore::V1(hasher) => *hasher = Sha1::new(),
            HasherCore::V2(merkle) => merkle.reset(),
        }
    }

    /// Complete the piece. `width` is the v2 leaf width of the piece's
    /// tree (piece width for pieces of big files, the file's own width
    /// for small files) and is ignored for v1, where no padding exists.
    pub fn finish(&mut self, width: usize) -> Digest {
        match &mut self.core {
            HasherCore::V1(hasher) => {
                let _ = width;
                Digest::V1(hasher.finalize_reset().into())
            }
            HasherCore::V2(merkle) => Digest::V2(merkle.finish(width)),
        }
    }
}

/// Shared metadata every read-mode worker needs.
pub struct WorkerContext {
    pub files: Arc<Vec<WorkerFile>>,
    cache: SharedFileCache,
    pub piece_length: u64,
    pub total_length: u64,
    pub version: crate::metainfo::TorrentVersion,
}

/// Per-file worker view: identity plus how to feed its bytes.
pub struct WorkerFile {
    pub kind: EntryKind,
    pub state: FileState,
    pub path: PathBuf,
    pub length: u64,
}

impl WorkerContext {
    pub fn new(input: &EngineInput<'_>, custom_flags: i32) -> Result<Self> {
        let files = input
            .files
            .iter()
            .zip(input.resolved.iter())
            .map(|(f, rf)| WorkerFile {
                kind: f.kind,
                state: rf.state,
                path: rf.path.clone(),
                length: f.length,
            })
            .collect();
        Ok(Self {
            files: Arc::new(files),
            cache: SharedFileCache::new(custom_flags),
            piece_length: input.piece_length,
            total_length: input.total_length,
            version: input.version,
        })
    }

    /// Open (or reuse) the read handle for a payload file, bounded by the
    /// shared cache. Errors surface here rather than at engine construction
    /// so one unreadable file does not abort hashing of unrelated pieces
    /// before they are even reached.
    pub fn handle(&self, file_index: usize) -> Result<Arc<File>> {
        let file = &self.files[file_index];
        self.cache.get(file_index, &file.path)
    }

    /// Leaf width of a v2 piece's merkle tree: piece width for pieces
    /// of files larger than the piece length, the file's own padded
    /// width otherwise - THE spec trap, since small files verify against
    /// pieces root over their own tree rather than a piece-width one.
    /// v1 pieces have no tree width and return zero, which the v1
    /// hashing path ignores. Piece geometry makes every v2 piece a
    /// single-file range, so the width is a pure function of the file.
    pub fn task_width(&self, contributions: &[crate::layout::Contribution]) -> usize {
        use crate::metainfo::TorrentVersion;
        if self.version == TorrentVersion::V1 {
            return 0;
        }
        if let Some(c) = contributions.iter().find(|c| c.len > 0) {
            let length = self.files[c.file_index].length;
            if length > self.piece_length {
                crate::merkle::piece_width(self.piece_length)
            } else {
                crate::merkle::file_width(length)
            }
        } else {
            // Unreachable in practice: empty files occupy no pieces, so
            // every dispatched v2 piece covers real bytes somewhere. The
            // fallback only keeps the width a valid power of two.
            crate::merkle::piece_width(self.piece_length)
        }
    }

    /// Whether a contribution's bytes come from disk (true) or are
    /// synthesized zeros (padding, missing, non-regular).
    pub fn on_disk(&self, file_index: usize) -> bool {
        let file = &self.files[file_index];
        file.kind == EntryKind::Payload
            && matches!(file.state, FileState::Present | FileState::Substituted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metainfo::TorrentVersion;

    #[test]
    fn v1_hasher_matches_raw_sha1() {
        let data = b"piece content for the reference comparison";
        let mut hasher = PieceHasher::new(TorrentVersion::V1);
        hasher.feed(data);
        let Digest::V1(digest) = hasher.finish(0) else {
            panic!("v1 hasher must produce v1 digests");
        };
        let mut reference = Sha1::new();
        reference.update(data);
        let expected: [u8; SHA1_LEN] = reference.finalize().into();
        assert_eq!(digest, expected);
    }

    #[test]
    fn v2_hasher_matches_raw_merkle() {
        let data = vec![7u8; 40000];
        let mut hasher = PieceHasher::new(TorrentVersion::V2);
        hasher.feed(&data);
        let width = crate::merkle::piece_width(65536);
        let Digest::V2(digest) = hasher.finish(width) else {
            panic!("v2 hasher must produce v2 digests");
        };
        let mut reference = crate::merkle::MerkleHasher::new();
        reference.feed(&data);
        assert_eq!(digest, reference.finish(width));
    }

    #[test]
    fn reset_clears_partial_state_in_both_versions() {
        for version in [TorrentVersion::V1, TorrentVersion::V2] {
            let mut hasher = PieceHasher::new(version);
            hasher.feed(b"garbage that must not leak");
            hasher.reset();
            hasher.feed(b"real");
            let clean = {
                let mut h = PieceHasher::new(version);
                h.feed(b"real");
                h
            };
            let width = 4;
            assert_eq!(hasher.finish(width), {
                let mut c = clean;
                c.finish(width)
            });
        }
    }
}
