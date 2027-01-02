//! Search result types, wire hit encoding (`push_hit` / `read_hits`), `PathCache`, and streaming `Listing`.

use std::time::Instant;

use rayon::prelude::*;

use crate::index::{DeltaOverlay, MmapIndex};
use crate::query::{ParsedQuery, SortBy};

use super::empty_delta;
use super::rank::{self, cand_is_live, cand_live_idx, first_highlight_any};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SearchHit {
    pub path: String,
    pub parent: String,
    pub name: String,
    pub size: u64,
    pub mtime_sec: i64,
    pub is_dir: bool,
    pub is_symlink: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_start: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_end: Option<u32>,
}

/// A [`SearchHit`] that borrows its text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct HitRef<'a> {
    pub path: &'a str,
    pub parent: &'a str,
    pub name: &'a str,
    pub size: u64,
    pub mtime_sec: i64,
    pub is_dir: bool,
    pub is_symlink: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_start: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_end: Option<u32>,
}

impl From<HitRef<'_>> for SearchHit {
    fn from(h: HitRef<'_>) -> Self {
        Self {
            path: h.path.to_owned(),
            parent: h.parent.to_owned(),
            name: h.name.to_owned(),
            size: h.size,
            mtime_sec: h.mtime_sec,
            is_dir: h.is_dir,
            is_symlink: h.is_symlink,
            match_start: h.match_start,
            match_end: h.match_end,
        }
    }
}

impl<'a> From<&'a SearchHit> for HitRef<'a> {
    fn from(h: &'a SearchHit) -> Self {
        Self {
            path: &h.path,
            parent: &h.parent,
            name: &h.name,
            size: h.size,
            mtime_sec: h.mtime_sec,
            is_dir: h.is_dir,
            is_symlink: h.is_symlink,
            match_start: h.match_start,
            match_end: h.match_end,
        }
    }
}

/// An encoded hit is, in little-endian order: size `u64`, time `i64`, highlight start and end `u32`
/// (`u32::MAX` for none), length of the folder part, start of the name and length of the path `u32`,
/// flags `u8` (1 folder, 2 link), then the path.
const HIT_HEAD: usize = 8 + 8 + 5 * 4 + 1;

/// Append `h` to `buf`. Its folder must be the start of its path and its name the end.
pub(crate) fn push_hit(buf: &mut Vec<u8>, h: &HitRef<'_>) {
    let mut head = [0u8; HIT_HEAD];
    head[..8].copy_from_slice(&h.size.to_le_bytes());
    head[8..16].copy_from_slice(&h.mtime_sec.to_le_bytes());
    let numbers = [
        h.match_start.unwrap_or(u32::MAX),
        h.match_end.unwrap_or(u32::MAX),
        h.parent.len() as u32,
        (h.path.len() - h.name.len()) as u32,
        h.path.len() as u32,
    ];
    for (dst, v) in head[16..].as_chunks_mut::<4>().0.iter_mut().zip(numbers) {
        *dst = v.to_le_bytes();
    }
    head[HIT_HEAD - 1] = u8::from(h.is_dir) | u8::from(h.is_symlink) << 1;
    buf.extend_from_slice(&head);
    buf.extend_from_slice(h.path.as_bytes());
}

#[inline]
fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

/// Length of the encoded hit at the start of `buf`.
#[inline]
fn hit_len(buf: &[u8]) -> Option<usize> {
    HIT_HEAD.checked_add(u32_at(buf, 32)? as usize)
}

fn read_hit(buf: &[u8]) -> Option<HitRef<'_>> {
    let flags = *buf.get(HIT_HEAD - 1)?;
    let path = std::str::from_utf8(buf.get(HIT_HEAD..)?).ok()?;
    let highlight = |at| u32_at(buf, at).filter(|&v| v != u32::MAX);
    Some(HitRef {
        path,
        parent: path.get(..u32_at(buf, 24)? as usize)?,
        name: path.get(u32_at(buf, 28)? as usize..)?,
        size: u64::from_le_bytes(buf[..8].try_into().ok()?),
        mtime_sec: i64::from_le_bytes(buf[8..16].try_into().ok()?),
        is_dir: flags & 1 != 0,
        is_symlink: flags & 2 != 0,
        match_start: highlight(16),
        match_end: highlight(20),
    })
}

/// The hits in one piece of an [`Encoding::Hits`] listing. Damaged data ends in an error.
pub fn read_hits(mut buf: &[u8]) -> impl Iterator<Item = std::io::Result<HitRef<'_>>> {
    std::iter::from_fn(move || {
        if buf.is_empty() {
            return None;
        }
        let hit = hit_len(buf)
            .and_then(|len| buf.split_at_checked(len))
            .and_then(|(one, rest)| {
                buf = rest;
                read_hit(one)
            });
        Some(hit.ok_or_else(|| {
            buf = &[];
            std::io::Error::new(std::io::ErrorKind::InvalidData, "damaged search results")
        }))
    })
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SearchResponse {
    pub total_matches: u64,
    pub elapsed_us: u64,
    pub indexed_total: u64,
    pub hits: Vec<SearchHit>,
}

/// Lean path-only response for JSON/local callers.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PathsResponse {
    pub total_matches: u64,
    pub elapsed_us: u64,
    pub indexed_total: u64,
    pub paths: Vec<String>,
}

/// NUL-terminated paths in one buffer.
#[derive(Clone, Debug)]
pub struct RawPathsBuf {
    pub total_matches: u64,
    pub elapsed_us: u64,
    pub indexed_total: u64,
    pub count: usize,
    pub data: Vec<u8>,
}

impl RawPathsBuf {
    /// Lossless raw OS-byte iterator (never drops non-UTF-8 paths!).
    pub fn iter_bytes(&self) -> impl Iterator<Item = &[u8]> {
        self.data.split(|&b| b == 0).take(self.count)
    }

    /// Lossy/UTF-8 string iterator for JSON and GUI consumers.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.iter_bytes()
            .filter_map(|s| std::str::from_utf8(s).ok())
    }
}

#[derive(Clone, Debug)]
pub struct SearchOptions {
    pub sort: SortBy,
    pub limit: usize,
    pub offset: usize,
    pub include_hidden: bool,
    pub skip_ignored: bool,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            sort: SortBy::Relevance,
            limit: 100,
            offset: 0,
            include_hidden: true,
            skip_ignored: false,
        }
    }
}

/// What a [`Listing`] holds of each entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// Its path in raw OS bytes and a NUL. `dir_slash` ends folders in `/`.
    Paths { dir_slash: bool },
    /// All that a [`SearchHit`] has, for [`read_hits`].
    Hits,
}

/// Largest piece of a [`Listing`] to send at once, unless a single path is longer.
pub(super) const STREAM_CHUNK: usize = 1024 * 1024;
/// Entries encoded by one parallel task, and per wave of tasks.
const STREAM_TASK: usize = 4_096;
const STREAM_WAVE: usize = 16 * STREAM_TASK;

impl Encoding {
    /// How much of `buf`, from its start, makes a piece of whole entries within `STREAM_CHUNK`.
    pub fn piece_len(self, buf: &[u8]) -> usize {
        if buf.len() <= STREAM_CHUNK {
            return buf.len();
        }
        match self {
            Self::Paths { .. } => memchr::memrchr(0, &buf[..STREAM_CHUNK])
                .or_else(|| memchr::memchr(0, buf))
                .map_or(buf.len(), |p| p + 1),
            Self::Hits => {
                let mut end = 0;
                while let Some(len) = buf.get(end..).and_then(hit_len) {
                    if end > 0 && end + len > STREAM_CHUNK {
                        break;
                    }
                    end += len;
                }
                end
            }
        }
    }
}

enum BaseRef<'a> {
    Borrowed(&'a MmapIndex),
    Owned(std::sync::Arc<MmapIndex>),
}

impl BaseRef<'_> {
    #[inline]
    fn get(&self) -> &MmapIndex {
        match self {
            Self::Borrowed(b) => b,
            Self::Owned(b) => b,
        }
    }

    #[inline]
    fn is_owned(&self) -> bool {
        matches!(self, Self::Owned(_))
    }
}

enum QueryRef<'a> {
    Borrowed(&'a ParsedQuery),
    Owned(Box<ParsedQuery>),
}

impl QueryRef<'_> {
    #[inline]
    fn get(&self) -> &ParsedQuery {
        match self {
            Self::Borrowed(q) => q,
            Self::Owned(q) => q,
        }
    }
}

/// The page of results `opts` asks for, encoded a wave at a time while it is read. That keeps memory
/// flat however long the page is.
pub struct Listing<'a> {
    pub total_matches: u64,
    pub elapsed_us: u64,
    pub indexed_total: u64,
    /// Entries in this page.
    pub count: usize,
    base: BaseRef<'a>,
    delta: &'a DeltaOverlay,
    query: QueryRef<'a>,
    encoding: Encoding,
    cands: Vec<u32>,
    /// Entries `next..end` of `cands` are still to be encoded.
    next: usize,
    end: usize,
    waves_emitted: usize,
    ready: std::vec::IntoIter<Vec<u8>>,
}

impl<'a> Listing<'a> {
    pub fn new(
        base: &'a MmapIndex,
        delta: &'a DeltaOverlay,
        query: &'a ParsedQuery,
        opts: &SearchOptions,
        encoding: Encoding,
    ) -> Self {
        let t0 = Instant::now();
        let sel = super::select_candidates(base, delta, query, opts);
        let next = opts.offset.min(sel.take_end);
        Self {
            total_matches: sel.exact_total,
            elapsed_us: t0.elapsed().as_micros() as u64,
            indexed_total: sel.total_indexed,
            count: sel.take_end - next,
            base: BaseRef::Borrowed(base),
            delta,
            query: QueryRef::Borrowed(query),
            encoding,
            cands: sel.cands,
            next,
            end: sel.take_end,
            waves_emitted: 0,
            ready: Vec::new().into_iter(),
        }
    }

    /// Results from the index file alone, without a daemon's live changes.
    pub fn of_index(
        base: &'a MmapIndex,
        query: &'a ParsedQuery,
        opts: &SearchOptions,
        encoding: Encoding,
    ) -> Self {
        Self::new(base, empty_delta(), query, opts, encoding)
    }

    pub fn is_finished(&self) -> bool {
        self.next == self.end && self.ready.len() == 0
    }

    fn encode(&self, refs: &[u32]) -> Vec<u8> {
        let (base, live, query) = (self.base.get(), &self.delta.added, self.query.get());
        let mut paths = PathCache::new();
        let mut buf = Vec::with_capacity(refs.len() * 96);
        for &c in refs {
            match self.encoding {
                Encoding::Hits => push_hit(&mut buf, &paths.hit(base, live, query, c)),
                Encoding::Paths { dir_slash } => {
                    let start = buf.len();
                    for part in paths.cand_parts(base, live, c) {
                        buf.extend_from_slice(part);
                    }
                    if dir_slash && rank::cand_is_dir(base, live, c) && buf[start..] != *b"/" {
                        buf.push(b'/');
                    }
                    buf.push(0);
                }
            }
        }
        buf
    }
}

impl Listing<'static> {
    /// Streaming `'static` listing owning `Arc<MmapIndex>` and `ParsedQuery` so offline callers
    /// stream wave-by-wave with flat ~18 MiB memory instead of collecting gigabytes of paths!
    pub fn of_owned_index(
        base: std::sync::Arc<MmapIndex>,
        query: ParsedQuery,
        opts: &SearchOptions,
        encoding: Encoding,
    ) -> Self {
        let t0 = Instant::now();
        let delta = empty_delta();
        let sel = super::select_candidates(&base, delta, &query, opts);
        let next = opts.offset.min(sel.take_end);
        Self {
            total_matches: sel.exact_total,
            elapsed_us: t0.elapsed().as_micros() as u64,
            indexed_total: sel.total_indexed,
            count: sel.take_end - next,
            base: BaseRef::Owned(base),
            delta,
            query: QueryRef::Owned(Box::new(query)),
            encoding,
            cands: sel.cands,
            next,
            end: sel.take_end,
            waves_emitted: 0,
            ready: Vec::new().into_iter(),
        }
    }
}

impl Iterator for Listing<'_> {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Vec<u8>> {
        if let Some(part) = self.ready.next() {
            return Some(part);
        }
        let wave = &self.cands[self.next..self.end.min(self.next + STREAM_WAVE)];
        if wave.is_empty() {
            if self.base.is_owned() {
                self.cands = Vec::new();
                self.base.get().release_cold_pages();
            }
            return None;
        }
        let parts: Vec<Vec<u8>> = if wave.len() < 2 * STREAM_TASK {
            vec![self.encode(wave)]
        } else {
            wave.par_chunks(STREAM_TASK)
                .map(|refs| self.encode(refs))
                .collect()
        };
        self.next += wave.len();
        self.waves_emitted += 1;
        if self.base.is_owned() && self.waves_emitted.is_multiple_of(8) {
            self.base.get().release_cold_pages();
        }
        self.ready = parts.into_iter();
        self.ready.next()
    }
}

/// Folders remembered by [`PathCache`] and the bytes their paths may take together.
const FOLDER_SLOTS: usize = 512;
const FOLDER_BYTES: usize = 64 * 1024;

/// Builds paths, reusing the folder part of earlier ones: from the entry before when listed folder by
/// folder, else from a small table of folders seen lately.
pub(super) struct PathCache {
    /// The folder `parent_bytes` spells out, below the last of `above`.
    last_parent: u32,
    parent_bytes: Vec<u8>,
    /// `(folder, length of its path)` for the folders along `parent_bytes`, itself last.
    above: Vec<(u32, usize)>,
    /// `(folder, start, length)` of a path in `seen_bytes`, at `folder % FOLDER_SLOTS`.
    seen: Vec<(u32, u32, u32)>,
    seen_bytes: Vec<u8>,
    chain: Vec<u32>,
    path_bytes: Vec<u8>,
    lossy_parent: String,
    lossy_path: String,
}

impl PathCache {
    pub(super) fn new() -> Self {
        Self {
            last_parent: u32::MAX - 1,
            parent_bytes: Vec::with_capacity(256),
            above: Vec::with_capacity(32),
            seen: Vec::new(),
            seen_bytes: Vec::new(),
            chain: Vec::with_capacity(32),
            path_bytes: Vec::with_capacity(256),
            lossy_parent: String::new(),
            lossy_path: String::new(),
        }
    }

    #[inline]
    fn load_parent(&mut self, base: &MmapIndex, id: u32) {
        let pid = base.parent_id_of(id);
        if pid != self.last_parent {
            self.last_parent = pid;
            self.load_folder(base, pid);
        }
    }

    fn load_folder(&mut self, base: &MmapIndex, folder: u32) {
        let n = base.entry_count() as u32;
        self.chain.clear();
        // Climb until a folder whose path is at hand. Ids only get smaller on the way up.
        let mut cur = folder;
        loop {
            while self.above.last().is_some_and(|&(id, _)| id > cur) {
                self.above.pop();
            }
            if let Some(&(id, len)) = self.above.last()
                && id == cur
            {
                self.parent_bytes.truncate(len);
                break;
            }
            if cur >= n {
                self.above.clear();
                self.parent_bytes.clear();
                break;
            }
            if let Some(&(id, start, len)) = self.seen.get(cur as usize % FOLDER_SLOTS)
                && id == cur
            {
                let known = &self.seen_bytes[start as usize..][..len as usize];
                self.parent_bytes.clear();
                self.parent_bytes.extend_from_slice(known);
                self.above.clear();
                self.above.push((cur, known.len()));
                break;
            }
            self.chain.push(cur);
            cur = base.dir_parent_of(cur);
        }
        for &id in self.chain.iter().rev() {
            if !self.parent_bytes.is_empty() && !self.parent_bytes.ends_with(b"/") {
                self.parent_bytes.push(b'/');
            }
            self.parent_bytes
                .extend_from_slice(base.full_root_or_name_bytes(id));
            self.above.push((id, self.parent_bytes.len()));
        }
        if !self.chain.is_empty() {
            self.remember(folder);
        }
    }

    fn remember(&mut self, folder: u32) {
        let len = self.parent_bytes.len();
        if self.seen.is_empty() || self.seen_bytes.len() + len > FOLDER_BYTES {
            self.seen.clear();
            self.seen.resize(FOLDER_SLOTS, (u32::MAX, 0, 0));
            self.seen_bytes.clear();
        }
        self.seen[folder as usize % FOLDER_SLOTS] =
            (folder, self.seen_bytes.len() as u32, len as u32);
        self.seen_bytes.extend_from_slice(&self.parent_bytes);
    }

    /// Path of a base or live candidate, in pieces to be joined.
    #[inline]
    fn cand_parts<'s>(
        &'s mut self,
        base: &'s MmapIndex,
        live: &'s [crate::index::LiveEntry],
        cref: u32,
    ) -> [&'s [u8]; 3] {
        if cand_is_live(cref) {
            return [live[cand_live_idx(cref)].full_path.as_bytes(), b"", b""];
        }
        self.load_parent(base, cref);
        let parent = self.parent_bytes.as_slice();
        let sep: &[u8] = if parent.is_empty() || parent.ends_with(b"/") {
            b""
        } else {
            b"/"
        };
        [parent, sep, base.full_root_or_name_bytes(cref)]
    }

    /// `(path, length of the folder part, start of the name)`, with what is not UTF-8 replaced.
    #[inline]
    fn resolve(&mut self, base: &MmapIndex, id: u32) -> (&str, usize, usize) {
        self.load_parent(base, id);
        let name = base.full_root_or_name_bytes(id);
        let parent_len = self.parent_bytes.len();
        self.path_bytes.clear();
        self.path_bytes.extend_from_slice(&self.parent_bytes);
        if parent_len > 0 && !self.parent_bytes.ends_with(b"/") {
            self.path_bytes.push(b'/');
        }
        let name_start = self.path_bytes.len();
        self.path_bytes.extend_from_slice(name);
        if let Ok(full) = std::str::from_utf8(&self.path_bytes) {
            return (full, parent_len, name_start);
        }
        self.lossy_parent.clear();
        self.lossy_parent
            .push_str(&String::from_utf8_lossy(&self.parent_bytes));
        self.lossy_path.clear();
        self.lossy_path.push_str(&self.lossy_parent);
        if !self.lossy_parent.is_empty() && !self.lossy_parent.ends_with('/') {
            self.lossy_path.push('/');
        }
        let name_start = self.lossy_path.len();
        self.lossy_path.push_str(&String::from_utf8_lossy(name));
        (&self.lossy_path, self.lossy_parent.len(), name_start)
    }

    pub(super) fn hit<'s>(
        &'s mut self,
        base: &MmapIndex,
        live: &'s [crate::index::LiveEntry],
        query: &ParsedQuery,
        c: u32,
    ) -> HitRef<'s> {
        let mut hit = if cand_is_live(c) {
            let le = &live[cand_live_idx(c)];
            HitRef {
                path: &le.full_path,
                parent: le.parent_path(),
                name: le.name(),
                size: le.size,
                mtime_sec: le.mtime_sec,
                is_dir: le.is_dir,
                is_symlink: le.is_symlink,
                match_start: None,
                match_end: None,
            }
        } else {
            let rec = &base.entries()[c as usize];
            let (path, parent_len, name_start) = self.resolve(base, c);
            HitRef {
                path,
                parent: &path[..parent_len],
                name: &path[name_start..],
                size: base.size_of(c),
                mtime_sec: base.mtime_of(c),
                is_dir: rec.is_dir(),
                is_symlink: rec.is_symlink(),
                match_start: None,
                match_end: None,
            }
        };
        (hit.match_start, hit.match_end) = first_highlight_any(&query.branches, hit.name);
        hit
    }
}
