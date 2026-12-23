# ZenFind Architecture

ZenFind is split into four crates with a single shared core library:

- `crates/zenfind-core` — Binary `.zfn` (`ZFNIDX03`) index format, parallel scanners, SIMD string/trigram kernels, Everything query parser, query planner/executor, cached `stats`/`tree`, two-tier live watcher, IPC protocol, and `zrg`/`rg` content-search bridge.
- `crates/zenfind-daemon` (`zenfindd`) — Long-running Unix-socket daemon holding a single read-only `mmap` of `index.zfn`, an in-memory live delta overlay, and an out-of-process `--build-worker` child mode for zero-retention rebuilds.
- `crates/zenfind-cli` (`zf`, `zfd`, `zf-shim`) — Ultra-thin CLI clients (~3.1–6.1 MiB RSS) speaking a compact binary framing protocol to `zenfindd` with automatic offline `mmap` fallback, plus transparent `find` / `fd` / `plocate` PATH shims (`zf-shim`) that vouch unwatched build directories via parallel `getdents64` and delegate side-effecting flags untouched.
- `crates/zenfind-ui` (`zenfind-ui`) — Modular native Wayland/X11 `egui` desktop app with `Files`, `Storage`, `Recent`, and `Duplicates` lenses, 4 isolated background worker threads, `Command Palette`, 64 MP downscaled multi-format image preview, CJK/Unicode font fallback, streaming SHA-256 verification, and XDG Trash support.

## 1. On-Disk Index Format (`ZFNIDX03`)

The entire multi-drive index lives in one read-only memory-mapped file (`~/.cache/zenfind/index.zfn` for user mode, `/var/cache/zenfind/index.zfn` for system mode), taking **~28–31 bytes per indexed entry** including full trigram and extension inverted indexes, sizes, and mtimes.

### DFS Preorder + Split Directory Topology

All directories and files are flattened into a single DFS preorder array indexed by `EntryId` (`u32`). Because ~88–90% of entries are regular files that never need a `subtree_end` or per-entry `parent_id`, `ZFNIDX03` splits tree topology out of the hot record array:

- **`entries` (8 bytes/entry):** `EntryRec { name_id: u32, flags: u16, depth: u8, _pad: u8 }` — half the size of `ZFNIDX02`, packing the 13-bit extension ID and type/ignore/hidden flags directly into `flags`.
- **`dirs` (12 bytes/dir) + `dir_bits` + `dir_rank_super`:** `DirRec { entry_id: u32, parent_id: u32, subtree_end: u32 }` indexed in O(1) via a 1-bit-per-entry directory bitvector and 512-bit rank superblocks.
- Every descendant of directory `d` lies strictly in `(d + 1)..subtree_end`. Scoping a query to `in:/some/folder` resolves `d` once into `[d, subtree_end)`, and skipping ignored or hidden folders (`.git`, `node_modules`, `target`, `.venv`, dotfiles) jumps `id = subtree_end` in O(1).

### Columnar & Inverted Sections

| Section | Layout | Purpose |
| :--- | :--- | :--- |
| `entries` | 8-byte `EntryRec` (`name_id`, `flags`, `depth`) | Compact core record array with packed 13-bit extension ID |
| `dirs`, `dir_bits`, `dir_rank_super` | 12-byte `DirRec` + rank bitvector | O(1) `parent_id`, `subtree_end`, and fast directory-only scans (`folder:`, `empty:`) |
| `name_arena` + `name_offs` | Tight `name_id`-ordered raw filename bytes + offset table | Deduplicated zero-copy filename storage with zero page padding slack |
| `name_entry_meta` + `name_postings` | Inline singleton `EntryId` or offset into delta+varint `EntryId` postings | Maps unique `name_id` back to all matching entries (inline for ~75% unique names) |
| `size_blocks` + `size_data` + `large_sizes` | 128-entry `ColBlock { min_val, max_val, data_off }` + bit-packed delta payload + `u64` sidecar | ~54% smaller on disk; inline `[min, max]` block headers eliminate heap zone maps completely |
| `mtime_blocks` + `mtime_data` + `large_mtimes` | 128-entry `ColBlock` + bit-packed delta payload + `i64` sidecar | Instant `dm:` / `zf recent` block skipping and top-K cutoff pruning with zero heap allocation |
| `trigram_table` + `trigram_postings` | Open-addressed hash table -> delta+varint sorted **32-name block IDs** (`name_id >> 5`) | ~3× smaller trigram postings and ~4–5× faster/leaner builds; verifies matchers once per unique filename |
| `ext_names` + `ext_slots` + `ext_postings` | Sorted extension dictionary (up to 8,191 IDs) -> delta+varint compressed posting lists | Sub-millisecond `*.rs`, `pic:`, `doc:`, `code:` queries |
| `roots_json` | JSON metadata for each indexed root (`path`, `fstype`, `dev_id`, `entry_id`, `scan_backend`) | Multi-drive root mapping |

## 2. Parallel Scanners

1. **Unprivileged Parallel `getdents64` + `statx` Scanner (Default):**
   - Uses raw Linux `SYS_getdents64` into reusable 64 KiB per-worker buffers and directory-FD-relative `statx(dir_fd, name, AT_SYMLINK_NOFOLLOW | AT_STATX_DONT_SYNC, ...)` to eliminate full-path VFS lookups.
   - 64-shard `(dev, ino)` deduplication handles bind mounts safely while allowing descent into inline nested Btrfs subvolumes (`ino == 256` on `BTRFS_SUPER_MAGIC`), and skips read-only Snapper/Timeshift Btrfs snapshot trees (`/.snapshots`, `/timeshift-btrfs`) and atomic temp files by default.
2. **Privileged Direct Btrfs B-Tree Reader (`--system` / `CAP_SYS_ADMIN`):**
   - Reads `BTRFS_DIR_INDEX_KEY` and `BTRFS_INODE_ITEM_KEY` items directly from the filesystem tree via `BTRFS_IOC_TREE_SEARCH_V2`, bypassing VFS dcache thrashing on large Btrfs volumes.

## 3. Query Execution Pipeline

Every query branch passes through a cost-based planner (`crates/zenfind-core/src/search/plan.rs`) with hard parser budgets (`MAX_QUERY_BRANCHES = 64`, `MAX_EXPANDED_BYTES = 65,536`, bounded regex compilation budget):

1. **Scope & `parent:` resolution** — collapses `in:<dir>` into DFS `[lo, hi)` ranges and `parent:<dir>` into a direct-child walk.
2. **Inverse `child:` lookup** — resolves `child:Cargo.toml` by looking up `Cargo.toml` in the block-32 unique-name trigram index and mapping matches to `parent_id` (combining base index and live overlay).
3. **Regex required-literal extraction** — parses `regex:` expressions with `regex-syntax` HIR and extracts guaranteed contiguous ASCII literals (`>= 3` bytes) for trigram acceleration with zero false negatives.
4. **Slash-path interval pruning** — extracts the rarest `len >= 3` component from slash paths (`src/main.rs`), narrows to merged DFS intervals, and verifies the full path on only those candidates (diacritic-aware).
5. **Candidate source selection** — picks the smallest source among unique-name block-32 trigram intersection (using adaptive exponential galloping and single-verification per unique filename), extension postings (or O(N) bitset union for multi-ext macros like `pic:`), path intervals, or parallel inline-block SIMD scan.
6. **Bounded per-chunk top-K ranking** — maintains per-thread cutoff thresholds (`min_mtime`, `min_size`, `min_rel_key`) so queries like `dm:week` (12M+ hits) discard non-competitive entries without allocating large candidate vectors.

## 4. Live Watching, Lock-Free Snapshots, & Isolated Rebuilds

- **Tier 1 (`fanotify` whole-filesystem marks, `--system`):** Places a single `FAN_MARK_FILESYSTEM | FAN_REPORT_DFID_NAME` mark per mounted drive, filtering events to configured indexed roots with `(fsid, handle)` caching and `(st_dev, st_ino)` verification on multi-subvolume Btrfs.
- **Tier 2 (`inotify` user-mode, default):** Seeds watches from the in-memory index in priority order, capped at half of `max_user_watches` (at most 1,500,000, override with `ZENFIND_MAX_WATCHES`). Watch metadata uses a compact flat 4-byte `wd -> dir_id` table (`~6 MiB` at 1.5M watches) instead of storing 1.5M duplicate path strings in heap memory, and drains events in batches.
- **Calm background catch-up:** Changes missed while stopped, during startup arming, or on queue overflow trigger a background rescan with calm cadence (`30 min` minimum gap, `60k` / `250k` dirty compaction thresholds, `6 h` periodic partial-coverage rescan), preserving entries on any temporarily unplugged/unmounted drive while online drives catch up cleanly.
- **Lock-Free Query Snapshots:** `LiveIndex` stores `(Arc<MmapIndex>, Arc<DeltaOverlay>)`, with a hybrid sparse deletion structure (compact vector up to 65,536 tombstones, promoting to a dense bitset only under mass deletes) and single-`Arc<str>` live entries. Queries clone two `Arc` pointers in nanoseconds and never block live watcher writes.
- **Out-of-Process Causal Rebuilds:** Full index builds and background compactions run in a short-lived `zenfindd --build-worker` child process. When the worker exits, the OS reclaims 100% of temporary scan/build memory so daemon heap never fragments or stays inflated. Concurrent live events are journaled and replayed in causal order before swapping the new `mmap` atomically.

## 5. IPC Protocol & Memory Discipline

- `zenfindd` runs 2 persistent IPC worker threads plus up to 6 on-demand burst threads (8 threads total at rest) behind a non-blocking Unix domain socket (`0600` under a `0700` directory with `SO_PEERCRED` verification).
- Incoming frames enforce total-deadline slowloris protection (`2 s` read, `30 s` write) alongside strict length caps. `Request::Paths` streams NUL-delimited path chunks (`0x02` framing, ~1 MiB per chunk) directly onto the socket, keeping daemon heap flat even on unbounded `-n 0` exports.
- On glibc Linux, `zenfindd` caps `mallopt(M_ARENA_MAX, 2)`, caps its lazy Rayon pool to 4 threads, trims freed arenas via `malloc_trim(0)` after 5 seconds of idle time, and calls `madvise(MADV_DONTNEED)` on clean `index.zfn` mappings after 10 seconds of idle time (or every 30 seconds under sustained query traffic if RSS exceeds 96 MiB) — resting at **~9.2 MiB `RssAnon`** (**~75.8 MiB total `VmRSS`**) even at 1.5M watched folders.
