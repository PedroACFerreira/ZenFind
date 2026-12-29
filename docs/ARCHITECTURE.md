# ZenFind Architecture

ZenFind runs natively across **Linux, macOS, and Windows** and is split into four crates sharing a single core library:

- `crates/zenfind-core` — Binary `.zfn` (`ZFNIDX04`) index format plus checksummed `ZFNCFLD2` pre-computed name/duplicate tables (`ZFNCEND2` embedded footer trailer), parallel filesystem scanners, SIMD string/trigram kernels, Everything query parser, cost-based query planner/executor, cached `stats`/`tree`, cross-platform live watchers (`fanotify`/`inotify` on Linux, `FSEvents` on macOS, `ReadDirectoryChangesW` on Windows), IPC protocol, and `zrg`/`rg` content-search bridge.
- `crates/zenfind-daemon` (`zenfindd`) — Long-running background daemon holding a single read-only `mmap` of `index.zfn`, an in-memory live delta overlay with graceful restart delta persistence, unprivileged Btrfs transaction-`generation` fast catch-up skip, configurable path exclusions (`--exclude`, `ZENFIND_EXCLUDE`, `~/.config/zenfind/ignore`), zero-query build-storm hibernation, and an out-of-process `--build-worker` child mode lowered to `SCHED_IDLE` + `IOPRIO_CLASS_IDLE` for zero-retention rebuilds.
- `crates/zenfind-cli` (`zf`, `zfd`, `zf-shim`) — Multi-call single-binary CLI frontends (~3.1–6.1 MiB RSS, with `zfd` and `zf-shim` linked to `zf`) speaking a compact binary framing protocol to `zenfindd` with automatic offline `mmap` fallback, daemon-free 8-thread `getdents64` `direct_walk` acceleration in `zf-shim` for unwatched or excluded bounded project directories, and default installer / `zf --audit-agents [--fix]` wiring across `~/.local/bin`, `/usr/local/bin` (`--system-service` / root), non-interactive SSH `.bashrc` / `.zshenv` / `environment.d`, Claude Code `env.PATH`, and `.claude` / `.grok` / `.codex` / `.cursor` / `.agents` skills.
- `crates/zenfind-ui` (`zenfind-ui`) — Modular native cross-platform `egui` desktop app with `Files`, `Storage`, `Recent`, and `Duplicates` lenses, live-indexed `Folder Scope Picker` (`Ctrl+O`) and `Tab` folder drill-in, native outbound file drag-and-drop across Wayland (`wl_data_device::start_drag`), X11 (`XDND v5`), Windows Win32 OLE (`IDataObject` + `IDropSource` + `DoDragDrop`), and macOS AppKit (`NSDraggingItem` + `beginDraggingSessionWithItems:event:source:`), cross-platform clipboard file and PNG copy, 4 isolated background worker threads, `Command Palette`, 64 MP downscaled multi-format image preview, CJK/Unicode font fallback, streaming SHA-256 verification, and Trash support.

## 1. On-Disk Index Format (`ZFNIDX04` + `ZFNCFLD2`)

The multi-drive index lives in one read-only memory-mapped file (`~/.cache/zenfind/index.zfn` on Linux/macOS, `%LOCALAPPDATA%\zenfind\index.zfn` on Windows, or `/var/cache/zenfind/index.zfn` for Linux system mode), taking **~24.5–31 bytes per indexed entry** including full trigram and extension inverted indexes, sizes, mtimes, and pre-computed duplicate/case-fold tables.

### DFS Preorder + Split Directory Topology

All directories and files are flattened into a single DFS preorder array indexed by `EntryId` (`u32`). Because ~88–90% of entries are regular files that never need a `subtree_end` or per-entry `parent_id`, `ZFNIDX04` splits tree topology out of the hot record array:

- **`entries` (8 bytes/entry):** `EntryRec { name_id: u32, flags: u16, depth: u8, _pad: u8 }` — half the size of `ZFNIDX02`, packing the 13-bit extension ID and type/hidden flags directly into `flags`.
- **`dirs` (12 bytes/dir) + `dir_bits` + `dir_rank_super`:** `DirRec { entry_id: u32, parent_id: u32, subtree_end: u32 }` indexed in O(1) via a 1-bit-per-entry directory bitvector and 512-bit rank superblocks.
- Every descendant of directory `d` lies strictly in `(d + 1)..subtree_end`. Scoping a query to `in:/some/folder` resolves `d` once into `[d, subtree_end)`, and skipping ignored or hidden folders (`.git`, `node_modules`, `target`, `.venv`, dotfiles) jumps `id = subtree_end` in O(1).

### Columnar, Inverted, & Pre-Computed Duplicate Sections

| Section | Layout | Purpose |
| :--- | :--- | :--- |
| `entries` | 8-byte `EntryRec` (`name_id`, `flags`, `depth`) | Compact core record array with packed 13-bit extension ID |
| `dirs`, `dir_bits`, `dir_rank_super` | 12-byte `DirRec` + rank bitvector | O(1) `parent_id`, `subtree_end`, and fast directory-only scans (`folder:`, `empty:`) |
| `name_arena` + `name_offs` | Tight `name_id`-ordered raw filename bytes + 32-name `NameOffBlock` (`2.125 B/name`) | Deduplicated O(1) zero-copy filename spans with zero page padding slack |
| `name_entry_meta` + `name_postings` | Inline singleton `EntryId` or offset into delta+varint `EntryId` postings | Maps unique `name_id` back to all matching entries (inline for ~75% unique names) |
| `size_blocks` + `size_data` + `large_sizes` | 128-entry `ColBlock { min_val, max_val, data_off }` + bit-packed delta payload + `u64` sidecar | ~54% smaller on disk; inline `[min, max]` block headers eliminate heap zone maps |
| `mtime_blocks` + `mtime_data` + `large_mtimes` | 128-entry `ColBlock` + bit-packed delta payload + `i64` sidecar | Instant `dm:` / `zf recent` block skipping and top-K cutoff pruning with zero heap allocation |
| `trigram_table` + `trigram_postings` | Open-addressed hash table -> delta+varint or dense `u64`-bitset **32-name block IDs** (`name_id >> 5`) | Hybrid sparse/bitset postings; verifies matchers once per unique filename |
| `ext_table` + `ext_index` + `ext_postings` | Sorted extension dictionary (up to 8,191 IDs) -> delta+varint compressed posting lists | Sub-millisecond `*.rs`, `pic:`, `doc:`, `code:` queries |
| `ZFNCFLD2` + `ZFNCEND2` trailer (`<index>.cfold` fallback) | Embedded checksummed pre-computed case-fold alias buckets, accented extensions, and duplicate-name / duplicate-size / duplicate-mtime tables sealed by a `ZFNCEND2` footer | Standalone `dupe:`, `sizedupe:`, and `dmdupe:` in `~2 ms` across 50M+ entries at `~20 MiB` RSS |
| `roots_sec` | JSON metadata for each indexed root (`path`, `fstype`, `dev_id`, `entry_id`, `scan_backend`) | Multi-drive root mapping and filesystem generation tracking |

## 2. Parallel Scanners

1. **Linux Unprivileged `getdents64` + `statx` Scanner (Default on Linux):**
   - Uses raw Linux `SYS_getdents64` into reusable 64 KiB per-worker buffers and directory-FD-relative `statx(dir_fd, name, AT_SYMLINK_NOFOLLOW | AT_STATX_DONT_SYNC, ...)` to avoid full-path VFS lookups.
   - 64-shard `(dev, ino)` deduplication handles bind mounts safely while descending into inline nested Btrfs subvolumes (`ino == 256` on `BTRFS_SUPER_MAGIC`), skipping read-only Snapper/Timeshift Btrfs snapshot trees (`/.snapshots`, `/timeshift-btrfs`) and atomic temp files by default.
   - Unprivileged Btrfs roots record the filesystem transaction `generation` and skip startup/background catch-up crawls when a watched Btrfs volume's generation has not advanced.
2. **Linux Privileged Direct Btrfs B-Tree Reader (`--system` / `CAP_SYS_ADMIN`):**
   - Reads `BTRFS_DIR_INDEX_KEY` and `BTRFS_INODE_ITEM_KEY` items directly from the filesystem tree via `BTRFS_IOC_TREE_SEARCH_V2`, bypassing VFS dcache churn on large Btrfs volumes.
3. **macOS & Windows Parallel Directory Scanners:**
   - Parallel work-stealing directory walkers on macOS (`getattrlistbulk` / BSD directory entries) and Windows (`FindFirstFileExW` / Win32 directory streams with forward-slash `C:/...` index normalization) feed the same lock-sharded interner and `ZFNIDX04` builder.

## 3. Query Execution Pipeline

Every query branch passes through a cost-based planner (`crates/zenfind-core/src/search/plan.rs`) with hard parser budgets (`MAX_QUERY_BRANCHES = 64`, `MAX_EXPANDED_BYTES = 65,536`, bounded regex compilation budget):

1. **Scope & `parent:` resolution** — collapses `in:<dir>` into DFS `[lo, hi)` ranges and `parent:<dir>` into a direct-child walk.
2. **Pre-computed `ZFNCFLD2` duplicate fast path** — answers standalone `dupe:`, `sizedupe:`, and `dmdupe:` queries directly from checksummed pre-sorted duplicate tables merged with the live `DeltaOverlay` in `~2 ms` without scanning all 50M+ entries.
3. **Inverse `child:` lookup** — resolves `child:Cargo.toml` by looking up `Cargo.toml` in the block-32 unique-name trigram index and mapping matches to `parent_id` (combining base index and live overlay).
4. **Regex required-literal extraction** — parses `regex:` expressions with `regex-syntax` HIR and extracts guaranteed contiguous ASCII literals (`>= 3` bytes) for trigram acceleration with zero false negatives.
5. **Slash-path interval pruning** — extracts the rarest `len >= 3` component from slash paths (`src/main.rs`), narrows to merged DFS intervals, and verifies the full path on only those candidates (diacritic-aware).
6. **Candidate source selection** — picks the smallest source among unique-name block-32 trigram intersection (with adaptive exponential galloping and single verification per unique filename), extension postings (or O(N) bitset union for multi-ext macros like `pic:`), path intervals, or parallel inline-block SIMD scan.
7. **Bounded per-chunk top-K ranking** — maintains per-thread cutoff thresholds (`min_mtime`, `min_size`, `min_rel_key`) so broad queries like `dm:week` discard non-competitive entries without allocating large candidate vectors.

## 4. Live Watching, Delta Persistence, & Isolated Rebuilds

- **Linux Tier 1 (`fanotify` whole-filesystem marks, `--system` or `--enable-fanotify`):** Places a single `FAN_MARK_FILESYSTEM | FAN_REPORT_DFID_NAME` mark per mounted drive, filtering events to configured indexed roots with `(fsid, handle)` caching and `(st_dev, st_ino)` verification on multi-subvolume Btrfs.
- **Linux Tier 2 (`inotify` user-mode, default):** Seeds watches from the in-memory index in priority order, capped at half of `max_user_watches` (at most 2,500,000, override with `ZENFIND_MAX_WATCHES` or `zf --watch-limit`). Watch metadata uses a flat 4-byte `wd -> dir_id` table (`~6–10 MiB` at 1.5–2.5M watches) instead of storing path strings on the heap.
- **macOS (`FSEvents`) & Windows (`ReadDirectoryChangesW`):** Places one recursive kernel event stream per indexed root without per-directory watch-descriptor ceilings.
- **Graceful restart delta persistence & Btrfs `generation` skip:** On clean daemon shutdown/restart, `zenfindd` persists its in-memory `DeltaOverlay` alongside the base index checksum and reloads it on startup; on unprivileged Btrfs mounts whose transaction `generation` matches the persisted state, startup skips catch-up directory walking completely.
- **Lock-Free Query Snapshots, `SCHED_IDLE` Workers, & Storm Hibernation:** `LiveIndex` stores `(Arc<MmapIndex>, Arc<DeltaOverlay>)`, cloning two `Arc` pointers per query in nanoseconds. Full index builds and background compactions run in a short-lived `zenfindd --build-worker` child process lowered to `SCHED_IDLE` + `nice(19)` + `IOPRIO_CLASS_IDLE` so 100% of temporary build memory returns to the OS on exit without starving foreground compilers. On cloud/build servers undergoing heavy filesystem churn with zero active queries, `zenfindd` enters storm hibernation — pausing background ignored-dir walks and deferring compactions until the next query arrives. Excluded prefixes (`--exclude <DIR>`, `ZENFIND_EXCLUDE`, `~/.config/zenfind/ignore`) skip both scanning and watching cleanly.

## 5. IPC Protocol, Universal `zf-shim` Routing, & Memory Discipline

- `zenfindd` runs 2 persistent IPC worker threads plus up to 6 on-demand burst threads (8 threads total at rest) behind a local domain socket (`0600` under a `0700` directory with `SO_PEERCRED` peer verification on Linux and owner-restricted socket paths on macOS and Windows).
- Incoming frames enforce total-deadline slowloris protection (`2 s` read, `30 s` write) alongside strict length caps. `Request::Paths` streams NUL-delimited path chunks (`0x02` framing, ~1 MiB per chunk) directly onto the socket, keeping daemon heap flat even on unbounded `-n 0` exports.
- **Daemon-free `zf-shim` `direct_walk` & non-interactive SSH wiring:** When `zenfindd` is offline or refuses a target root with `unwatched_or_offline`, `excluded_root`, `unwatched_verify_budget`, or `unwatched_too_many` (such as `~/.cache/scratch/...` worktrees or excluded cloud-VM workspaces), `zf-shim` runs its own persistent 8-worker shared-queue `getdents64` `direct_walk` (`2.5 s` budget, `500,000`-entry cap, per-target `-xdev`, and GNU `find`-matching per-subdir `EACCES` reporting) directly into the exact `find`/`fd` evaluator, falling back with zero bytes written if any cap or virtual/umbrella guard trips. Default `install.sh` / `zf --audit-agents --fix` places loop-safe shims, prepends `PATH` above non-interactive `.bashrc` early-exit guards (and `/usr/local/bin` on `--system-service` / root installs), and configures agent `env.PATH` so local shells, subagents, and remote `ssh host "find ..."` calls all route through `zf-shim`.
- On glibc Linux, `zenfindd` caps `mallopt(M_ARENA_MAX, 2)`, caps its lazy Rayon pool to 4 threads, trims freed arenas via `malloc_trim(0)` after 5 seconds of idle time, and calls `madvise(MADV_DONTNEED)` on clean `index.zfn` mappings after 10 seconds of idle time — resting at **~9.2 MiB `RssAnon`** (**~75.8 MiB total `VmRSS`**) at 1.5M watched folders.
