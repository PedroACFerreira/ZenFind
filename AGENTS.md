# ZenFind — Contributor & Coding-Agent Guide

ZenFind (`zf`, `zfd`, `zf-shim`, `zenfindd`, `zenfind-ui`) is an instant whole-disk file search engine and desktop inspector for **Linux, macOS, and Windows**.

## 1. Crate Architecture

- `crates/zenfind-core` — Zero-copy columnar `.zfn` (`ZFNIDX04`) index (`index/`) plus embedded `ZFNCFLD2` lookup/duplicate tables (`ZFNCEND2` footer trailer), parallel scanners (`getdents64` + `statx` on Linux, `BTRFS_IOC_TREE_SEARCH_V2` in privileged Btrfs mode, parallel walkers on macOS/Windows), SIMD string/trigram kernels, Everything query parser & cost-based planner (`query/`), streaming search & cached `stats`/`tree` (`search/`), live watchers (`watcher/`: `fanotify`/`inotify`, `FSEvents`, `ReadDirectoryChangesW`), binary IPC protocol, opt-in local telemetry, and `zrg`/`rg` content bridge.
- `crates/zenfind-daemon` (`zenfindd`) — Long-running background daemon holding `(Arc<MmapIndex>, Arc<DeltaOverlay>)`, graceful restart delta persistence, unprivileged Btrfs transaction-`generation` catch-up skip, configurable `--exclude` / `ZENFIND_EXCLUDE` / `~/.config/zenfind/ignore` rules, zero-query build-storm hibernation, and an isolated `SCHED_IDLE` + `IOPRIO_CLASS_IDLE` `--build-worker` child process (0 MiB build heap retained after exit).
- `crates/zenfind-cli` (`zf`, `zfd`, `zf-shim`) — Multi-call single-binary CLI frontends (`zfd` and `zf-shim` hardlink/symlink to `zf`, `src/zf_shim.rs`) with modular POSIX/fd/plocate shims (`src/shim/{mod,listing,plocate,find,fd,tests}.rs`: symbolic `-perm`, `-perm /0`, `find -H <symlink_dir>`, `O(T log N + N)` multi-target slicing & partial `walk_direct` dedup, `fd -I` hidden-dir pruning), streaming binary hit decoding, offline `mmap` fallback, `zf --doctor` body-checksum + embedded-table verification, and `zf --audit-agents [--fix]` / `zf --unwire-agents` wiring.
- `crates/zenfind-ui` (`zenfind-ui`) — Modular `egui` desktop app (`Files`, `Storage`, `Recent`, `Duplicates` lenses), unquantized live delta auto-refresh, honest heap vs cached-index RSS reporting, cross-platform outbound file drag-and-drop (Wayland `wl_data_device`, X11 `XDND v5`, Win32 `OLE`, macOS `AppKit`), file/PNG clipboard copy, non-starving supervised preview workers, and guarded Trash support.

## 2. Build, Lint, & Test Gates

Never write build or test artifacts to `/tmp`. Always set `TMPDIR` and use an isolated `CARGO_TARGET_DIR` when running verification gates on shared workstations:

```bash
export TMPDIR="${XDG_CACHE_HOME:-$HOME/.cache}/scratch"
mkdir -p "$TMPDIR"
export CARGO_BUILD_JOBS=8 RAYON_NUM_THREADS=8 NEXTEST_TEST_THREADS=8

cargo clippy --locked --workspace --all-targets -- -D warnings
cargo check --locked -p zenfind-cli -p zenfind-ui --all-targets --target x86_64-pc-windows-msvc
cargo nextest run --locked --workspace -j 8 --no-fail-fast
```

Do not add Cargo dependencies without updating `Cargo.lock` intentionally; CI and release builds enforce `--locked`.

## 3. Non-Negotiable Engineering Invariants

1. **Index Format Integrity (`ZFNIDX04` + `ZFNCFLD2`/`ZFNCEND2`):**
   - `MmapIndex::open` must validate magic, section bounds, alignment, column-block offsets, and `ZFNCFLD2` CRC/bounds before exposing slices. Corrupt or truncated files must fail closed and trigger a clean rebuild rather than panicking or invoking UB.
   - Standalone `dupe:`, `!dupe:`, `sizedupe:`, `!sizedupe:`, `dmdupe:`, and `!dmdupe:` route through `ZFNCFLD2` merged with live `DeltaOverlay` mutations.
2. **POSIX `find` / `fd` / `plocate` Shim Parity (`zf-shim`):**
   - **Zero-byte fallback:** `zf-shim` must never write to `stdout` or `stderr` before deciding whether to accelerate or `execvp` the stock system binary. Any unsupported/side-effecting flag (`-exec`, `-execdir`, `-delete`, `-ok`, `-ls`, `fd -x/-X`) or budget refusal (`direct_walk_budget`, `direct_walk_cap`, `direct_walk_umbrella`, `stat_cap`) delegates cleanly with zero partial output.
   - **Error & filesystem semantics:** Preserve per-target `st_dev` on `-xdev`, emit `find: '<path>': Permission denied` to `stderr` with exit status `1` on unreadable non-root subdirectories while still accelerating readable siblings, skip concurrently deleted `ENOENT`/`ENOTDIR` entries cleanly, and feed `walk_direct` paths in sorted order into `FdRules` so `.gitignore` stacks never thrash.
3. **Security & Privacy Boundaries:**
   - Cache/socket/config directories use `0700` permissions; sockets, lockfiles, and telemetry logs use `0600` (`umask(0177)`) and `O_NOFOLLOW` atomic temp-file writes (`zenfind_core::paths::write_private_file`).
   - Linux sockets verify `SO_PEERCRED` (`uid == geteuid()`, or `uid == 0` in `--system` mode).
   - Interactive TTY output must sanitize C0/C1 control bytes (`escape_tty_str` / `escape_tty_bytes`) while keeping `-0` and non-TTY pipes byte-exact; CSV exports must use `zenfind_core::csv_escape`.
   - Local telemetry (`zf --telemetry on|off|status`) is strictly **opt-in (off by default)**, never records queries, paths, or environment variables, and hashes workspace names to `ws-<8hex>`.
4. **Strict Test & Host Isolation:**
   - **Never** call `std::env::temp_dir()`, write to `/tmp`, or touch live `zenfind_core::paths::user_cache_dir()` (`~/.cache/zenfind`) in unit or integration tests.
   - Always use `zenfind_core::TestScratchDir::new(prefix, tag)` (backed by `zenfind_core::test_scratch_dir`), which isolates scratch state away from `/tmp` and `~/.cache/zenfind` and cleans up on `Drop`.
   - Never stop, kill, or mutate a live user `zenfindd` instance or its `~/.cache/zenfind/index.zfn` from tests.
