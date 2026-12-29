<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-lockup-dark.svg">
  <img alt="zenfind" src="assets/brand/logo-lockup-light.svg" height="52">
</picture>

**Instant whole-disk file search for Linux, macOS, and Windows.**

[![ci](https://github.com/PedroACFerreira/ZenFind/actions/workflows/ci.yml/badge.svg)](https://github.com/PedroACFerreira/ZenFind/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/PedroACFerreira/ZenFind)](https://github.com/PedroACFerreira/ZenFind/releases)
[![license](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue)](#license)

</div>

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/bench-hero-dark.svg">
    <img alt="Counting *.so across /usr (612,278 entries, 28.5 GB): zfd 0.83 ms (3.1 MiB RSS), plocate 17.7 ms (21x slower), fd 52.2 ms (63x slower, 59.5 MiB), GNU find 546.1 ms (659x slower). Directory size breakdown of /usr: zf stats 4.1 ms vs GNU du -sb 1,192 ms (288x slower)." src="assets/brand/bench-hero-light.svg" width="760">
  </picture>
</p>

<p align="center">
  <i>Searching and sizing <code>/usr</code> (612,278 entries, 28.5 GB) across four tools, warm page cache, five runs.</i>
</p>

ZenFind (`zf`, `zfd`, `zf-shim`, `zenfindd`, `zenfind-ui`) brings instant whole-disk search to **Linux, macOS, and Windows** across tens of millions of files on NVMe, SATA, APFS, NTFS, and Btrfs drives, combining live filesystem watching (`inotify`/`fanotify` on Linux, `FSEvents` on macOS, `ReadDirectoryChangesW` on Windows), zero-disk-I/O `tree` and `stats`, an `fd`-compatible CLI (`zfd`), transparent `find` / `fd` / `plocate` PATH shims (`zf-shim` on Linux and macOS; `fd.exe` links on Windows), a native cross-platform desktop app (`zenfind-ui`), and built-in content search via [ZenGrep (`zrg`)](https://github.com/PedroACFerreira/ZenGrep).

- **Sub-millisecond to low-millisecond queries at whole-disk scale.** Across 37.95 million real files (7.7 TB across 5 drives), rare lookups answer in **0.03 to 0.08 ms**, size range queries like `size:>100mb` in **0.38 ms**, regexes like `regex:^main\.rs$` in **0.73 ms**, standalone duplicate queries (`dupe:`, `sizedupe:`, `dmdupe:`) in **~2 ms** across 50M+ entries at **~20 MiB** RSS via pre-computed `ZFNCFLD2` tables, slash paths like `src/main.rs` in **2.85 ms**, and `zf stats -I /usr` in **2.13 ms** (engine) with zero disk I/O.
- **Unmatched memory, CPU, and cloud-VM efficiency.** On Linux, the live daemon rests at **9.2 MiB of private heap** (`RssAnon`, **75.8 MiB total RSS** after idle page release, measured at 1.5M active watches) with a 4-byte watch table scaling up to the **2,500,000-folder** user-mode `inotify` watch ceiling, while macOS and Windows use recursive per-root `FSEvents` and `ReadDirectoryChangesW` streams. The single memory-mapped index (`ZFNIDX04` + embedded `ZFNCFLD2`/`ZFNCEND2` lookup tables) takes **~25 to 31 bytes/entry**; rebuilds run in an isolated short-lived worker lowered to `SCHED_IDLE` + `IOPRIO_CLASS_IDLE` that returns 100% of build RAM on exit; heavy CI/build storms with zero active queries automatically hibernate background walks until queried; `--exclude <DIR>`, `ZENFIND_EXCLUDE`, and `~/.config/zenfind/ignore` skip scratch/artifact prefixes; unprivileged Btrfs roots skip clean subtrees via transaction `generation` checks; and graceful restarts persist live deltas cleanly.
- **Zero-edit acceleration for local shells, remote SSH, and coding agents.** Everything query syntax (`ext:`, `size:`, `dm:`, `child:`, `dupe:`, `sizedupe:`, `dmdupe:`, `in:`, `indir:`, `dir:`, `<a | b>`), a drop-in `fd`-compatible CLI (`zfd`), and automatic default wiring in `install.sh` / `install.ps1` (`zf --audit-agents --fix`, opt out via `--no-wire-agents` / `-NoWireAgents`, undo via `zf --unwire-agents`) that installs loop-safe `find` / `fd` / `fdfind` / `plocate` / `locate` shims, prepends `PATH` ahead of interactive shell guards for remote `ssh host "find ..."` calls (plus `/usr/local/bin` symlinks on `--system-service` / root installs), configures Claude Code `env.PATH` and `SKILL.md` across `.claude`, `.grok`, `.codex`, `.cursor`, and `.agents`, and accelerates bounded unwatched or excluded scratch/build directories (`<= 2.5 s`, `<= 500k` entries) via `zf-shim`'s daemon-free persistent 8-thread `getdents64` walker with 100% flag parity.

## Native Desktop App (`zenfind-ui`)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/ui-files-dark.png">
    <img alt="ZenFind desktop application showing instant scoped Rust search and code preview" src="assets/screenshots/ui-files-light.png" width="840">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/ui-storage-dark.png">
    <img alt="ZenFind Storage breakdown lens computing subfolder, extension, and file totals directly from the index" src="assets/screenshots/ui-storage-light.png" width="840">
  </picture>
</p>

`zenfind-ui` ships with four dedicated lenses (**Files**, **Storage**, **Recent**, **Duplicates**), instant **Folder Scope Picker** (`Ctrl+O`), `Tab` folder drill-in, and `Alt+Left` / `Alt+Right` history, native **file drag-and-drop** across Wayland, X11, Win32 OLE, and macOS AppKit straight into Slack, browsers, and file managers plus cross-platform `Ctrl+Shift+C` **file/image clipboard copy**, **Paper Light** and **Lab Dark** themes, instant code, Archive (`.zip`, `.tar`, `.tar.gz`), CSV/TSV table, and multi-format downscaled image previews (`PNG`, `JPEG`, `GIF`, `WebP`, `BMP`, `ICO`, `TIFF` up to 64 MP), full CJK and accented font fallback, a **Command Palette** (`Ctrl+K`), runnable **Search Reference** (`F1`), grouped duplicates with `Select Redundant` and streaming SHA-256 verification, safe Trash support, and responsive bottom-docked preview layout down to `780x460`.

## Install

### Linux & macOS

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenFind/main/scripts/install.sh | bash
```

This installs `zf`, `zfd`, `zf-shim`, `zenfindd`, and `zenfind-ui` into `~/.local/bin`, installs shell completions and a user background service (`systemd` on Linux; `launchd` on macOS, started automatically), and wires loop-safe `find` / `fd` / `fdfind` / `plocate` / `locate` shims, non-interactive SSH `.bashrc` / `.zshenv` `PATH` priority, and coding-agent skills automatically. Pass `--no-gui` to skip the desktop app on headless VMs or `--no-wire-agents` (`--mode side-by-side`) to skip shim and agent wiring.

On Linux, enable and start the user service (indexes automatically on first start; exclude ephemeral scratch trees anytime via `--exclude <DIR>`, `ZENFIND_EXCLUDE`, or `~/.config/zenfind/ignore`):

```sh
systemctl --user enable --now zenfindd-user.service
zf --status
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/PedroACFerreira/ZenFind/main/scripts/install.ps1 | iex
```

This installs `zf.exe`, `zfd.exe`, `zf-shim.exe`, `zenfindd.exe`, and `zenfind-ui.exe` into `%USERPROFILE%\.local\bin`, updates your User `PATH`, and wires `fd.exe` / `fdfind.exe` links plus coding-agent skills automatically (pass `-NoWireAgents` to opt out, or `-StartAtLogon` to launch `zenfindd.exe` at every logon):

```powershell
powershell -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm https://raw.githubusercontent.com/PedroACFerreira/ZenFind/main/scripts/install.ps1))) -StartAtLogon"
zf --status
```

Other ways to install:

```sh
# From source (headless CLI + shim + daemon)
cargo install --locked --git https://github.com/PedroACFerreira/ZenFind zenfind-cli zenfind-daemon

# Nix on Linux (headless default, or #gui for zenfind-ui included)
nix profile install github:PedroACFerreira/ZenFind
nix profile install github:PedroACFerreira/ZenFind#gui
```

Optional privileged Linux root-only system daemon (1 `fanotify` watch per drive + direct Btrfs B-tree reader; note that `--system-service` holds open mount handles for `fanotify` file-handle resolution, so stop `zenfindd.service` before unmounting removable drives, whereas the default user service never holds mount descriptors):

```sh
./scripts/install.sh --system-service
```

Run `./scripts/install.sh --uninstall` (or `./scripts/install.sh --uninstall --system-service` on Linux, or `install.ps1 -Uninstall` on Windows) to restore shims and remove binaries, launcher files, and services cleanly.

## Quick Tour

### Everything-style search (`zf`)

```sh
zf '*.rs'                          # Instant extension inverted-index lookup
zf src/main.rs                     # Multi-segment slash-path lookup via trigrams
zf 'regex:^main\.rs$'              # Required-literal regex acceleration (<1 ms)
zf '*.pdf size:>5mb dm:week'       # Combined extension, size, and modified-date filter
zf 'in:~/projects <*.rs | *.toml>' # Recursive O(1) subtree scope with OR grouping
zf 'indir:Downloads *.pdf'         # Files inside any folder named Downloads (no full path needed)
zf 'dir:ZenFind'                   # Match directories by name (alias for folder:ZenFind)
zf 'child:Cargo.toml'              # Folders containing a direct child named Cargo.toml
zf 'dupe: *.jpg'                   # Find duplicate filenames (also sizedupe:, dmdupe:)
zf '!dupe: ext:jpg'                # Only files whose name appears once
zf 'ext:rs content:mmap'           # Narrow filenames in ZenFind, grep contents with zrg/rg
zf --gui                           # Open the native desktop app (zenfind-ui)
```

### Drop-in cached `fd`, `tree`, `du`, `find`, `recent`, & Agent Shims

```sh
zfd -e rs -t f ~/projects          # Drop-in fd syntax, ~5x to 63x faster, ~10x to 19x less RAM
zfd -E target -S +10m ~/projects   # Excludes, size, --changed-within, -d depth, -0, -c
zf stats ~/projects                # Instant byte total, top subdirs & extensions (0 disk I/O)
zf tree ~/projects -L 2            # Instant cached directory tree
zf recent ~/projects --within 24h  # Recently modified files, newest first
zf find ~/projects -name '*.toml'  # Cached GNU find subset
zf --audit-agents --fix            # Wire safe find/fd/plocate PATH shims & coding-agent skills
zf --telemetry on && zf --gain     # Enable opt-in local telemetry & inspect wall-clock time saved
```

## Benchmarks

### Head-to-head on `/usr` (612,278 entries, 28.5 GB)

| Task | `zf` / `zfd` | `plocate` | `fd` | GNU `find` / `du` |
| :--- | ---: | ---: | ---: | ---: |
| Count `*.so` under `/usr` | **0.83 ms** (3.1 MiB) | 17.7 ms (21x) | 52.2 ms (63x, 59.5 MiB) | 546.1 ms (659x) |
| List all `*.py` under `/usr` | **11.1 ms** (6.1 MiB) | n/a | 54.8 ms (5.0x, 59.4 MiB) | 602.6 ms (54x) |
| Directory size & breakdown (`/usr`) | **4.1 ms** (3.7 MiB) | n/a | n/a | 1,192 ms (`du -sb`, 288x) |

### Whole-disk index (37,953,204 entries, 7.7 TB across 5 Btrfs drives)

| Query | Matches | Engine median | Notes |
| :--- | ---: | ---: | :--- |
| `*.typ` | 164 | **0.03 ms** | Extension inverted index (`plocate`: 19.9 ms end-to-end) |
| `zengrep` | 268 | **0.08 ms** | Block-32 unique-name trigram intersection |
| `size:>100mb` | 5,931 | **0.38 ms** | Inline 128-entry bit-packed column block pruning |
| `regex:^main\.rs$` | 4,381 | **0.73 ms** | HIR required-literal trigram extraction |
| `cargo toml` | 29,899 | **0.81 ms** | Multi-word AND trigram intersection |
| `child:Cargo.toml` | 25,008 | **1.89 ms** | Inverse child trigram lookup (live-aware) |
| `*.rs` | 988,452 | **2.67 ms** | Extension posting decode + bounded top-K |
| `src/main.rs` | 2,264 | **2.85 ms** | Selective slash-segment interval pruning |
| `*.pdf size:>1mb` | 397,969 | **2.98 ms** | Extension posting + bit-packed size lookup |
| `path:src *.rs` | 489,089 | **7.59 ms** | Directory interval + extension postings |
| `dm:week` | 12,274,243 | **9.08 ms** | Inline mtime block pruning + parallel chunk ranker |
| `zf stats -I /usr` (612k entries, 28.5 GB) | n/a | **2.13 ms** | Zero disk I/O |

Measured on an AMD Ryzen 9 9950X3D on Fedora Linux (`hyperfine` 5 warm runs for CLI comparisons; `zf --bench` and 5-run `zf --json` medians for engine timings). Full 37.95M-entry reindex completes in **16.5 s** (`8.1 s` scan + `8.4 s` build) inside an isolated child worker process that exits immediately so zero build RAM lingers in the daemon. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for the full methodology and raw timings, or run `zf --bench` on your own index.

## When ZenFind won't help

- **Platform-specific kernel features.** Privileged single-mark whole-mount `fanotify` watching and direct Btrfs B-tree scanning (`TREE_SEARCH_V2`) are Linux `--system-service` features; macOS watches roots via `FSEvents` and Windows via `ReadDirectoryChangesW`. Transparent `find` / `fd` / `plocate` interception via `zf-shim` applies to Unix shells on Linux and macOS, whereas Windows wires `fd.exe` and `fdfind.exe` to `zfd.exe` and leaves `C:\Windows\System32\find.exe` untouched so legacy batch scripts continue to work.
- **Unindexed network or virtual filesystems.** Virtual filesystems (`/proc`, `/sys`, `/dev`, `/tmp`), Snapper/Timeshift Btrfs snapshot trees (`/.snapshots`, `/timeshift-btrfs`), and remote mounts are excluded by default; live tools like `fd` or `find` are better for transient FUSE/NFS/SMB mounts.
- **Linux user-mode `inotify` on millions of directories.** Without the optional `--system-service` on Linux, unprivileged `inotify` watches at most half of `fs.inotify.max_user_watches` (up to 2,500,000 folders, override with `ZENFIND_MAX_WATCHES` or `zf --watch-limit`) so IDEs and editors keep the rest. Folders beyond the limit refresh on background rescans (with Btrfs transaction-`generation` fast catch-up skip for unchanged roots, while `zf-shim` vouches unwatched subtrees live via parallel `getdents64`), and `zf --status` shows exact coverage.
- **Searching inside file contents without narrowing filenames.** ZenFind indexes file metadata (names, paths, sizes, timestamps, directory structure), not file bodies. For pure repo-wide content search, use [ZenGrep (`zrg`)](https://github.com/PedroACFerreira/ZenGrep) directly, or combine them with `zf 'ext:rs content:pattern'`.

## How it works

1. **One ultra-compact zero-copy binary file (`ZFNIDX04` + embedded `ZFNCFLD2`/`ZFNCEND2`).** Entries are stored in DFS preorder as **8-byte** `EntryRec` records while directory topology (`parent_id`, `subtree_end`) lives in a separate **12-byte** `DirRec` table indexed by a rank bitvector (~25–31 bytes/entry total on disk). An embedded checksummed `ZFNCFLD2` trailer sealed by a `ZFNCEND2` footer (with `<index>.cfold` fallback) stores pre-computed case-fold aliases, accented extensions, and duplicate-name, duplicate-size, and duplicate-mtime tables so standalone `dupe:`, `sizedupe:`, and `dmdupe:` queries answer in **~2 ms** across 50M+ entries at **~20 MiB** RSS. Subtree filtering (`in:<dir>`), `zf tree`, and `zf stats` scan contiguous integer intervals with zero pointer chasing.
2. **Bit-packed columns + block-32 unique-name trigrams.** `sizes` and `mtimes` are delta-bit-packed in 128-entry blocks carrying inline `[min, max]` headers, halving numeric disk size and giving instant range skipping with zero heap zone-map allocations. Trigrams index 32-name blocks of unique filenames (not every duplicate file copy), shrinking trigram postings ~3x and verifying filename matchers once per unique name.
3. **Runtime SIMD dispatch.** Startup probes AVX-512 BW, AVX2, SSE2, or AArch64 NEON for ASCII case-folded substring scanning and trigram extraction.
4. **Isolated out-of-process rebuilds, Btrfs `generation` skip, & persisted live deltas.** Queries snapshot two `Arc` pointers in nanoseconds and never stall live updates. Full rescans and compactions run in a short-lived `--build-worker` subprocess so the OS reclaims 100% of build memory on exit, unprivileged Btrfs roots skip full crawls when the filesystem transaction `generation` is unchanged, graceful daemon restarts persist and reload pending live deltas, and concurrent live events replay in causal order before swapping the new `mmap` atomically.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the on-disk format, query planner, shim parity guarantees, and security boundaries, and open `site/index.html` for an interactive visual walkthrough.

## Companion projects

- [ZenGrep (`zrg`)](https://github.com/PedroACFerreira/ZenGrep): Drop-in `ripgrep` accelerator with a persistent trigram index and multi-core large-file engine. When `zrg` is on your `PATH`, ZenFind automatically delegates `content:<pattern>` queries to it.

## License

ZenFind is dual-licensed under the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
