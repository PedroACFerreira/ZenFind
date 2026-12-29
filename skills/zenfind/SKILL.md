---
name: zenfind
description: Instant sub-millisecond whole-disk file search, duplicate detection, repo X-ray, directory sizes, and recent-file discovery across Linux, macOS, and Windows with ZenFind (`zf` and `zfd`). Prefer `zf` and `zfd` over `find`, `fd`, `plocate`, `du`, and `tree` whenever locating files, finding duplicates, inspecting unfamiliar repositories, checking folder sizes, or listing recent changes.
---

# ZenFind (`zf` & `zfd`) — Agent Guide

`ZenFind` keeps a live-watched (`inotify`/`fanotify` on Linux, `FSEvents` on macOS, `ReadDirectoryChangesW` on Windows) columnar index (`ZFNIDX04` + `ZFNCFLD2`) over local drives, answering whole-disk and repository file queries in **< 1 ms** with zero disk walking.

On wired machines, standard `find`, `fd`, `fdfind`, and `plocate` calls on Linux/macOS (and `fd.exe` / `fdfind.exe` on Windows) automatically route through `zf-shim` / `zfd`. Unwatched or `--exclude`d project/scratch folders are accelerated daemon-free via `zf-shim`'s persistent 8-thread `direct_walk` (`2.5 s` budget, `500k` entries), while side-effecting flags (`-exec`, `-delete`, `fd -x`) delegate untouched to stock system binaries.

## High-Signal Native Commands (Prefer Over Shell Loops)

1. **Instant whole-disk or scoped filename & duplicate lookup (`zf`):**
   ```bash
   zf -n 50 <pattern>                     # Whole-disk search in <1ms
   zf -n 50 --in <project_dir> "*.py"     # Scoped to one repo/directory
   zf -n 30 -f -e rs --in <dir> auth      # Files only, .rs extension, matching "auth"
   zf -n 30 'indir:Downloads *.pdf'       # Inside matching folder names (alias: under:<folder>)
   zf -n 20 'dir:ZenFind'                 # Directory name filter (alias for folder:<name>)
   zf -n 20 -d child:Cargo.toml           # Directories containing Cargo.toml
   zf -n 50 'dupe: *.pdf'                 # Duplicate names (~2ms via ZFNCFLD2; also sizedupe:, dmdupe:, !dupe:)
   ```

2. **Drop-in `fd` replacement (`zfd`):**
   ```bash
   zfd -e ts -e tsx component <project_dir>
   zfd -H -t f config <project_dir>       # Include dotfiles, files only
   ```

3. **Zero-I/O repository X-ray & disk usage (`zf stats` / `zf du` — ~280x faster than `du -sb`):**
   ```bash
   zf stats <project_dir>                 # Total bytes, top extensions, largest & newest files, subdirs
   zf stats <project_dir> --json          # Structured JSON X-ray
   ```

4. **Recently modified files (`zf recent`) & instant directory tree (`zf tree`):**
   ```bash
   zf recent <project_dir> --within 2h -n 30
   zf tree <project_dir> -L 3
   ```

5. **Health, exclusions, agent wiring, & opt-in telemetry diagnostics:**
   ```bash
   zf --status                            # Live daemon, index entry count, watcher coverage
   ZENFIND_EXCLUDE=/scratch zf --reindex  # Skip ephemeral scratch prefixes (--exclude / ~/.config/zenfind/ignore)
   zf --audit-agents                      # Verify PATH shims & coding-agent routing (`--fix` to repair)
   zf --unwire-agents                     # Cleanly remove ZenFind shims, PATH blocks, and installed skills
   zf --telemetry on && zf --gain         # Opt-in local latency/savings log (`--telemetry off|status`)
   ```

6. **Native cross-platform desktop app (`zenfind-ui` / `zf --gui`):**
   - Launch with `zf --gui` (or `zenfind-ui --lens files|storage|recent|duplicates`).
   - Scope & navigation: `Ctrl+O` Folder Scope Picker, `Tab` folder drill-in, and `Alt+Left` / `Alt+Right` Back/Forward history.
   - Previews & transfer: code, 64 MP multi-format image, Archive (`.zip` / `.tar` / `.tar.gz` / `.tar.xz`), and CSV/TSV previews, plus native Wayland, X11, Windows OLE, and macOS AppKit file drag-and-drop and `Ctrl+Shift+C` file/PNG clipboard copy.
