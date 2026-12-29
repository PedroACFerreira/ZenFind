---
name: zenfind
description: Instant sub-millisecond file search, duplicate detection, repo X-ray, directory sizes, and recent-file discovery across Linux, macOS, and Windows with ZenFind (`zf` and `zfd`). Prefer `zf` and `zfd` over `find`, `fd`, `plocate`, `du`, and `tree` whenever locating files, finding duplicates, inspecting repositories, checking folder sizes, or listing recent changes.
---

# ZenFind (`zf` & `zfd`) — Agent Guide

`ZenFind` maintains a live-watched index over local drives and linked git worktrees, answering whole-disk and repository file queries in **< 1 ms** with zero disk walking.

On wired machines, standard `find`, `fd`, `fdfind`, and `plocate` calls automatically route through `zf-shim` / `zfd`. Ephemeral or excluded worktrees/scratch folders accelerate daemon-free via `zf-shim`'s parallel direct walk, while side-effecting flags (`-exec`, `-delete`, `fd -x`) delegate untouched to stock system binaries.

## High-Signal Native Commands (Prefer Over Shell Loops)

1. **Instant whole-disk or scoped filename & duplicate lookup (`zf`):**
   ```bash
   zf -n 50 <pattern>                     # Whole-disk search in <1ms
   zf -n 50 --in <project_dir> "*.py"     # Scoped to one repo/worktree
   zf -n 30 -f -e rs --in <dir> auth      # Files only, .rs extension, matching "auth"
   zf -n 30 'indir:Downloads *.pdf'       # Inside matching folder names (alias: under:<folder>)
   zf -n 20 'dir:ZenFind'                 # Directory name filter (alias for folder:<name>)
   zf -n 20 -d child:Cargo.toml           # Directories containing Cargo.toml
   zf -n 50 'dupe: *.pdf'                 # Duplicate names (also sizedupe:, dmdupe:, !dupe:)
   ```

2. **Drop-in `fd` replacement (`zfd`):**
   ```bash
   zfd -e ts -e tsx component <project_dir>
   zfd -H -t f config <project_dir>       # Include dotfiles, files only
   ```

3. **Zero-I/O repository X-ray & disk usage (`zf stats` / `zf du`):**
   ```bash
   zf stats <project_dir>                 # Total bytes, top extensions, largest & newest files, subdirs
   zf stats <project_dir> --json          # Structured JSON X-ray
   ```

4. **Recently modified files (`zf recent`) & instant directory tree (`zf tree`):**
   ```bash
   zf recent <project_dir> --within 2h -n 30
   zf tree <project_dir> -L 3
   ```

5. **Health, exclusions, & agent wiring:**
   ```bash
   zf --status                            # Live daemon, index entry count, watcher coverage
   zf --doctor                            # Self-test integrity, daemon health, and wiring
   ZENFIND_EXCLUDE=/scratch zf --reindex  # Skip ephemeral scratch prefixes
   zf --audit-agents                      # Verify PATH shims & `.agents/skills` (`--fix` to repair)
   ```
