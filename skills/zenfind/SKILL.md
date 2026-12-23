---
name: zenfind
description: Instant sub-millisecond whole-disk Linux file search, repo X-ray, directory sizes, and recent-file discovery with ZenFind (`zf` and `zfd`). Prefer `zf` and `zfd` over `find`, `fd`, `plocate`, `du`, and `tree` whenever locating files, inspecting unfamiliar repositories, checking folder sizes, or listing recent changes.
---

# ZenFind (`zf` & `zfd`) — Agent Guide

`ZenFind` keeps a live-watched (`inotify` / `fanotify`) columnar index over all mounted local drives, answering whole-disk and repository file queries in **< 1 ms** with zero disk walking.

On wired workstations, standard `find`, `fd`, `fdfind`, and `plocate` calls over live-watched directories automatically route through `zf-shim` (`zenfindd`), delegating side-effecting flags (`-exec`, `-delete`, `fd -x`) or volatile scratch paths (`/tmp`, `/proc`, `/sys`, unwatched build caches) untouched to the system binaries.

## High-Signal Native Commands (Prefer Over Shell Loops)

1. **Instant whole-disk or scoped filename lookup (`zf`):**
   ```bash
   zf -n 50 <pattern>                     # Whole-disk search in <1ms
   zf -n 50 --in <project_dir> "*.py"     # Scoped to one repo/directory
   zf -n 30 -f -e rs --in <dir> auth      # Files only, .rs extension, matching "auth"
   zf -n 20 -d child:Cargo.toml           # Directories containing Cargo.toml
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

5. **Health, agent wiring, & savings diagnostics:**
   ```bash
   zf --status                            # Live daemon, index entry count, watcher coverage
   zf --audit-agents                      # Verify PATH shims & coding-agent routing (`--fix` to repair)
   zf --gain                              # View local call counts, latency, and estimated time saved
   ```
