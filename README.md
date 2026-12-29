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
    <img alt="Counting *.so across /usr (612,278 entries, 28.5 GB): zfd 0.83 ms (3.1 MiB), plocate 17.7 ms (21x slower), fd 52.2 ms (63x slower, 59.5 MiB), GNU find 546.1 ms (659x slower). Directory size breakdown of /usr: zf stats 4.1 ms vs GNU du -sb 1,192 ms (288x slower)." src="assets/brand/bench-hero-light.svg" width="760">
  </picture>
</p>

<p align="center">
  <i>Searching and sizing <code>/usr</code> (612,278 entries, 28.5 GB) across four tools, five warm runs.</i>
</p>

ZenFind (`zf`) brings instant, Everything-style file search to **Linux, macOS, and Windows** across tens of millions of files, for your terminal, your desktop, and your coding agents.

- **Milliseconds across whole drives.** Across 38 million files (7.7 TB over five drives), extension and name lookups finish in under a millisecond, duplicate checks and folder size breakdowns take about 2 ms, and broad path or date filters finish in under 10 ms without touching the disk.
- **Quiet in the background.** A tiny watcher (~9 MiB of private memory on 1.5 million watched folders) keeps the index up to date as files change, pauses background work during heavy builds until you actually search, and runs full refreshes in a short-lived helper so build memory goes straight back to the OS.
- **Coding agents use it automatically, even when they forget.** Installing ZenFind adds skill files for Claude Code, Codex, Cursor, Grok Build, Antigravity, and OpenCode, and also routes standard read-only `find`, `fd`, and `plocate` commands through ZenFind underneath. Even if an agent forgets `zf` exists and falls back to plain `find` or `fd`, it still gets instant indexed results with exact command compatibility (while any file-modifying flags go straight to the system tool).

## Desktop App

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/ui-files-dark.png">
    <img alt="ZenFind desktop application showing instant scoped search and code preview" src="assets/screenshots/ui-files-light.png" width="840">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/ui-storage-dark.png">
    <img alt="ZenFind Storage view showing folder, extension, and file totals straight from the index" src="assets/screenshots/ui-storage-light.png" width="840">
  </picture>
</p>

The included desktop app (`zf --gui` or `zenfind-ui`) gives you four focused views (**Files**, **Storage**, **Recent**, and **Duplicates**) in Light and Dark themes. Narrow to any folder with `Ctrl+O`, preview code, archives, tables, and images side by side, drag files or copy them to the clipboard straight into Slack, browsers, or file managers, and move redundant duplicates safely to Trash.

## Install

On **Linux** or **macOS**:

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenFind/main/scripts/install.sh | bash
```

On **Windows** (PowerShell):

```powershell
irm https://raw.githubusercontent.com/PedroACFerreira/ZenFind/main/scripts/install.ps1 | iex
```

The installer places `zf`, `zfd`, `zenfindd`, and `zenfind-ui` in `~/.local/bin` (`%USERPROFILE%\.local\bin` on Windows), sets up the background watcher service (`systemctl --user enable --now zenfindd-user.service` on Linux; automatic on macOS, or `-StartAtLogon` on Windows), wires both agent skill files and transparent `find`, `fd`, and `plocate` routing so you and your coding agents use ZenFind automatically even when an agent forgets, and keeps your install up to date automatically as new GitHub Releases ship (verifying SHA-256 checksums before replacing anything). Run `zf --update` anytime to update right away, pass `--no-auto-update` (`-NoAutoUpdate` on Windows) or `zf --auto-update off` to opt out of automatic updates, `--no-gui` on headless servers, `--no-wire-agents` (`-NoWireAgents` on Windows) if you want `zf` without touching `find` or `fd`, and `--uninstall` (`-Uninstall`) to remove everything cleanly. Prebuilt archives for all eight Linux, macOS, and Windows targets are also on the [Releases](https://github.com/PedroACFerreira/ZenFind/releases) page, along with source (`Cargo.toml`) and Linux Nix (`flake.nix`) builds.

## Everyday Searches

| What you want | Example |
| :--- | :--- |
| Find by extension or path | `zf '*.rs'` or `zf src/main.rs` |
| Combine size and modified date | `zf '*.pdf size:>5mb dm:week'` |
| Search inside a folder or folder name | `zf 'in:~/projects <*.rs \| *.toml>'` or `zf 'indir:Downloads *.pdf'` |
| Find folders containing a specific file | `zf 'child:Cargo.toml'` |
| Spot duplicate names or file sizes | `zf 'dupe: *.jpg'` or `zf 'sizedupe: in:~/Photos'` |
| Filter filenames, then search file text | `zf 'ext:rs content:router'` |
| Instant folder sizes, trees, or recent edits | `zf stats ~/projects`, `zf tree ~/projects -L 2`, `zf recent ~/projects --within 24h` |
| Drop-in `fd` syntax | `zfd -e rs -t f ~/projects` |
| Open the desktop app, check health, or update | `zf --gui`, `zf --doctor`, or `zf --update` |

## Benchmarks

### `/usr` head-to-head (612,278 entries, 28.5 GB)

| Task | ZenFind | `plocate` | `fd` | GNU `find` / `du` |
| :--- | ---: | ---: | ---: | ---: |
| Count `*.so` under `/usr` | **0.83 ms** (3.1 MiB) | 17.7 ms (21x) | 52.2 ms (63x, 59.5 MiB) | 546.1 ms (659x) |
| List all `*.py` under `/usr` | **11.1 ms** (6.1 MiB) | n/a | 54.8 ms (5.0x, 59.4 MiB) | 602.6 ms (54x) |
| Folder size breakdown (`/usr`) | **4.1 ms** (3.7 MiB) | n/a | n/a | 1,192 ms (288x) |

### Whole-disk scale (37,953,204 entries, 7.7 TB across 5 drives)

| Query | Matches | Median time | What it checks |
| :--- | ---: | ---: | :--- |
| `*.typ` | 164 | **0.03 ms** | File extension |
| `zengrep` | 268 | **0.08 ms** | Filename substring |
| `size:>100mb` | 5,931 | **0.38 ms** | File size range |
| `regex:^main\.rs$` | 4,381 | **0.73 ms** | Regular expression |
| `cargo toml` | 29,899 | **0.81 ms** | Multiple filename terms |
| `child:Cargo.toml` | 25,008 | **1.89 ms** | Folders containing `Cargo.toml` |
| `*.rs` | 988,452 | **2.67 ms** | Common extension across disk |
| `src/main.rs` | 2,264 | **2.85 ms** | Folder + filename suffix |
| `*.pdf size:>1mb` | 397,969 | **2.98 ms** | Extension + size |
| `dm:week` | 12,274,243 | **9.08 ms** | Modified in the past week |
| `zf stats -I /usr` | 612,278 | **2.13 ms** | Recursive folder & extension totals |

Measured on Fedora Linux (AMD Ryzen 9 9950X3D, warm cache, five-run medians). A full 38-million-entry index build takes **16.5 seconds** in a separate worker process. Methodology and raw numbers are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Good to Know

- **Network and virtual mounts.** Remote network shares and temporary virtual folders are skipped by default; standard `find` and `fd` continue to handle them normally.
- **Very large folder counts on Linux.** Unprivileged Linux installs use at most half of your system's folder-watch budget so editors keep plenty of room, refreshing any remaining folders in the background (`zf --status` shows exact coverage, and `--system-service` is available if you want whole-drive kernel watching).
- **Windows command shims.** On Windows, ZenFind wires `fd` and `fdfind` while leaving `C:\Windows\System32\find.exe` untouched so legacy batch scripts keep working.
- **Searching inside file contents.** ZenFind indexes names, paths, sizes, and dates rather than file bodies. Pair it with [ZenGrep (`zrg`)](https://github.com/PedroACFerreira/ZenGrep) for fast repo-wide text search, or combine both with `zf 'ext:rs content:pattern'`.

## How It Works

ZenFind stores your drive's file tree in a single compact file (~25 to 31 bytes per entry) arranged in folder order, so scoping to any directory, summing folder sizes, or checking duplicates reads a small slice of memory instead of walking the disk. The background watcher applies live file changes in memory as they happen, and when `find` or `fd` runs over a folder with ignored build outputs, ZenFind pairs its live index with a fast local check of those ignored folders so results match the system tools line for line. Deep-dive details are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and the [interactive guide](https://pedroacferreira.github.io/ZenFind/).

## Companion Project

- [ZenGrep (`zrg`)](https://github.com/PedroACFerreira/ZenGrep): A drop-in `ripgrep` replacement that remembers your repo. When `zrg` is installed, ZenFind uses it automatically for `content:` searches.

## License

Dual-licensed under the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
