# Security Policy

## Supported Versions

Security fixes apply to the latest `ZenFind` (`0.9.x` / `main`) release line.

| Version | Supported |
| :--- | :--- |
| `0.9.x` (`main`) | Yes |
| `< 0.9.1` | No |

## Reporting a Vulnerability

Please report security vulnerabilities privately via [GitHub Private Vulnerability Reporting](https://github.com/PedroACFerreira/ZenFind/security/advisories/new) rather than opening a public issue.

Include:
1. A minimal reproduction command, query, `.zfn` artifact, or daemon configuration.
2. Affected OS (Linux distro / macOS / Windows), kernel or OS version, CPU architecture, and `zf --version` / `zf --status` output.
3. Expected vs. observed impact (memory safety, privilege boundary, symlink traversal, DoS/OOM, or search-scope escape).

## Threat Model & Hardening Boundaries

- **Daemon Socket & Privilege Isolation (`zenfindd`):**
  - User-mode sockets bind under `0700` directories with an atomic `umask(0177)` (`0600` socket) and verify `SO_PEERCRED` caller UID on every request.
  - System-mode (`--system`) runs with minimal capabilities (`CAP_SYS_ADMIN` and `CAP_DAC_READ_SEARCH`), systemd namespace/kernel-tunable sandboxing, `0600` lockfile and socket permissions, and root-only (`uid == 0`) `SO_PEERCRED` enforcement so unprivileged local users cannot enumerate filenames across unreadable directories.
  - Startup uses an `O_NOFOLLOW` `flock` lock file (`0600`) and refuses to unlink a pre-existing non-socket path.
- **On-Disk `.zfn` Index Integrity (`ZFNIDX04` + `ZFNCFLD2`/`ZFNCEND2`):**
  - Index builds run in an isolated `--build-worker` child process, write atomically via `O_NOFOLLOW` `0600` temp files under `0700` directories, and verify magic, format version, section offsets, bounds, alignment, column-block integrity, and embedded `ZFNCFLD2`/`ZFNCEND2` lookup-table CRCs and bounds before mapping read-only (`mmap`). Corrupted, stale, or truncated files are rejected cleanly and rebuilt.
  - Incoming IPC frames enforce strict length caps (`1 MiB` requests, `128 MiB` JSON responses, `16 MiB` per-chunk cap on streaming responses) and total-deadline read/write timeouts to prevent slowloris stalls; bulk `Request::Paths` and binary `Hits` stream in bounded chunks so unbounded queries cannot OOM the daemon or CLI (`zf --json`).
- **Opt-In Local Telemetry Privacy (`zf --telemetry on|off|status`):**
  - Local telemetry is **disabled by default** unless explicitly enabled via `zf --telemetry on` (`0600` config flag at `~/.config/zenfind/telemetry`) or `ZENFIND_TELEMETRY=1`, and never performs any network I/O.
  - When enabled, rows append via `O_NOFOLLOW` (`0600` file under a `0700` directory, capped at `8 MiB` with single-backup rotation) to `~/.cache/zenfind/telemetry/events.tsv`.
  - Schema records strictly numeric/categorical operational fields: Unix timestamp (`ms`), tool (`zf`/`zfd`/`zf-shim`), execution mode (`daemon`/`mmap_fallback`/`direct_walk`/`passthrough:...`), wall latency (`µs`), CPU time (`µs`), peak RSS (`KiB`), result count, coarse caller tag, and an irreversible 32-bit FNV-1a workspace tag (`ws-<8hex>`, `root`, or `-`) — **never** recording query patterns, file paths, filenames, or environment variables, and automatically scrubbing legacy unhashed workspace tags on `zf --gain`.
- **Query, Terminal, CSV, & Subprocess Safety:**
  - The query and `find` shim parsers enforce iterative prefix peeling, parenthesis nesting limits, hard `<a | b>` branch/size expansion budgets (`64` branches, `64 KiB` expanded bytes), and bounded `regex:` compilation/DFA limits (`4 MiB`), preventing stack-overflow crashes and regex DoS.
  - Interactive TTY output (`zf`, `zfd`, `zf-shim`) escapes raw C0 and C1 terminal control characters (`< 0x20`, `0x7F`, `0x80..=0x9F`, and UTF-8 `U+0080..=U+009F` including `ESC`/`CSI`/`OSC` sequences) when stdout is a terminal while preserving exact raw bytes for `-0` NUL streams and non-TTY pipes.
  - CSV exports (`zf --csv` and `zenfind-ui` CSV export) neutralize spreadsheet formula prefixes (`=`, `+`, `-`, `@`, tab, CR).
  - Desktop actions (`zenfind-ui`) validate absolute `/`-prefixed paths before invoking `xdg-open`, `gio trash`, or percent-encoded `file://` D-Bus URIs, never invoking a shell, cap image preview decoding to `<= 64 MP`, and reap child processes cleanly.
  - The umbrella-directory guard caps runaway `zfd`, `zf tree`, and `zf find` listings on `/`, `~`, `/home`, `/mnt`, `/media`, and `/run` unless `--allow-root` is passed.
