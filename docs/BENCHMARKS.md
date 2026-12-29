# ZenFind Benchmarks

Baseline CLI and whole-disk benchmarks in `README.md` and `assets/brand/bench-hero-*.svg` were measured on Fedora Linux release builds (`cargo build --release --workspace`). The current on-disk format (`ZFNIDX04` + checksummed `ZFNCFLD2` pre-computed tables) shrinks per-entry storage further (~25–31 bytes/entry) and adds `~2 ms` standalone `dupe:`, `sizedupe:`, and `dmdupe:` lookups across 50M+ entries at `~20 MiB` RSS.

## Test Machine

- **CPU:** AMD Ryzen 9 9950X3D (16 cores / 32 threads, AVX-512 BW)
- **RAM:** 256 GB DDR5-5600
- **OS:** Fedora Linux (`x86_64`, Linux kernel 7.3)
- **Storage:** 5 local Btrfs volumes totaling **37,953,204 live entries** (4,228,749 directories, **7.7 TB** of files; Btrfs `/.snapshots` read-only snapshot trees excluded automatically)
- **Harness:** `hyperfine` v2 (5 runs after 2 warmups, warm page cache; `-N` for single-binary commands and `-S` for shell pipelines) and ZenFind's built-in `zf --bench` / 5-run `zf --json` medians

## 1. Head-to-Head on `/usr` (612,278 entries, 28.5 GB)

`/usr` is a standard system tree available on every Linux machine, making these commands easy to reproduce locally.

### Count `*.so` under `/usr` (5,789 matches)

| Tool | Command | Mean Wall Time | Min … Max | Peak Client RSS | Relative |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **ZenFind (`zfd`)** | `zfd -I -H -e so /usr -c` | **0.83 ms** | 0.79 … 0.87 ms | **3.1 MiB** | **1.0×** |
| `plocate` | `plocate -c "/usr/*.so"` | 17.7 ms | 16.2 … 19.6 ms | 7.7 MiB | 21.4× slower (2.5× RAM) |
| `fd` | `fd -I -H -e so . /usr \| wc -l` | 52.2 ms | 51.0 … 53.4 ms | 59.5 MiB | 63.0× slower (19.2× RAM) |
| GNU `find` | `find /usr -name "*.so" \| wc -l` | 546.1 ms | 532.5 … 554.2 ms | 7.5 MiB | 659× slower |

### Full list of `*.py` under `/usr` (output redirected to `/dev/null`)

| Tool | Command | Mean Wall Time | Min … Max | Peak Client RSS | Relative |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **ZenFind (`zfd`)** | `zfd -I -H -e py /usr -n 0` | **11.1 ms** | 10.7 … 11.7 ms | **6.1 MiB** | **1.0×** |
| `fd` | `fd -I -H -e py . /usr` | 54.8 ms | 49.7 … 66.2 ms | 59.4 MiB | 5.0× slower (9.7× RAM) |
| GNU `find` | `find /usr -name "*.py"` | 602.6 ms | 559.5 … 627.8 ms | 7.6 MiB | 54.5× slower |

### Directory size & breakdown of `/usr` (28.5 GB)

| Tool | Command | Mean Wall Time | Peak Client RSS | Notes |
| :--- | :--- | ---: | ---: | :--- |
| **ZenFind (`zf stats`)** | `zf stats -I /usr` | **4.1 ms** | **3.7 MiB** | Total bytes + file/folder counts + top subdirs + top extensions (`2.13 ms` engine, 0 disk I/O) |
| GNU `du` | `du -sb /usr` | 1,192.3 ms | 6.8 MiB | Total bytes only (**288.2× slower**) |

## 2. Whole-Disk Search (37,953,204 entries, 7.7 TB)

### End-to-End CLI (`hyperfine`, 5 warm runs)

| Query | `zf` (`v0.7.0`) | `plocate` | Comparison |
| :--- | ---: | ---: | :--- |
| `*.typ` (all matches) | **0.89 ms** (3.8 MiB) | 19.9 ms (7.3 MiB) | **22.4× faster**, 1.9× less RAM |
| `src/main.rs` (all matches) | **6.0 ms** (3.7 MiB) | 4.4 ms (6.5 MiB) | Comparable wall time, **1.7× less RAM**, live + sizes & mtimes |

### Engine Query Medians (`zf --bench` & 5-run warm `zf --json` checks)

| Query | Matches | Median | Execution Path |
| :--- | ---: | ---: | :--- |
| `*.typ` | 164 | **0.03 ms** | Extension inverted index |
| `zengrep` | 268 | **0.08 ms** | Block-32 unique-name trigram intersection |
| `size:>100mb` | 5,931 | **0.38 ms** | Inline 128-entry bit-packed column block pruning |
| `regex:^main\.rs$` | 4,381 | **0.73 ms** | HIR required-literal trigram extraction |
| `cargo toml` | 29,899 | **0.81 ms** | Multi-word trigram AND |
| `regex:^zen.*rs$` | 38 | **1.50 ms** | HIR required-literal trigram extraction |
| `child:Cargo.toml` | 25,008 | **1.89 ms** | Inverse child trigram lookup (live-aware) |
| `*.rs` | 988,452 | **2.67 ms** | Extension posting + bounded top-K |
| `src/main.rs` | 2,264 | **2.85 ms** | Selective slash-segment interval pruning |
| `*.pdf size:>1mb` | 397,969 | **2.98 ms** | Extension posting + bit-packed size lookup |
| `pic:` | 637,334 | **6.82 ms** | Multi-extension bitset union |
| `path:src *.rs` | 489,089 | **7.59 ms** | Directory interval + extension postings |
| `dm:today` | 1,488,120 | **8.83 ms** | Inline mtime block pruning + parallel cutoff ranker |
| `dm:week` | 12,274,243 | **9.08 ms** | Parallel bounded top-K chunk ranker |
| `dupe:` / `sizedupe:` / `dmdupe:` (50M+ scale) | — | **~2.0 ms** | Pre-computed checksummed `ZFNCFLD2` duplicate tables (`~20 MiB` RSS) |
| `zf stats -I /usr` (612k entries, 28.5 GB) | — | **2.13 ms** | Zero-I/O columnar DFS accumulation |
| `zf stats /` (13.4M active files, 7.7 TB) | — | **56.3 ms** | Zero-I/O whole-disk columnar accumulation |

## 3. Build Time & Resource Footprint (37.95M entries)

| Metric | Measurement |
| :--- | ---: |
| Full parallel scan + index build wall time | **16.5 s** (`8.1 s` scan + `8.4 s` build) |
| Rebuild RAM retained in `zenfindd` after build | **0 MiB** (rebuilds run in an isolated `SCHED_IDLE` + `IOPRIO_CLASS_IDLE` `--build-worker` child process that exits on completion; zero-query build storms hibernate background walks automatically) |
| Unwatched / daemon-free `zf-shim` fallback (`direct_walk`) | **Persistent 8-worker `getdents64` queue** (`2.5 s` / `500k`-entry cap on bounded local folders, ~4×–10× faster than single-threaded GNU `find` even with `zenfindd` stopped or `--exclude`d) |
| On-disk `.zfn` index size (`ZFNIDX04` + embedded `ZFNCFLD2`/`ZFNCEND2`) | **~25 – 31.2 bytes/entry** (`1.10 GiB` baseline for 37.95M entries including trigrams, extensions, sizes, mtimes & embedded duplicate tables) |
| Live `zenfindd` private heap (`RssAnon`, 1.5M watches) | **9.2 MiB** (`9,460 kB` idle; down ~19× from `ZFNIDX02`) |
| Live `zenfindd` total `VmRSS` at idle (1.5M watches) | **75.8 MiB** (`77,572 kB`, 8 threads, after 10s idle `MADV_DONTNEED` page release) |
| CLI client RSS (`zf`, `zfd`) | **3.1 – 6.1 MiB** |

## Reproduce on Your Machine

```sh
zf --bench
zf --status
hyperfine -N --warmup 2 --runs 5 \
  'zfd -I -H -e so /usr -c' \
  'plocate -c "/usr/*.so"'
hyperfine -i -S --warmup 2 --runs 5 \
  'fd -I -H -e so . /usr 2>/dev/null | wc -l' \
  'find /usr -name "*.so" 2>/dev/null | wc -l'
```
