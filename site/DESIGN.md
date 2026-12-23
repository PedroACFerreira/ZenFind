# ZenFind Showcase Design System

`site/index.html` is a zero-dependency, offline-ready HTML showcase presenting `ZenFind` (`zf`, `zfd`, `zf-shim`, `zenfindd`, `zenfind-ui`) alongside its companion content-search engine `ZenGrep` (`zrg`).

## Palette & Surface Rules

- **Default surface (`Paper Light`):** `#F5F4EE` page canvas, `#ECEAE1` recessed band, `#FAF9F5` card surface, `#FFFFFF` active control surface, `#D8D5CA` 1px structural rules, `#141615` primary ink, `#565E66` secondary ink.
- **Alternate surface (`Lab Dark` via 1-click header toggle):** `#131417` page canvas, `#171A1E` recessed band, `#1B1F25` card surface, `#222730` control surface, `#2A2E37` 1px structural rules, `#ECEEF2` primary ink, `#969DA9` secondary ink.
- **Single functional accent:** `#8D570E` (Warm Signal Ochre on Paper Light, 5.4:1 contrast) and `#DCA85B` (Warm Amber on Lab Dark), matching the `zenfind-ui` desktop app and brand mark. Used strictly for surviving index blocks, `ZenFind` benchmark bars, and the single active tab in each switcher. No blue/cyan/purple neon, no gradients, and no decorative blurs.

## Typography & Punctuation Hygiene

- **Display & UI copy:** `Adwaita Sans`, `Inter`, `system-ui`, `-apple-system`, `sans-serif` with tight display tracking (`-0.025em`), `text-wrap: balance` on headings, and `tabular-nums` on every metric.
- **Queries, paths, & commands:** `JetBrains Mono`, `ui-monospace`, `SFMono-Regular`, `monospace`.
- **Punctuation gate:** Zero em-dashes, en-dashes, middle-dot meta chains, or research-paper figure numbers (`Fig. 01`).

## Layout, Density, & Mobile Rules

- **Measured density:** Section vertical padding stays between `36px` and `44px` on desktop and `24px` and `28px` on phones so `density.py` measures zero empty full-width bands (`>120px` at `1440x900`, `>80px` at `390x844`) and zero empty half-width bands (`>220px` at `1440x900`).
- **Phones on day one:** Grids collapse cleanly below `900px` with `place-items: normal; align-content: normal`, `overflow-x: clip`, minimum `44px` tap height on touch controls, and body/table text never smaller than `13px`.

## Interactive Demonstrations

1. **Hero `ZFNIDX03` DFS Interval & Block-32 Trigram Visualizer:** Live interactive 256-cell whole-disk block grid (`37,953,204` files across 5 drives) that decomposes any typed or preset Everything query into its DFS subtree interval, 32-name unique-filename trigram intersection, and 128-entry bit-packed `[min, max]` range skip.
2. **Measured `/usr` Benchmark & 37.95M-File Latency Explorer:** Switches across three `/usr` (`612,278` entries, `28.5 GB`) head-to-head tasks against `plocate`, `fd`, and `GNU find` / `du`, paired with the 37.95M-entry whole-disk query table and an explicit *"When ZenFind is not the right tool"* box.
3. **Native Wayland Desktop App (`zenfind-ui`) Lens Switcher:** Interactive viewer across real synthetic-workspace renders (`Paper Light`, `Lab Dark`, `Storage Breakdown`, `Duplicates`, `Command Palette`, `Search Reference`).
4. **Transparent `find` / `fd` / `plocate` Shim (`zf-shim`) Inspector:** Interactive routing diagram demonstrating indexed + 8-thread `getdents64` unwatched-folder vouching for read queries versus instant `execvp` pass-through for side-effecting flags (`-delete`, `-exec`).
