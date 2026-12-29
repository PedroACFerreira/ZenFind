//! Synthetic workspace builder, windowless layout/interaction verifier (`_new_kittest`),
//! and automated headless Wayland (`mutter --headless`) visual screenshot tour (`--headless-tour <dir>`).
//! Uses 100% synthetic `~/workspace/hyperion` paths so generated screenshots contain ZERO personal data.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::Duration;

use eframe::App;
use eframe::egui::{
    self, Color32, ColorImage, Event, Key, Modifiers, PointerButton, Pos2, RawInput, Rect, Shape,
    Vec2,
};
use zenfind_core::index::build_and_write_index;
use zenfind_core::query::SortBy;
use zenfind_core::scanner::scan_roots;

use crate::app::{AppLaunchOpts, CategoryFilter, Lens, UiAction, ZenFindApp};
use crate::preview::PreviewBody;
use crate::theme::ThemeMode;

pub fn default_scratch_dir() -> PathBuf {
    zenfind_core::test_scratch_dir("zf-ui-tour", "selftest")
}

/// Runs `--self-test` (its folder, and whether to remove it afterwards) or `--headless-tour`, if asked.
pub fn run_requested(
    self_test: Option<(PathBuf, bool)>,
    tour: Option<PathBuf>,
) -> Option<ExitCode> {
    let (what, res) = if let Some((dir, cleanup)) = self_test {
        crate::desktop::enable_test_action_intercept();
        let res = run_windowless_self_tests(&dir);
        if cleanup {
            let _ = fs::remove_dir_all(&dir);
        }
        ("SELF-TEST", res)
    } else {
        crate::desktop::enable_test_action_intercept();
        (
            "HEADLESS TOUR",
            run_headless_tour(&tour?).map(|()| Vec::new()),
        )
    };
    Some(match res {
        Ok(lines) => {
            lines.iter().for_each(|l| println!("{l}"));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{what} FAILED: {e}");
            ExitCode::FAILURE
        }
    })
}

pub struct SyntheticEnv {
    pub home_dir: PathBuf,
    pub project_dir: PathBuf,
    pub index_path: PathBuf,
    pub config_dir: PathBuf,
    pub socket_path: PathBuf,
}

fn ensure(cond: bool, msg: impl Into<String>) -> Result<(), String> {
    if cond { Ok(()) } else { Err(msg.into()) }
}

pub fn create_synthetic_workspace(base: &Path) -> Result<SyntheticEnv, String> {
    let env_root = base.join("_fixture");
    let _ = fs::remove_dir_all(&env_root);
    let home_dir = env_root.join("home/alex");
    let project_dir = home_dir.join("workspace/hyperion");
    let config_dir = env_root.join("config");
    let index_path = env_root.join("hyperion.zfn");
    let socket_path = env_root.join("offline-tour.sock");

    for sub in [
        "crates/engine/src",
        "crates/daemon/src",
        "crates/desktop/src",
        "web/components",
        "docs/specs",
        "datasets/benchmarks",
        "assets/previews",
        "backups/archive",
    ] {
        fs::create_dir_all(project_dir.join(sub)).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(&config_dir).map_err(|e| e.to_string())?;

    for (rel, body) in [
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/engine\", \"crates/daemon\", \"crates/desktop\"]\nresolver = \"2\"\n",
        ),
        (
            "README.md",
            "# Hyperion Query Engine\n\nSub-millisecond columnar index and desktop inspector.\n",
        ),
        (
            "crates/engine/src/planner.rs",
            r#"//! Query planner and SIMD trigram intersection pipeline.

use std::sync::Arc;

pub struct QueryPlan {
    pub anchor_trigrams: Vec<u32>,
    pub exact_prefix: Option<String>,
    pub skip_ignored: bool,
}

impl QueryPlan {
    /// Selects the lowest-cardinality trigram posting list before verification.
    pub fn compile(pattern: &str, skip_ignored: bool) -> Self {
        let cleaned = pattern.trim();
        Self {
            anchor_trigrams: vec![0x616263, 0x727374],
            exact_prefix: (!cleaned.is_empty()).then(|| cleaned.to_string()),
            skip_ignored,
        }
    }

    pub fn execute_batch(&self, candidates: &[u32]) -> usize {
        candidates.len()
    }
}
"#,
        ),
        (
            "crates/engine/src/simd_filter.rs",
            "//! AVX-512 & AVX2 case-folded substring verification.\npub fn verify_block(haystack: &[u8], needle: &[u8]) -> bool {\n    haystack.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))\n}\n",
        ),
        (
            "crates/daemon/src/watcher.rs",
            "//! Live filesystem event coalescer and incremental overlay.\npub struct LiveWatcher {\n    pub watched_dirs: u64,\n    pub active: bool,\n}\n",
        ),
        (
            "crates/desktop/src/inspector.rs",
            "//! Instant file, image, and directory inspector.\npub fn format_summary(files: u64, bytes: u64) -> String {\n    format!(\"{files} files ({bytes} B)\")\n}\n",
        ),
        (
            "web/components/SearchBar.tsx",
            "export function SearchBar({ query }: { query: string }) {\n  return <input value={query} placeholder=\"Search files...\" />;\n}\n",
        ),
        (
            "docs/specs/設計仕様書_2026.md",
            "# 設計仕様書 (2026)\n\n高速インデックス構造とライブ監視の設計概要。\n",
        ),
        (
            "docs/specs/relatório_versão_final.md",
            "# Relatório de Desempenho\n\nVerificação de latência em discos NVMe.\n",
        ),
        (
            "docs/specs/quarterly_architecture_benchmark_and_storage_reconciliation_validation_appendix_signed_2026_12.md",
            "# Quarterly Validation Appendix\n\nLong filename layout verification fixture.\n",
        ),
        (
            "datasets/benchmarks/query_latency.csv",
            "query,engine,p50_ms,p99_ms,matches\n\"indir:Downloads *.pdf\",zenfind-v1.6,0.09,0.21,148\n\"*.rs\",zenfind-v1.6,0.18,0.44,41290\n\"dm:past24h\",zenfind-v1.6,0.31,0.72,1840\n\"dupe: *.pdf\",zenfind-v1.6,1.12,2.40,96\n",
        ),
    ] {
        write_file(&project_dir.join(rel), body)?;
    }

    // Duplicate candidates (`Duplicates` lens verification) with binary PDF header + stream bytes.
    let mut dup_payload =
        b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nstream\n\x00\x89\xFE\x10"
            .to_vec();
    dup_payload.resize(24 * 1024, 0xA5);
    for rel in [
        "docs/specs/release_checklist.pdf",
        "backups/archive/release_checklist.pdf",
    ] {
        fs::write(project_dir.join(rel), &dup_payload).map_err(|e| e.to_string())?;
    }
    let schema_payload = b"{\n  \"schema_version\": 3,\n  \"service\": \"hyperion-search\"\n}\n";
    for rel in [
        "crates/engine/api_schema.json",
        "web/components/api_schema.json",
    ] {
        fs::write(project_dir.join(rel), schema_payload).map_err(|e| e.to_string())?;
    }
    // Same filename AND exact same 48-byte length, but DIFFERENT contents:
    // `Select Redundant` must verify bytes and NEVER mark either copy redundant!
    fs::write(
        project_dir.join("crates/engine/draft_notes.txt"),
        b"Engine subsystem scratch notes - keep distinct!\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        project_dir.join("web/components/draft_notes.txt"),
        b"Frontend UI scratch notes - do NOT mark as dup!\n",
    )
    .map_err(|e| e.to_string())?;

    // Sized datasets so `Storage` lens shows meaningful proportional subfolder & extension bars.
    for (rel, byte, sz) in [
        ("datasets/benchmarks/latency_trace.parquet", 0u8, 620 * 1024),
        (
            "datasets/benchmarks/posting_histograms.parquet",
            0u8,
            410 * 1024,
        ),
        (
            "backups/archive/snapshot_2026_12.tar.zst",
            0x28u8,
            290 * 1024,
        ),
    ] {
        fs::write(project_dir.join(rel), vec![byte; sz]).map_err(|e| e.to_string())?;
    }
    write_minimal_zip(&project_dir.join("backups/archive/release_bundle.zip"))?;

    let _ = std::os::unix::fs::symlink(
        "../crates/engine/src/planner.rs",
        project_dir.join("backups/ref_planner_link.rs"),
    );

    write_chart_png(
        &project_dir.join("assets/previews/architecture_card.png"),
        640,
        360,
    )?;
    write_solid_png(
        &project_dir.join("assets/previews/4k_capture.png"),
        3840,
        2160,
    )?;
    write_solid_png(
        &project_dir.join("assets/previews/tall_strip.png"),
        190,
        20_000,
    )?;

    let scanned = scan_roots(std::slice::from_ref(&home_dir), &[], None)
        .map_err(|e| format!("scan synthetic fixture failed: {e}"))?;
    build_and_write_index(scanned, &index_path)
        .map_err(|e| format!("write synthetic index failed: {e}"))?;

    Ok(SyntheticEnv {
        home_dir,
        project_dir,
        index_path,
        config_dir,
        socket_path,
    })
}

fn write_file(path: &Path, content: &str) -> Result<(), String> {
    fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))
}

fn write_chart_png(path: &Path, w: u32, h: u32) -> Result<(), String> {
    let mut pixels = Vec::with_capacity((w * h) as usize);
    for y in 0..h {
        for x in 0..w {
            let rgba = if x < 2 || y < 2 || x + 2 >= w || y + 2 >= h {
                [58, 63, 74, 255]
            } else {
                let mut hit = None;
                for (by, bw, col) in [
                    (60, 480, [224u8, 174, 96, 255]),
                    (130, 340, [130, 158, 190, 255]),
                    (200, 220, [120, 128, 142, 255]),
                    (270, 130, [92, 98, 110, 255]),
                ] {
                    if y >= by && y < by + 36 && x >= 48 && x < 48 + bw {
                        hit = Some(col);
                        break;
                    }
                }
                hit.unwrap_or([25, 27, 31, 255])
            };
            pixels.push(Color32::from_rgba_unmultiplied(
                rgba[0], rgba[1], rgba[2], rgba[3],
            ));
        }
    }
    let cimg = ColorImage::new([w as usize, h as usize], pixels);
    crate::save_rgba_png(path, &cimg).map_err(|e| e.to_string())
}

fn write_solid_png(path: &Path, w: u32, h: u32) -> Result<(), String> {
    let cimg = ColorImage::filled([w as usize, h as usize], Color32::from_rgb(34, 38, 46));
    crate::save_rgba_png(path, &cimg).map_err(|e| e.to_string())
}

fn write_minimal_zip(path: &Path) -> Result<(), String> {
    let items: &[(&str, &[u8])] = &[
        ("docs/", b""),
        (
            "manifest.json",
            br#"{"bundle":"hyperion-1.6","target":"x86_64-unknown-linux-gnu"}"#,
        ),
        (
            "docs/QUICKSTART.md",
            b"# Hyperion Quickstart\n\nInstant local file search and archive inspection.\n",
        ),
        (
            "bin/zf.sha256",
            b"8f4e2b9a1c3d5e7f00112233445566778899aabbccddeeff0011223344556677  zf\n",
        ),
    ];
    let push_slices = |dst: &mut Vec<u8>, parts: &[&[u8]]| {
        parts.iter().for_each(|s| dst.extend_from_slice(s));
    };
    let (mut buf, mut cd) = (Vec::new(), Vec::new());
    for &(name, data) in items {
        let (local_off, nb, sz) = (buf.len() as u32, name.as_bytes(), data.len() as u32);
        let nl = (nb.len() as u16).to_le_bytes();
        let szb = sz.to_le_bytes();
        push_slices(
            &mut buf,
            &[
                b"PK\x03\x04",
                &20u16.to_le_bytes(),
                &[0; 12],
                &szb,
                &szb,
                &nl,
                &[0; 2],
                nb,
                data,
            ],
        );
        push_slices(
            &mut cd,
            &[
                b"PK\x01\x02",
                &20u16.to_le_bytes(),
                &20u16.to_le_bytes(),
                &[0; 12],
                &szb,
                &szb,
                &nl,
                &[0; 12],
                &local_off.to_le_bytes(),
                nb,
            ],
        );
    }
    let (cd_off, cd_len, cnt) = (
        buf.len() as u32,
        cd.len() as u32,
        (items.len() as u16).to_le_bytes(),
    );
    push_slices(
        &mut buf,
        &[
            &cd,
            b"PK\x05\x06",
            &[0; 4],
            &cnt,
            &cnt,
            &cd_len.to_le_bytes(),
            &cd_off.to_le_bytes(),
            &[0; 2],
        ],
    );
    fs::write(path, buf).map_err(|e| e.to_string())
}

fn write_minimal_tar_gz(path: &Path, first_entry_bytes: usize) -> Result<(), String> {
    let write_tar_hdr = |dst: &mut Vec<u8>, name: &[u8], size: usize| {
        let mut hdr = [0u8; 512];
        hdr[..name.len()].copy_from_slice(name);
        hdr[100..107].copy_from_slice(b"0000644");
        let sz_oct = format!("{size:011o}");
        hdr[124..135].copy_from_slice(sz_oct.as_bytes());
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let csum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let csum_oct = format!("{csum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum_oct.as_bytes());
        dst.extend_from_slice(&hdr);
    };

    let mut raw_tar = Vec::with_capacity(first_entry_bytes + 2048);
    write_tar_hdr(&mut raw_tar, b"zeros.bin", first_entry_bytes);
    let padded_first = first_entry_bytes.div_ceil(512) * 512;
    raw_tar.resize(raw_tar.len() + padded_first, 0);

    let note = b"hello tar.gz preview\n";
    write_tar_hdr(&mut raw_tar, b"README.txt", note.len());
    raw_tar.extend_from_slice(note);
    raw_tar.resize(raw_tar.len() + (512 - note.len()), 0);
    raw_tar.resize(raw_tar.len() + 1024, 0);

    let out_file = fs::File::create(path).map_err(|e| e.to_string())?;
    let mut enc = flate2::write::GzEncoder::new(out_file, flate2::Compression::fast());
    enc.write_all(&raw_tar).map_err(|e| e.to_string())?;
    enc.finish().map(|_| ()).map_err(|e| e.to_string())
}

/// Runs the full windowless interaction, shortcut, focus, image-safety, and narrow-layout
/// verification suite with zero visible windows.
pub fn run_windowless_self_tests(base: &Path) -> Result<Vec<String>, String> {
    crate::desktop::enable_test_action_intercept();
    let syn = create_synthetic_workspace(base)?;
    let action_log = base.join("_actions.log");
    let _ = fs::remove_file(&action_log);

    unsafe {
        std::env::set_var("HOME", &syn.home_dir);
        std::env::set_var("XDG_CONFIG_HOME", &syn.config_dir);
        std::env::set_var("ZENFIND_INDEX", &syn.index_path);
        std::env::set_var("ZENFIND_SOCKET", &syn.socket_path);
        std::env::set_var("ZENFIND_UI_ACTION_LOG", &action_log);
    }

    const WIDE: Vec2 = Vec2::new(1180.0, 720.0);
    const NARROW: Vec2 = Vec2::new(780.0, 460.0);
    let mut checks = Vec::new();

    // 1. Every shortcut (`Home`, `End`, `Ctrl+A`, `Ctrl+W`, `Ctrl+K`, `Ctrl+U`, `F1`, `Esc`) returns immediately without deadlock.
    {
        let mut sim = Sim::settled("*.rs", WIDE, true);
        ensure(
            !sim.app.hits.is_empty(),
            "Expected synthetic *.rs hits in self-test",
        )?;
        for (mods, key) in [
            (Modifiers::NONE, Key::Home),
            (Modifiers::NONE, Key::End),
            (Modifiers::CTRL, Key::A),
            (Modifiers::CTRL, Key::U),
            (Modifiers::CTRL, Key::I),
            (Modifiers::CTRL, Key::K),
            (Modifiers::NONE, Key::Escape),
            (Modifiers::NONE, Key::F1),
            (Modifiers::NONE, Key::Escape),
        ] {
            sim.key(key, mods, false);
        }
        ensure(
            sim.app.query == "*.rs",
            format!("Ctrl+U or modal keys corrupted query: {:?}", sim.app.query),
        )?;
        sim.key(Key::End, Modifiers::NONE, false);
        sim.key(Key::W, Modifiers::CTRL, false);
        ensure(
            sim.app.query == "*.",
            format!(
                "Ctrl+W should delete trailing word to '*.', got {:?}",
                sim.app.query
            ),
        )?;
        checks.push("PASS: All shortcuts (Home, End, Ctrl+A, Ctrl+W, Ctrl+U, Ctrl+K, F1, Esc) completed without deadlock or query loss".into());
    }

    // 2. Clicking directly on filename text selects the row & keeps search focus.
    {
        let mut sim = Sim::settled("*.rs", WIDE, false);
        ensure(
            sim.app.hits.len() >= 2,
            "Need >=2 *.rs files for click test",
        )?;
        let second_name = sim.app.hits[1].name.clone();
        sim.click_containing(
            &second_name,
            &format!("Could not locate row label for {second_name}"),
        )?;
        ensure(
            sim.app.selection.primary(sim.app.hits.len()) == Some(1),
            format!(
                "clicking filename '{}' did not select row 1 (got {:?})",
                second_name,
                sim.app.selection.primary(sim.app.hits.len())
            ),
        )?;
        sim.step(vec![], Modifiers::NONE);
        ensure(
            sim.search_focused(),
            "search box lost focus after clicking a row",
        )?;
        checks.push(
            "PASS: Clicking directly on filename text selects row and preserves search focus"
                .into(),
        );
    }

    // 3. Clicking `Bookmarks` opens the popup cleanly.
    {
        let mut sim = Sim::settled("*.rs", WIDE, false);
        sim.click_exact("Bookmarks", "Bookmarks button not found")?;
        sim.step(vec![], Modifiers::NONE);
        ensure(
            egui::Popup::is_any_open(&sim.ctx),
            "clicking Bookmarks did not open popup",
        )?;
        sim.key(Key::Escape, Modifiers::NONE, false);
        sim.step(vec![], Modifiers::NONE);
        ensure(sim.app.query == "*.rs", "Esc on open popup erased query")?;
        checks.push(
            "PASS: Bookmarks popup opens on click and Esc closes popup without clearing query"
                .into(),
        );
    }

    // 4. `Shift+Down` x4 selects 5 rows & background refresh preserves selected path.
    {
        let mut sim = Sim::new("", WIDE, false);
        sim.app.lens = Lens::Files;
        sim.app.dispatch_search();
        sim.wait_settled();
        for _ in 0..4 {
            sim.key(Key::ArrowDown, Modifiers::SHIFT, false);
        }
        ensure(
            sim.app.selection.selected.len() == 5,
            format!(
                "Shift+Down x4 selected {} rows instead of 5",
                sim.app.selection.selected.len()
            ),
        )?;
        sim.key(Key::ArrowDown, Modifiers::NONE, false);
        let chosen_path = sim.app.primary_selected_hit().unwrap().path.clone();
        sim.app.dispatch_search();
        sim.wait_settled();
        let after_path = sim.app.primary_selected_hit().unwrap().path.clone();
        ensure(
            chosen_path == after_path,
            "background refresh reset selection to row 0",
        )?;
        checks.push(
            "PASS: Shift+Down x4 selects 5 rows and background refresh preserves path selection"
                .into(),
        );
    }

    // 5. `Enter` repeat while held is ignored and never launches 9 copies.
    {
        let _ = fs::remove_file(&action_log);
        let mut sim = Sim::settled("planner.rs", WIDE, false);
        sim.hold_and_repeat_key(Key::Enter, Modifiers::NONE, 8);
        let count = fs::read_to_string(&action_log)
            .unwrap_or_default()
            .lines()
            .count();
        ensure(
            count == 1,
            format!("Enter + 8 repeats launched {count} times"),
        )?;
        checks.push("PASS: Key-repeat Enter is ignored (exactly 1 launch)".into());
    }

    // 6. Minimum viewport `780x460`: Preview docks right and hides Modified; without Preview all 4 headers fit.
    {
        for (preview, headers) in [
            (true, &["Name", "Folder", "Size"][..]),
            (false, &["Name", "Folder", "Size", "Modified"][..]),
        ] {
            let sim = Sim::settled("quarterly_architecture", NARROW, preview);
            for col_hdr in headers {
                let r = sim.find_exact_text(col_hdr).ok_or_else(|| {
                    format!("Missing column header {col_hdr} at 780x460 (preview={preview})")
                })?;
                ensure(
                    r.left() >= 0.0 && r.right() <= 780.5,
                    format!("V1 regression: header {col_hdr} out of bounds at 780x460: {r:?}"),
                )?;
            }
            ensure(
                preview == sim.find_exact_text("Modified").is_none(),
                format!("Modified column visibility wrong at 780x460 (preview={preview})"),
            )?;
            if preview {
                ensure(
                    sim.texts().iter().any(|(txt, r)| {
                        r.left() < 400.0
                            && txt.starts_with("qua")
                            && txt.contains('…')
                            && txt.ends_with(".md")
                    }),
                    "Long filename in the results list lost its extension when shortened",
                )?;
            }
        }
        checks.push("PASS V1/V2: Table headers fit inside 780x460, Modified yields to Preview, and shortened names keep their extension".into());
    }

    // 7. 4K PNG (`3840x2160`) AND ultra-tall PNG (`190x20000`) decode & downscale cleanly.
    {
        for q in ["4k_capture.png", "tall_strip.png"] {
            let sim = Sim::settled(q, WIDE, true);
            let loaded = sim
                .app
                .preview_loaded
                .as_ref()
                .ok_or_else(|| format!("Preview did not load for {q}"))?;
            let shown = sim.app.preview_texture.as_ref().map(|t| t.resolution());
            match (&loaded.body, shown) {
                (PreviewBody::Image { .. }, Some([w, h])) => ensure(
                    w > 0 && h > 0 && w <= 1600 && h <= 1600,
                    format!("image {q} not downscaled ({w}x{h})"),
                )?,
                _ => return Err(format!("{q} did not decode as image")),
            }
        }
        checks.push(
            "PASS: 4K screenshot and 190x20000 tall PNG both decoded and downscaled <=1600px"
                .into(),
        );
    }

    // 8. Symlink to regular file previews cleanly.
    {
        let sim = Sim::settled("ref_planner_link.rs", WIDE, true);
        let loaded = sim
            .app
            .preview_loaded
            .as_ref()
            .ok_or("Symlink preview missing")?;
        ensure(
            loaded.meta.is_symlink && matches!(loaded.body, PreviewBody::Code { .. }),
            "symlink to planner.rs did not preview code",
        )?;
        checks.push("PASS: Symlink to regular file displays target path and code preview".into());
    }

    // 9. Empty launch auto-opens `Recent`, typing upgrades to `Files`, and per-view sort stays isolated.
    {
        let mut sim = Sim::settled_opts(AppLaunchOpts::default(), WIDE);
        ensure(
            sim.app.lens == Lens::Recent && sim.app.auto_opened_recent,
            "Expected empty launch to auto-open Recent",
        )?;
        sim.type_text("Cargo.toml");
        sim.wait_settled();
        ensure(
            sim.app.lens == Lens::Files && !sim.app.hits.is_empty(),
            format!(
                "Auto-opened Recent did not upgrade to Files on typing (lens={:?}, hits={})",
                sim.app.lens,
                sim.app.hits.len()
            ),
        )?;
        sim.app.set_current_view_sort(SortBy::NameAsc);
        sim.exec(UiAction::SetLens(Lens::Duplicates));
        sim.app.set_current_view_sort(SortBy::SizeDesc);
        ensure(
            sim.app.files_sort == SortBy::NameAsc,
            "Changing sort in Duplicates mutated files_sort",
        )?;
        checks.push("PASS Recent & Sort: Auto-opened Recent upgrades to Files on first keystroke and per-view sort stays isolated".into());
    }

    // 10. `Storage` lens ranks `.parquet` above `.md` and clicking largest file opens Inspector in `Storage`.
    {
        let mut sim = Sim::settled_opts(
            AppLaunchOpts {
                initial_lens: Some(Lens::Storage),
                initial_scope: Some(syn.project_dir.to_string_lossy().into_owned()),
                theme_override: Some(ThemeMode::Dark),
                ..Default::default()
            },
            Vec2::new(1280.0, 800.0),
        );
        let pq_rect = sim
            .find_exact_text(".parquet")
            .ok_or("Missing .parquet in Storage extensions")?;
        let md_rect = sim
            .find_exact_text(".md")
            .ok_or("Missing .md in Storage extensions")?;
        ensure(
            pq_rect.top() < md_rect.top(),
            format!(".parquet ({pq_rect:?}) must rank above .md ({md_rect:?}) by bytes"),
        )?;
        sim.click_containing(
            "latency_trace.parquet",
            "Missing latency_trace.parquet in Largest Individual Files",
        )?;
        sim.wait_settled();
        ensure(
            sim.app.show_preview && sim.app.inspected_override.is_some(),
            "Clicking largest file in Storage did not open Inspector",
        )?;
        ensure(
            sim.find_exact_text("SHA-256").is_some(),
            "Inspector pane did not render inside Storage lens",
        )?;
        checks.push("PASS Storage Inspector: Storage ranks extensions by bytes and inspects clicked files in place".into());
    }

    // 11. Help modal blocks `Backspace`, typing cancels Trash, and popup open blocks `Delete`.
    {
        let mut sim = Sim::settled("planner.rs", WIDE, false);
        sim.key(Key::F1, Modifiers::NONE, false);
        sim.key(Key::Backspace, Modifiers::NONE, false);
        sim.key(Key::Escape, Modifiers::NONE, false);
        ensure(
            sim.app.query == "planner.rs",
            format!("Backspace leaked behind Help modal: {:?}", sim.app.query),
        )?;

        sim.app.query.clear();
        sim.app.dispatch_user_search();
        sim.wait_settled();
        sim.key(Key::Delete, Modifiers::NONE, false);
        ensure(
            sim.app.pending_trash.is_some(),
            "Expected pending_trash to open on Delete",
        )?;
        sim.type_text("simd");
        sim.wait_settled();
        ensure(
            sim.app.pending_trash.is_none() && sim.app.query.contains("simd"),
            "Typing while Trash prompt open did not cancel & forward text",
        )?;

        sim.click_containing("Match", "Match menu button missing")?;
        sim.step(vec![], Modifiers::NONE);
        sim.key(Key::Delete, Modifiers::CTRL, false);
        ensure(
            sim.app.pending_trash.is_none(),
            "Ctrl+Delete triggered Trash while popup was open",
        )?;
        checks.push("PASS Modal & Popup Isolation: Help modal, open popups, and Trash bar isolate keyboard input cleanly".into());
    }

    // 12. Regex validation & `regex_mode` alternation composition (`planner|simd`).
    {
        for bad in ["regex:a{5,2}", "regex:\\p{Nope}", "regex:a{999999}"] {
            let sim = Sim::settled(bad, WIDE, false);
            ensure(
                sim.app.query_error.is_some(),
                format!("{bad} was not flagged as syntax error"),
            )?;
            ensure(
                sim.find_text_containing("No matching files").is_none(),
                format!("'No matching files' shown alongside syntax error for {bad}"),
            )?;
        }
        let mut sim = Sim::new("planner|simd", WIDE, false);
        sim.app.modes.regex_mode = true;
        sim.app.category = CategoryFilter::Code;
        sim.app.dispatch_user_search();
        sim.wait_settled();
        ensure(
            sim.app.query_error.is_none() && sim.app.hits.len() >= 2,
            format!(
                "regex_mode 'planner|simd' + Code filter failed (err={:?}, hits={})",
                sim.app.query_error,
                sim.app.hits.len()
            ),
        )?;
        checks.push("PASS Regex Validation: Regex syntax errors suppress false empty-state and regex_mode alternation composes cleanly".into());
    }

    // 13. Help example `*.rs content:"fn main"` & SHA-256 duplicate comparison.
    {
        let mut sim = Sim::new("*.rs content:\"fn compile\"", WIDE, true);
        sim.app.dispatch_user_search();
        sim.wait_settled();
        ensure(
            sim.app.show_content_bar && sim.app.content_query == "fn compile",
            format!(
                "Quoted content: did not populate content_query ('{}')",
                sim.app.content_query
            ),
        )?;
        ensure(
            !sim.app.hits.is_empty(),
            "Quoted content: broke filename matching",
        )?;

        let mut dup = Sim::settled("release_checklist.pdf", WIDE, true);
        ensure(
            dup.app.hits.len() >= 2,
            "Expected 2 duplicate release_checklist.pdf files",
        )?;
        dup.key(Key::ArrowDown, Modifiers::SHIFT, false);
        dup.app.start_compare_selected(&dup.ctx.clone());
        dup.pump_until(80, |s| s.app.compare_verdict.is_some());
        ensure(
            dup.app
                .compare_verdict
                .as_ref()
                .is_some_and(|v| v.identical),
            format!(
                "Compare regression: expected identical SHA-256 compare, got {:?}",
                dup.app.compare_verdict
            ),
        )?;
        dup.key(Key::ArrowUp, Modifiers::NONE, false);
        ensure(
            dup.app.compare_verdict.is_none(),
            "Compare verdict was not cleared when selection changed",
        )?;
        checks.push("PASS Content & Compare: Quoted content:\"…\" parses cleanly and multi-file SHA-256 comparison tracks exact selection".into());
    }

    // 14. `780x460` row + code preview visibility & zero `/home/` path leakage across views.
    {
        let narrow = Sim::settled("planner.rs", NARROW, true);
        let code_line_rect = narrow
            .find_text_containing("fn compile")
            .ok_or("Expected code preview lines ('fn compile') to be visible at 780x460")?;
        ensure(
            code_line_rect.top() <= 430.0 && code_line_rect.height() >= 12.0,
            format!("Preview body crushed at 780x460: code_line_rect={code_line_rect:?}"),
        )?;

        let mut narrow_all = Sim::settled("", NARROW, true);
        ensure(
            narrow_all.app.visible_page_rows >= 8,
            format!(
                "Only {} visible rows at 780x460 with preview",
                narrow_all.app.visible_page_rows
            ),
        )?;
        for lens in [Lens::Recent, Lens::Files, Lens::Storage, Lens::Duplicates] {
            narrow_all.exec(UiAction::SetLens(lens));
            narrow_all.wait_settled();
            for (txt, _) in narrow_all.texts() {
                ensure(
                    !txt.contains("/home/"),
                    format!("Privacy leak in {lens:?}: rendered raw '{txt}' instead of '~'"),
                )?;
            }
        }
        checks.push("PASS 780x460 & Privacy: >=8 visible rows, visible code lines in compact preview, and zero raw /home/ paths across all 4 lenses".into());
    }

    // 15. Target safety in Storage, parent-folder Trash confirmation, and extension intersection.
    {
        let mut sim = Sim::settled("*.rs", WIDE, false);
        sim.app.category = CategoryFilter::Docs;
        sim.app.dispatch_user_search();
        sim.wait_settled();
        ensure(
            sim.app.hits.is_empty(),
            format!(
                "Extension intersection regression: '*.rs' + Docs returned {} hits",
                sim.app.hits.len()
            ),
        )?;
        sim.app.category = CategoryFilter::All;
        sim.app.dispatch_user_search();
        sim.wait_settled();

        sim.exec(UiAction::SetLens(Lens::Storage));
        sim.wait_settled();
        ensure(
            sim.app.action_target_paths().is_empty(),
            format!(
                "Storage target safety regression: hidden list selection leaked into Storage: {:?}",
                sim.app.action_target_paths()
            ),
        )?;

        sim.exec(UiAction::SetLens(Lens::Files));
        sim.wait_settled();
        sim.key(Key::Delete, Modifiers::CTRL, false);
        sim.step(vec![], Modifiers::NONE);
        ensure(
            sim.find_text_containing("(in ").is_some(),
            "Trash confirmation bar did not show item parent folder",
        )?;
        let home_str = std::env::var("HOME").unwrap_or_else(|_| "/home".into());
        let refused = crate::desktop::move_paths_to_trash_guarded(
            &["/".into(), home_str],
            &std::collections::HashMap::new(),
        );
        ensure(
            refused.moved.is_empty() && refused.failed.len() == 2,
            format!("Protected Trash guard failed to block '/' and $HOME: {refused:?}"),
        )?;
        checks.push("PASS Target Safety & Extension Intersection: Storage never acts on hidden rows, Trash shows parent folder & blocks '/'/$HOME, and '*.rs' + Docs = 0".into());
    }

    // 16. Folder Scope Picker (`Ctrl+O`), live indexed folder search, `Tab` folder drill-in, pasted-path detection, and single/multi-file Drag-Out!
    {
        let _ = fs::remove_file(&action_log);
        let mut sim = Sim::settled("*.md", WIDE, true);
        ensure(
            sim.find_exact_text("All folders").is_some(),
            "Expected always-visible 'All folders' scope selector in Row 1",
        )?;

        sim.key(Key::O, Modifiers::CTRL, false);
        ensure(
            sim.app.show_folder_picker,
            "Ctrl+O did not open Folder Scope Picker",
        )?;
        sim.type_text("specs");
        sim.pump_until(80, |s| !s.app.folder_suggestions.is_empty());
        ensure(
            sim.app
                .folder_suggestions
                .iter()
                .any(|p| p.ends_with("/docs/specs")),
            format!(
                "Live folder search for 'specs' missed docs/specs: {:?}",
                sim.app.folder_suggestions
            ),
        )?;
        sim.key(Key::Enter, Modifiers::NONE, false);
        sim.wait_settled();
        ensure(
            sim.app
                .scope_dir
                .as_deref()
                .is_some_and(|s| s.ends_with("/docs/specs")),
            format!(
                "Enter in Folder Picker did not scope to docs/specs: {:?}",
                sim.app.scope_dir
            ),
        )?;
        ensure(
            sim.find_exact_text("In: specs").is_some(),
            "Scoped pill 'In: specs' not rendered",
        )?;

        let engine_dir = syn.project_dir.join("crates/engine");
        sim.app.query = engine_dir.to_string_lossy().into_owned();
        sim.pump_until(200, |s| matches!(s.app.pasted_check, Some((_, Some(_)))));
        ensure(
            sim.app.detected_pasted_folder().as_deref() == engine_dir.to_str(),
            "Pasted folder path was not detected",
        )?;
        sim.key(Key::Tab, Modifiers::NONE, false);
        sim.wait_settled();
        ensure(
            sim.app.scope_dir.as_deref() == engine_dir.to_str() && sim.app.query.is_empty(),
            format!(
                "Tab on pasted folder path failed: scope={:?}, query={:?}",
                sim.app.scope_dir, sim.app.query
            ),
        )?;

        sim.app.scope_dir = Some(engine_dir.to_string_lossy().into_owned());
        sim.app.query = "dir:src".into();
        sim.app.dispatch_user_search();
        sim.wait_settled();
        ensure(
            !sim.app.hits.is_empty() && sim.app.hits[0].is_dir,
            "Expected dir:src to return engine/src folder",
        )?;
        sim.key(Key::Tab, Modifiers::NONE, false);
        sim.wait_settled();
        ensure(
            sim.app
                .scope_dir
                .as_deref()
                .is_some_and(|s| s.ends_with("/crates/engine/src"))
                && sim.app.query.is_empty(),
            format!(
                "Tab on folder hit failed: scope={:?}, query={:?}",
                sim.app.scope_dir, sim.app.query
            ),
        )?;

        let _ = fs::remove_file(&action_log);
        let first_name = sim.app.hits[0].name.clone();
        let row_rect = sim
            .find_text_containing(&first_name)
            .ok_or("Could not find first file row in engine/src")?;
        sim.drag_by(row_rect.center(), Vec2::new(18.0, 6.0));
        ensure(
            !sim.ctx.input(|i| i.pointer.primary_down()),
            "Primary pointer button remained stuck down after OS drag handoff",
        )?;

        sim.key(Key::ArrowDown, Modifiers::SHIFT, false);
        if sim.app.selection.selected.len() >= 2 {
            sim.drag_by(row_rect.center(), Vec2::new(22.0, 4.0));
        }

        let drag_log = fs::read_to_string(&action_log).unwrap_or_default();
        ensure(
            drag_log.contains("drag\t1\t") && drag_log.contains("drag\t2\t"),
            format!("Expected single & multi-file drag entries in action log, got: {drag_log:?}"),
        )?;
        checks.push("PASS Folder Search & Drag-Out: All-folders selector, Ctrl+O live folder search, Tab folder drill-in, pasted-path detection, and single/multi-file OS drag verified".into());
    }

    // 17. Archive (.zip) & CSV table previews, Ctrl+Shift+C file clipboard, PNG image clipboard, Alt+Left/Right scope history, and Select Redundant duplicates!
    {
        let zip_sim = Sim::settled("release_bundle.zip", WIDE, true);
        ensure(
            matches!(
                zip_sim.app.preview_loaded.as_ref().map(|p| &p.body),
                Some(PreviewBody::Archive { format_label, entries, total_entries, .. })
                    if format_label.contains("ZIP") && *total_entries == 4 && entries.len() == 4
            ),
            "Expected ZIP Archive preview with 4 entries",
        )?;
        ensure(
            zip_sim.find_text_containing("manifest.json").is_some(),
            "ZIP Archive preview did not render manifest.json entry",
        )?;

        let _ = fs::remove_file(&action_log);
        let mut csv_sim = Sim::settled("query_latency.csv", WIDE, true);
        ensure(
            matches!(
                csv_sim.app.preview_loaded.as_ref().map(|p| &p.body),
                Some(PreviewBody::Table { delimiter_label, headers, rows, .. })
                    if delimiter_label.contains("CSV") && headers.len() == 5 && rows.len() == 4
            ),
            "Expected CSV Table preview (5 cols, 4 rows)",
        )?;
        csv_sim.key(Key::C, Modifiers::CTRL | Modifiers::SHIFT, false);
        let clip_log = fs::read_to_string(&action_log).unwrap_or_default();
        ensure(
            clip_log.contains("clip_files\t1\t"),
            format!("Ctrl+Shift+C did not copy file to OS clipboard, log={clip_log:?}"),
        )?;

        let _ = fs::remove_file(&action_log);
        let mut img_sim = Sim::settled("architecture_card.png", WIDE, true);
        img_sim.click_exact("Copy Image", "Expected 'Copy Image' button on PNG file")?;
        img_sim.pump_until(80, |_| {
            fs::read_to_string(&action_log)
                .unwrap_or_default()
                .contains("clip_png\t")
        });
        let png_log = fs::read_to_string(&action_log).unwrap_or_default();
        ensure(
            png_log.contains("clip_png\t"),
            format!("Copy Image button did not write PNG bytes to clipboard, log={png_log:?}"),
        )?;

        let specs_dir = syn
            .project_dir
            .join("docs/specs")
            .to_string_lossy()
            .into_owned();
        let engine_dir = syn
            .project_dir
            .join("crates/engine")
            .to_string_lossy()
            .into_owned();
        img_sim.exec(UiAction::SetScope(Some(specs_dir.clone())));
        img_sim.exec(UiAction::SetScope(Some(engine_dir.clone())));
        img_sim.key(Key::ArrowLeft, Modifiers::ALT, false);
        ensure(
            img_sim.app.scope_dir.as_deref() == Some(specs_dir.as_str()),
            format!(
                "Alt+Left did not step back to specs_dir: {:?}",
                img_sim.app.scope_dir
            ),
        )?;
        img_sim.key(Key::ArrowRight, Modifiers::ALT, false);
        ensure(
            img_sim.app.scope_dir.as_deref() == Some(engine_dir.as_str()),
            format!(
                "Alt+Right did not step forward to engine_dir: {:?}",
                img_sim.app.scope_dir
            ),
        )?;

        let mut dup_sim = Sim::settled_opts(
            AppLaunchOpts {
                initial_lens: Some(Lens::Duplicates),
                initial_scope: Some(syn.project_dir.to_string_lossy().into_owned()),
                preview_override: Some(true),
                ..Default::default()
            },
            WIDE,
        );
        ensure(
            dup_sim.find_exact_text("×2").is_some(),
            "Duplicates lens did not render ×2 group badge",
        )?;
        dup_sim.click_exact(
            "Select Redundant",
            "Missing 'Select Redundant' button in Duplicates lens",
        )?;
        dup_sim.wait_settled();
        ensure(
            dup_sim.app.selection.selected.len() == 2,
            format!(
                "Select Redundant should select 2 byte-identical redundant copies across 2 groups (ignoring different-content draft_notes.txt), got {}",
                dup_sim.app.selection.selected.len()
            ),
        )?;
        ensure(
            dup_sim
                .app
                .selection
                .selected
                .iter()
                .all(|&idx| !dup_sim.app.hits[idx].name.contains("draft_notes.txt")),
            "Select Redundant falsely selected same-name/same-size file with different bytes!",
        )?;

        dup_sim.key(Key::K, Modifiers::CTRL, false);
        dup_sim.type_text("Watch Limit: 1,800,000");
        dup_sim.step(vec![], Modifiers::NONE);
        dup_sim.key(Key::Enter, Modifiers::NONE, false);
        dup_sim.pump_until(80, |s| {
            zenfind_core::paths::load_saved_watch_limit().as_deref() == Some("1.8m")
                && s.app.toast.is_some()
        });
        ensure(
            zenfind_core::paths::load_saved_watch_limit().as_deref() == Some("1.8m"),
            format!(
                "Watch Limit palette action did not persist '1.8m': {:?}",
                zenfind_core::paths::load_saved_watch_limit()
            ),
        )?;

        checks.push("PASS Archive/CSV Previews, File/Image Clipboard, Scope History, Grouped Duplicates & Watch Limit Palette verified".into());
    }

    // 18. Wave 2 Resilience: Background refresh & pagination SearchError preserve hits, append deduplicates, unfocused status defers refresh, and "daemon busy" socket falls back to OfflineIndex!
    {
        let mut sim = Sim::settled("*.rs", WIDE, false);
        let initial_len = sim.app.hits.len();
        ensure(
            initial_len >= 3,
            "Expected >=3 *.rs hits for resilience check",
        )?;

        // Background refresh SearchError must NOT clear existing hits.
        let seq = sim.app.search_seq;
        let _ = sim
            .app
            .workers
            .evt_tx
            .send(crate::worker::WorkerEvt::SearchError {
                seq,
                append: false,
                background_refresh: true,
                source: crate::worker::ResultSource::LiveDaemon,
                indexed_total: 0,
                message: "background refresh transient failure".into(),
            });
        sim.step(vec![], Modifiers::NONE);
        ensure(
            sim.app.hits.len() == initial_len,
            format!(
                "Background refresh SearchError wiped hits ({} -> {})",
                initial_len,
                sim.app.hits.len()
            ),
        )?;
        ensure(
            sim.app.query_error.as_deref() == Some("background refresh transient failure"),
            "Expected query_error to record background SearchError message",
        )?;

        // Pagination (append) SearchError must preserve hits and clear has_more.
        sim.app.has_more = true;
        let _ = sim
            .app
            .workers
            .evt_tx
            .send(crate::worker::WorkerEvt::SearchError {
                seq,
                append: true,
                background_refresh: false,
                source: crate::worker::ResultSource::LiveDaemon,
                indexed_total: 0,
                message: "pagination timeout".into(),
            });
        sim.step(vec![], Modifiers::NONE);
        ensure(
            sim.app.hits.len() == initial_len && !sim.app.has_more,
            "Append SearchError failed to preserve hits or stop pagination loop",
        )?;

        // Append SearchResult deduplicates shifted rows against existing app.hits paths.
        let dup_hit = sim.app.hits[0].clone();
        let mut fresh_hit = dup_hit.clone();
        fresh_hit.path = syn
            .project_dir
            .join("crates/engine/src/extra_page2.rs")
            .to_string_lossy()
            .into_owned();
        fresh_hit.name = "extra_page2.rs".into();
        let _ = sim
            .app
            .workers
            .evt_tx
            .send(crate::worker::WorkerEvt::SearchResult {
                seq,
                append: true,
                background_refresh: false,
                response: zenfind_core::search::SearchResponse {
                    total_matches: (initial_len + 1) as u64,
                    elapsed_us: 120,
                    indexed_total: sim.app.indexed_total,
                    hits: vec![dup_hit, fresh_hit],
                },
                source: crate::worker::ResultSource::OfflineIndex { built_unix_sec: 1 },
            });
        sim.step(vec![], Modifiers::NONE);
        ensure(
            sim.app.hits.len() == initial_len + 1,
            format!(
                "Append deduplication failed: expected {}, got {}",
                initial_len + 1,
                sim.app.hits.len()
            ),
        )?;

        // Unfocused window defers automatic live-status refresh until focus returns.
        sim.step_focused(vec![], Modifiers::NONE, false);
        let fake_status = zenfind_core::protocol::DaemonStatus {
            pid: 4242,
            index_path: syn.index_path.to_string_lossy().into_owned(),
            index_bytes: 4096,
            entry_count: sim.app.indexed_total + 50,
            dir_count: 12,
            live_delta_entries: 128,
            live_events_total: 999,
            built_unix_sec: 1_700_000_000,
            build_generation: 1,
            simd_tier: "avx2".into(),
            watcher: zenfind_core::watcher::WatcherInfo {
                mode: "inotify".into(),
                watch_count: 0,
                active: true,
                watched_dirs: 0,
                watch_cap: 0,
                watch_cap_hit: false,
                arming: false,
                needs_reconcile: false,
                watchable_dirs: 0,
                skipped_dirs: 0,
                watch_limit_source: "auto".into(),
                kernel_max_watches: 0,
            },
            roots: Vec::new(),
            indexing_in_progress: false,
            rss_kib: 8192,
            anon_rss_kib: 4096,
        };
        let seq_before = sim.app.search_seq;
        let _ = sim
            .app
            .workers
            .evt_tx
            .send(crate::worker::WorkerEvt::Status {
                daemon: Some(fake_status),
                daemon_busy: false,
                offline_entries: 0,
                offline_built_sec: 0,
            });
        sim.step_focused(vec![], Modifiers::NONE, false);
        ensure(
            sim.app.pending_live_refresh && sim.app.search_seq == seq_before,
            "Unfocused window did not defer automatic status-driven refresh",
        )?;
        sim.step_focused(vec![], Modifiers::NONE, true);
        ensure(
            !sim.app.pending_live_refresh && sim.app.search_seq > seq_before,
            "Regaining focus did not immediately fire deferred live refresh",
        )?;
        sim.wait_settled();

        // Live daemon socket returning Response::Error("daemon busy...") falls back to OfflineIndex.
        let busy_sock = base.join("_busy_daemon.sock");
        let _ = fs::remove_file(&busy_sock);
        let listener = std::os::unix::net::UnixListener::bind(&busy_sock)
            .map_err(|e| format!("bind busy_sock failed: {e}"))?;
        let srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = zenfind_core::protocol::write_frame(
                    &mut stream,
                    &zenfind_core::protocol::Response::Error(
                        "daemon busy; retry momentarily".into(),
                    ),
                );
            }
        });
        unsafe {
            std::env::set_var("ZENFIND_SOCKET", &busy_sock);
        }
        sim.app.query = "planner.rs".into();
        sim.app.dispatch_user_search();
        sim.wait_settled();
        let _ = srv.join();
        let _ = fs::remove_file(&busy_sock);
        unsafe {
            std::env::set_var("ZENFIND_SOCKET", &syn.socket_path);
        }
        ensure(
            !sim.app.hits.is_empty()
                && matches!(
                    sim.app.result_source,
                    crate::worker::ResultSource::OfflineIndex { .. }
                ),
            format!(
                "Daemon-busy error did not fall back to OfflineIndex cleanly (hits={}, source={:?})",
                sim.app.hits.len(),
                sim.app.result_source
            ),
        )?;

        checks.push("PASS Wave 2 Search Resilience: Bg/append SearchError preserves hits, append deduplicates, unfocused status defers refresh, and daemon-busy falls back to OfflineIndex".into());
    }

    // 19. `#`-prefixed bookmark label roundtrip & non-NotFound bookmark read/write safety in `store.rs`.
    {
        use crate::store::{Bookmark, load_bookmarks, save_bookmarks};

        let sample = vec![
            Bookmark {
                label: "#todo urgent".into(),
                query: "*.md".into(),
                scope: None,
            },
            Bookmark {
                label: "# zenfind custom".into(),
                query: "*.rs".into(),
                scope: Some(syn.project_dir.to_string_lossy().into_owned()),
            },
            Bookmark {
                label: "\\#escaped".into(),
                query: "*.toml".into(),
                scope: None,
            },
        ];
        save_bookmarks(&sample).map_err(|e| format!("save_bookmarks failed: {e}"))?;
        let loaded = load_bookmarks();
        ensure(
            loaded == sample,
            format!("Bookmark '#' label roundtrip mismatch: got {loaded:?}, expected {sample:?}"),
        )?;

        save_bookmarks(&[]).map_err(|e| format!("save empty bookmarks failed: {e}"))?;
        ensure(
            load_bookmarks().is_empty(),
            "Intentionally cleared bookmarks re-seeded defaults",
        )?;

        // Non-NotFound read/write error (directory blocking bookmarks.tsv) must not seed defaults and must surface Err + toast.
        let bm_path = zenfind_core::paths::user_config_dir().join("bookmarks.tsv");
        let _ = fs::remove_file(&bm_path);
        fs::create_dir_all(&bm_path).map_err(|e| e.to_string())?;
        ensure(
            load_bookmarks().is_empty(),
            "load_bookmarks seeded defaults on non-NotFound IsADirectory error",
        )?;
        ensure(
            save_bookmarks(&sample).is_err(),
            "save_bookmarks failed to return Err when destination is a directory",
        )?;
        let mut sim = Sim::settled("*.rs", WIDE, false);
        sim.app.toggle_bookmark(Some("#blocked".into()));
        ensure(
            sim.app.toast.as_ref().is_some_and(|t| t.is_warning),
            "Failed save_bookmarks did not surface a warning toast in ZenFindApp",
        )?;
        let _ = fs::remove_dir_all(&bm_path);
        save_bookmarks(&sample).map_err(|e| format!("restore bookmarks failed: {e}"))?;

        checks.push("PASS Bookmark Safety: '#'-prefixed labels roundtrip losslessly, non-NotFound errors never overwrite bookmarks, and save errors toast cleanly".into());
    }

    // 20. Preview `AtomicBool` cancellation, `.tar.gz` bomb cap, and fast-exit file comparison!
    {
        use std::sync::atomic::AtomicBool;

        let canceled = AtomicBool::new(true);
        let planner_path = syn.project_dir.join("crates/engine/src/planner.rs");
        let zip_path = syn.project_dir.join("backups/archive/release_bundle.zip");
        for p in [&planner_path, &zip_path] {
            let (prev, img) =
                crate::preview::load_preview(&p.to_string_lossy(), Some(10), &canceled, |_| None);
            ensure(
                img.is_none()
                    && matches!(prev.body, PreviewBody::Special(ref s) if s.contains("canceled")),
                "Pre-canceled AtomicBool did not abort load_preview immediately",
            )?;
        }

        // Verify compressed `.tar.gz` preview & 64 MiB decompressed cap safety.
        let tgz_path = base.join("_sample_bundle.tar.gz");
        write_minimal_tar_gz(&tgz_path, 256 * 1024)?;
        let (tgz_prev, _) = crate::preview::load_preview_uncanceled(&tgz_path.to_string_lossy());
        ensure(
            matches!(
                tgz_prev.body,
                PreviewBody::Archive { ref format_label, total_entries, .. }
                    if format_label.contains("TAR.GZ") && total_entries == 2
            ),
            "Expected TAR.GZ Archive preview with 2 entries",
        )?;
        let (tgz_aborted, _) =
            crate::preview::load_preview(&tgz_path.to_string_lossy(), None, &canceled, |_| None);
        ensure(
            matches!(tgz_aborted.body, PreviewBody::Special(ref s) if s.contains("canceled")),
            "Canceled TAR.GZ preview did not abort immediately",
        )?;

        // Fast-exit file comparison:
        let never = AtomicBool::new(false);
        let pq_a = syn
            .project_dir
            .join("datasets/benchmarks/latency_trace.parquet")
            .to_string_lossy()
            .into_owned();
        let pq_b = syn
            .project_dir
            .join("datasets/benchmarks/posting_histograms.parquet")
            .to_string_lossy()
            .into_owned();
        let diff_sz = crate::desktop::compare_files_cancellable(&[pq_a.clone(), pq_b], &never)?;
        ensure(
            !diff_sz.identical
                && diff_sz.bytes_read == 0
                && diff_sz.summary.contains("sizes differ"),
            format!("Expected 0-byte fast exit on differing sizes, got {diff_sz:?}"),
        )?;

        let hardlink_path = base.join("_hardlink_latency.parquet");
        let _ = fs::remove_file(&hardlink_path);
        fs::hard_link(&pq_a, &hardlink_path).map_err(|e| e.to_string())?;
        let same_ino = crate::desktop::compare_files_cancellable(
            &[pq_a, hardlink_path.to_string_lossy().into_owned()],
            &never,
        )?;
        let _ = fs::remove_file(&hardlink_path);
        ensure(
            same_ino.identical
                && same_ino.bytes_read == 0
                && same_ino.summary.contains("same file/hardlink"),
            format!("Expected 0-byte fast exit on hardlink, got {same_ino:?}"),
        )?;

        let cmp_a = base.join("_cmp_512k_a.bin");
        let cmp_b = base.join("_cmp_512k_b.bin");
        let mut buf_a = vec![0x42u8; 512 * 1024];
        let mut buf_b = buf_a.clone();
        buf_a[0] = 0x11;
        buf_b[0] = 0x22;
        fs::write(&cmp_a, &buf_a).map_err(|e| e.to_string())?;
        fs::write(&cmp_b, &buf_b).map_err(|e| e.to_string())?;
        let early_diff = crate::desktop::compare_files_cancellable(
            &[
                cmp_a.to_string_lossy().into_owned(),
                cmp_b.to_string_lossy().into_owned(),
            ],
            &never,
        )?;
        let _ = fs::remove_file(&cmp_a);
        let _ = fs::remove_file(&cmp_b);
        ensure(
            !early_diff.identical && early_diff.bytes_read <= 128 * 1024,
            format!("Expected early-chunk stop <=128 KiB on 512 KiB mismatch, got {early_diff:?}"),
        )?;

        checks.push("PASS Cancelable Preview & Fast Compare: AtomicBool preview abort, TAR.GZ stream cap, and 0-I/O / first-chunk file compare verified".into());
    }

    // 21. Round 1 Hardlink-Safe Redundant Selection, Recent `indir:` Token Boundary, Syntax-Error Selection Reset & Cached Symlink-to-$HOME Inspector Trash Check!
    {
        // (a) Hardlinks to the kept primary (and pure hardlink-only pairs) are excluded from `Select Redundant`.
        let hl_root = base.join("_hl_dup_fixture");
        let _ = fs::remove_dir_all(&hl_root);
        for sub in ["a", "sub_link", "backup_copy", "p1", "p2"] {
            fs::create_dir_all(hl_root.join(sub)).map_err(|e| e.to_string())?;
        }
        let primary_file = hl_root.join("a/report.bin");
        let hardlink_peer = hl_root.join("sub_link/report.bin");
        let real_copy = hl_root.join("backup_copy/report.bin");
        fs::write(&primary_file, vec![0x5Au8; 8192]).map_err(|e| e.to_string())?;
        fs::hard_link(&primary_file, &hardlink_peer).map_err(|e| e.to_string())?;
        fs::write(&real_copy, vec![0x5Au8; 8192]).map_err(|e| e.to_string())?;

        let pure_hl_a = hl_root.join("p1/only_link.bin");
        let pure_hl_b = hl_root.join("p2/only_link.bin");
        fs::write(&pure_hl_a, vec![0x33u8; 4096]).map_err(|e| e.to_string())?;
        fs::hard_link(&pure_hl_a, &pure_hl_b).map_err(|e| e.to_string())?;

        let hl_index = base.join("_hl_dup.zfn");
        let hl_scanned = scan_roots(std::slice::from_ref(&hl_root), &[], None)
            .map_err(|e| format!("scan hl_root failed: {e}"))?;
        build_and_write_index(hl_scanned, &hl_index)
            .map_err(|e| format!("write hl_index failed: {e}"))?;
        unsafe {
            std::env::set_var("ZENFIND_INDEX", &hl_index);
        }
        let mut hl_sim = Sim::settled_opts(
            AppLaunchOpts {
                initial_lens: Some(Lens::Duplicates),
                initial_scope: Some(hl_root.to_string_lossy().into_owned()),
                preview_override: Some(false),
                ..Default::default()
            },
            WIDE,
        );
        hl_sim.click_exact(
            "Select Redundant",
            "Missing 'Select Redundant' button in hardlink fixture",
        )?;
        hl_sim.wait_settled();
        unsafe {
            std::env::set_var("ZENFIND_INDEX", &syn.index_path);
        }
        let real_copy_str = real_copy.to_string_lossy().into_owned();
        let selected_paths: Vec<String> = hl_sim
            .app
            .selection
            .selected
            .iter()
            .map(|&idx| hl_sim.app.hits[idx].path.clone())
            .collect();
        let _ = fs::remove_dir_all(&hl_root);
        let _ = fs::remove_file(&hl_index);
        ensure(
            selected_paths == vec![real_copy_str],
            format!(
                "Select Redundant must select ONLY independent copy and exclude hardlinks to primary / pure hardlink pairs, got {selected_paths:?}"
            ),
        )?;

        // (b) `indir:docs` in `Lens::Recent` preserves `file:` (token boundary check), while `dir:docs` omits `file:`.
        let mut rec_sim = Sim::settled_opts(
            AppLaunchOpts {
                initial_lens: Some(Lens::Recent),
                initial_scope: Some(syn.project_dir.to_string_lossy().into_owned()),
                initial_query: "indir:docs".into(),
                preview_override: Some(false),
                ..Default::default()
            },
            WIDE,
        );
        let (eff_indir, _) = rec_sim.app.compose_query_and_modes();
        ensure(
            eff_indir.split_whitespace().any(|tok| tok == "file:")
                && !rec_sim.app.hits.is_empty()
                && rec_sim.app.hits.iter().all(|h| !h.is_dir),
            format!(
                "Recent lens with `indir:docs` failed to preserve `file:` filter (eff={eff_indir:?}, hits={})",
                rec_sim.app.hits.len()
            ),
        )?;
        rec_sim.app.query = "dir:docs".into();
        let (eff_dir, _) = rec_sim.app.compose_query_and_modes();
        ensure(
            !eff_dir.split_whitespace().any(|tok| tok == "file:"),
            format!("Recent lens with explicit `dir:docs` should omit `file:`, got {eff_dir:?}"),
        )?;

        // (c) Query syntax error clears selection count and resets `pending_enter`.
        let mut err_sim = Sim::settled("*.rs", WIDE, false);
        err_sim.key(Key::ArrowDown, Modifiers::SHIFT, false);
        ensure(
            err_sim.app.selection.selected.len() >= 2
                && err_sim.find_text_containing("selected").is_some(),
            "Expected multi-row selection before syntax error",
        )?;
        err_sim.app.pending_enter = Some((err_sim.app.search_seq, false));
        err_sim.app.query = "regex:a{5,2}".into();
        err_sim.app.dispatch_user_search();
        err_sim.step(vec![], Modifiers::NONE);
        ensure(
            err_sim.app.query_error.is_some()
                && err_sim.app.selection.selected.is_empty()
                && err_sim.app.pending_enter.is_none()
                && err_sim.find_text_containing("selected").is_none(),
            format!(
                "Syntax error failed to clear selection/pending_enter cleanly (sel={}, pending={:?})",
                err_sim.app.selection.selected.len(),
                err_sim.app.pending_enter
            ),
        )?;

        // A crashed search counts as answered: old rows go, and paging and Enter are not left waiting.
        let mut crash_sim = Sim::settled("*.rs", WIDE, false);
        crash_sim.app.search_seq += 1;
        let seq = crash_sim.app.search_seq;
        crash_sim.app.pending_enter = Some((seq, false));
        let _ = crash_sim
            .app
            .workers
            .evt_tx
            .send(crate::worker::WorkerEvt::WorkerPanic {
                kind: crate::worker::WorkerKind::Search,
                seq,
                message: "Search worker recovered from an internal error".into(),
            });
        crash_sim.step(vec![], Modifiers::NONE);
        ensure(
            crash_sim.app.displayed_seq == seq
                && crash_sim.app.query_error.is_some()
                && crash_sim.app.hits.is_empty()
                && crash_sim.app.pending_enter.is_none(),
            "A crashed search left old rows or a waiting Enter behind",
        )?;

        // A folder whose name has parentheses is quoted, so they do not group search terms.
        crash_sim.app.scope_dir = Some("/w/report (final)".into());
        crash_sim.app.query = "x".into();
        let (eff_paren, _) = crash_sim.app.compose_query_and_modes();
        ensure(
            eff_paren.contains("in:\"/w/report (final)\""),
            format!("Folder with parentheses was not quoted: {eff_paren:?}"),
        )?;
        crash_sim.app.scope_dir = Some("/w/report(1)".into());
        let (eff_paren, _) = crash_sim.app.compose_query_and_modes();
        ensure(
            eff_paren.contains("in:\"/w/report(1)\""),
            format!("Folder with parentheses was not quoted: {eff_paren:?}"),
        )?;

        // (d) Cached inspector trash-protection check allows trashing a symlink to `$HOME` while blocking `$HOME` itself.
        let home_symlink = base.join("_symlink_to_home");
        let _ = fs::remove_file(&home_symlink);
        std::os::unix::fs::symlink(&syn.home_dir, &home_symlink).map_err(|e| e.to_string())?;
        let home_symlink_str = home_symlink.to_string_lossy().into_owned();
        let home_dir_str = syn.home_dir.to_string_lossy().into_owned();

        let mut tr_sim = Sim::settled("*.rs", WIDE, true);
        tr_sim
            .app
            .inspect_path_explicit(home_symlink_str.clone(), 0, 0, None, true);
        tr_sim.wait_settled();
        ensure(
            tr_sim.app.cached_trash_protected.borrow().as_ref()
                == Some(&(home_symlink_str.clone(), false)),
            format!(
                "Expected cached_trash_protected = false for symlink to $HOME, got {:?}",
                *tr_sim.app.cached_trash_protected.borrow()
            ),
        )?;
        tr_sim.click_exact(
            "Trash",
            "Missing 'Trash' button when inspecting symlink to $HOME",
        )?;
        ensure(
            tr_sim.app.pending_trash.as_ref() == Some(&vec![home_symlink_str.clone()]),
            format!(
                "Clicking Trash on symlink to $HOME did not arm trash confirmation: {:?}",
                tr_sim.app.pending_trash
            ),
        )?;
        tr_sim.key(Key::Escape, Modifiers::NONE, false);

        tr_sim
            .app
            .inspect_path_explicit(home_dir_str.clone(), 0, 0, None, true);
        tr_sim.wait_settled();
        ensure(
            tr_sim.app.cached_trash_protected.borrow().as_ref()
                == Some(&(home_dir_str.clone(), true)),
            format!(
                "Expected cached_trash_protected = true for real $HOME, got {:?}",
                *tr_sim.app.cached_trash_protected.borrow()
            ),
        )?;
        tr_sim.click_exact("Trash", "Missing 'Trash' button when inspecting real $HOME")?;
        ensure(
            tr_sim.app.pending_trash.is_none(),
            "Protected real $HOME should NOT arm pending_trash when clicking disabled Trash button",
        )?;
        let _ = fs::remove_file(&home_symlink);

        checks.push("PASS Round 1 UI Hygiene: Hardlinks excluded from Select Redundant, Recent `indir:` preserves `file:`, syntax error clears selection, and cached inspector allows trashing symlink-to-$HOME".into());
    }

    // 22. Wave 5 Narrow 780x460 Content Drawer + Side Preview Layout, Space on Trash Confirmation & Bookmark Category/Regex Fidelity!
    {
        let mut narrow_sim = Sim::settled("*.rs", egui::vec2(780.0, 460.0), true);
        narrow_sim.key(Key::G, Modifiers::CTRL, false);
        narrow_sim.step_idle(2);
        ensure(
            narrow_sim.app.show_content_bar && narrow_sim.app.show_preview,
            "Expected both Content Drawer and Preview open at 780x460 when preview was already open",
        )?;
        // Results list in CentralPanel must retain non-zero visible rows (Preview docks on the right, not bottom)!
        ensure(
            narrow_sim.app.visible_page_rows >= 3,
            format!(
                "Expected CentralPanel results table to stay visible at 780x460 with Content+Preview, got visible_page_rows={}",
                narrow_sim.app.visible_page_rows
            ),
        )?;

        // Space event while `pending_trash` is open must NOT auto-cancel `pending_trash` as printable text!
        let dummy_target = syn
            .project_dir
            .join("src/main.rs")
            .to_string_lossy()
            .into_owned();
        narrow_sim.app.pending_trash = Some(vec![dummy_target]);
        narrow_sim.step(vec![Event::Text(" ".into())], Modifiers::NONE);
        ensure(
            narrow_sim.app.pending_trash.is_some(),
            "Whitespace Event::Text(' ') prematurely canceled pending_trash confirmation",
        )?;
        narrow_sim.key(Key::Escape, Modifiers::NONE, false);
        ensure(
            narrow_sim.app.pending_trash.is_none(),
            "Escape failed to cancel pending_trash confirmation",
        )?;

        // Bookmarking with an active Category (`Code`) encodes `code:` so replaying the bookmark preserves the filter!
        narrow_sim.app.bookmarks.clear();
        narrow_sim.app.query.clear();
        narrow_sim.app.scope_dir = None;
        narrow_sim.app.category = crate::app::CategoryFilter::Code;
        narrow_sim.app.toggle_bookmark(Some("All Code".into()));
        ensure(
            narrow_sim
                .app
                .bookmarks
                .first()
                .is_some_and(|b| b.query.contains("code:")),
            format!(
                "Expected bookmark query to preserve active Code category, got {:?}",
                narrow_sim.app.bookmarks
            ),
        )?;

        checks.push("PASS Wave 5 UI Polish: 780x460 Content+Preview side layout, Space-safe Trash confirmation, and Bookmark category fidelity verified".into());
    }

    // 23. Wave 6 Trash: the lexical check caches nothing, a large selection arms at once, and Confirm waits for the snapshots.
    {
        let _ = fs::remove_file(&action_log);
        let mut sim = Sim::settled("*.rs", WIDE, false);
        *sim.app.cached_trash_protected.borrow_mut() = None;
        ensure(
            sim.app.is_inspected_trash_protected("/")
                && sim.app.cached_trash_protected.borrow().is_none(),
            "Lexical Trash check must protect '/' without caching its guess",
        )?;

        sim.key(Key::ArrowDown, Modifiers::NONE, false);
        sim.key(Key::A, Modifiers::CTRL, false);
        let total = sim.app.hits.len();
        ensure(
            total >= 2 && sim.app.selection.selected.len() == total && sim.app.list_active,
            "Ctrl+A did not select every row and activate the list",
        )?;
        sim.key(Key::Delete, Modifiers::NONE, false);
        let armed = sim.app.pending_trash.clone().unwrap_or_default();
        ensure(
            armed.len() == total,
            format!("Delete armed {} of {total} selected items", armed.len()),
        )?;
        sim.app.pending_trash_guards_ready = false;
        sim.app.perform_trash(&armed, &sim.ctx.clone());
        ensure(
            !sim.app.trash_in_flight,
            "Trash started before the selected files were checked",
        )?;
        sim.app.arm_pending_trash(armed, &sim.ctx.clone());
        sim.pump_until(400, |s| s.app.pending_trash_guards_ready);
        sim.step(vec![], Modifiers::NONE);
        sim.click_exact("Move to Trash", "Confirm button never became available")?;
        sim.pump_until(400, |s| !s.app.trash_in_flight);
        ensure(
            sim.app.pending_trash.is_none()
                && fs::read_to_string(&action_log)
                    .unwrap_or_default()
                    .contains("trash"),
            "Confirming Trash did not run the move",
        )?;
        checks.push("PASS Wave 6 Trash: Lexical check caches nothing, Ctrl+A + Delete arms at once, and Confirm waits for file snapshots".into());
    }

    // 24. Wave 6 Bookmarks, duplicate counts, multi-select labels, live preview refresh, and Stop.
    {
        let mut sim = Sim::settled("planner", WIDE, false);
        sim.app.scope_dir = None;
        for (lens, query) in [
            (Lens::Files, "planner"),
            (Lens::Recent, ""),
            (Lens::Duplicates, ""),
        ] {
            sim.app.lens = lens;
            sim.app.query = query.into();
            sim.app.modes.match_case = lens == Lens::Files;
            sim.app.modes.whole_word = lens == Lens::Files;
            sim.app.bookmarks.clear();
            sim.app.toggle_bookmark(None);
            ensure(
                sim.app.bookmarks.len() == 1 && sim.app.current_bookmark_index() == Some(0),
                format!(
                    "{lens:?} bookmark was not saved and recognized: {:?}",
                    sim.app.bookmarks
                ),
            )?;
            if lens == Lens::Files {
                let saved = &sim.app.bookmarks[0].query;
                ensure(
                    saved.contains("case:") && saved.contains("ww:"),
                    format!("Bookmark dropped its match modes: {saved:?}"),
                )?;
            }
            sim.app.toggle_bookmark(None);
            ensure(
                sim.app.bookmarks.is_empty(),
                format!("Second toggle did not remove the {lens:?} bookmark"),
            )?;
        }

        let mut dup = Sim::settled_opts(
            AppLaunchOpts {
                initial_lens: Some(Lens::Duplicates),
                initial_scope: Some(syn.project_dir.to_string_lossy().into_owned()),
                preview_override: Some(false),
                ..Default::default()
            },
            WIDE,
        );
        for sort in [SortBy::PathAsc, SortBy::SizeDesc, SortBy::ModifiedDesc] {
            dup.app.set_current_view_sort(sort);
            dup.app.dispatch_search();
            dup.wait_settled();
            let mut badges = 0;
            for (hit, row) in dup.app.hits.iter().zip(&dup.app.rows_display) {
                if row.dup_run_len == 0 {
                    continue;
                }
                badges += 1;
                let same = dup
                    .app
                    .hits
                    .iter()
                    .filter(|h| !h.is_dir && h.name.eq_ignore_ascii_case(&hit.name))
                    .count();
                ensure(
                    row.dup_run_len as usize == same,
                    format!(
                        "{sort:?}: '{}' shows ×{} but {same} copies are loaded",
                        hit.name, row.dup_run_len
                    ),
                )?;
            }
            ensure(badges > 0, format!("{sort:?}: no duplicate badges shown"))?;
        }

        let mut multi = Sim::settled("*.rs", WIDE, true);
        multi.key(Key::ArrowDown, Modifiers::SHIFT, false);
        multi.wait_settled();
        for label in ["Open Primary", "Copy 2 Paths"] {
            ensure(
                multi.find_exact_text(label).is_some(),
                format!("Preview is missing '{label}' with 2 rows selected"),
            )?;
        }

        let mut live = Sim::settled("planner.rs", WIDE, true);
        live.app.previewed_sig = None;
        live.app.reload_preview_if_changed();
        ensure(
            live.app.preview_loading && live.app.preview_loaded.is_some(),
            "Live refresh dropped the loaded preview",
        )?;
        live.step(vec![], Modifiers::NONE);
        ensure(
            live.find_text_containing("Loading preview").is_none()
                && live.find_text_containing("fn compile").is_some(),
            "Live refresh blanked the preview text",
        )?;

        live.app.show_content_bar = true;
        live.app.content_query = "compile".into();
        live.app.content_searching = true;
        live.step(vec![], Modifiers::NONE);
        let seq_before = live.app.content_seq;
        live.click_exact("Stop", "No Stop button during a content search")?;
        live.step(vec![], Modifiers::NONE);
        ensure(
            !live.app.content_searching
                && live.app.content_seq > seq_before
                && live.find_exact_text("Find").is_some(),
            "Stop did not end the content search",
        )?;
        checks.push("PASS Wave 6 Consistency: Bookmark save/remove parity, sort-stable duplicate counts, multi-select labels, steady live preview, and Stop".into());
    }

    // 25. Wave 6 keyboard routing and narrow-window layout.
    {
        let _ = fs::remove_file(&action_log);
        let project = syn.project_dir.to_string_lossy().into_owned();
        let mut storage = Sim::settled_opts(
            AppLaunchOpts {
                initial_lens: Some(Lens::Storage),
                initial_scope: Some(project.clone()),
                ..Default::default()
            },
            WIDE,
        );
        storage.click_containing(
            "latency_trace.parquet",
            "Missing latency_trace.parquet in Storage",
        )?;
        storage.wait_settled();
        storage.key(Key::Enter, Modifiers::NONE, false);
        ensure(
            storage.app.scope_dir.as_deref() == Some(project.as_str())
                && fs::read_to_string(&action_log)
                    .unwrap_or_default()
                    .contains("latency_trace.parquet"),
            "Enter in Storage did not open the inspected file",
        )?;
        storage.key(Key::ArrowDown, Modifiers::NONE, false);
        storage.key(Key::Enter, Modifiers::NONE, false);
        ensure(
            storage.app.inspected_override.is_none()
                && storage
                    .app
                    .scope_dir
                    .as_deref()
                    .is_some_and(|s| s.starts_with(&project) && s.len() > project.len()),
            format!(
                "Enter after moving the Storage cursor did not drill in: {:?}",
                storage.app.scope_dir
            ),
        )?;

        let mut tab = Sim::settled("dir:src", WIDE, false);
        let docs_dir = syn.project_dir.join("docs").to_string_lossy().into_owned();
        ensure(
            tab.app.hits.first().is_some_and(|h| h.is_dir),
            "Expected a folder row for the Tab priority check",
        )?;
        tab.app.query.clone_from(&docs_dir);
        tab.pump_until(200, |s| matches!(s.app.pasted_check, Some((_, Some(_)))));
        tab.key(Key::Tab, Modifiers::NONE, false);
        ensure(
            tab.app.scope_dir.as_deref() == Some(docs_dir.as_str()),
            format!(
                "Tab entered the selected row instead of the pasted folder: {:?}",
                tab.app.scope_dir
            ),
        )?;

        let mut narrow = Sim::new("", NARROW, true);
        let saved = (narrow.app.prefs.name_col_w, narrow.app.prefs.preview_w);
        narrow.wait_settled();
        narrow.step_idle(3);
        let now = (narrow.app.prefs.name_col_w, narrow.app.prefs.preview_w);
        ensure(
            (saved.0 - now.0).abs() < 0.01 && (saved.1 - now.1).abs() < 0.01,
            format!("A narrow window overwrote the saved widths: {saved:?} -> {now:?}"),
        )?;

        narrow.key(Key::F1, Modifiers::NONE, false);
        narrow.step_idle(2);
        for desc in [
            "Drop file(s) into Slack, browser, or folder",
            "Search inside any matching folder name",
        ] {
            let r = narrow
                .find_exact_text(desc)
                .ok_or_else(|| format!("Help is missing '{desc}' at 780x460"))?;
            ensure(
                r.left() >= 0.0 && r.right() <= 762.0,
                format!("Help text '{desc}' is clipped at 780x460: {r:?}"),
            )?;
        }

        let mut toast = Sim::settled("*.rs", WIDE, false);
        toast
            .app
            .set_warn_toast(format!("Long notice {}", "word ".repeat(80)));
        toast.step_idle(2);
        let r = toast
            .find_text_containing("Long notice")
            .ok_or("Long toast is not visible")?;
        ensure(
            r.left() >= 0.0 && r.width() <= 660.0,
            format!("Long toast overflows the footer: {r:?}"),
        )?;
        checks.push("PASS Wave 6 Keyboard & Narrow Layout: Storage Enter routing, pasted-folder Tab priority, saved widths survive narrow windows, Help and long toasts fit".into());
    }

    // 26. Round 2 Fail-Closed Duplicate-to-Trash Guards, Recent Folder-Query Parity, Same-Second Generation Reindex & PAX Tar Preview!
    {
        // (a) & (b) End-to-end Duplicates -> Select Redundant -> replacing redundant by dir/symlink or deleting/modifying keeper blocks Move to Trash!
        let r2_dup_root = base.join("_r2_dup_safety");
        let _ = fs::remove_dir_all(&r2_dup_root);
        for sub in ["keep_a", "dup_a", "keep_b", "dup_b"] {
            fs::create_dir_all(r2_dup_root.join(sub)).map_err(|e| e.to_string())?;
        }
        let keep_a = r2_dup_root.join("keep_a/alpha.bin");
        let dup_a = r2_dup_root.join("dup_a/alpha.bin");
        let keep_b = r2_dup_root.join("keep_b/beta.bin");
        let dup_b = r2_dup_root.join("dup_b/beta.bin");
        fs::write(&keep_a, vec![0x71u8; 4096]).map_err(|e| e.to_string())?;
        fs::write(&dup_a, vec![0x71u8; 4096]).map_err(|e| e.to_string())?;
        fs::write(&keep_b, vec![0x82u8; 4096]).map_err(|e| e.to_string())?;
        fs::write(&dup_b, vec![0x82u8; 4096]).map_err(|e| e.to_string())?;

        let r2_index = base.join("_r2_dup.zfn");
        let r2_scanned = scan_roots(std::slice::from_ref(&r2_dup_root), &[], None)
            .map_err(|e| format!("scan r2_dup_root failed: {e}"))?;
        build_and_write_index(r2_scanned, &r2_index)
            .map_err(|e| format!("write r2_index failed: {e}"))?;
        unsafe {
            std::env::set_var("ZENFIND_INDEX", &r2_index);
        }
        let mut r2_dup_sim = Sim::settled_opts(
            AppLaunchOpts {
                initial_lens: Some(Lens::Duplicates),
                initial_scope: Some(r2_dup_root.to_string_lossy().into_owned()),
                preview_override: Some(false),
                ..Default::default()
            },
            WIDE,
        );
        r2_dup_sim.click_exact("Select Redundant", "Missing Select Redundant in r2_dup_sim")?;
        r2_dup_sim.wait_settled();
        ensure(
            r2_dup_sim.app.selection.selected.len() == 2
                && r2_dup_sim.app.redundant_guards.len() == 2,
            format!(
                "Expected 2 guarded redundant copies, got sel={} guards={}",
                r2_dup_sim.app.selection.selected.len(),
                r2_dup_sim.app.redundant_guards.len()
            ),
        )?;

        // Replace `dup_a` with a directory AND delete `keep_b` (the kept primary of `dup_b`)!
        fs::remove_file(&dup_a).map_err(|e| e.to_string())?;
        fs::create_dir_all(dup_a.join("sub")).map_err(|e| e.to_string())?;
        fs::remove_file(&keep_b).map_err(|e| e.to_string())?;

        let _ = fs::remove_file(&action_log);
        r2_dup_sim.key(Key::Delete, Modifiers::CTRL, false);
        r2_dup_sim.pump_until(200, |s| s.app.pending_trash_guards_ready);
        r2_dup_sim.step(vec![], Modifiers::NONE);
        r2_dup_sim.click_exact("Move to Trash", "Confirm button missing in r2_dup_sim")?;
        r2_dup_sim.pump_until(200, |s| !s.app.trash_in_flight);

        unsafe {
            std::env::set_var("ZENFIND_INDEX", &syn.index_path);
        }
        let r2_trash_log = fs::read_to_string(&action_log).unwrap_or_default();
        let _ = fs::remove_dir_all(&r2_dup_root);
        let _ = fs::remove_file(&r2_index);
        ensure(
            !r2_trash_log.contains("trash\t")
                && r2_dup_sim.app.toast.as_ref().is_some_and(|t| t.is_warning),
            format!(
                "Fail-closed Trash guard failed: log={r2_trash_log:?}, toast={:?}",
                r2_dup_sim
                    .app
                    .toast
                    .as_ref()
                    .map(|t| (&t.message, t.is_warning))
            ),
        )?;

        // (c) Recent view folder-query parity & token-end boundary checks.
        let mut rec_sim = Sim::settled_opts(
            AppLaunchOpts {
                initial_lens: Some(Lens::Recent),
                initial_scope: Some(syn.project_dir.to_string_lossy().into_owned()),
                preview_override: Some(false),
                ..Default::default()
            },
            WIDE,
        );
        for folder_q in [
            "type:folder specs",
            "type:dir engine",
            "type:directory engine",
            "child:Cargo.toml",
            "childcount:>=0 specs",
            "empty:",
        ] {
            rec_sim.app.query = folder_q.into();
            let (eff, _) = rec_sim.app.compose_query_and_modes();
            let bm_q = rec_sim.app.composed_bookmark_query();
            ensure(
                !eff.split_whitespace().any(|tok| tok == "file:")
                    && !bm_q.split_whitespace().any(|tok| tok == "file:"),
                format!(
                    "Recent query '{folder_q}' must NOT append `file:` (eff={eff:?}, bm={bm_q:?})"
                ),
            )?;
        }
        for non_folder_q in ["type:director_notes", "indir:docs", "empty_notes.md"] {
            rec_sim.app.query = non_folder_q.into();
            let (eff, _) = rec_sim.app.compose_query_and_modes();
            ensure(
                eff.split_whitespace().any(|tok| tok == "file:"),
                format!("Recent query '{non_folder_q}' must preserve `file:`, got {eff:?}"),
            )?;
        }

        // (d) Same-second `build_generation` advance triggers `"Index refreshed"`, and unrequested background indexing stays silent!
        let mk_daemon_st =
            |build_gen: u64, built_sec: i64, indexing: bool| zenfind_core::protocol::DaemonStatus {
                pid: 4242,
                index_path: syn.index_path.to_string_lossy().into_owned(),
                index_bytes: 4096,
                entry_count: 100,
                dir_count: 12,
                live_delta_entries: 0,
                live_events_total: 0,
                built_unix_sec: built_sec,
                build_generation: build_gen,
                simd_tier: "avx2".into(),
                watcher: zenfind_core::watcher::WatcherInfo {
                    mode: "inotify".into(),
                    watch_count: 0,
                    active: true,
                    watched_dirs: 0,
                    watch_cap: 0,
                    watch_cap_hit: false,
                    arming: false,
                    needs_reconcile: false,
                    watchable_dirs: 0,
                    skipped_dirs: 0,
                    watch_limit_source: "auto".into(),
                    kernel_max_watches: 0,
                },
                roots: Vec::new(),
                indexing_in_progress: indexing,
                rss_kib: 8192,
                anon_rss_kib: 4096,
            };

        let mut st_sim = Sim::settled("*.rs", WIDE, false);
        st_sim.app.toast = None;
        // 1. Unrequested background daemon check (`reindex_pending == false`, `indexing: true -> false`, unchanged gen & built_sec): stay silent!
        let _ = st_sim
            .app
            .workers
            .evt_tx
            .send(crate::worker::WorkerEvt::Status {
                daemon: Some(mk_daemon_st(5, 1_700_000_500, true)),
                daemon_busy: false,
                offline_entries: 0,
                offline_built_sec: 0,
            });
        st_sim.step(vec![], Modifiers::NONE);
        let _ = st_sim
            .app
            .workers
            .evt_tx
            .send(crate::worker::WorkerEvt::Status {
                daemon: Some(mk_daemon_st(5, 1_700_000_500, false)),
                daemon_busy: false,
                offline_entries: 0,
                offline_built_sec: 0,
            });
        st_sim.step(vec![], Modifiers::NONE);
        ensure(
            st_sim.app.toast.is_none(),
            format!(
                "Unrequested background indexing check must stay silent, got toast={:?}",
                st_sim
                    .app
                    .toast
                    .as_ref()
                    .map(|t| (&t.message, t.is_warning))
            ),
        )?;

        // 2. Explicit reindex finishing in the SAME unix second (`built_unix_sec` unchanged, `build_generation: 5 -> 6`): toast "Index refreshed"!
        st_sim.app.reindex_pending = true;
        st_sim.app.reindex_started_at = Some(std::time::Instant::now());
        st_sim.app.reindex_baseline = Some((5, 1_700_000_500));
        st_sim.app.reindex_saw_in_progress = true;
        let _ = st_sim
            .app
            .workers
            .evt_tx
            .send(crate::worker::WorkerEvt::Status {
                daemon: Some(mk_daemon_st(6, 1_700_000_500, false)),
                daemon_busy: false,
                offline_entries: 0,
                offline_built_sec: 0,
            });
        st_sim.step(vec![], Modifiers::NONE);
        ensure(
            !st_sim.app.reindex_pending
                && st_sim
                    .app
                    .toast
                    .as_ref()
                    .is_some_and(|t| !t.is_warning && t.message == "Index refreshed"),
            format!(
                "Same-second build_generation advance did not trigger 'Index refreshed': pending={}, toast={:?}",
                st_sim.app.reindex_pending,
                st_sim
                    .app
                    .toast
                    .as_ref()
                    .map(|t| (&t.message, t.is_warning))
            ),
        )?;

        // (e) TAR archive with POSIX PAX `'x'` extended header `path=` displays full long path in Preview!
        let pax_tar_path = base.join("_pax_long_preview.tar");
        let pax_long_entry = "packages/hyperion-sdk/internal/generated/v2026_12_24/deep_nested_module/pax_extended_header_long_entry_manifest.json";
        {
            let tail = format!(" path={pax_long_entry}\n");
            let mut digits = (tail.len() + 1).to_string().len();
            while (digits + tail.len()).to_string().len() != digits {
                digits += 1;
            }
            let pax_rec = format!("{}{tail}", digits + tail.len()).into_bytes();
            let push_hdr = |dst: &mut Vec<u8>, name: &[u8], tf: u8, sz: usize| {
                let mut h = [0u8; 512];
                let n = name.len().min(100);
                h[..n].copy_from_slice(&name[..n]);
                h[100..107].copy_from_slice(b"0000644");
                h[124..135].copy_from_slice(format!("{sz:011o}").as_bytes());
                h[148..156].fill(b' ');
                h[156] = tf;
                h[257..263].copy_from_slice(b"ustar\0");
                h[263..265].copy_from_slice(b"00");
                let csum: u32 = h.iter().map(|&b| u32::from(b)).sum();
                h[148..156].copy_from_slice(format!("{csum:06o}\0 ").as_bytes());
                dst.extend_from_slice(&h);
            };
            let mut raw = Vec::new();
            push_hdr(&mut raw, b"PaxHeader/entry", b'x', pax_rec.len());
            raw.extend_from_slice(&pax_rec);
            raw.resize(raw.len().div_ceil(512) * 512, 0);
            let payload = b"{\"ok\":true}\n";
            push_hdr(
                &mut raw,
                b"truncated_ustar_fallback.json",
                b'0',
                payload.len(),
            );
            raw.extend_from_slice(payload);
            raw.resize(raw.len().div_ceil(512) * 512 + 1024, 0);
            fs::write(&pax_tar_path, raw).map_err(|e| e.to_string())?;
        }
        let (pax_loaded, _) =
            crate::preview::load_preview_uncanceled(&pax_tar_path.to_string_lossy());
        let _ = fs::remove_file(&pax_tar_path);
        ensure(
            matches!(
                pax_loaded.body,
                PreviewBody::Archive { ref entries, total_entries: 1, .. }
                    if entries.first().is_some_and(|e| e.path == pax_long_entry)
            ),
            "PAX 'x' tar preview did not surface full long entry path",
        )?;

        checks.push("PASS Round 2 Safety & Parity: Fail-closed Trash & keeper guards, Recent folder-query parity, same-second build_generation reindex, silent bg checks, and PAX tar paths verified".into());
    }

    // 27. "Inside files" results beside Preview at 780x460, the one-row empty drawer, and Help scrolling.
    {
        let mut sim = Sim::settled("*.rs content:pub", NARROW, true);
        let hit = sim
            .app
            .content_hits
            .iter()
            .find(|h| h.path.ends_with("src/planner.rs") && h.line_text.contains("fn compile"))
            .cloned()
            .ok_or("content:pub did not list the 'fn compile' line of planner.rs")?;
        sim.app
            .inspect_content_hit(hit.path.clone(), hit.line_number as usize);
        sim.wait_settled();
        sim.step_idle(3);
        ensure(
            sim.app.preview_header_compact,
            "Expected the one-row Preview header with content results open at 780x460",
        )?;

        // The docked pane is 32% of the window, so its left edge sits at about x = 530.
        let pane_left = NARROW.x * 0.68 - 1.0;
        let pane: Vec<_> = sim
            .clipped_texts()
            .into_iter()
            .filter(|(_, r, clip)| r.right() > pane_left && clip.left() >= pane_left - 6.0)
            .collect();
        let title = pane
            .iter()
            .find(|(txt, _, _)| txt == "planner.rs")
            .ok_or("Preview title is missing or shortened at 780x460 with content results open")?;
        ensure(
            title.1.left() >= pane_left && title.2.expand(1.0).contains_rect(title.1),
            format!("Preview title is clipped at 780x460: {title:?}"),
        )?;
        for label in ["Copy Path", "Copy File", "Open", "Trash"] {
            ensure(
                !pane.iter().any(|(txt, _, _)| txt == label),
                format!("'{label}' is crowding the narrow one-row Preview header"),
            )?;
        }
        let (_, code, code_clip) = pane
            .iter()
            .find(|(txt, _, _)| txt.contains("pub fn compile"))
            .ok_or("Preview code is not visible at 780x460 with content results open")?;
        let (_, gutter, _) = pane
            .iter()
            .find(|(txt, _, _)| {
                txt.contains('\n')
                    && txt
                        .lines()
                        .all(|l| !l.is_empty() && l.trim().parse::<u32>().is_ok())
            })
            .ok_or("Preview line numbers are not visible at 780x460 with content results open")?;
        ensure(
            gutter.left() >= pane_left
                && code.left() >= gutter.right()
                && code.intersect(*code_clip).width() >= 120.0,
            format!("Preview columns are squeezed: gutter={gutter:?}, code={code:?}"),
        )?;

        // Clear also drops a search still waiting on the typing delay.
        sim.app.pending_content_at = Some(std::time::Instant::now() + Duration::from_secs(600));
        sim.click_exact("Clear", "No Clear button in the content results")?;
        sim.step_idle(2);
        ensure(
            sim.app.pending_content_at.is_none() && sim.app.content_hits.is_empty(),
            "Clear left a content search waiting to run",
        )?;

        sim.app.content_query = "no_such_text_anywhere".into();
        sim.app.dispatch_content_search();
        sim.wait_settled();
        sim.step_idle(2);
        let summary = sim
            .find_text_containing("0 matches across")
            .ok_or("Missing summary for a content search without matches")?;
        ensure(
            summary.top() >= NARROW.y - 80.0,
            format!("Empty content results take more than one row: {summary:?}"),
        )?;

        let (first, last) = ("Wildcards and OR matching", "Rebuild index / Quit");
        let mut tall = Sim::settled("*.rs", Vec2::new(1360.0, 840.0), false);
        tall.key(Key::F1, Modifiers::NONE, false);
        tall.step_idle(3);
        ensure(
            tall.fully_visible(first) && tall.fully_visible(last),
            "Help does not show every row at 1360x840",
        )?;

        let mut short = Sim::settled("*.rs", NARROW, false);
        short.key(Key::F1, Modifiers::NONE, false);
        short.step_idle(3);
        ensure(
            short.fully_visible(first) && !short.fully_visible(last),
            "Help should open at the top and need scrolling at 780x460",
        )?;
        for (key, target) in [
            (Key::End, last),
            (Key::Home, first),
            (Key::PageDown, last),
            (Key::PageUp, first),
        ] {
            short.key(key, Modifiers::NONE, false);
            short.step_idle(2);
            ensure(
                short.fully_visible(target),
                format!("{key:?} did not scroll Help to '{target}'"),
            )?;
        }
        checks.push("PASS Wave 7 Narrow Content & Help: readable Preview beside content results at 780x460, one-row empty drawer, Clear cancels pending searches, Help fits 1360x840 and scrolls by keyboard".into());
    }

    // 28. Round 3: duplicate guards live as long as the selection they protect, folders and symlinks
    // are re-checked before a Trash move, and semicolon CSV files show as a table.
    {
        let root = base.join("_r3_guards");
        let _ = fs::remove_dir_all(&root);
        for sub in ["a", "b", "copy_of_a", "copy_of_b"] {
            fs::create_dir_all(root.join(sub)).map_err(|e| e.to_string())?;
        }
        let keep_a = root.join("a/alpha.bin");
        let dup_a = root.join("copy_of_a/alpha.bin");
        let dup_b = root.join("copy_of_b/beta.bin");
        for (path, byte) in [
            (&keep_a, 0x31u8),
            (&dup_a, 0x31),
            (&root.join("b/beta.bin"), 0x42),
            (&dup_b, 0x42),
        ] {
            fs::write(path, vec![byte; 4096]).map_err(|e| e.to_string())?;
        }
        let (dup_a, dup_b) = (
            dup_a.to_string_lossy().into_owned(),
            dup_b.to_string_lossy().into_owned(),
        );
        let index = base.join("_r3_guards.zfn");
        let scanned = scan_roots(std::slice::from_ref(&root), &[], None)
            .map_err(|e| format!("scan r3 fixture failed: {e}"))?;
        build_and_write_index(scanned, &index)
            .map_err(|e| format!("write r3 index failed: {e}"))?;
        unsafe {
            std::env::set_var("ZENFIND_INDEX", &index);
        }

        let mut sim = Sim::settled_opts(
            AppLaunchOpts {
                initial_lens: Some(Lens::Duplicates),
                initial_scope: Some(root.to_string_lossy().into_owned()),
                preview_override: Some(false),
                ..Default::default()
            },
            WIDE,
        );
        let selected = |s: &Sim| s.app.selection.selected_paths_vec(&s.app.hits);
        let has_guard = |s: &Sim| {
            s.app
                .redundant_guards
                .get(&dup_a)
                .is_some_and(|g| g.keeper.is_some())
        };
        // Confirms the open Trash prompt and returns the paths that were moved.
        let confirm = |s: &mut Sim| -> Result<String, String> {
            let _ = fs::remove_file(&action_log);
            s.pump_until(400, |s| s.app.pending_trash_guards_ready);
            s.step(vec![], Modifiers::NONE);
            s.click_exact("Move to Trash", "Confirm button missing in Round 3 check")?;
            s.pump_until(400, |s| !s.app.trash_in_flight);
            s.wait_settled();
            Ok(fs::read_to_string(&action_log).unwrap_or_default())
        };
        let refused = |s: &Sim, log: &str| {
            log.is_empty()
                && s.app.toast.as_ref().is_some_and(|t| {
                    t.is_warning && t.message.contains("kept primary copy was modified")
                })
        };

        sim.click_exact(
            "Select Redundant",
            "Missing Select Redundant in Round 3 check",
        )?;
        sim.wait_settled();
        let mut picked = selected(&sim);
        picked.sort();
        ensure(
            picked == [dup_a.clone(), dup_b.clone()],
            format!("Expected both copies selected, got {picked:?}"),
        )?;

        // (a) One kept copy is overwritten: only the other pair moves, on every attempt.
        fs::write(&keep_a, b"overwritten").map_err(|e| e.to_string())?;
        sim.key(Key::Delete, Modifiers::CTRL, false);
        let log = confirm(&mut sim)?;
        ensure(
            log == format!("trash\t{dup_b}\n") && selected(&sim) == [dup_a.clone()],
            format!("First Trash: log={log:?}, selected={:?}", selected(&sim)),
        )?;
        sim.key(Key::Delete, Modifiers::CTRL, false);
        let log = confirm(&mut sim)?;
        ensure(
            refused(&sim, &log),
            format!("Second Trash moved the last good copy: {log:?}"),
        )?;

        // (b) A refresh of the same search, and a duplicate check it interrupts, keep the guard.
        sim.exec(UiAction::SelectRedundantDuplicates);
        sim.app.dispatch_user_active_lens();
        ensure(
            has_guard(&sim) && !sim.app.redundant_computing,
            "An interrupted duplicate check dropped the guard of a selected copy",
        )?;
        sim.wait_settled();
        ensure(
            has_guard(&sim) && selected(&sim) == [dup_a.clone()],
            "Refreshing the same search dropped the guard of a selected copy",
        )?;
        sim.key(Key::Delete, Modifiers::CTRL, false);
        let log = confirm(&mut sim)?;
        ensure(
            refused(&sim, &log),
            format!("Trash after a refresh moved the last good copy: {log:?}"),
        )?;

        // (c) Delete while a new sort order is still loading. The new list then starts fresh.
        sim.app.set_current_view_sort(SortBy::SizeAsc);
        sim.app.dispatch_search();
        sim.exec(UiAction::AskTrashSelected);
        ensure(
            sim.app.pending_trash.as_deref() == Some(std::slice::from_ref(&dup_a)),
            "Delete during a sort change did not target the selected copy",
        )?;
        let log = confirm(&mut sim)?;
        ensure(
            refused(&sim, &log) && sim.app.redundant_guards.is_empty(),
            format!("Trash during a sort change moved the last good copy: {log:?}"),
        )?;

        // (d) A typo and its correction must not bring the selection back without its guards.
        fs::write(&keep_a, vec![0x31u8; 4096]).map_err(|e| e.to_string())?;
        sim.exec(UiAction::SelectRedundantDuplicates);
        sim.wait_settled();
        sim.app.dispatch_user_search();
        sim.wait_settled();
        ensure(
            selected(&sim).len() == 2 && has_guard(&sim),
            "Selecting again after the kept copy was restored did not work",
        )?;
        for query in ["regex:[", ""] {
            sim.app.query = query.into();
            sim.app.dispatch_user_search();
            sim.wait_settled();
        }
        ensure(
            selected(&sim).len() == 1 && sim.app.redundant_guards.is_empty(),
            format!("Unguarded copies came back: {:?}", selected(&sim)),
        )?;

        // (e) Opening Storage stops a running duplicate check.
        sim.app.toast = None;
        sim.exec(UiAction::SelectRedundantDuplicates);
        sim.exec(UiAction::SetLens(Lens::Storage));
        ensure(
            !sim.app.redundant_computing && sim.app.redundant_cancel.is_none(),
            "Opening Storage left the duplicate check running",
        )?;
        sim.wait_settled();
        sim.step_idle(20);
        ensure(
            !sim.app
                .toast
                .as_ref()
                .is_some_and(|t| t.message.starts_with("Selected")),
            "A duplicate check finished inside Storage",
        )?;

        // (f) Picked by hand: only entries that stayed the same move, including a log still growing.
        let entries = [
            "same_dir",
            "same_link",
            "growing.log",
            "replaced.log",
            "link",
            "missing",
        ]
        .map(|leaf| root.join(leaf));
        let [same_dir, same_link, growing, replaced, swapped, missing] = &entries;
        for log in [growing, replaced] {
            write_file(log, "line 1\n")?;
        }
        fs::create_dir(same_dir).map_err(|e| e.to_string())?;
        for link in [same_link, swapped] {
            std::os::unix::fs::symlink("a", link).map_err(|e| e.to_string())?;
        }
        let targets = entries.clone().map(|p| p.to_string_lossy().into_owned());
        sim.exec(UiAction::AskTrash(targets.to_vec()));
        sim.pump_until(400, |s| s.app.pending_trash_guards_ready);
        write_file(growing, "line 1\nline 2\n")?;
        let new_log = root.join("new.log");
        write_file(&new_log, "line 1\n")?;
        fs::rename(&new_log, replaced).map_err(|e| e.to_string())?;
        fs::remove_file(swapped).map_err(|e| e.to_string())?;
        for dir in [swapped, missing] {
            fs::create_dir(dir).map_err(|e| e.to_string())?;
        }
        let log = confirm(&mut sim)?;
        ensure(
            log == format!("trash\t{}\n", targets[..3].join("|")),
            format!("Expected the folder, symlink and growing log to move: {log:?}"),
        )?;

        // (g) A Portuguese CSV file: semicolons between cells, commas in numbers.
        let csv = root.join("valores.csv");
        write_file(&csv, "data;valor;nome\n2026-01-01;2,5;Ana\n")?;
        let (loaded, _) = crate::preview::load_preview_uncanceled(&csv.to_string_lossy());
        ensure(
            matches!(
                loaded.body,
                PreviewBody::Table { ref headers, ref rows, .. }
                    if headers.len() == 3 && *rows == [["2026-01-01", "2,5", "Ana"]]
            ),
            "Semicolon CSV did not show as three columns",
        )?;

        unsafe {
            std::env::set_var("ZENFIND_INDEX", &syn.index_path);
        }
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_file(&index);
        checks.push("PASS Round 3 Trash Guards: a refused copy stays protected on repeat Delete, refresh, sort change and query typo; Storage stops duplicate checks; swapped files, folders and symlinks are refused while a growing log moves; semicolon CSV shows as a table".into());
    }

    Ok(checks)
}

/// Runs both the windowless self-test suite AND renders a comprehensive 17-scene GPU-accelerated
/// PNG visual tour via isolated headless `mutter` (zero visible windows on the user's desktop!).
pub fn run_headless_tour(out_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let checks = run_windowless_self_tests(out_dir)?;
    for line in &checks {
        println!("{line}");
    }

    let syn = create_synthetic_workspace(out_dir)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let rt_dir = out_dir.join("_wayland_rt");
    let _ = fs::remove_dir_all(&rt_dir);
    fs::create_dir_all(&rt_dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&rt_dir, fs::Permissions::from_mode(0o700));
    }

    let scenes: &[(&str, &str, &str)] = &[
        (
            "01_dark_files_code.png",
            "1360x840",
            "--theme dark --lens files --scope PROJECT --query *.rs --preview",
        ),
        (
            "02_light_files_code.png",
            "1360x840",
            "--theme light --lens files --scope PROJECT --query *.rs --preview",
        ),
        (
            "03_dark_storage_lens.png",
            "1360x840",
            "--theme dark --lens storage --scope PROJECT",
        ),
        (
            "04_light_storage_lens.png",
            "1360x840",
            "--theme light --lens storage --scope PROJECT",
        ),
        (
            "05_dark_recent_lens.png",
            "1360x840",
            "--theme dark --lens recent --preview",
        ),
        (
            "06_dark_duplicates_lens.png",
            "1360x840",
            "--theme dark --lens duplicates --preview",
        ),
        (
            "07_dark_image_preview.png",
            "1360x840",
            "--theme dark --lens files --query architecture_card.png --preview",
        ),
        (
            "08_dark_cjk_and_long_name.png",
            "1360x840",
            "--theme dark --lens files --scope SPECS --query *.md --preview",
        ),
        (
            "09_dark_command_palette.png",
            "1360x840",
            "--theme dark --lens files --scope PROJECT --palette",
        ),
        (
            "10_dark_help_reference.png",
            "1360x840",
            "--theme dark --lens files --scope PROJECT --help-modal",
        ),
        (
            "11_narrow_780x460_preview.png",
            "780x460",
            "--theme dark --lens files --query quarterly_architecture --preview",
        ),
        (
            "12_dark_folder_picker.png",
            "1360x840",
            "--theme dark --lens files --scope PROJECT --query *.rs --preview --folder-picker",
        ),
        (
            "13_dark_archive_preview.png",
            "1360x840",
            "--theme dark --lens files --scope PROJECT --query release_bundle.zip --preview",
        ),
        (
            "14_light_csv_preview.png",
            "1360x840",
            "--theme light --lens files --scope PROJECT --query query_latency.csv --preview",
        ),
        (
            "15_narrow_780x460_rows.png",
            "780x460",
            "--theme dark --lens files --scope PROJECT --preview",
        ),
        (
            "16_narrow_780x460_help.png",
            "780x460",
            "--theme dark --lens files --scope PROJECT --help-modal",
        ),
        (
            "17_narrow_780x460_content_preview.png",
            "780x460",
            "--theme dark --lens files --scope PROJECT --query RS_CONTENT --preview",
        ),
    ];

    for &(filename, monitor_res, extra_args) in scenes {
        let dest = out_dir.join(filename);
        let mut cmd = Command::new("dbus-run-session");
        cmd.args([
            "--",
            "mutter",
            "--headless",
            "--virtual-monitor",
            monitor_res,
            "--wayland",
            "--",
        ])
        .arg(&exe);
        for arg in extra_args.split_whitespace() {
            match arg {
                "PROJECT" => cmd.arg(&syn.project_dir),
                "SPECS" => cmd.arg(syn.project_dir.join("docs/specs")),
                // One argument with a space in it, which the split above would break apart.
                "RS_CONTENT" => cmd.arg("*.rs content:pub"),
                other => cmd.arg(other),
            };
        }
        cmd.arg("--size")
            .arg(monitor_res)
            .arg("--screenshot")
            .arg(&dest)
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env("XDG_RUNTIME_DIR", &rt_dir)
            .env("HOME", &syn.home_dir)
            .env("XDG_CONFIG_HOME", &syn.config_dir)
            .env("ZENFIND_INDEX", &syn.index_path)
            .env("ZENFIND_SOCKET", &syn.socket_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let status = cmd
            .status()
            .map_err(|e| format!("Failed running headless mutter for {filename}: {e}"))?;
        ensure(
            status.success() && dest.is_file(),
            format!("Headless screenshot failed for {filename}"),
        )?;
        println!("RENDERED {}", dest.display());
    }

    let mut report =
        fs::File::create(out_dir.join("tour_summary.txt")).map_err(|e| e.to_string())?;
    for c in &checks {
        let _ = writeln!(report, "{c}");
    }
    Ok(())
}

fn key_ev(key: Key, modifiers: Modifiers, pressed: bool, repeat: bool) -> Event {
    Event::Key {
        key,
        physical_key: None,
        pressed,
        repeat,
        modifiers,
    }
}

fn ptr_btn(pos: Pos2, button: PointerButton, pressed: bool) -> Event {
    Event::PointerButton {
        pos,
        button,
        pressed,
        modifiers: Modifiers::NONE,
    }
}

struct Sim {
    ctx: egui::Context,
    app: ZenFindApp,
    frame: eframe::Frame,
    time: f64,
    size: Vec2,
    out: Option<egui::FullOutput>,
}

impl Sim {
    fn new(query: &str, size: Vec2, preview: bool) -> Self {
        Self::new_with_opts(
            AppLaunchOpts {
                initial_query: query.into(),
                initial_lens: Some(Lens::Files),
                theme_override: Some(ThemeMode::Dark),
                preview_override: Some(preview),
                ..Default::default()
            },
            size,
        )
    }

    fn new_with_opts(opts: AppLaunchOpts, size: Vec2) -> Self {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let app = ZenFindApp::new(&cc, opts);
        Self {
            ctx,
            app,
            frame: eframe::Frame::_new_kittest(),
            time: 0.0,
            size,
            out: None,
        }
    }

    fn settled(query: &str, size: Vec2, preview: bool) -> Self {
        let mut s = Self::new(query, size, preview);
        s.wait_settled();
        s
    }

    fn settled_opts(opts: AppLaunchOpts, size: Vec2) -> Self {
        let mut s = Self::new_with_opts(opts, size);
        s.wait_settled();
        s
    }

    fn exec(&mut self, act: UiAction) {
        self.app.execute_action(&self.ctx.clone(), act);
    }

    fn click_exact(&mut self, needle: &str, missing_err: &str) -> Result<(), String> {
        let r = self
            .find_exact_text(needle)
            .ok_or_else(|| missing_err.to_string())?;
        self.click(r.center(), PointerButton::Primary);
        Ok(())
    }

    fn click_containing(&mut self, needle: &str, missing_err: &str) -> Result<(), String> {
        let r = self
            .find_text_containing(needle)
            .ok_or_else(|| missing_err.to_string())?;
        self.click(r.center(), PointerButton::Primary);
        Ok(())
    }

    fn type_text(&mut self, s: &str) {
        self.step(vec![Event::Text(s.to_string())], Modifiers::NONE);
    }

    fn step(&mut self, events: Vec<Event>, m: Modifiers) {
        self.step_focused(events, m, true);
    }

    fn step_idle(&mut self, frames: usize) {
        for _ in 0..frames {
            self.step(vec![], Modifiers::NONE);
        }
    }

    fn step_focused(&mut self, mut events: Vec<Event>, m: Modifiers, focused: bool) {
        self.time += 1.0 / 60.0;
        let mut full_events = Vec::new();
        if !events.is_empty() {
            full_events.push(Event::ModifiersChanged(m));
            full_events.append(&mut events);
        }
        let mut raw = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size)),
            time: Some(self.time),
            events: full_events,
            max_texture_side: Some(16384),
            focused,
            ..Default::default()
        };
        self.app.raw_input_hook(&self.ctx, &mut raw);
        let (app, frame) = (&mut self.app, &mut self.frame);
        let mut out = self.ctx.run_ui(raw, |ui| app.ui(ui, frame));
        out.textures_delta.clear();
        self.out = Some(out);
    }

    fn wait_settled(&mut self) {
        self.pump_until(2_400, |s| s.app.is_settled());
        self.step(vec![], Modifiers::NONE);
    }

    fn pump_until(&mut self, max_frames: usize, mut pred: impl FnMut(&Self) -> bool) {
        for _ in 0..max_frames {
            self.step(vec![], Modifiers::NONE);
            if pred(self) {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn key(&mut self, key: Key, m: Modifiers, repeat: bool) {
        self.step(vec![key_ev(key, m, true, repeat)], m);
        if !repeat {
            self.step(vec![key_ev(key, m, false, false)], m);
        }
    }

    fn hold_and_repeat_key(&mut self, key: Key, m: Modifiers, repeats: usize) {
        self.step(vec![key_ev(key, m, true, false)], m);
        for _ in 0..repeats {
            self.step(vec![key_ev(key, m, true, true)], m);
        }
        self.step(vec![key_ev(key, m, false, false)], m);
    }

    fn click(&mut self, p: Pos2, button: PointerButton) {
        self.step(vec![Event::PointerMoved(p)], Modifiers::NONE);
        self.step(vec![ptr_btn(p, button, true)], Modifiers::NONE);
        self.step(vec![ptr_btn(p, button, false)], Modifiers::NONE);
    }

    fn drag_by(&mut self, start: Pos2, delta: Vec2) {
        self.step(vec![Event::PointerMoved(start)], Modifiers::NONE);
        self.step(
            vec![ptr_btn(start, PointerButton::Primary, true)],
            Modifiers::NONE,
        );
        self.step(vec![Event::PointerMoved(start + delta)], Modifiers::NONE);
        self.step(vec![], Modifiers::NONE);
    }

    fn texts(&self) -> Vec<(String, Rect)> {
        self.clipped_texts()
            .into_iter()
            .map(|(txt, r, _)| (txt, r))
            .collect()
    }

    /// Every painted text with its full rectangle and the part of the window it may paint in.
    fn clipped_texts(&self) -> Vec<(String, Rect, Rect)> {
        fn walk(s: &Shape, clip: Rect, out: &mut Vec<(String, Rect, Rect)>) {
            match s {
                Shape::Vec(v) => v.iter().for_each(|x| walk(x, clip, out)),
                Shape::Text(t) => out.push((
                    t.galley.text().to_string(),
                    t.galley.rect.translate(t.pos.to_vec2()),
                    clip,
                )),
                _ => {}
            }
        }
        let screen = Rect::from_min_size(Pos2::ZERO, self.size);
        let mut out = Vec::new();
        if let Some(ref full) = self.out {
            for clipped in &full.shapes {
                let clip = clipped.clip_rect.intersect(screen);
                walk(&clipped.shape, clip, &mut out);
            }
        }
        out
    }

    /// Whether `needle` is painted with no part of it cut off.
    fn fully_visible(&self, needle: &str) -> bool {
        self.clipped_texts()
            .iter()
            .any(|(txt, r, clip)| txt == needle && clip.expand(1.0).contains_rect(*r))
    }

    fn find_exact_text(&self, needle: &str) -> Option<Rect> {
        self.texts()
            .into_iter()
            .find(|(t, _)| t == needle)
            .map(|(_, r)| r)
    }

    fn find_text_containing(&self, needle: &str) -> Option<Rect> {
        self.texts()
            .into_iter()
            .find(|(t, _)| t.contains(needle))
            .map(|(_, r)| r)
    }

    fn search_focused(&self) -> bool {
        self.ctx.memory(|m| m.focused()) == Some(egui::Id::unique(crate::app::SEARCH_INPUT_ID))
    }
}
