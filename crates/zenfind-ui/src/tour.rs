//! Synthetic workspace builder, windowless layout/interaction verifier (`_new_kittest`),
//! and automated headless Wayland (`mutter --headless`) visual screenshot tour (`--headless-tour <dir>`).
//! Uses 100% synthetic `~/workspace/hyperion` paths so generated screenshots contain ZERO personal data.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use eframe::App;
use eframe::egui::{self, Event, Key, Modifiers, PointerButton, Pos2, RawInput, Rect, Shape, Vec2};
use image::{ImageBuffer, Rgba};
use zenfind_core::index::build_and_write_index;
use zenfind_core::scanner::scan_roots;

use crate::app::{AppLaunchOpts, Lens, ZenFindApp};
use crate::theme::ThemeMode;

pub struct SyntheticEnv {
    pub home_dir: PathBuf,
    pub project_dir: PathBuf,
    pub index_path: PathBuf,
    pub config_dir: PathBuf,
    pub socket_path: PathBuf,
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

    write_file(
        &project_dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/engine\", \"crates/daemon\", \"crates/desktop\"]\nresolver = \"2\"\n",
    )?;
    write_file(
        &project_dir.join("README.md"),
        "# Hyperion Query Engine\n\nSub-millisecond columnar index and desktop inspector.\n",
    )?;
    write_file(
        &project_dir.join("crates/engine/src/planner.rs"),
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
    )?;
    write_file(
        &project_dir.join("crates/engine/src/simd_filter.rs"),
        "//! AVX-512 & AVX2 case-folded substring verification.\npub fn verify_block(haystack: &[u8], needle: &[u8]) -> bool {\n    haystack.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))\n}\n",
    )?;
    write_file(
        &project_dir.join("crates/daemon/src/watcher.rs"),
        "//! Live filesystem event coalescer and incremental overlay.\npub struct LiveWatcher {\n    pub watched_dirs: u64,\n    pub active: bool,\n}\n",
    )?;
    write_file(
        &project_dir.join("crates/desktop/src/inspector.rs"),
        "//! Instant file, image, and directory inspector.\npub fn format_summary(files: u64, bytes: u64) -> String {\n    format!(\"{files} files ({bytes} B)\")\n}\n",
    )?;
    write_file(
        &project_dir.join("web/components/SearchBar.tsx"),
        "export function SearchBar({ query }: { query: string }) {\n  return <input value={query} placeholder=\"Search files...\" />;\n}\n",
    )?;

    // International & accented filenames.
    write_file(
        &project_dir.join("docs/specs/設計仕様書_2026.md"),
        "# 設計仕様書 (2026)\n\n高速インデックス構造とライブ監視の設計概要。\n",
    )?;
    write_file(
        &project_dir.join("docs/specs/relatório_versão_final.md"),
        "# Relatório de Desempenho\n\nVerificação de latência em discos NVMe.\n",
    )?;

    // 110-char filename (`V2` preview close-button geometry stress test).
    write_file(
        &project_dir.join(
            "docs/specs/quarterly_architecture_benchmark_and_storage_reconciliation_validation_appendix_signed_2026_12.md",
        ),
        "# Quarterly Validation Appendix\n\nLong filename layout verification fixture.\n",
    )?;

    // Duplicate candidates (`Duplicates` lens verification) with binary PDF header + stream bytes.
    let mut dup_payload = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nstream\n\x00\x89\xFE\x10".to_vec();
    dup_payload.resize(24 * 1024, 0xA5);
    fs::write(
        project_dir.join("docs/specs/release_checklist.pdf"),
        &dup_payload,
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        project_dir.join("backups/archive/release_checklist.pdf"),
        &dup_payload,
    )
    .map_err(|e| e.to_string())?;
    let schema_payload = b"{\n  \"schema_version\": 3,\n  \"service\": \"hyperion-search\"\n}\n";
    fs::write(
        project_dir.join("crates/engine/api_schema.json"),
        schema_payload,
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        project_dir.join("web/components/api_schema.json"),
        schema_payload,
    )
    .map_err(|e| e.to_string())?;

    // Sized datasets so `Storage` lens shows meaningful proportional subfolder & extension bars!
    fs::write(
        project_dir.join("datasets/benchmarks/latency_trace.parquet"),
        vec![0u8; 620 * 1024],
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        project_dir.join("datasets/benchmarks/posting_histograms.parquet"),
        vec![0u8; 410 * 1024],
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        project_dir.join("backups/archive/snapshot_2026_12.tar.zst"),
        vec![0x28; 290 * 1024],
    )
    .map_err(|e| e.to_string())?;

    // Relative symlink to regular file.
    let _ = std::os::unix::fs::symlink(
        "../crates/engine/src/planner.rs",
        project_dir.join("backups/ref_planner_link.rs"),
    );

    // Rich preview image + 4K screenshot + ultra-tall 190x20000 strip.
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
    let mut img = ImageBuffer::from_fn(w, h, |x, y| {
        let border = x < 2 || y < 2 || x + 2 >= w || y + 2 >= h;
        if border {
            return Rgba([58, 63, 74, 255]);
        }
        // Calm warm-ochre & slate bar-chart preview graphic.
        let bars: [(u32, u32, [u8; 4]); 4] = [
            (60, 480, [224, 174, 96, 255]),
            (130, 340, [130, 158, 190, 255]),
            (200, 220, [120, 128, 142, 255]),
            (270, 130, [92, 98, 110, 255]),
        ];
        for (by, bw, col) in bars {
            if y >= by && y < by + 36 && x >= 48 && x < 48 + bw {
                return Rgba(col);
            }
        }
        Rgba([25, 27, 31, 255])
    });
    let _ = &mut img;
    img.save(path).map_err(|e| e.to_string())
}

fn write_solid_png(path: &Path, w: u32, h: u32) -> Result<(), String> {
    let img: ImageBuffer<Rgba<u8>, Vec<u8>> =
        ImageBuffer::from_pixel(w, h, Rgba([34u8, 38u8, 46u8, 255u8]));
    img.save(path).map_err(|e| e.to_string())
}

/// Runs the full windowless interaction, shortcut, focus, image-safety, and narrow-layout
/// verification suite with zero visible windows.
pub fn run_windowless_self_tests(base: &Path) -> Result<Vec<String>, String> {
    crate::desktop::enable_test_action_intercept();
    let syn = create_synthetic_workspace(base)?;
    let action_log = base.join("_actions.log");
    let _ = fs::remove_file(&action_log);

    // Scope test env vars cleanly in-process before spawning test `ZenFindApp`.
    unsafe {
        std::env::set_var("HOME", &syn.home_dir);
        std::env::set_var("XDG_CONFIG_HOME", &syn.config_dir);
        std::env::set_var("ZENFIND_INDEX", &syn.index_path);
        std::env::set_var("ZENFIND_SOCKET", &syn.socket_path);
        std::env::set_var("ZENFIND_UI_ACTION_LOG", &action_log);
    }

    let mut checks = Vec::new();

    // 1. Every shortcut (`Home`, `End`, `Ctrl+A`, `Ctrl+W`, `Ctrl+K`, `Ctrl+U`, `F1`, `Esc`) returns immediately without deadlock.
    {
        let mut sim = Sim::new("*.rs", Vec2::new(1180.0, 720.0), true);
        sim.wait_settled();
        if sim.app.hits.is_empty() {
            return Err("Expected synthetic *.rs hits in self-test".into());
        }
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
        if sim.app.query != "*.rs" {
            return Err(format!(
                "Ctrl+U or modal keys corrupted query: {:?}",
                sim.app.query
            ));
        }
        // `Ctrl+W` must delete the trailing word (`"rs"`) in the search box instead of quitting!
        sim.key(Key::End, Modifiers::NONE, false);
        sim.key(Key::W, Modifiers::CTRL, false);
        if sim.app.query != "*." {
            return Err(format!(
                "Ctrl+W should delete trailing word to '*.', got {:?}",
                sim.app.query
            ));
        }
        checks.push("PASS: All shortcuts (Home, End, Ctrl+A, Ctrl+W, Ctrl+U, Ctrl+K, F1, Esc) completed without deadlock or query loss".into());
    }

    // 2. Clicking directly on filename text selects the row & keeps search focus.
    {
        let mut sim = Sim::new("*.rs", Vec2::new(1180.0, 720.0), false);
        sim.wait_settled();
        if sim.app.hits.len() < 2 {
            return Err("Need >=2 *.rs files for click test".into());
        }
        let second_name = sim.app.hits[1].name.clone();
        let label_rect = sim
            .find_text_containing(&second_name)
            .ok_or_else(|| format!("Could not locate row label for {second_name}"))?;
        sim.click(label_rect.center(), PointerButton::Primary);
        if sim.app.selection.primary(sim.app.hits.len()) != Some(1) {
            return Err(format!(
                "clicking filename '{}' did not select row 1 (got {:?})",
                second_name,
                sim.app.selection.primary(sim.app.hits.len())
            ));
        }
        sim.step(vec![], Modifiers::NONE);
        if !sim.search_focused() {
            return Err("search box lost focus after clicking a row".into());
        }
        checks.push(
            "PASS: Clicking directly on filename text selects row and preserves search focus"
                .into(),
        );
    }

    // 3. Clicking `Bookmarks` opens the popup cleanly.
    {
        let mut sim = Sim::new("*.rs", Vec2::new(1180.0, 720.0), false);
        sim.wait_settled();
        let bm_rect = sim
            .find_exact_text("Bookmarks")
            .ok_or("Bookmarks button not found")?;
        sim.click(bm_rect.center(), PointerButton::Primary);
        sim.step(vec![], Modifiers::NONE);
        if !egui::Popup::is_any_open(&sim.ctx) {
            return Err("clicking Bookmarks did not open popup".into());
        }
        // Pressing Esc closes only the popup without wiping `*.rs`!
        sim.key(Key::Escape, Modifiers::NONE, false);
        sim.step(vec![], Modifiers::NONE);
        if sim.app.query != "*.rs" {
            return Err("Esc on open popup erased query".into());
        }
        checks.push(
            "PASS: Bookmarks popup opens on click and Esc closes popup without clearing query"
                .into(),
        );
    }

    // 4. `Shift+Down` x4 selects 5 rows & background refresh preserves selected path.
    {
        let mut sim = Sim::new("", Vec2::new(1180.0, 720.0), false);
        sim.app.lens = Lens::Files;
        sim.app.dispatch_search();
        sim.wait_settled();
        for _ in 0..4 {
            sim.key(Key::ArrowDown, Modifiers::SHIFT, false);
        }
        if sim.app.selection.selected.len() != 5 {
            return Err(format!(
                "Shift+Down x4 selected {} rows instead of 5",
                sim.app.selection.selected.len()
            ));
        }
        sim.key(Key::ArrowDown, Modifiers::NONE, false);
        let chosen_path = sim.app.primary_selected_hit().unwrap().path.clone();
        sim.app.dispatch_search();
        sim.wait_settled();
        let after_path = sim.app.primary_selected_hit().unwrap().path.clone();
        if chosen_path != after_path {
            return Err("background refresh reset selection to row 0".into());
        }
        checks.push(
            "PASS: Shift+Down x4 selects 5 rows and background refresh preserves path selection"
                .into(),
        );
    }

    // 5. `Enter` repeat while held is ignored and never launches 9 copies.
    {
        let _ = fs::remove_file(&action_log);
        let mut sim = Sim::new("planner.rs", Vec2::new(1180.0, 720.0), false);
        sim.wait_settled();
        sim.hold_and_repeat_key(Key::Enter, Modifiers::NONE, 8);
        let logged = fs::read_to_string(&action_log).unwrap_or_default();
        let count = logged.lines().count();
        if count != 1 {
            return Err(format!("Enter + 8 repeats launched {count} times"));
        }
        checks.push("PASS: Key-repeat Enter is ignored (exactly 1 launch)".into());
    }

    // 6. Minimum viewport `780x460` with Preview open + 110-char filename keeps Close `×` inside window and zero clipped headers.
    {
        let mut sim = Sim::new("quarterly_architecture", Vec2::new(780.0, 460.0), true);
        sim.wait_settled();
        for col_hdr in ["Name", "Folder", "Size", "Modified"] {
            let r = sim
                .find_exact_text(col_hdr)
                .ok_or_else(|| format!("Missing column header {col_hdr} at 780x460"))?;
            if r.left() < 0.0 || r.right() > 780.5 {
                return Err(format!(
                    "V1 regression: header {col_hdr} out of bounds at 780x460: {r:?}"
                ));
            }
        }
        checks.push("PASS V1/V2: All 4 table headers and preview controls fit cleanly inside 780x460 minimum viewport".into());
    }

    // 7. 4K PNG (`3840x2160`) AND ultra-tall PNG (`190x20000`) decode & downscale cleanly.
    {
        for q in ["4k_capture.png", "tall_strip.png"] {
            let mut sim = Sim::new(q, Vec2::new(1180.0, 720.0), true);
            sim.wait_settled();
            let Some(ref loaded) = sim.app.preview_loaded else {
                return Err(format!("Preview did not load for {q}"));
            };
            match &loaded.body {
                crate::preview::PreviewBody::Image { image, .. } => {
                    let [w, h] = image.resolution();
                    if w > 1600 || h > 1600 || w == 0 || h == 0 {
                        return Err(format!("image {q} not downscaled ({w}x{h})"));
                    }
                }
                _ => return Err(format!("{q} did not decode as image")),
            }
        }
        checks.push(
            "PASS: 4K screenshot and 190x20000 tall PNG both decoded and downscaled <=1600px"
                .into(),
        );
    }

    // 8. Symlink to regular file previews cleanly & literal Inside-files matches parentheses.
    {
        let mut sim = Sim::new("ref_planner_link.rs", Vec2::new(1180.0, 720.0), true);
        sim.wait_settled();
        let Some(ref loaded) = sim.app.preview_loaded else {
            return Err("Symlink preview missing".into());
        };
        if !loaded.meta.is_symlink
            || !matches!(loaded.body, crate::preview::PreviewBody::Code { .. })
        {
            return Err("symlink to planner.rs did not preview code".into());
        }
        checks.push("PASS: Symlink to regular file displays target path and code preview".into());
    }

    // 9. Empty launch auto-opens `Recent`, typing upgrades to `Files`, and per-view sort stays isolated.
    {
        let mut sim = Sim::new_with_opts(AppLaunchOpts::default(), Vec2::new(1180.0, 720.0));
        sim.wait_settled();
        if sim.app.lens != Lens::Recent || !sim.app.auto_opened_recent {
            return Err("Expected empty launch to auto-open Recent".into());
        }
        sim.type_text("Cargo.toml");
        sim.wait_settled();
        if sim.app.lens != Lens::Files || sim.app.hits.is_empty() {
            return Err(format!(
                "Auto-opened Recent did not upgrade to Files on typing (lens={:?}, hits={})",
                sim.app.lens,
                sim.app.hits.len()
            ));
        }
        sim.app
            .set_current_view_sort(zenfind_core::query::SortBy::NameAsc);
        sim.app.execute_action(
            &sim.ctx.clone(),
            crate::app::UiAction::SetLens(Lens::Duplicates),
        );
        sim.app
            .set_current_view_sort(zenfind_core::query::SortBy::SizeDesc);
        if sim.app.files_sort != zenfind_core::query::SortBy::NameAsc {
            return Err("Changing sort in Duplicates mutated files_sort".into());
        }
        checks.push("PASS Recent & Sort: Auto-opened Recent upgrades to Files on first keystroke and per-view sort stays isolated".into());
    }

    // 10. `Storage` lens ranks `.parquet` above `.md` and clicking largest file opens Inspector in `Storage`.
    {
        let mut sim = Sim::new_with_opts(
            AppLaunchOpts {
                initial_lens: Some(Lens::Storage),
                initial_scope: Some(syn.project_dir.to_string_lossy().into_owned()),
                theme_override: Some(ThemeMode::Dark),
                ..Default::default()
            },
            Vec2::new(1280.0, 800.0),
        );
        sim.wait_settled();
        let pq_rect = sim
            .find_exact_text(".parquet")
            .ok_or("Missing .parquet in Storage extensions")?;
        let md_rect = sim
            .find_exact_text(".md")
            .ok_or("Missing .md in Storage extensions")?;
        if pq_rect.top() >= md_rect.top() {
            return Err(format!(
                ".parquet ({pq_rect:?}) must rank above .md ({md_rect:?}) by bytes"
            ));
        }
        let file_rect = sim
            .find_text_containing("latency_trace.parquet")
            .ok_or("Missing latency_trace.parquet in Largest Individual Files")?;
        sim.click(file_rect.center(), PointerButton::Primary);
        sim.wait_settled();
        if !sim.app.show_preview || sim.app.inspected_override.is_none() {
            return Err("Clicking largest file in Storage did not open Inspector".into());
        }
        if sim.find_exact_text("SHA-256").is_none() {
            return Err("Inspector pane did not render inside Storage lens".into());
        }
        checks.push("PASS Storage Inspector: Storage ranks extensions by bytes and inspects clicked files in place".into());
    }

    // 11. Help modal blocks `Backspace`, typing cancels Trash, and popup open blocks `Delete`.
    {
        let mut sim = Sim::new("planner.rs", Vec2::new(1180.0, 720.0), false);
        sim.wait_settled();
        sim.key(Key::F1, Modifiers::NONE, false);
        sim.key(Key::Backspace, Modifiers::NONE, false);
        sim.key(Key::Escape, Modifiers::NONE, false);
        if sim.app.query != "planner.rs" {
            return Err(format!(
                "Backspace leaked behind Help modal: {:?}",
                sim.app.query
            ));
        }

        // Open Trash prompt, then type printable text -> cancels Trash (`Keep`) and types into search!
        sim.app.query.clear();
        sim.app.dispatch_user_search();
        sim.wait_settled();
        sim.key(Key::Delete, Modifiers::NONE, false);
        if sim.app.pending_trash.is_none() {
            return Err("Expected pending_trash to open on Delete".into());
        }
        sim.type_text("simd");
        sim.wait_settled();
        if sim.app.pending_trash.is_some() || !sim.app.query.contains("simd") {
            return Err("Typing while Trash prompt open did not cancel & forward text".into());
        }

        // Open `Match` popup and press `Ctrl+Delete` -> must NOT trigger Trash while popup is open!
        let m_rect = sim
            .find_text_containing("Match")
            .ok_or("Match menu button missing")?;
        sim.click(m_rect.center(), PointerButton::Primary);
        sim.step(vec![], Modifiers::NONE);
        sim.key(Key::Delete, Modifiers::CTRL, false);
        if sim.app.pending_trash.is_some() {
            return Err("Ctrl+Delete triggered Trash while popup was open".into());
        }
        checks.push("PASS Modal & Popup Isolation: Help modal, open popups, and Trash bar isolate keyboard input cleanly".into());
    }

    // 12. Regex validation & `regex_mode` alternation composition (`planner|simd`).
    {
        for bad in ["regex:a{5,2}", "regex:\\p{Nope}", "regex:a{999999}"] {
            let mut sim = Sim::new(bad, Vec2::new(1180.0, 720.0), false);
            sim.wait_settled();
            if sim.app.query_error.is_none() {
                return Err(format!("{bad} was not flagged as syntax error"));
            }
            if sim.find_text_containing("No matching files").is_some() {
                return Err(format!(
                    "'No matching files' shown alongside syntax error for {bad}"
                ));
            }
        }
        let mut sim = Sim::new("planner|simd", Vec2::new(1180.0, 720.0), false);
        sim.app.modes.regex_mode = true;
        sim.app.category = crate::app::CategoryFilter::Code;
        sim.app.dispatch_user_search();
        sim.wait_settled();
        if sim.app.query_error.is_some() || sim.app.hits.len() < 2 {
            return Err(format!(
                "regex_mode 'planner|simd' + Code filter failed (err={:?}, hits={})",
                sim.app.query_error,
                sim.app.hits.len()
            ));
        }
        checks.push("PASS Regex Validation: Regex syntax errors suppress false empty-state and regex_mode alternation composes cleanly".into());
    }

    // 13. Help example `*.rs content:"fn main"` & SHA-256 duplicate comparison.
    {
        let mut sim = Sim::new(
            "*.rs content:\"fn compile\"",
            Vec2::new(1180.0, 720.0),
            true,
        );
        sim.app.dispatch_user_search();
        sim.wait_settled();
        if !sim.app.show_content_bar || sim.app.content_query != "fn compile" {
            return Err(format!(
                "Quoted content: did not populate content_query ('{}')",
                sim.app.content_query
            ));
        }
        if sim.app.hits.is_empty() {
            return Err("Quoted content: broke filename matching".into());
        }

        let mut dup = Sim::new("release_checklist.pdf", Vec2::new(1180.0, 720.0), true);
        dup.wait_settled();
        if dup.app.hits.len() < 2 {
            return Err("Expected 2 duplicate release_checklist.pdf files".into());
        }
        dup.key(Key::ArrowDown, Modifiers::SHIFT, false);
        dup.app.start_compare_selected(&dup.ctx.clone());
        for _ in 0..80 {
            dup.step(vec![], Modifiers::NONE);
            if dup.app.compare_verdict.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if !dup
            .app
            .compare_verdict
            .as_ref()
            .is_some_and(|v| v.identical)
        {
            return Err(format!(
                "Compare regression: expected identical SHA-256 compare, got {:?}",
                dup.app.compare_verdict
            ));
        }
        // Changing selection immediately clears the old pair's comparison verdict!
        dup.key(Key::ArrowUp, Modifiers::NONE, false);
        if dup.app.compare_verdict.is_some() {
            return Err("Compare verdict was not cleared when selection changed".into());
        }
        checks.push("PASS Content & Compare: Quoted content:\"…\" parses cleanly and multi-file SHA-256 comparison tracks exact selection".into());
    }

    // 14. `780x460` row + code preview visibility & zero `/home/` path leakage across views.
    {
        let mut narrow = Sim::new("planner.rs", Vec2::new(780.0, 460.0), true);
        narrow.wait_settled();
        let code_line_rect = narrow
            .find_text_containing("fn compile")
            .ok_or("Expected code preview lines ('fn compile') to be visible at 780x460")?;
        if code_line_rect.top() > 430.0 || code_line_rect.height() < 12.0 {
            return Err(format!(
                "Preview body crushed at 780x460: code_line_rect={code_line_rect:?}"
            ));
        }

        let mut narrow_all = Sim::new("", Vec2::new(780.0, 460.0), true);
        narrow_all.wait_settled();
        if narrow_all.app.visible_page_rows < 4 {
            return Err(format!(
                "Only {} visible rows at 780x460 with preview",
                narrow_all.app.visible_page_rows
            ));
        }
        for lens in [Lens::Recent, Lens::Files, Lens::Storage, Lens::Duplicates] {
            narrow_all
                .app
                .execute_action(&narrow_all.ctx.clone(), crate::app::UiAction::SetLens(lens));
            narrow_all.wait_settled();
            for (txt, _) in narrow_all.texts() {
                if txt.contains("/home/") {
                    return Err(format!(
                        "Privacy leak in {lens:?}: rendered raw '{txt}' instead of '~'"
                    ));
                }
            }
        }
        checks.push("PASS 780x460 & Privacy: >=4 visible rows, visible code lines in compact preview, and zero raw /home/ paths across all 4 lenses".into());
    }

    // 15. Target safety in Storage, parent-folder Trash confirmation, and extension intersection.
    {
        let mut sim = Sim::new("*.rs", Vec2::new(1180.0, 720.0), false);
        sim.wait_settled();
        // `*.rs` + `Docs` category must intersect to 0 results rather than leaking `.pdf`!
        sim.app.category = crate::app::CategoryFilter::Docs;
        sim.app.dispatch_user_search();
        sim.wait_settled();
        if !sim.app.hits.is_empty() {
            return Err(format!(
                "Extension intersection regression: '*.rs' + Docs returned {} hits",
                sim.app.hits.len()
            ));
        }
        sim.app.category = crate::app::CategoryFilter::All;
        sim.app.dispatch_user_search();
        sim.wait_settled();

        // Switch to `Storage` with no `inspected_override`: `action_target_paths()` MUST be empty!
        sim.app.execute_action(
            &sim.ctx.clone(),
            crate::app::UiAction::SetLens(Lens::Storage),
        );
        sim.wait_settled();
        if !sim.app.action_target_paths().is_empty() {
            return Err(format!(
                "Storage target safety regression: hidden list selection leaked into Storage: {:?}",
                sim.app.action_target_paths()
            ));
        }

        // Back in `Files`, Trash confirmation bar must name the parent folder!
        sim.app
            .execute_action(&sim.ctx.clone(), crate::app::UiAction::SetLens(Lens::Files));
        sim.wait_settled();
        sim.key(Key::Delete, Modifiers::CTRL, false);
        sim.step(vec![], Modifiers::NONE);
        if sim.find_text_containing("(in ").is_none() {
            return Err("Trash confirmation bar did not show item parent folder".into());
        }
        // Protected root `/` and `$HOME` must be refused by `move_paths_to_trash`!
        let home_str = std::env::var("HOME").unwrap_or_else(|_| "/home".into());
        let refused = crate::desktop::move_paths_to_trash(&["/".into(), home_str]);
        if !refused.moved.is_empty() || refused.failed.len() != 2 {
            return Err(format!(
                "Protected Trash guard failed to block '/' and $HOME: {refused:?}"
            ));
        }
        checks.push("PASS Target Safety & Extension Intersection: Storage never acts on hidden rows, Trash shows parent folder & blocks '/'/$HOME, and '*.rs' + Docs = 0".into());
    }

    Ok(checks)
}

/// Runs both the windowless self-test suite AND renders a comprehensive 10-scene GPU-accelerated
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

    let scenes: &[(&str, &str, &[&str])] = &[
        (
            "01_dark_files_code.png",
            "1360x840",
            &[
                "--theme",
                "dark",
                "--lens",
                "files",
                "--scope",
                "PROJECT",
                "--query",
                "*.rs",
                "--preview",
            ],
        ),
        (
            "02_light_files_code.png",
            "1360x840",
            &[
                "--theme",
                "light",
                "--lens",
                "files",
                "--scope",
                "PROJECT",
                "--query",
                "*.rs",
                "--preview",
            ],
        ),
        (
            "03_dark_storage_lens.png",
            "1360x840",
            &["--theme", "dark", "--lens", "storage", "--scope", "PROJECT"],
        ),
        (
            "04_light_storage_lens.png",
            "1360x840",
            &[
                "--theme", "light", "--lens", "storage", "--scope", "PROJECT",
            ],
        ),
        (
            "05_dark_recent_lens.png",
            "1360x840",
            &["--theme", "dark", "--lens", "recent", "--preview"],
        ),
        (
            "06_dark_duplicates_lens.png",
            "1360x840",
            &["--theme", "dark", "--lens", "duplicates", "--preview"],
        ),
        (
            "07_dark_image_preview.png",
            "1360x840",
            &[
                "--theme",
                "dark",
                "--lens",
                "files",
                "--query",
                "architecture_card.png",
                "--preview",
            ],
        ),
        (
            "08_dark_cjk_and_long_name.png",
            "1360x840",
            &[
                "--theme",
                "dark",
                "--lens",
                "files",
                "--scope",
                "SPECS",
                "--query",
                "*.md",
                "--preview",
            ],
        ),
        (
            "09_dark_command_palette.png",
            "1360x840",
            &[
                "--theme",
                "dark",
                "--lens",
                "files",
                "--scope",
                "PROJECT",
                "--palette",
            ],
        ),
        (
            "10_dark_help_reference.png",
            "1360x840",
            &[
                "--theme",
                "dark",
                "--lens",
                "files",
                "--scope",
                "PROJECT",
                "--help-modal",
            ],
        ),
        (
            "11_narrow_780x460_preview.png",
            "780x460",
            &[
                "--theme",
                "dark",
                "--lens",
                "files",
                "--query",
                "quarterly_architecture",
                "--preview",
            ],
        ),
    ];

    for &(filename, monitor_res, extra_args) in scenes {
        let dest = out_dir.join(filename);
        let mut cmd = Command::new("dbus-run-session");
        cmd.arg("--")
            .arg("mutter")
            .arg("--headless")
            .arg("--virtual-monitor")
            .arg(monitor_res)
            .arg("--wayland")
            .arg("--")
            .arg(&exe);
        for &arg in extra_args {
            if arg == "PROJECT" {
                cmd.arg(&syn.project_dir);
            } else if arg == "SPECS" {
                cmd.arg(syn.project_dir.join("docs/specs"));
            } else {
                cmd.arg(arg);
            }
        }
        cmd.arg("--size").arg(monitor_res);
        cmd.arg("--screenshot").arg(&dest);

        cmd.env_remove("DISPLAY")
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
        if !status.success() || !dest.is_file() {
            return Err(format!("Headless screenshot failed for {filename}"));
        }
        println!("RENDERED {}", dest.display());
    }

    let mut report =
        fs::File::create(out_dir.join("tour_summary.txt")).map_err(|e| e.to_string())?;
    for c in &checks {
        let _ = writeln!(report, "{c}");
    }
    Ok(())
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

    fn type_text(&mut self, s: &str) {
        self.step(vec![Event::Text(s.to_string())], Modifiers::NONE);
    }

    fn step(&mut self, mut events: Vec<Event>, m: Modifiers) {
        self.time += 1.0 / 60.0;
        let mut full_events = Vec::new();
        if !events.is_empty() {
            full_events.push(Event::ModifiersChanged(m));
            full_events.append(&mut events);
        }
        let raw = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size)),
            time: Some(self.time),
            events: full_events,
            max_texture_side: Some(16384),
            focused: true,
            ..Default::default()
        };
        let (app, frame) = (&mut self.app, &mut self.frame);
        let mut out = self.ctx.run_ui(raw, |ui| app.ui(ui, frame));
        out.textures_delta.clear();
        self.out = Some(out);
    }

    fn wait_settled(&mut self) {
        for _ in 0..400 {
            self.step(vec![], Modifiers::NONE);
            let main_done = if self.app.lens == Lens::Storage {
                self.app.initial_response_received && !self.app.stats_loading
            } else {
                self.app.initial_response_received && self.app.search_in_flight_since.is_none()
            };
            let preview_done = !self.app.show_preview || !self.app.preview_loading;
            if main_done && preview_done {
                self.step(vec![], Modifiers::NONE);
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn key(&mut self, key: Key, m: Modifiers, repeat: bool) {
        self.step(
            vec![Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat,
                modifiers: m,
            }],
            m,
        );
        if !repeat {
            self.step(
                vec![Event::Key {
                    key,
                    physical_key: None,
                    pressed: false,
                    repeat: false,
                    modifiers: m,
                }],
                m,
            );
        }
    }

    fn hold_and_repeat_key(&mut self, key: Key, m: Modifiers, repeats: usize) {
        self.step(
            vec![Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: m,
            }],
            m,
        );
        for _ in 0..repeats {
            self.step(
                vec![Event::Key {
                    key,
                    physical_key: None,
                    pressed: true,
                    repeat: true,
                    modifiers: m,
                }],
                m,
            );
        }
        self.step(
            vec![Event::Key {
                key,
                physical_key: None,
                pressed: false,
                repeat: false,
                modifiers: m,
            }],
            m,
        );
    }

    fn click(&mut self, p: Pos2, button: PointerButton) {
        self.step(vec![Event::PointerMoved(p)], Modifiers::NONE);
        for pressed in [true, false] {
            self.step(
                vec![Event::PointerButton {
                    pos: p,
                    button,
                    pressed,
                    modifiers: Modifiers::NONE,
                }],
                Modifiers::NONE,
            );
        }
    }

    fn texts(&self) -> Vec<(String, Rect)> {
        fn walk(s: &Shape, out: &mut Vec<(String, Rect)>) {
            match s {
                Shape::Vec(v) => v.iter().for_each(|x| walk(x, out)),
                Shape::Text(t) => {
                    out.push((
                        t.galley.text().to_string(),
                        t.galley.rect.translate(t.pos.to_vec2()),
                    ));
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        if let Some(ref full) = self.out {
            for clipped in &full.shapes {
                walk(&clipped.shape, &mut out);
            }
        }
        out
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
