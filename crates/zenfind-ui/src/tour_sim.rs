//! Synthetic fixture builder, windowless `Sim` harness, and headless Wayland tour runner for `zenfind-ui`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use eframe::App;
use eframe::egui::{
    self, Color32, ColorImage, Event, Key, Modifiers, PointerButton, Pos2, RawInput, Rect, Shape,
    Vec2,
};
use zenfind_core::index::build_and_write_index;
use zenfind_core::scanner::scan_roots;

use crate::app::{AppLaunchOpts, Lens, UiAction, ZenFindApp};
use crate::theme::ThemeMode;

pub struct SyntheticEnv {
    pub home_dir: PathBuf,
    pub project_dir: PathBuf,
    pub index_path: PathBuf,
    pub config_dir: PathBuf,
    pub socket_path: PathBuf,
}

pub(super) fn ensure(cond: bool, msg: impl Into<String>) -> Result<(), String> {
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

pub(super) fn write_file(path: &Path, content: &str) -> Result<(), String> {
    fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))
}

pub(super) fn write_chart_png(path: &Path, w: u32, h: u32) -> Result<(), String> {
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

pub(super) fn write_solid_png(path: &Path, w: u32, h: u32) -> Result<(), String> {
    let cimg = ColorImage::filled([w as usize, h as usize], Color32::from_rgb(34, 38, 46));
    crate::save_rgba_png(path, &cimg).map_err(|e| e.to_string())
}

pub(super) fn write_minimal_zip(path: &Path) -> Result<(), String> {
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

pub(super) fn write_minimal_tar_gz(path: &Path, first_entry_bytes: usize) -> Result<(), String> {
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

/// Runs both the windowless self-test suite AND renders a comprehensive 17-scene GPU-accelerated
/// PNG visual tour via isolated headless `mutter` (zero visible windows on the user's desktop!).
pub fn run_headless_tour(out_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let checks = super::run_windowless_self_tests(out_dir)?;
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

pub(super) fn key_ev(key: Key, modifiers: Modifiers, pressed: bool, repeat: bool) -> Event {
    Event::Key {
        key,
        physical_key: None,
        pressed,
        repeat,
        modifiers,
    }
}

pub(super) fn ptr_btn(pos: Pos2, button: PointerButton, pressed: bool) -> Event {
    Event::PointerButton {
        pos,
        button,
        pressed,
        modifiers: Modifiers::NONE,
    }
}

pub(super) struct Sim {
    pub(super) ctx: egui::Context,
    pub(super) app: ZenFindApp,
    pub(super) frame: eframe::Frame,
    pub(super) time: f64,
    pub(super) size: Vec2,
    pub(super) out: Option<egui::FullOutput>,
}

impl Sim {
    pub(super) fn new(query: &str, size: Vec2, preview: bool) -> Self {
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

    pub(super) fn new_with_opts(opts: AppLaunchOpts, size: Vec2) -> Self {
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

    pub(super) fn settled(query: &str, size: Vec2, preview: bool) -> Self {
        let mut s = Self::new(query, size, preview);
        s.wait_settled();
        s
    }

    pub(super) fn settled_opts(opts: AppLaunchOpts, size: Vec2) -> Self {
        let mut s = Self::new_with_opts(opts, size);
        s.wait_settled();
        s
    }

    pub(super) fn exec(&mut self, act: UiAction) {
        self.app.execute_action(&self.ctx.clone(), act);
    }

    pub(super) fn click_exact(&mut self, needle: &str, missing_err: &str) -> Result<(), String> {
        let r = self
            .find_exact_text(needle)
            .ok_or_else(|| missing_err.to_string())?;
        self.click(r.center(), PointerButton::Primary);
        Ok(())
    }

    pub(super) fn click_containing(
        &mut self,
        needle: &str,
        missing_err: &str,
    ) -> Result<(), String> {
        let r = self
            .find_text_containing(needle)
            .ok_or_else(|| missing_err.to_string())?;
        self.click(r.center(), PointerButton::Primary);
        Ok(())
    }

    pub(super) fn type_text(&mut self, s: &str) {
        self.step(vec![Event::Text(s.to_string())], Modifiers::NONE);
    }

    pub(super) fn step(&mut self, events: Vec<Event>, m: Modifiers) {
        self.step_focused(events, m, true);
    }

    pub(super) fn step_idle(&mut self, frames: usize) {
        for _ in 0..frames {
            self.step(vec![], Modifiers::NONE);
        }
    }

    pub(super) fn step_focused(&mut self, mut events: Vec<Event>, m: Modifiers, focused: bool) {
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

    pub(super) fn wait_settled(&mut self) {
        self.pump_until(2_400, |s| s.app.is_settled());
        self.step(vec![], Modifiers::NONE);
    }

    pub(super) fn pump_until(&mut self, max_frames: usize, mut pred: impl FnMut(&Self) -> bool) {
        for _ in 0..max_frames {
            self.step(vec![], Modifiers::NONE);
            if pred(self) {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub(super) fn key(&mut self, key: Key, m: Modifiers, repeat: bool) {
        self.step(vec![key_ev(key, m, true, repeat)], m);
        if !repeat {
            self.step(vec![key_ev(key, m, false, false)], m);
        }
    }

    pub(super) fn hold_and_repeat_key(&mut self, key: Key, m: Modifiers, repeats: usize) {
        self.step(vec![key_ev(key, m, true, false)], m);
        for _ in 0..repeats {
            self.step(vec![key_ev(key, m, true, true)], m);
        }
        self.step(vec![key_ev(key, m, false, false)], m);
    }

    pub(super) fn click(&mut self, p: Pos2, button: PointerButton) {
        self.step(vec![Event::PointerMoved(p)], Modifiers::NONE);
        self.step(vec![ptr_btn(p, button, true)], Modifiers::NONE);
        self.step(vec![ptr_btn(p, button, false)], Modifiers::NONE);
    }

    pub(super) fn drag_by(&mut self, start: Pos2, delta: Vec2) {
        self.step(vec![Event::PointerMoved(start)], Modifiers::NONE);
        self.step(
            vec![ptr_btn(start, PointerButton::Primary, true)],
            Modifiers::NONE,
        );
        self.step(vec![Event::PointerMoved(start + delta)], Modifiers::NONE);
        self.step(vec![], Modifiers::NONE);
    }

    pub(super) fn texts(&self) -> Vec<(String, Rect)> {
        self.clipped_texts()
            .into_iter()
            .map(|(txt, r, _)| (txt, r))
            .collect()
    }

    /// Every painted text with its full rectangle and the part of the window it may paint in.
    pub(super) fn clipped_texts(&self) -> Vec<(String, Rect, Rect)> {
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
    pub(super) fn fully_visible(&self, needle: &str) -> bool {
        self.clipped_texts()
            .iter()
            .any(|(txt, r, clip)| txt == needle && clip.expand(1.0).contains_rect(*r))
    }

    pub(super) fn find_exact_text(&self, needle: &str) -> Option<Rect> {
        self.texts()
            .into_iter()
            .find(|(t, _)| t == needle)
            .map(|(_, r)| r)
    }

    pub(super) fn find_text_containing(&self, needle: &str) -> Option<Rect> {
        self.texts()
            .into_iter()
            .find(|(t, _)| t.contains(needle))
            .map(|(_, r)| r)
    }

    pub(super) fn search_focused(&self) -> bool {
        self.ctx.memory(|m| m.focused()) == Some(egui::Id::unique(crate::app::SEARCH_INPUT_ID))
    }
}
