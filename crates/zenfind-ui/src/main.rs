//! `zenfind-ui` — Native, calm, sub-millisecond Linux desktop file & storage finder.

mod app;
mod desktop;
mod input;
mod preview;
mod selection;
mod store;
mod theme;
mod tour;
mod view_inspector;
mod view_modals;
mod view_shell;
mod view_storage;
mod widgets;
mod worker;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use eframe::egui::{self, ColorImage};

use crate::app::{AppLaunchOpts, Lens, ZenFindApp};
use crate::store::load_prefs;
use crate::theme::ThemeMode;

pub fn save_rgba_png(path: &Path, img: &ColorImage) -> std::io::Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let file = fs::File::create(path)?;
    let w = std::io::BufWriter::new(file);
    let res = img.resolution();
    let mut encoder = png::Encoder::new(w, res[0] as u32, res[1] as u32);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(std::io::Error::other)?;
    writer
        .write_image_data(img.as_raw())
        .map_err(std::io::Error::other)
}

fn print_help() {
    println!(
        "\
zenfind-ui {} — Instant desktop file & storage finder for Linux

USAGE:
  zenfind-ui [OPTIONS]

OPTIONS:
  -q, --query <QUERY>          Initial search query
      --scope <DIR>            Initial folder scope
      --lens <VIEW>            Initial view: files, storage, recent, duplicates
      --theme <MODE>           Theme override: dark, light, system
      --preview                Open with Preview & Inspector pane visible
      --size <WxH>             Initial window inner size (e.g. 1360x840)
      --screenshot <PATH>      Save PNG screenshot once loaded and exit
      --headless-tour <DIR>    Run self-tests and render headless screenshot tour into <DIR>
      --self-test <DIR>        Run windowless UI regression self-tests only
  -h, --help                   Print help and exit
  -V, --version                Print version and exit",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_lens_arg(s: &str) -> Option<Lens> {
    if s.eq_ignore_ascii_case("files") || s.eq_ignore_ascii_case("search") {
        Some(Lens::Files)
    } else if s.eq_ignore_ascii_case("storage") || s.eq_ignore_ascii_case("stats") {
        Some(Lens::Storage)
    } else if s.eq_ignore_ascii_case("recent") {
        Some(Lens::Recent)
    } else if s.eq_ignore_ascii_case("duplicates") || s.eq_ignore_ascii_case("dupes") {
        Some(Lens::Duplicates)
    } else {
        None
    }
}

fn parse_size_arg(s: &str) -> Option<[f32; 2]> {
    let (w, h) = s.split_once('x').or_else(|| s.split_once('X'))?;
    let wf: f32 = w.parse().ok()?;
    let hf: f32 = h.parse().ok()?;
    if (320.0..=7680.0).contains(&wf) && (240.0..=4320.0).contains(&hf) {
        Some([wf, hf])
    } else {
        None
    }
}

fn main() -> ExitCode {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut launch = AppLaunchOpts::default();
    let mut explicit_size: Option<[f32; 2]> = None;
    let mut headless_tour_dir: Option<PathBuf> = None;
    let mut self_test_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("zenfind-ui {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "-q" | "--query" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("zenfind-ui: --query requires a value");
                    return ExitCode::from(2);
                };
                i += 1;
                launch.initial_query = val.clone();
            }
            "--scope" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("zenfind-ui: --scope requires a directory path");
                    return ExitCode::from(2);
                };
                i += 1;
                launch.initial_scope = Some(val.clone());
            }
            "--lens" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("zenfind-ui: --lens requires files|storage|recent|duplicates");
                    return ExitCode::from(2);
                };
                let Some(lens) = parse_lens_arg(val) else {
                    eprintln!(
                        "zenfind-ui: unknown --lens '{val}' (expected files, storage, recent, or duplicates)"
                    );
                    return ExitCode::from(2);
                };
                i += 1;
                launch.initial_lens = Some(lens);
            }
            "--theme" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("zenfind-ui: --theme requires dark|light|system");
                    return ExitCode::from(2);
                };
                let Some(mode) = ThemeMode::from_str_opt(val) else {
                    eprintln!(
                        "zenfind-ui: invalid --theme '{val}' (expected dark, light, or system)"
                    );
                    return ExitCode::from(2);
                };
                i += 1;
                launch.theme_override = Some(mode);
            }
            "--preview" => launch.preview_override = Some(true),
            "--help-modal" => launch.open_help = true,
            "--palette" => launch.open_palette = true,
            "--size" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("zenfind-ui: --size requires WxH (e.g. 1360x840)");
                    return ExitCode::from(2);
                };
                let Some(sz) = parse_size_arg(val) else {
                    eprintln!("zenfind-ui: invalid --size '{val}' (expected WxH)");
                    return ExitCode::from(2);
                };
                i += 1;
                explicit_size = Some(sz);
                launch.cli_size_override = Some(sz);
            }
            "--screenshot" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("zenfind-ui: --screenshot requires an output PNG path");
                    return ExitCode::from(2);
                };
                i += 1;
                launch.screenshot_out = Some(PathBuf::from(val));
            }
            "--headless-tour" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("zenfind-ui: --headless-tour requires an output directory");
                    return ExitCode::from(2);
                };
                i += 1;
                headless_tour_dir = Some(PathBuf::from(val));
            }
            "--self-test" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("zenfind-ui: --self-test requires a scratch directory");
                    return ExitCode::from(2);
                };
                i += 1;
                self_test_dir = Some(PathBuf::from(val));
            }
            other => {
                eprintln!("zenfind-ui: unrecognized option '{other}' (run zenfind-ui --help)");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if let Some(dir) = self_test_dir {
        desktop::enable_test_action_intercept();
        return match tour::run_windowless_self_tests(&dir) {
            Ok(lines) => {
                for l in lines {
                    println!("{l}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("SELF-TEST FAILED: {e}");
                ExitCode::FAILURE
            }
        };
    }

    if let Some(dir) = headless_tour_dir {
        desktop::enable_test_action_intercept();
        return match tour::run_headless_tour(&dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("HEADLESS TOUR FAILED: {e}");
                ExitCode::FAILURE
            }
        };
    }

    let prefs = load_prefs();
    let initial_size = explicit_size.unwrap_or([prefs.window_w, prefs.window_h]);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("ZenFind")
            .with_app_id("zenfind")
            .with_inner_size(initial_size)
            .with_min_inner_size([780.0, 460.0]),
        ..Default::default()
    };

    match eframe::run_native(
        "ZenFind",
        options,
        Box::new(move |cc| Ok(Box::new(ZenFindApp::new(cc, launch)))),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("zenfind-ui error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windowless_ui_regression_suite() {
        desktop::enable_test_action_intercept();
        let root = std::env::var("TMPDIR")
            .ok()
            .filter(|s| !s.is_empty() && s != "/tmp" && !s.starts_with("/tmp/"))
            .map(PathBuf::from)
            .unwrap_or_else(zenfind_core::paths::user_cache_dir);
        let base = root.join(format!("zenfind_ui_test_{}", std::process::id()));
        let res = tour::run_windowless_self_tests(&base);
        let _ = fs::remove_dir_all(&base);
        let checks = res.expect("all windowless UI regression checks must pass");
        assert!(checks.len() >= 14);
    }
}
