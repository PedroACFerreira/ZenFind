//! `zenfind-ui` — Native, calm, sub-millisecond desktop file & storage finder.

mod app;
mod desktop;
#[cfg_attr(
    not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )),
    path = "drag_out_unsupported.rs"
)]
mod drag_out;
mod input;
mod model;
mod preview;
mod selection;
mod sha256;
mod store;
mod theme;
#[cfg(all(unix, any(test, feature = "ui-tour")))]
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
    let mut w = std::io::BufWriter::new(fs::File::create(path)?);
    let [width, height] = img.resolution();
    preview::write_rgba_png(&mut w, img.as_raw(), width as u32, height as u32)
        .map_err(std::io::Error::other)?;
    // Dropping the writer would hide a full disk.
    std::io::Write::flush(&mut w)
}

const TOUR_HELP: &str = if cfg!(all(unix, any(test, feature = "ui-tour"))) {
    "
      --headless-tour <DIR>    Run self-tests and render headless screenshot tour into <DIR>
      --self-test [DIR]        Run windowless UI regression self-tests only"
} else {
    ""
};

fn print_help() {
    println!(
        "\
zenfind-ui {} — Instant desktop file & storage finder

USAGE:
  zenfind-ui [OPTIONS]

OPTIONS:
  -q, --query <QUERY>          Initial search query
      --scope <DIR>            Initial folder scope
      --lens <VIEW>            Initial view: files, storage, recent, duplicates
      --theme <MODE>           Theme override: dark, light, system
      --preview                Open with Preview & Inspector pane visible
      --size <WxH>             Initial window inner size (e.g. 1360x840)
      --screenshot <PATH>      Save PNG screenshot once loaded and exit{TOUR_HELP}
  -h, --help                   Print help and exit
  -V, --version                Print version and exit",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_lens_arg(s: &str) -> Option<Lens> {
    [
        ("files", Lens::Files),
        ("search", Lens::Files),
        ("storage", Lens::Storage),
        ("stats", Lens::Storage),
        ("recent", Lens::Recent),
        ("duplicates", Lens::Duplicates),
        ("dupes", Lens::Duplicates),
    ]
    .into_iter()
    .find_map(|(k, v)| s.eq_ignore_ascii_case(k).then_some(v))
}

fn parse_size_arg(s: &str) -> Option<[f32; 2]> {
    let (w, h) = s.split_once('x').or_else(|| s.split_once('X'))?;
    let (wf, hf) = (w.parse::<f32>().ok()?, h.parse::<f32>().ok()?);
    ((320.0..=7680.0).contains(&wf) && (240.0..=4320.0).contains(&hf)).then_some([wf, hf])
}

/// The index only knows full paths, so `--scope .` means the folder the command ran in.
fn absolute_scope(dir: &str) -> String {
    if dir.is_empty() || dir.starts_with('~') {
        return dir.to_string();
    }
    // Rebuilding from the parts drops `.` and a trailing slash.
    std::path::absolute(dir).map_or_else(
        |_| dir.to_string(),
        |p| {
            p.components()
                .collect::<PathBuf>()
                .to_string_lossy()
                .into_owned()
        },
    )
}

fn bad_arg(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("zenfind-ui: {msg}");
    ExitCode::from(2)
}

fn take_os_arg<'a>(
    args: &'a [std::ffi::OsString],
    i: &mut usize,
    missing_msg: &str,
) -> Result<&'a std::ffi::OsStr, ExitCode> {
    let val = args.get(*i + 1).ok_or_else(|| bad_arg(missing_msg))?;
    *i += 1;
    Ok(val.as_os_str())
}

fn main() -> ExitCode {
    try_main().unwrap_or_else(|code| code)
}

fn try_main() -> Result<ExitCode, ExitCode> {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            libc::mallopt(libc::M_ARENA_MAX, 2);
        }
    }

    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let mut launch = AppLaunchOpts::default();
    let mut explicit_size = None;
    #[cfg(all(unix, any(test, feature = "ui-tour")))]
    let (mut headless_tour_dir, mut self_test_dir) = (None, None::<(PathBuf, bool)>);

    let mut i = 0;
    while i < args.len() {
        let arg_lossy = args[i].to_string_lossy();
        match arg_lossy.as_ref() {
            "-h" | "--help" => {
                print_help();
                return Ok(ExitCode::SUCCESS);
            }
            "-V" | "--version" => {
                println!("zenfind-ui {}", env!("CARGO_PKG_VERSION"));
                return Ok(ExitCode::SUCCESS);
            }
            "-q" | "--query" => {
                launch.initial_query = take_os_arg(&args, &mut i, "--query requires a value")?
                    .to_string_lossy()
                    .into_owned();
            }
            "--scope" => {
                let dir = take_os_arg(&args, &mut i, "--scope requires a directory path")?;
                launch.initial_scope = Some(absolute_scope(&dir.to_string_lossy()));
            }
            "--lens" => {
                let v = take_os_arg(
                    &args,
                    &mut i,
                    "--lens requires files|storage|recent|duplicates",
                )?
                .to_string_lossy();
                launch.initial_lens = Some(parse_lens_arg(&v).ok_or_else(|| {
                    bad_arg(format!(
                        "unknown --lens '{v}' (expected files, storage, recent, or duplicates)"
                    ))
                })?);
            }
            "--theme" => {
                let v = take_os_arg(&args, &mut i, "--theme requires dark|light|system")?
                    .to_string_lossy();
                launch.theme_override = Some(ThemeMode::from_str_opt(&v).ok_or_else(|| {
                    bad_arg(format!(
                        "invalid --theme '{v}' (expected dark, light, or system)"
                    ))
                })?);
            }
            "--preview" => launch.preview_override = Some(true),
            "--help-modal" => launch.open_help = true,
            "--palette" => launch.open_palette = true,
            "--folder-picker" => launch.open_folder_picker = true,
            "--size" => {
                let v = take_os_arg(&args, &mut i, "--size requires WxH (e.g. 1360x840)")?
                    .to_string_lossy();
                let sz = parse_size_arg(&v)
                    .ok_or_else(|| bad_arg(format!("invalid --size '{v}' (expected WxH)")))?;
                explicit_size = Some(sz);
                launch.cli_size_override = Some(sz);
            }
            "--screenshot" => {
                let v = take_os_arg(&args, &mut i, "--screenshot requires an output PNG path")?;
                launch.screenshot_out = Some(PathBuf::from(v));
            }
            #[cfg(not(all(unix, any(test, feature = "ui-tour"))))]
            "--headless-tour" | "--self-test" => {
                return Err(bad_arg(format!(
                    "'{arg_lossy}' needs a build with `cargo build --release -p zenfind-ui --features ui-tour`"
                )));
            }
            #[cfg(all(unix, any(test, feature = "ui-tour")))]
            "--headless-tour" => {
                let v = take_os_arg(
                    &args,
                    &mut i,
                    "--headless-tour requires an output directory",
                )?;
                headless_tour_dir = Some(PathBuf::from(v));
            }
            #[cfg(all(unix, any(test, feature = "ui-tour")))]
            "--self-test" => {
                if let Some(next) = args.get(i + 1)
                    && !next.to_string_lossy().starts_with('-')
                {
                    i += 1;
                    self_test_dir = Some((PathBuf::from(next), false));
                } else {
                    self_test_dir = Some((tour::default_scratch_dir(), true));
                }
            }
            other => {
                return Err(bad_arg(format!(
                    "unrecognized option '{other}' (run zenfind-ui --help)"
                )));
            }
        }
        i += 1;
    }

    #[cfg(all(unix, any(test, feature = "ui-tour")))]
    {
        if self_test_dir.is_none() && args.iter().any(|a| a == "--self-test") {
            self_test_dir = Some((tour::default_scratch_dir(), true));
        }
        if let Some(code) = tour::run_requested(self_test_dir, headless_tour_dir) {
            return Ok(code);
        }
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

    Ok(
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
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relative_scope_becomes_a_full_path() {
        let cwd = std::env::current_dir()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(absolute_scope("."), cwd);
        assert_eq!(
            absolute_scope("src/"),
            std::path::Path::new(&cwd).join("src").to_string_lossy()
        );
        #[cfg(unix)]
        for same in ["/", "/w/docs", "~/docs", ""] {
            assert_eq!(absolute_scope(same), same);
        }
        #[cfg(windows)]
        for same in [r"C:\", r"C:\w\docs", "~/docs", ""] {
            assert_eq!(absolute_scope(same), same);
        }
    }

    #[cfg(unix)]
    #[test]
    fn windowless_ui_regression_suite() {
        desktop::enable_test_action_intercept();
        let base = tour::default_scratch_dir();
        let res = tour::run_windowless_self_tests(&base);
        let _ = fs::remove_dir_all(&base);
        let checks = res.expect("all windowless UI regression checks must pass");
        assert!(checks.len() >= 20);
    }
}
