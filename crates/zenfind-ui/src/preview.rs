//! Safe, non-blocking Inspector & Preview loader (`lstat` first, symlink target resolution,
//! EXIF-oriented multi-format downscaled image decoding up to 64 MP, streaming deep-line
//! windowing up to 64 MiB, UTF-8/UTF-16 support, and 4-tone muted syntax coloring).

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use eframe::egui::{self, ColorImage, text::LayoutJob};
use image::imageops::FilterType;
use image::{DynamicImage, ImageDecoder, ImageReader};
use zenfind_core::search::DirStats;

use crate::theme::{Theme, mono_sm};

const MAX_IMAGE_PIXELS: u64 = 64_000_000;
const MAX_TEXTURE_SIDE: u32 = 1_600;
const MAX_TEXT_READ_BYTES: usize = 128 * 1024;
const MAX_DEEP_STREAM_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_PREVIEW_LINES: usize = 180;
const MAX_LINE_CHARS: usize = 420;

#[derive(Clone, Debug, Default)]
pub struct PreviewMeta {
    pub is_symlink: bool,
    pub symlink_target: Option<String>,
    pub mode_str: String,
    pub exact_bytes: Option<u64>,
    pub mtime_sec: Option<i64>,
}

#[derive(Clone)]
pub enum PreviewBody {
    Missing,
    Special(String),
    Folder {
        stats: Option<DirStats>,
        direct_dirs: Vec<String>,
        direct_files: Vec<String>,
        more_entries: bool,
    },
    Image {
        image: ColorImage,
        orig_w: u32,
        orig_h: u32,
        format_label: String,
    },
    Code {
        first_line: usize,
        lines: Vec<String>,
        truncated: bool,
        more_below: bool,
        beyond_note: Option<String>,
        ext: String,
        encoding: &'static str,
    },
    Binary {
        summary: String,
    },
}

#[derive(Clone)]
pub struct LoadedPreview {
    pub meta: PreviewMeta,
    pub body: PreviewBody,
}

pub fn load_preview(
    path: &str,
    focus_line: Option<usize>,
    folder_stats_fn: impl FnOnce(&str) -> Option<DirStats>,
) -> LoadedPreview {
    let p = Path::new(path);
    let Ok(lmeta) = fs::symlink_metadata(p) else {
        return LoadedPreview {
            meta: PreviewMeta::default(),
            body: PreviewBody::Missing,
        };
    };

    let is_symlink = lmeta.file_type().is_symlink();
    let symlink_target = if is_symlink {
        fs::read_link(p)
            .ok()
            .map(|t| t.to_string_lossy().into_owned())
    } else {
        None
    };

    let target_meta = if is_symlink {
        match fs::metadata(p) {
            Ok(m) => m,
            Err(_) => {
                return LoadedPreview {
                    meta: PreviewMeta {
                        is_symlink: true,
                        symlink_target,
                        mode_str: format_unix_mode(lmeta.permissions().mode(), true, false),
                        exact_bytes: None,
                        mtime_sec: Some(lmeta.mtime()),
                    },
                    body: PreviewBody::Special(
                        "Broken symbolic link (target does not exist).".into(),
                    ),
                };
            }
        }
    } else {
        lmeta
    };

    let ft = target_meta.file_type();
    let is_dir = ft.is_dir();
    let meta = PreviewMeta {
        is_symlink,
        symlink_target,
        mode_str: format_unix_mode(target_meta.permissions().mode(), false, is_dir),
        exact_bytes: (!is_dir).then_some(target_meta.len()),
        mtime_sec: Some(target_meta.mtime()),
    };

    if is_dir {
        let stats = folder_stats_fn(path);
        let mut direct_dirs = Vec::new();
        let mut direct_files = Vec::new();
        let mut more_entries = false;
        if let Ok(rd) = fs::read_dir(p) {
            for (idx, entry) in rd.flatten().enumerate() {
                if idx >= 400 {
                    more_entries = true;
                    break;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    direct_dirs.push(name);
                } else {
                    direct_files.push(name);
                }
            }
        }
        direct_dirs.sort_unstable();
        direct_files.sort_unstable();
        if direct_dirs.len() > 35 {
            direct_dirs.truncate(35);
            more_entries = true;
        }
        if direct_files.len() > 50 {
            direct_files.truncate(50);
            more_entries = true;
        }
        return LoadedPreview {
            meta,
            body: PreviewBody::Folder {
                stats,
                direct_dirs,
                direct_files,
                more_entries,
            },
        };
    }

    if !ft.is_file() {
        let kind = if ft.is_fifo() {
            "Named pipe (FIFO)"
        } else if ft.is_socket() {
            "Unix domain socket"
        } else if ft.is_block_device() || ft.is_char_device() {
            "Device node"
        } else {
            "Special filesystem entry"
        };
        return LoadedPreview {
            meta,
            body: PreviewBody::Special(format!("{kind}: content preview skipped safely.")),
        };
    }

    let ext = p
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if is_image_ext(&ext)
        && let Some(body) = try_decode_image(p, &ext, target_meta.len())
    {
        return LoadedPreview { meta, body };
    }

    let Some(mut file) = open_regular_nonblocking(p) else {
        return LoadedPreview {
            meta,
            body: PreviewBody::Special(
                "Unable to open file (permission denied or inaccessible).".into(),
            ),
        };
    };

    let body = load_text_or_binary(&mut file, target_meta.len(), &ext, focus_line);
    LoadedPreview { meta, body }
}

fn open_regular_nonblocking(path: &Path) -> Option<fs::File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    f.metadata().ok()?.file_type().is_file().then_some(f)
}

fn is_image_ext(ext: &str) -> bool {
    matches!(
        ext,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "ico" | "tif" | "tiff"
    )
}

/// Checks image dimensions BEFORE pixel allocation, applies EXIF orientation,
/// and downscales to `<= 1600x1600` on the worker thread.
fn try_decode_image(path: &Path, ext: &str, file_bytes: u64) -> Option<PreviewBody> {
    if file_bytes == 0 || file_bytes > 80 * 1024 * 1024 {
        return None;
    }
    let file = open_regular_nonblocking(path)?;
    let reader = ImageReader::new(BufReader::new(file))
        .with_guessed_format()
        .ok()?;
    let fmt_label = reader
        .format()
        .map(|f| format!("{f:?}").to_ascii_uppercase())
        .unwrap_or_else(|| ext.to_ascii_uppercase());

    let (raw_w, raw_h) = match reader.into_dimensions() {
        Ok((w, h)) if w > 0 && h > 0 => (w, h),
        _ => {
            return Some(PreviewBody::Binary {
                summary: format!("Corrupt or unreadable {fmt_label} image."),
            });
        }
    };

    let total_px = u64::from(raw_w) * u64::from(raw_h);
    if total_px > MAX_IMAGE_PIXELS {
        return Some(PreviewBody::Binary {
            summary: format!(
                "{fmt_label} image ({raw_w} × {raw_h} px) exceeds 64 MP preview limit."
            ),
        });
    }

    let file2 = open_regular_nonblocking(path)?;
    let mut reader2 = ImageReader::new(BufReader::new(file2))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(260 * 1024 * 1024);
    reader2.limits(limits);

    let mut decoded = match reader2.into_decoder() {
        Ok(mut dec) => {
            let orient = dec
                .orientation()
                .unwrap_or(image::metadata::Orientation::NoTransforms);
            match DynamicImage::from_decoder(dec) {
                Ok(mut img) => {
                    img.apply_orientation(orient);
                    img
                }
                Err(_) => {
                    return Some(PreviewBody::Binary {
                        summary: format!(
                            "Unable to decode {fmt_label} image ({raw_w} × {raw_h} px)."
                        ),
                    });
                }
            }
        }
        Err(_) => {
            return Some(PreviewBody::Binary {
                summary: format!("Unable to decode {fmt_label} image ({raw_w} × {raw_h} px)."),
            });
        }
    };

    let (orig_w, orig_h) = (decoded.width(), decoded.height());
    if orig_w > MAX_TEXTURE_SIDE || orig_h > MAX_TEXTURE_SIDE {
        let scale =
            (MAX_TEXTURE_SIDE as f64 / orig_w as f64).min(MAX_TEXTURE_SIDE as f64 / orig_h as f64);
        let nw = ((orig_w as f64 * scale).round() as u32).clamp(1, MAX_TEXTURE_SIDE);
        let nh = ((orig_h as f64 * scale).round() as u32).clamp(1, MAX_TEXTURE_SIDE);
        decoded = decoded.resize_exact(nw, nh, FilterType::Triangle);
    }

    let rgba = decoded.to_rgba8();
    let (w, h) = rgba.dimensions();
    let color_img = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], rgba.as_raw());
    Some(PreviewBody::Image {
        image: color_img,
        orig_w,
        orig_h,
        format_label: fmt_label,
    })
}

fn load_text_or_binary(
    file: &mut fs::File,
    total_bytes: u64,
    ext: &str,
    focus_line: Option<usize>,
) -> PreviewBody {
    if total_bytes == 0 {
        return PreviewBody::Code {
            first_line: 1,
            lines: Vec::new(),
            truncated: false,
            more_below: false,
            beyond_note: None,
            ext: ext.to_string(),
            encoding: "UTF-8",
        };
    }

    // Peek the first 128 KiB for BOM / binary detection and fast top-of-file previews.
    let initial_cap = (total_bytes as usize).min(MAX_TEXT_READ_BYTES);
    let mut buf = vec![0u8; initial_cap];
    let _ = file.rewind();
    let Ok(n) = read_up_to(file, &mut buf) else {
        return PreviewBody::Special("Unable to read file contents.".into());
    };
    buf.truncate(n);
    if buf.is_empty() {
        return PreviewBody::Code {
            first_line: 1,
            lines: Vec::new(),
            truncated: false,
            more_below: false,
            beyond_note: None,
            ext: ext.to_string(),
            encoding: "UTF-8",
        };
    }

    let is_utf16_le = buf.starts_with(&[0xFF, 0xFE]);
    let is_utf16_be = buf.starts_with(&[0xFE, 0xFF]);

    if !is_utf16_le && !is_utf16_be && buf.iter().take(4096).any(|&b| b == 0) {
        return PreviewBody::Binary {
            summary: format!("Binary file ({})", classify_binary_magic(&buf, ext)),
        };
    }

    // Deep line jump: if `focus_line` is set on a UTF-8 file larger than 128 KiB,
    // stream forward up to 64 MiB keeping a sliding 35-line lead window so far lines (e.g. line 25,000) work!
    if !is_utf16_le
        && !is_utf16_be
        && let Some(target_1based) = focus_line
        && total_bytes > MAX_TEXT_READ_BYTES as u64
    {
        return stream_utf8_window(file, total_bytes, ext, target_1based);
    }

    let (decoded, encoding): (String, &'static str) = if is_utf16_le {
        let units: Vec<u16> = buf[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        (String::from_utf16_lossy(&units), "UTF-16LE")
    } else if is_utf16_be {
        let units: Vec<u16> = buf[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        (String::from_utf16_lossy(&units), "UTF-16BE")
    } else {
        let s = if buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
            String::from_utf8_lossy(&buf[3..]).into_owned()
        } else {
            String::from_utf8_lossy(&buf).into_owned()
        };
        (s, "UTF-8")
    };

    let all_lines: Vec<&str> = decoded.lines().collect();
    let total_read_lines = all_lines.len();
    let byte_truncated = (n as u64) < total_bytes;

    let mut beyond_note = None;
    let (start_idx, end_idx) = if let Some(target_1based) = focus_line {
        if target_1based > total_read_lines && byte_truncated {
            beyond_note = Some(format!(
                "Line {target_1based} is beyond the {}-line preview window",
                total_read_lines
            ));
        }
        let target_0 = target_1based
            .saturating_sub(1)
            .min(total_read_lines.saturating_sub(1));
        let start = target_0.saturating_sub(30);
        let end = (start + DEFAULT_PREVIEW_LINES).min(total_read_lines);
        (start, end)
    } else {
        (0, total_read_lines.min(DEFAULT_PREVIEW_LINES))
    };

    let lines: Vec<String> = all_lines[start_idx..end_idx]
        .iter()
        .map(|l| cap_line_length(l))
        .collect();
    let more_below = byte_truncated || end_idx < total_read_lines;
    let truncated = more_below || start_idx > 0;

    PreviewBody::Code {
        first_line: start_idx + 1,
        lines,
        truncated,
        more_below,
        beyond_note,
        ext: ext.to_string(),
        encoding,
    }
}

fn stream_utf8_window(
    file: &mut fs::File,
    total_bytes: u64,
    ext: &str,
    target_1based: usize,
) -> PreviewBody {
    let _ = file.rewind();
    let limited = file.take(MAX_DEEP_STREAM_BYTES);
    let mut reader = BufReader::with_capacity(64 * 1024, limited);
    let lead = 30usize;
    let want_start = target_1based.saturating_sub(lead).max(1);
    let want_end = want_start + DEFAULT_PREVIEW_LINES - 1;

    let mut line_no = 0usize;
    let mut raw_line = Vec::with_capacity(256);
    let mut ring: VecDeque<(usize, String)> = VecDeque::with_capacity(DEFAULT_PREVIEW_LINES);
    let mut collected: Vec<String> = Vec::new();
    let mut first_collected = want_start;
    let mut more_below = false;

    loop {
        raw_line.clear();
        match reader.read_until(b'\n', &mut raw_line) {
            Ok(0) => break,
            Ok(_) => {
                line_no += 1;
                if line_no == 1 && raw_line.starts_with(&[0xEF, 0xBB, 0xBF]) {
                    raw_line.drain(..3);
                }
                while matches!(raw_line.last(), Some(b'\n' | b'\r')) {
                    raw_line.pop();
                }
                let text = cap_line_length(&String::from_utf8_lossy(&raw_line));
                if line_no >= want_start && line_no <= want_end {
                    if collected.is_empty() {
                        first_collected = line_no;
                    }
                    collected.push(text.clone());
                } else if line_no > want_end {
                    more_below = true;
                    break;
                }
                if ring.len() == DEFAULT_PREVIEW_LINES {
                    ring.pop_front();
                }
                ring.push_back((line_no, text));
            }
            Err(_) => break,
        }
    }

    let beyond_note = if collected.is_empty() {
        let note = if total_bytes > MAX_DEEP_STREAM_BYTES && line_no < target_1based {
            Some(format!(
                "Line {target_1based} is beyond the 64 MB preview limit (stopped at line {line_no})"
            ))
        } else {
            None
        };
        if let Some(&(first_ln, _)) = ring.front() {
            first_collected = first_ln;
        }
        collected = ring.into_iter().map(|(_, s)| s).collect();
        note
    } else {
        None
    };

    if total_bytes > MAX_DEEP_STREAM_BYTES && !more_below {
        more_below = reader.into_inner().limit() == 0;
    }

    PreviewBody::Code {
        first_line: first_collected.max(1),
        lines: collected,
        truncated: first_collected > 1 || more_below,
        more_below,
        beyond_note,
        ext: ext.to_string(),
        encoding: "UTF-8",
    }
}

fn read_up_to(f: &mut fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match f.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if total > 0 => {
                let _ = e;
                break;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn cap_line_length(line: &str) -> String {
    let expanded = if line.contains('\t') {
        line.replace('\t', "    ")
    } else {
        line.to_string()
    };
    let mut chars = expanded.chars();
    let head: String = chars.by_ref().take(MAX_LINE_CHARS).collect();
    if chars.next().is_some() {
        format!("{head} …")
    } else {
        head
    }
}

fn classify_binary_magic(buf: &[u8], ext: &str) -> String {
    if buf.starts_with(b"\x7FELF") {
        "ELF executable / shared library".into()
    } else if buf.starts_with(b"%PDF-") {
        "PDF document".into()
    } else if buf.starts_with(b"PK\x03\x04") {
        "ZIP / Office archive".into()
    } else if buf.starts_with(&[0x1F, 0x8B]) {
        "Gzip archive".into()
    } else if buf.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        "Zstandard archive".into()
    } else if buf.starts_with(b"SQLite format 3") {
        "SQLite database".into()
    } else if buf.starts_with(b"PAR1") {
        "Apache Parquet dataset".into()
    } else if buf.starts_with(b"ZFNIDX") {
        "ZenFind binary index".into()
    } else if !ext.is_empty() {
        format!(".{ext} binary")
    } else {
        "non-text data".into()
    }
}

fn format_unix_mode(mode: u32, is_symlink: bool, is_dir: bool) -> String {
    let lead = if is_symlink {
        'l'
    } else if is_dir {
        'd'
    } else {
        '-'
    };
    let mut s = String::with_capacity(18);
    s.push(lead);
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 0o7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        s.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    use std::fmt::Write as _;
    let _ = write!(s, " ({:04o})", mode & 0o7777);
    s
}

/// Calm, zero-slop 4-tone syntax coloring (`text`, `text_muted`, `syn_comment`, `syn_keyword`/`syn_string`),
/// plus optional inline highlight of `highlight_term` on matched lines!
pub fn build_code_block_job(
    lines: &[String],
    ext: &str,
    first_line: usize,
    focus_line: Option<usize>,
    highlight_term: Option<&str>,
    t: Theme,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    let font = mono_sm();
    let hash_comments = matches!(
        ext,
        "py" | "sh"
            | "bash"
            | "zsh"
            | "toml"
            | "yaml"
            | "yml"
            | "rb"
            | "nix"
            | "conf"
            | "ini"
            | "r"
    );
    let slash_comments = matches!(
        ext,
        "rs" | "c"
            | "h"
            | "cpp"
            | "cc"
            | "hpp"
            | "js"
            | "jsx"
            | "ts"
            | "tsx"
            | "go"
            | "java"
            | "kt"
            | "swift"
            | "zig"
            | "css"
            | "scss"
            | "jsonc"
    );

    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            job.append(
                "\n",
                0.0,
                egui::TextFormat {
                    font_id: font.clone(),
                    color: t.text,
                    ..Default::default()
                },
            );
        }
        let line_no = first_line + idx;
        let is_focus_line = focus_line == Some(line_no);
        append_colored_line(
            &mut job,
            line,
            &font,
            hash_comments,
            slash_comments,
            is_focus_line,
            highlight_term.filter(|s| !s.is_empty()),
            t,
        );
    }
    job
}

#[allow(clippy::too_many_arguments)]
fn append_colored_line(
    job: &mut LayoutJob,
    line: &str,
    font: &egui::FontId,
    hash_comments: bool,
    slash_comments: bool,
    is_focus_line: bool,
    highlight_term: Option<&str>,
    t: Theme,
) {
    let row_bg = if is_focus_line {
        t.row_selected
    } else {
        egui::Color32::TRANSPARENT
    };

    if is_focus_line
        && let Some(needle) = highlight_term
        && let Some((s, e)) = find_ascii_ci_span(line, needle)
    {
        let base = egui::TextFormat {
            font_id: font.clone(),
            color: t.text,
            background: row_bg,
            ..Default::default()
        };
        if s > 0 {
            job.append(&line[..s], 0.0, base.clone());
        }
        job.append(
            &line[s..e],
            0.0,
            egui::TextFormat {
                font_id: font.clone(),
                color: t.accent,
                background: t.accent_bg_hover,
                ..Default::default()
            },
        );
        if e < line.len() {
            job.append(&line[e..], 0.0, base);
        }
        return;
    }

    let trimmed = line.trim_start();
    if (hash_comments && trimmed.starts_with('#')) || (slash_comments && trimmed.starts_with("//"))
    {
        job.append(
            line,
            0.0,
            egui::TextFormat {
                font_id: font.clone(),
                color: t.syn_comment,
                background: row_bg,
                ..Default::default()
            },
        );
        return;
    }

    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if slash_comments && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            job.append(
                &line[i..],
                0.0,
                egui::TextFormat {
                    font_id: font.clone(),
                    color: t.syn_comment,
                    background: row_bg,
                    ..Default::default()
                },
            );
            break;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            if line.is_char_boundary(start) && line.is_char_boundary(i) {
                job.append(
                    &line[start..i],
                    0.0,
                    egui::TextFormat {
                        font_id: font.clone(),
                        color: t.syn_string,
                        background: row_bg,
                        ..Default::default()
                    },
                );
                continue;
            }
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &line[start..i];
            let color = if is_common_keyword(word) {
                t.syn_keyword
            } else {
                t.text
            };
            job.append(
                word,
                0.0,
                egui::TextFormat {
                    font_id: font.clone(),
                    color,
                    background: row_bg,
                    ..Default::default()
                },
            );
            continue;
        }
        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        let next = i + ch_len;
        let col = if b.is_ascii_punctuation() {
            t.text_muted
        } else {
            t.text
        };
        job.append(
            &line[i..next],
            0.0,
            egui::TextFormat {
                font_id: font.clone(),
                color: col,
                background: row_bg,
                ..Default::default()
            },
        );
        i = next;
    }
}

fn find_ascii_ci_span(haystack: &str, needle: &str) -> Option<(usize, usize)> {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    for s in 0..=(hb.len() - nb.len()) {
        let e = s + nb.len();
        if hb[s..e].eq_ignore_ascii_case(nb)
            && haystack.is_char_boundary(s)
            && haystack.is_char_boundary(e)
        {
            return Some((s, e));
        }
    }
    None
}

fn is_common_keyword(w: &str) -> bool {
    matches!(
        w,
        "fn" | "pub"
            | "let"
            | "mut"
            | "const"
            | "static"
            | "struct"
            | "enum"
            | "impl"
            | "trait"
            | "use"
            | "mod"
            | "match"
            | "if"
            | "else"
            | "for"
            | "while"
            | "loop"
            | "return"
            | "async"
            | "await"
            | "where"
            | "type"
            | "Self"
            | "self"
            | "true"
            | "false"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
            | "def"
            | "class"
            | "import"
            | "from"
            | "function"
            | "export"
            | "interface"
            | "package"
            | "func"
    )
}
