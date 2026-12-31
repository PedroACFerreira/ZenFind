//! Safe, non-blocking Inspector & Preview loader (`lstat` first, symlink target resolution,
//! EXIF-oriented multi-format downscaled image decoding up to 64 MP, zero retained CPU `ColorImage`,
//! streaming deep-line windowing up to 64 MiB, UTF-8/UTF-16 support, and 4-tone muted syntax coloring).

use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui::{self, Color32, ColorImage, text::LayoutJob};
use image::codecs::png::{CompressionType, FilterType as PngFilter, PngEncoder};
use image::imageops::FilterType;
use image::{
    DynamicImage, ExtendedColorType, ImageDecoder, ImageEncoder, ImageFormat, ImageReader,
};
use zenfind_core::search::DirStats;

use crate::desktop::plat;
use crate::theme::{Theme, mono_sm};

const MAX_IMAGE_PIXELS: u64 = 64_000_000;
const MAX_IMAGE_FILE_BYTES: u64 = 80 * 1024 * 1024;
const MAX_DECODED_IMAGE_BYTES: u64 = 260 * 1024 * 1024;
const MAX_TEXTURE_SIDE: u32 = 1_600;
const MAX_TEXT_READ_BYTES: usize = 128 * 1024;
const MAX_DEEP_STREAM_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DECOMPRESSED_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_PREVIEW_LINES: usize = 180;
const MAX_LINE_CHARS: usize = 420;
/// Bytes kept of one line. Far above `MAX_LINE_CHARS`, so a longer line always shows as cut.
const MAX_LINE_BYTES: usize = 256 * 1024;
const MAX_ARCHIVE_SHOWN: usize = 250;

const IMAGE_EXTS: &[&str] = &[
    "bmp", "gif", "ico", "jpeg", "jpg", "png", "tif", "tiff", "webp",
];

const HASH_COMMENT_EXTS: &[&str] = &[
    "bash", "conf", "ini", "nix", "py", "r", "rb", "sh", "toml", "yaml", "yml", "zsh",
];

const SLASH_COMMENT_EXTS: &[&str] = &[
    "c", "cc", "cpp", "css", "go", "h", "hpp", "java", "js", "jsonc", "jsx", "kt", "rs", "scss",
    "swift", "ts", "tsx", "zig",
];

const KEYWORDS: &[&str] = &[
    "Err",
    "None",
    "Ok",
    "Self",
    "Some",
    "async",
    "await",
    "class",
    "const",
    "def",
    "else",
    "enum",
    "export",
    "false",
    "fn",
    "for",
    "from",
    "func",
    "function",
    "if",
    "impl",
    "import",
    "interface",
    "let",
    "loop",
    "match",
    "mod",
    "mut",
    "package",
    "pub",
    "return",
    "self",
    "static",
    "struct",
    "trait",
    "true",
    "type",
    "use",
    "where",
    "while",
];

#[inline]
fn is_keyword(tok: &str) -> bool {
    KEYWORDS.binary_search(&tok).is_ok()
}

const BINARY_MAGIC_TABLE: &[(&[u8], &str)] = &[
    (b"\x7FELF", "ELF executable / shared library"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP / Office archive"),
    (&[0x1F, 0x8B], "Gzip archive"),
    (&[0x28, 0xB5, 0x2F, 0xFD], "Zstandard archive"),
    (&[0xFD, b'7', b'z', b'X', b'Z', 0x00], "XZ archive"),
    (b"BZh", "Bzip2 archive"),
    (b"SQLite format 3", "SQLite database"),
    (b"PAR1", "Apache Parquet dataset"),
    (b"ZFNIDX", "ZenFind binary index"),
];

const ZIP_ARCHIVE_EXTS: &[&str] = &[
    "apk", "docx", "epub", "jar", "odt", "pptx", "whl", "xlsx", "zip",
];

const TAR_DECOMPRESSORS: &[(&str, &str, &[u8], &str, &str)] = &[
    (
        "tzst",
        ".tar.zst",
        &[0x28, 0xB5, 0x2F, 0xFD],
        "zstd",
        "TAR.ZST Archive",
    ),
    (
        "txz",
        ".tar.xz",
        &[0xFD, b'7', b'z', b'X', b'Z', 0x00],
        "xz",
        "TAR.XZ Archive",
    ),
    ("tbz2", ".tar.bz2", b"BZh", "bzip2", "TAR.BZ2 Archive"),
];

#[derive(Clone, Debug, Default)]
pub struct PreviewMeta {
    pub is_symlink: bool,
    pub symlink_target: Option<String>,
    pub mode_str: String,
    pub exact_bytes: Option<u64>,
    pub mtime_sec: Option<i64>,
    pub trash_protected: bool,
}

#[derive(Clone, Debug)]
pub struct ArchiveEntry {
    pub path: String,
    pub size: u64,
    pub is_dir: bool,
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
    /// CPU `ColorImage` is passed separately through `WorkerEvt::PreviewLoaded` straight into
    /// `ctx.load_texture(...)` and dropped immediately so zero 10.2 MiB RGBA copy stays in RAM!
    Image {
        orig_w: u32,
        orig_h: u32,
        format_label: String,
    },
    Archive {
        format_label: String,
        total_entries: usize,
        total_uncompressed: u64,
        entries: Vec<ArchiveEntry>,
        truncated: bool,
    },
    Table {
        delimiter_label: &'static str,
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
        /// Columns in the file; `headers` and `rows` hold at most `MAX_CSV_COLS` of them.
        total_columns: usize,
        truncated: bool,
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

#[inline]
fn plain_preview(meta: PreviewMeta, body: PreviewBody) -> (LoadedPreview, Option<ColorImage>) {
    (LoadedPreview { meta, body }, None)
}

#[inline]
fn aborted_preview() -> (LoadedPreview, Option<ColorImage>) {
    plain_preview(
        PreviewMeta::default(),
        PreviewBody::Special("Preview canceled.".into()),
    )
}

#[cfg(any(test, feature = "ui-tour"))]
pub fn load_preview_uncanceled(path: &str) -> (LoadedPreview, Option<ColorImage>) {
    static NEVER_CANCEL: AtomicBool = AtomicBool::new(false);
    load_preview(path, None, &NEVER_CANCEL, |_| None)
}

pub fn load_preview(
    path: &str,
    focus_line: Option<usize>,
    cancel: &AtomicBool,
    folder_stats_fn: impl FnOnce(&str) -> Option<DirStats>,
) -> (LoadedPreview, Option<ColorImage>) {
    if cancel.load(Ordering::Relaxed) {
        return aborted_preview();
    }
    let p = Path::new(path);
    let lmeta = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if !is_missing(&e) => {
            return plain_preview(
                PreviewMeta::default(),
                PreviewBody::Special(format!("Cannot access this item: {e}")),
            );
        }
        Err(_) => return plain_preview(PreviewMeta::default(), PreviewBody::Missing),
    };

    let is_symlink = lmeta.file_type().is_symlink();
    let symlink_target = is_symlink
        .then(|| {
            fs::read_link(p)
                .ok()
                .map(|t| t.to_string_lossy().into_owned())
        })
        .flatten();

    let target_meta = if is_symlink {
        match fs::metadata(p) {
            Ok(m) => m,
            Err(e) => {
                let meta = PreviewMeta {
                    is_symlink: true,
                    symlink_target,
                    mode_str: mode_label(&lmeta, true),
                    exact_bytes: None,
                    mtime_sec: Some(plat::mtime(&lmeta).0),
                    trash_protected: crate::desktop::is_protected_trash_target(p),
                };
                let why = if is_missing(&e) {
                    "Broken symbolic link (target does not exist).".into()
                } else {
                    format!("Cannot open what this symbolic link points to: {e}")
                };
                return plain_preview(meta, PreviewBody::Special(why));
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
        mode_str: mode_label(&target_meta, false),
        exact_bytes: (!is_dir).then_some(target_meta.len()),
        mtime_sec: Some(plat::mtime(&target_meta).0),
        trash_protected: crate::desktop::is_protected_trash_target(p),
    };

    if is_dir {
        let stats = folder_stats_fn(path);
        if cancel.load(Ordering::Relaxed) {
            return aborted_preview();
        }
        let (mut direct_dirs, mut direct_files, mut more_entries) = (Vec::new(), Vec::new(), false);
        if let Ok(rd) = fs::read_dir(p) {
            for (idx, entry) in rd.flatten().enumerate() {
                if cancel.load(Ordering::Relaxed) {
                    return aborted_preview();
                }
                if idx >= 400 {
                    more_entries = true;
                    break;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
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
        return plain_preview(
            meta,
            PreviewBody::Folder {
                stats,
                direct_dirs,
                direct_files,
                more_entries,
            },
        );
    }

    if !ft.is_file() {
        let kind = special_kind(ft);
        return plain_preview(
            meta,
            PreviewBody::Special(format!("{kind}: content preview skipped safely.")),
        );
    }

    let ext = p
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if is_image_ext(&ext) {
        if cancel.load(Ordering::Relaxed) {
            return aborted_preview();
        }
        if let Some((body, color_img)) = try_decode_image(p, &ext, target_meta.len(), cancel) {
            if cancel.load(Ordering::Relaxed) {
                return aborted_preview();
            }
            return (LoadedPreview { meta, body }, color_img);
        }
    }

    if cancel.load(Ordering::Relaxed) {
        return aborted_preview();
    }

    let Some(mut file) = open_regular_nonblocking(p) else {
        return plain_preview(
            meta,
            PreviewBody::Special("Unable to open file (permission denied or inaccessible).".into()),
        );
    };

    if focus_line.is_none()
        && let Some(archive_body) =
            try_inspect_archive(&mut file, path, &ext, target_meta.len(), cancel)
    {
        if cancel.load(Ordering::Relaxed) {
            return aborted_preview();
        }
        return plain_preview(meta, archive_body);
    }
    if cancel.load(Ordering::Relaxed) {
        return aborted_preview();
    }

    let body = load_text_or_binary(&mut file, target_meta.len(), &ext, focus_line, cancel);
    if cancel.load(Ordering::Relaxed) {
        return aborted_preview();
    }
    plain_preview(meta, body)
}

fn is_missing(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    matches!(e.kind(), NotFound | NotADirectory)
}

#[cfg(unix)]
fn special_kind(ft: fs::FileType) -> &'static str {
    if ft.is_fifo() {
        "Named pipe (FIFO)"
    } else if ft.is_socket() {
        "Unix domain socket"
    } else if ft.is_block_device() || ft.is_char_device() {
        "Device node"
    } else {
        "Special filesystem entry"
    }
}

#[cfg(not(unix))]
fn special_kind(_: fs::FileType) -> &'static str {
    "Special filesystem entry"
}

fn open_regular_nonblocking(path: &Path) -> Option<fs::File> {
    let f = plat::open_nonblocking(path).ok()?;
    f.metadata().ok()?.file_type().is_file().then_some(f)
}

pub fn is_image_ext(ext: &str) -> bool {
    IMAGE_EXTS.binary_search(&ext).is_ok()
}

pub fn is_image_path(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| is_image_ext(&e.to_ascii_lowercase()))
}

/// Inspects format and pixel dimensions from an already-opened image file BEFORE allocating pixel buffers,
/// then rewinds `file` to byte 0 so decoding or PNG passthrough reuses the same descriptor.
fn inspect_opened_image(file: &mut fs::File) -> Result<(Option<ImageFormat>, (u32, u32)), String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("Unable to seek image file: {e}"))?;
    let reader = ImageReader::new(BufReader::new(&mut *file))
        .with_guessed_format()
        .map_err(|e| format!("Unable to read image header: {e}"))?;
    let fmt = reader.format();
    let (w, h) = reader
        .into_dimensions()
        .ok()
        .filter(|&(w, h)| w > 0 && h > 0)
        .ok_or_else(|| "Unreadable image dimensions".to_string())?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("Unable to rewind image file: {e}"))?;
    Ok((fmt, (w, h)))
}

/// Shared EXIF-oriented image decoder capped at `MAX_DECODED_IMAGE_BYTES` of pixels, reusing `file`.
fn decode_oriented_image_file(
    mut file: fs::File,
    known_fmt: Option<ImageFormat>,
) -> Result<DynamicImage, String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("Unable to rewind image file: {e}"))?;
    let buf = BufReader::new(file);
    let mut reader = match known_fmt {
        Some(fmt) => ImageReader::with_format(buf, fmt),
        None => ImageReader::new(buf)
            .with_guessed_format()
            .map_err(|e| format!("Unable to read image header: {e}"))?,
    };
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(MAX_DECODED_IMAGE_BYTES);
    reader.limits(limits);
    let mut dec = reader
        .into_decoder()
        .map_err(|_| "Unsupported or corrupt image".to_string())?;
    // Some decoders ignore the limit above, and 16-bit or float pixels take up to 16 bytes each.
    if dec.total_bytes() > MAX_DECODED_IMAGE_BYTES {
        return Err("Image needs too much memory to decode".into());
    }
    let orient = dec
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let mut img =
        DynamicImage::from_decoder(dec).map_err(|_| "Failed decoding image".to_string())?;
    img.apply_orientation(orient);
    Ok(img)
}

/// Decodes an image file (applying EXIF orientation, up to 64 MP) and returns lossless `image/png` bytes
/// suitable for placing on the OS clipboard.
pub fn encode_image_file_as_png(path: &str) -> Result<Vec<u8>, String> {
    let p = Path::new(path);
    let mut file = open_regular_nonblocking(p)
        .ok_or_else(|| "Not a non-empty regular image file".to_string())?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Cannot read image: {e}"))?;
    if !meta.file_type().is_file() || meta.len() == 0 {
        return Err("Not a non-empty regular image file".into());
    }
    if meta.len() > MAX_IMAGE_FILE_BYTES {
        return Err("Image file exceeds 80 MB clipboard limit".into());
    }
    let (fmt, (w, h)) = inspect_opened_image(&mut file)?;
    if u64::from(w) * u64::from(h) > MAX_IMAGE_PIXELS {
        return Err(format!(
            "Image ({w} × {h} px) exceeds 64 MP clipboard limit"
        ));
    }
    if fmt == Some(ImageFormat::Png) {
        let mut png = Vec::with_capacity(meta.len().min(4 * 1024 * 1024) as usize);
        file.take(MAX_IMAGE_FILE_BYTES + 1)
            .read_to_end(&mut png)
            .map_err(|e| format!("Failed reading PNG file: {e}"))?;
        if png.len() as u64 > MAX_IMAGE_FILE_BYTES {
            return Err("Image file exceeds 80 MB clipboard limit".into());
        }
        return Ok(png);
    }

    let rgba = decode_oriented_image_file(file, fmt)?.into_rgba8();
    let (ow, oh) = rgba.dimensions();
    let mut out = Vec::with_capacity(
        (ow as usize)
            .saturating_mul(oh as usize)
            .min(4 * 1024 * 1024),
    );
    write_rgba_png(&mut out, rgba.as_raw(), ow, oh)
        .map_err(|e| format!("PNG encode failed: {e}"))?;
    Ok(out)
}

pub fn write_rgba_png(
    out: impl std::io::Write,
    rgba: &[u8],
    width: u32,
    height: u32,
) -> image::ImageResult<()> {
    PngEncoder::new_with_quality(out, CompressionType::Default, PngFilter::Adaptive).write_image(
        rgba,
        width,
        height,
        ExtendedColorType::Rgba8,
    )
}

/// Checks image dimensions BEFORE pixel allocation, applies EXIF orientation,
/// and downscales to `<= 1600x1600` on the worker thread without retaining CPU `ColorImage` in `PreviewBody`.
fn try_decode_image(
    path: &Path,
    ext: &str,
    file_bytes: u64,
    cancel: &AtomicBool,
) -> Option<(PreviewBody, Option<ColorImage>)> {
    if file_bytes == 0 || file_bytes > MAX_IMAGE_FILE_BYTES || cancel.load(Ordering::Relaxed) {
        return None;
    }
    let mut file = open_regular_nonblocking(path)?;
    let bin_err = |summary: String| Some((PreviewBody::Binary { summary }, None));
    let (fmt, (raw_w, raw_h)) = match inspect_opened_image(&mut file) {
        Ok(res) => res,
        Err(_) => {
            let fmt_label = ext.to_ascii_uppercase();
            return bin_err(format!("Corrupt or unreadable {fmt_label} image."));
        }
    };
    let fmt_label = fmt.map_or_else(
        || ext.to_ascii_uppercase(),
        |f| format!("{f:?}").to_ascii_uppercase(),
    );
    if u64::from(raw_w) * u64::from(raw_h) > MAX_IMAGE_PIXELS {
        return bin_err(format!(
            "{fmt_label} image ({raw_w} × {raw_h} px) exceeds 64 MP preview limit."
        ));
    }
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let Ok(mut decoded) = decode_oriented_image_file(file, fmt) else {
        return bin_err(format!(
            "Unable to decode {fmt_label} image ({raw_w} × {raw_h} px)."
        ));
    };
    if cancel.load(Ordering::Relaxed) {
        return None;
    }

    let (orig_w, orig_h) = (decoded.width(), decoded.height());
    if orig_w > MAX_TEXTURE_SIDE || orig_h > MAX_TEXTURE_SIDE {
        let scale =
            (MAX_TEXTURE_SIDE as f64 / orig_w as f64).min(MAX_TEXTURE_SIDE as f64 / orig_h as f64);
        let nw = ((orig_w as f64 * scale).round() as u32).clamp(1, MAX_TEXTURE_SIDE);
        let nh = ((orig_h as f64 * scale).round() as u32).clamp(1, MAX_TEXTURE_SIDE);
        decoded = decoded.resize_exact(nw, nh, FilterType::Triangle);
    }
    if cancel.load(Ordering::Relaxed) {
        return None;
    }

    let rgba = decoded.into_rgba8();
    let (w, h) = rgba.dimensions();
    let color_img = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], rgba.as_raw());
    Some((
        PreviewBody::Image {
            orig_w,
            orig_h,
            format_label: fmt_label,
        },
        Some(color_img),
    ))
}

fn empty_code_body(ext: &str) -> PreviewBody {
    PreviewBody::Code {
        first_line: 1,
        lines: Vec::new(),
        truncated: false,
        more_below: false,
        beyond_note: None,
        ext: ext.to_string(),
        encoding: "UTF-8",
    }
}

fn decode_utf16(bytes: &[u8], le: bool) -> String {
    let conv = if le {
        u16::from_le_bytes
    } else {
        u16::from_be_bytes
    };
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| conv(*c)).collect();
    String::from_utf16_lossy(&units)
}

fn load_text_or_binary(
    file: &mut fs::File,
    total_bytes: u64,
    ext: &str,
    focus_line: Option<usize>,
    cancel: &AtomicBool,
) -> PreviewBody {
    if total_bytes == 0 || cancel.load(Ordering::Relaxed) {
        return empty_code_body(ext);
    }

    let mut buf = vec![0u8; total_bytes.min(MAX_TEXT_READ_BYTES as u64) as usize];
    let _ = file.rewind();
    let Ok(n) = read_up_to(file, &mut buf) else {
        return PreviewBody::Special("Unable to read file contents.".into());
    };
    if cancel.load(Ordering::Relaxed) {
        return empty_code_body(ext);
    }
    buf.truncate(n);
    if buf.is_empty() {
        return empty_code_body(ext);
    }

    let is_utf16_le = buf.starts_with(&[0xFF, 0xFE]);
    let is_utf16_be = buf.starts_with(&[0xFE, 0xFF]);

    if !is_utf16_le && !is_utf16_be && buf.iter().take(4096).any(|&b| b == 0) {
        return PreviewBody::Binary {
            summary: format!("Binary file ({})", classify_binary_magic(&buf, ext)),
        };
    }

    // Deep line jump: stream forward up to 64 MiB keeping a sliding 30-line lead window.
    if !is_utf16_le
        && !is_utf16_be
        && let Some(target_1based) = focus_line
        && total_bytes > MAX_TEXT_READ_BYTES as u64
    {
        return stream_utf8_window(file, total_bytes, ext, target_1based, cancel);
    }

    let (decoded, encoding): (String, &'static str) = if is_utf16_le {
        (decode_utf16(&buf[2..], true), "UTF-16LE")
    } else if is_utf16_be {
        (decode_utf16(&buf[2..], false), "UTF-16BE")
    } else {
        let mut payload = buf.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&buf);
        // The read may stop in the middle of a character. `error_len` is `None` only for that.
        if (n as u64) < total_bytes
            && let Some(last) = payload.utf8_chunks().last()
            && std::str::from_utf8(last.invalid()).is_err_and(|e| e.error_len().is_none())
        {
            payload = &payload[..payload.len() - last.invalid().len()];
        }
        (String::from_utf8_lossy(payload).into_owned(), "UTF-8")
    };

    let byte_truncated = (n as u64) < total_bytes;
    if focus_line.is_none()
        && matches!(ext, "csv" | "tsv")
        && let Some(tbl) = try_parse_delimited_table(&decoded, ext == "tsv", byte_truncated, cancel)
    {
        return tbl;
    }
    if cancel.load(Ordering::Relaxed) {
        return empty_code_body(ext);
    }

    let mut all_lines: Vec<&str> = Vec::new();
    for line in decoded.lines() {
        if cancel.load(Ordering::Relaxed) {
            return empty_code_body(ext);
        }
        all_lines.push(line);
    }
    let total_read_lines = all_lines.len();

    let mut beyond_note = None;
    let (start_idx, end_idx) = if let Some(target_1based) = focus_line {
        if target_1based > total_read_lines && byte_truncated {
            beyond_note = Some(format!(
                "Line {target_1based} is beyond the {total_read_lines}-line preview window"
            ));
        }
        let target_0 = target_1based
            .saturating_sub(1)
            .min(total_read_lines.saturating_sub(1));
        let start = target_0.saturating_sub(30);
        (start, (start + DEFAULT_PREVIEW_LINES).min(total_read_lines))
    } else {
        (0, total_read_lines.min(DEFAULT_PREVIEW_LINES))
    };

    let lines: Vec<String> = all_lines[start_idx..end_idx]
        .iter()
        .map(|l| cap_line_length(l))
        .collect();
    let more_below = byte_truncated || end_idx < total_read_lines;

    PreviewBody::Code {
        first_line: start_idx + 1,
        lines,
        truncated: more_below || start_idx > 0,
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
    cancel: &AtomicBool,
) -> PreviewBody {
    let _ = file.rewind();
    let mut reader = BufReader::with_capacity(64 * 1024, file.take(MAX_DEEP_STREAM_BYTES));
    let want_start = target_1based.saturating_sub(30).max(1);
    let want_end = want_start.saturating_add(DEFAULT_PREVIEW_LINES - 1);

    let mut line_no = 0usize;
    let mut raw_line = Vec::with_capacity(256);
    let mut ring: VecDeque<(usize, Vec<u8>)> = VecDeque::with_capacity(DEFAULT_PREVIEW_LINES);
    let mut collected: Vec<String> = Vec::new();
    let mut first_collected = want_start;
    let mut more_below = false;

    while read_capped_line(&mut reader, &mut raw_line, cancel) {
        line_no += 1;
        if line_no == 1 && raw_line.starts_with(&[0xEF, 0xBB, 0xBF]) {
            raw_line.drain(..3);
        }
        while raw_line.last() == Some(&b'\r') {
            raw_line.pop();
        }
        if line_no < want_start {
            let mut slot = if ring.len() == DEFAULT_PREVIEW_LINES {
                ring.pop_front().map(|(_, b)| b).unwrap_or_default()
            } else {
                Vec::new()
            };
            slot.clear();
            slot.extend_from_slice(&raw_line);
            ring.push_back((line_no, slot));
        } else if line_no <= want_end {
            if collected.is_empty() {
                first_collected = line_no;
            }
            collected.push(cap_line_length(&String::from_utf8_lossy(&raw_line)));
        } else {
            more_below = true;
            break;
        }
    }
    if cancel.load(Ordering::Relaxed) {
        return empty_code_body(ext);
    }

    let beyond_note = if collected.is_empty() {
        let note = (total_bytes > MAX_DEEP_STREAM_BYTES && line_no < target_1based).then(|| {
            format!(
                "Line {target_1based} is beyond the 64 MB preview limit (stopped at line {line_no})"
            )
        });
        if let Some(&(first_ln, _)) = ring.front() {
            first_collected = first_ln;
        }
        collected = ring
            .into_iter()
            .map(|(_, bytes)| cap_line_length(&String::from_utf8_lossy(&bytes)))
            .collect();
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

/// Reads the next line into `line` without its line break. Past `MAX_LINE_BYTES` the rest of the line
/// is skipped. Returns false at the end of the file, on a read error, or once canceled.
fn read_capped_line(reader: &mut impl BufRead, line: &mut Vec<u8>, cancel: &AtomicBool) -> bool {
    line.clear();
    let mut started = false;
    while !cancel.load(Ordering::Relaxed) {
        let chunk = match reader.fill_buf() {
            Ok([]) => return started,
            Ok(chunk) => chunk,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        };
        started = true;
        let newline = chunk.iter().position(|&b| b == b'\n');
        let part = &chunk[..newline.unwrap_or(chunk.len())];
        line.extend_from_slice(&part[..part.len().min(MAX_LINE_BYTES - line.len())]);
        let used = part.len() + usize::from(newline.is_some());
        reader.consume(used);
        if newline.is_some() {
            return true;
        }
    }
    false
}

fn read_up_to(f: &mut (impl Read + ?Sized), buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match f.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) if total > 0 => break,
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
    for &(magic, desc) in BINARY_MAGIC_TABLE {
        if buf.starts_with(magic) {
            return desc.into();
        }
    }
    if ext.is_empty() {
        "non-text data".into()
    } else {
        format!(".{ext} binary")
    }
}

#[cfg(unix)]
fn mode_label(meta: &fs::Metadata, is_symlink: bool) -> String {
    format_unix_mode(meta.permissions().mode(), is_symlink, meta.is_dir())
}

#[cfg(not(unix))]
fn mode_label(meta: &fs::Metadata, _is_symlink: bool) -> String {
    let read_only = meta.permissions().readonly();
    if read_only {
        "Read-only"
    } else {
        "Read and write"
    }
    .into()
}

#[cfg(unix)]
fn format_unix_mode(mode: u32, is_symlink: bool, is_dir: bool) -> String {
    let mut s = String::with_capacity(18);
    s.push(if is_symlink {
        'l'
    } else if is_dir {
        'd'
    } else {
        '-'
    });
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

#[inline]
fn text_fmt(font: &egui::FontId, color: Color32, background: Color32) -> egui::TextFormat {
    egui::TextFormat {
        font_id: font.clone(),
        color,
        background,
        ..Default::default()
    }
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
    let hash_comments = HASH_COMMENT_EXTS.binary_search(&ext).is_ok();
    let slash_comments = SLASH_COMMENT_EXTS.binary_search(&ext).is_ok();
    let syntax_enabled = hash_comments
        || slash_comments
        || matches!(ext, "htm" | "html" | "json" | "lua" | "sql" | "vim" | "xml");
    let is_rust = ext == "rs";
    let needle = highlight_term.filter(|s| !s.is_empty());

    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            job.append("\n", 0.0, text_fmt(&font, t.text, Color32::TRANSPARENT));
        }
        append_colored_line(
            &mut job,
            line,
            &font,
            syntax_enabled,
            is_rust,
            hash_comments,
            slash_comments,
            focus_line == Some(first_line + idx),
            needle,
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
    syntax_enabled: bool,
    is_rust: bool,
    hash_comments: bool,
    slash_comments: bool,
    is_focus_line: bool,
    highlight_term: Option<&str>,
    t: Theme,
) {
    let row_bg = if is_focus_line {
        t.row_selected
    } else {
        Color32::TRANSPARENT
    };

    if is_focus_line
        && let Some(needle) = highlight_term
        && let Some((s, e)) = find_ascii_ci_span(line, needle)
    {
        let base = text_fmt(font, t.text, row_bg);
        if s > 0 {
            job.append(&line[..s], 0.0, base.clone());
        }
        job.append(
            &line[s..e],
            0.0,
            text_fmt(font, t.accent, t.accent_bg_hover),
        );
        if e < line.len() {
            job.append(&line[e..], 0.0, base);
        }
        return;
    }

    if !syntax_enabled {
        job.append(line, 0.0, text_fmt(font, t.text, row_bg));
        return;
    }

    let trimmed = line.trim_start();
    if (hash_comments && trimmed.starts_with('#')) || (slash_comments && trimmed.starts_with("//"))
    {
        job.append(line, 0.0, text_fmt(font, t.syn_comment, row_bg));
        return;
    }

    let bytes = line.as_bytes();
    let (mut i, mut pending_start, mut pending_col) = (0usize, 0usize, None::<Color32>);
    let flush_pending =
        |job: &mut LayoutJob, start: usize, end: usize, pending: &mut Option<Color32>| {
            if let Some(col) = pending.take()
                && start < end
            {
                job.append(&line[start..end], 0.0, text_fmt(font, col, row_bg));
            }
        };

    while i < bytes.len() {
        let b = bytes[i];
        if slash_comments && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            flush_pending(job, pending_start, i, &mut pending_col);
            job.append(&line[i..], 0.0, text_fmt(font, t.syn_comment, row_bg));
            return;
        }
        if b == b'"' || b == b'\'' {
            let (quote, start) = (b, i);
            let mut cur = i + 1;
            let mut found_close = false;
            while cur < bytes.len() {
                if bytes[cur] == b'\\' {
                    cur = (cur + 2).min(bytes.len());
                } else if bytes[cur] == quote {
                    cur += 1;
                    found_close = true;
                    break;
                } else {
                    cur += 1;
                }
            }
            let valid_rust_char = !is_rust
                || quote != b'\''
                || (cur - start <= 14
                    && (bytes.get(start + 1) == Some(&b'\\')
                        || line
                            .get(start + 1..cur - 1)
                            .is_some_and(|inner| inner.chars().count() == 1)));
            if found_close
                && valid_rust_char
                && line.is_char_boundary(start)
                && line.is_char_boundary(cur)
            {
                flush_pending(job, pending_start, start, &mut pending_col);
                job.append(&line[start..cur], 0.0, text_fmt(font, t.syn_string, row_bg));
                pending_start = cur;
                i = cur;
                continue;
            }
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let color = if is_keyword(&line[start..i]) {
                t.syn_keyword
            } else {
                t.text
            };
            if pending_col != Some(color) {
                flush_pending(job, pending_start, start, &mut pending_col);
                pending_start = start;
                pending_col = Some(color);
            }
            continue;
        }
        let next = i + line[i..].chars().next().map_or(1, char::len_utf8);
        let col = if b.is_ascii_punctuation() {
            t.text_muted
        } else {
            t.text
        };
        if pending_col != Some(col) {
            flush_pending(job, pending_start, i, &mut pending_col);
            pending_start = i;
            pending_col = Some(col);
        }
        i = next;
    }
    flush_pending(job, pending_start, bytes.len(), &mut pending_col);
}

fn find_ascii_ci_span(haystack: &str, needle: &str) -> Option<(usize, usize)> {
    let (hb, nb) = (haystack.as_bytes(), needle.as_bytes());
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    (0..=(hb.len() - nb.len())).find_map(|s| {
        let e = s + nb.len();
        (hb[s..e].eq_ignore_ascii_case(nb)
            && haystack.is_char_boundary(s)
            && haystack.is_char_boundary(e))
        .then_some((s, e))
    })
}

struct ArchiveListBuilder {
    entries: Vec<ArchiveEntry>,
    total_entries: usize,
    total_uncompressed: u64,
    truncated: bool,
}

impl ArchiveListBuilder {
    fn with_capacity(cap: usize) -> Self {
        Self {
            entries: Vec::with_capacity(cap.min(MAX_ARCHIVE_SHOWN)),
            total_entries: 0,
            total_uncompressed: 0,
            truncated: false,
        }
    }

    fn push(&mut self, path: String, size: u64, is_dir: bool) -> bool {
        self.total_entries += 1;
        self.total_uncompressed = self.total_uncompressed.saturating_add(size);
        if self.entries.len() < MAX_ARCHIVE_SHOWN {
            self.entries.push(ArchiveEntry { path, size, is_dir });
            true
        } else {
            false
        }
    }

    fn finish(self, label: &str, min_total: usize, extra_truncated: bool) -> PreviewBody {
        let total = self.total_entries.max(min_total);
        let shown = self.entries.len();
        PreviewBody::Archive {
            format_label: label.to_string(),
            total_entries: total,
            total_uncompressed: self.total_uncompressed,
            entries: self.entries,
            truncated: self.truncated || extra_truncated || shown < total,
        }
    }
}

fn try_inspect_archive(
    file: &mut fs::File,
    full_path: &str,
    ext: &str,
    total_bytes: u64,
    cancel: &AtomicBool,
) -> Option<PreviewBody> {
    if total_bytes < 22 || cancel.load(Ordering::Relaxed) {
        return None;
    }
    let lower_path = full_path.to_ascii_lowercase();
    let mut magic = [0u8; 6];
    let _ = file.rewind();
    let n = read_up_to(file, &mut magic).ok()?;
    if n < 4 {
        return None;
    }
    let head = &magic[..n];

    if ZIP_ARCHIVE_EXTS.binary_search(&ext).is_ok()
        || head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
    {
        let label = match ext {
            "whl" => "Python Wheel (.whl)",
            "jar" => "Java Archive (.jar)",
            "epub" => "EPUB Container",
            "docx" | "xlsx" | "pptx" => "Office Open XML Container",
            _ => "ZIP Archive",
        };
        if let Some(body) = inspect_zip_central_dir(file, total_bytes, label, cancel) {
            return Some(body);
        }
    }

    if ext == "tar" {
        let _ = file.rewind();
        return inspect_tar(file, "TAR Archive", 8_192, false, cancel, |f, padded| {
            i64::try_from(padded)
                .ok()
                .and_then(|d| f.seek(SeekFrom::Current(d)).ok())
                .is_some()
        });
    }

    if (ext == "tgz" || lower_path.ends_with(".tar.gz")) && head.starts_with(&[0x1F, 0x8B]) {
        let _ = file.rewind();
        let gz = flate2::read::MultiGzDecoder::new(BufReader::with_capacity(
            64 * 1024,
            file.take(MAX_DECOMPRESSED_ARCHIVE_BYTES),
        ));
        let mut decompressed_capped = gz.take(MAX_DECOMPRESSED_ARCHIVE_BYTES);
        return inspect_tar_stream(&mut decompressed_capped, "TAR.GZ Archive", cancel);
    }

    for &(short_ext, suffix, sig, bin, label) in TAR_DECOMPRESSORS {
        if (ext == short_ext || lower_path.ends_with(suffix)) && head.starts_with(sig) {
            return inspect_tar_decompressor(file, bin, label, cancel);
        }
    }
    None
}

struct ChildKillGuard(Child);

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Never `ErrorKind::Interrupted`: everything that reads takes that as "try again", so a cancelled
/// preview would spin forever.
fn preview_cancelled() -> std::io::Error {
    std::io::Error::other("preview cancelled")
}

struct CancelablePipeReader<'a, R> {
    inner: R,
    cancel: &'a AtomicBool,
}

#[cfg(unix)]
impl<'a, R: std::os::fd::AsRawFd> CancelablePipeReader<'a, R> {
    fn new(inner: R, cancel: &'a AtomicBool) -> Self {
        let fd = inner.as_raw_fd();
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        Self { inner, cancel }
    }
}

#[cfg(not(unix))]
impl<'a, R> CancelablePipeReader<'a, R> {
    fn new(inner: R, cancel: &'a AtomicBool) -> Self {
        Self { inner, cancel }
    }
}

#[cfg(unix)]
impl<R: Read + std::os::fd::AsRawFd> Read for CancelablePipeReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(preview_cancelled());
            }
            let max_chunk = buf.len().min(16 * 1024);
            match self.inner.read(&mut buf[..max_chunk]) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let mut pfd = libc::pollfd {
                        fd: self.inner.as_raw_fd(),
                        events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                        revents: 0,
                    };
                    let _ = unsafe { libc::poll(&mut pfd, 1, 25) };
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(not(unix))]
impl<R: Read> Read for CancelablePipeReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(preview_cancelled());
            }
            let max_chunk = buf.len().min(16 * 1024);
            match self.inner.read(&mut buf[..max_chunk]) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

/// The decompressor reads the already opened `file`, so a path swapped meanwhile changes nothing.
fn inspect_tar_decompressor(
    file: &mut fs::File,
    bin: &str,
    label: &str,
    cancel: &AtomicBool,
) -> Option<PreviewBody> {
    file.rewind().ok()?;
    let mut child = Command::new(bin)
        .arg("-dc")
        .stdin(Stdio::from(file.try_clone().ok()?))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let _guard = ChildKillGuard(child);
    let reader = CancelablePipeReader::new(stdout, cancel);
    let mut capped =
        BufReader::with_capacity(16 * 1024, reader.take(MAX_DECOMPRESSED_ARCHIVE_BYTES));
    inspect_tar_stream(&mut capped, label, cancel)
}

fn inspect_tar_stream<R: Read>(
    reader: &mut R,
    label: &str,
    cancel: &AtomicBool,
) -> Option<PreviewBody> {
    let mut capped = reader.take(MAX_DECOMPRESSED_ARCHIVE_BYTES);
    let mut skip_buf = vec![0u8; 64 * 1024];
    inspect_tar(&mut capped, label, 2_048, true, cancel, |r, mut rem| {
        while rem > 0 {
            if cancel.load(Ordering::Relaxed) {
                return false;
            }
            let want = rem.min(skip_buf.len() as u64) as usize;
            let Ok(n) = read_up_to(r, &mut skip_buf[..want]) else {
                return false;
            };
            if n == 0 {
                return false;
            }
            rem -= n as u64;
        }
        true
    })
}

/// Overrides from a PAX extended header for the entry that follows it.
#[derive(Default)]
struct PaxOverrides {
    path: Option<String>,
    /// Bytes stored in the archive, which for a sparse file excludes its holes.
    size: Option<u64>,
    /// Full size of a sparse file. Only for display, never for finding the next header.
    real_size: Option<u64>,
}

/// Parses POSIX.1-2001 PAX extended header lines (`<len> <key>=<value>\n`), where later records in
/// the same header take precedence. `GNU.sparse.name` wins over `path`, which GNU tar sets to a
/// made-up `GNUSparseFile.<pid>` name for sparse files.
fn parse_pax_extended(data: &[u8]) -> PaxOverrides {
    let text = |val: &[u8]| {
        let end = val.iter().position(|&b| b == 0).unwrap_or(val.len());
        (end > 0).then(|| String::from_utf8_lossy(&val[..end]).into_owned())
    };
    let number = |val: &[u8]| std::str::from_utf8(val).ok()?.parse::<u64>().ok();
    let mut pax = PaxOverrides::default();
    let mut sparse_name = None;
    let mut pos = 0usize;
    while pos < data.len() && data[pos] != 0 {
        let Some(sp_rel) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        if sp_rel == 0 || sp_rel > 10 {
            break;
        }
        let Ok(len_str) = std::str::from_utf8(&data[pos..pos + sp_rel]) else {
            break;
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        let Some(rec_end) = pos.checked_add(rec_len) else {
            break;
        };
        if rec_len <= sp_rel + 1 || rec_end > data.len() {
            break;
        }
        let Some(kv) = data[pos + sp_rel + 1..rec_end].strip_suffix(b"\n") else {
            break;
        };
        if let Some(eq_pos) = kv.iter().position(|&b| b == b'=') {
            let (key, val) = (&kv[..eq_pos], &kv[eq_pos + 1..]);
            match key {
                b"path" => pax.path = text(val),
                b"size" => pax.size = number(val),
                b"GNU.sparse.name" => sparse_name = text(val),
                // Sparse format 1.0 and 0.x name the full size differently.
                b"GNU.sparse.realsize" | b"GNU.sparse.size" => pax.real_size = number(val),
                _ => {}
            }
        }
        pos = rec_end;
    }
    pax.path = sparse_name.or(pax.path);
    pax
}

/// Extension blocks followed for one old GNU sparse entry (21 data regions each).
const MAX_SPARSE_EXT_BLOCKS: usize = 1_024;

/// Reads the sparse map blocks between an old GNU sparse header and its data. They are not part of
/// the entry's size. Returns false if the map is cut short or longer than the limit.
fn skip_gnu_sparse_map(reader: &mut dyn Read, hdr: &[u8; 512]) -> bool {
    let mut extended = hdr[482] != 0;
    let mut ext = [0u8; 512];
    for _ in 0..MAX_SPARSE_EXT_BLOCKS {
        if !extended {
            break;
        }
        if !read_exact_or_eof(reader, &mut ext) {
            return false;
        }
        extended = ext[504] != 0;
    }
    !extended
}

/// Unified POSIX/GNU ustar + PAX parser shared across seekable `.tar` and streaming `.tar.{gz,zst,xz,bz2}`.
fn inspect_tar<R: Read>(
    reader: &mut R,
    label: &str,
    max_records: usize,
    stop_at_shown: bool,
    cancel: &AtomicBool,
    mut skip_bytes: impl FnMut(&mut R, u64) -> bool,
) -> Option<PreviewBody> {
    let mut hdr = [0u8; 512];
    let mut builder = ArchiveListBuilder::with_capacity(MAX_ARCHIVE_SHOWN);
    let mut pending_long_name: Option<String> = None;
    let mut pending_pax = PaxOverrides::default();

    for _ in 0..max_records {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        if !read_exact_or_eof(reader, &mut hdr) || hdr.iter().all(|&b| b == 0) {
            break;
        }
        if builder.total_entries == 0 && &hdr[257..262] != b"ustar" {
            return None;
        }
        let hdr_size = parse_tar_octal(&hdr[124..136]);
        let typeflag = hdr[156];
        let size = if matches!(typeflag, b'L' | b'K' | b'x' | b'g') {
            hdr_size
        } else {
            pending_pax.size.take().unwrap_or(hdr_size)
        };
        let Some(padded) = size.div_ceil(512).checked_mul(512) else {
            builder.truncated = true;
            break;
        };

        if typeflag == b'L' && size <= 8192 {
            let mut lb = vec![0u8; padded as usize];
            if !read_exact_or_eof(reader, &mut lb) {
                break;
            }
            let raw = &lb[..size as usize];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            pending_long_name = Some(String::from_utf8_lossy(&raw[..end]).into_owned());
            continue;
        }
        if typeflag == b'x' && size > 0 && size <= 64 * 1024 {
            let mut pb = vec![0u8; padded as usize];
            if !read_exact_or_eof(reader, &mut pb) {
                break;
            }
            let pax = parse_pax_extended(&pb[..size as usize]);
            pending_pax = PaxOverrides {
                path: pax.path.or(pending_pax.path),
                size: pax.size.or(pending_pax.size),
                real_size: pax.real_size.or(pending_pax.real_size),
            };
            continue;
        }
        // Metadata records are not files: `K` holds the long target of the symlink that follows.
        if matches!(typeflag, b'L' | b'K' | b'x' | b'g') {
            if padded > 0 && !skip_bytes(reader, padded) {
                break;
            }
            continue;
        }

        let pax = std::mem::take(&mut pending_pax);
        let gnu_p = pending_long_name.take();
        let path = pax.path.or(gnu_p).unwrap_or_else(|| tar_header_path(&hdr));
        let is_dir = typeflag == b'5' || path.ends_with('/');
        let is_gnu_sparse = typeflag == b'S';
        let real_size = if is_gnu_sparse {
            Some(parse_tar_octal(&hdr[483..495])).filter(|&real| real > size)
        } else {
            pax.real_size
        };
        if !builder.push(path, real_size.unwrap_or(size), is_dir) && stop_at_shown {
            builder.truncated = true;
            break;
        }
        if is_gnu_sparse && !skip_gnu_sparse_map(reader, &hdr) {
            builder.truncated = true;
            break;
        }
        if padded > 0 && !skip_bytes(reader, padded) {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            builder.truncated = true;
            break;
        }
    }

    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    (builder.total_entries > 0).then(|| builder.finish(label, 0, false))
}

fn inspect_zip_central_dir(
    file: &mut fs::File,
    total_bytes: u64,
    label: &str,
    cancel: &AtomicBool,
) -> Option<PreviewBody> {
    let tail_len = total_bytes.min(65_558) as usize;
    file.seek(SeekFrom::Start(total_bytes - tail_len as u64))
        .ok()?;
    let mut tail = vec![0u8; tail_len];
    let got = read_up_to(file, &mut tail).ok()?;
    tail.truncate(got);
    if tail.len() < 22 || cancel.load(Ordering::Relaxed) {
        return None;
    }

    let eocd = (0..=tail.len() - 22)
        .rev()
        .find(|&i| &tail[i..i + 4] == b"PK\x05\x06")?;
    let mut total_entries = u16::from_le_bytes([tail[eocd + 10], tail[eocd + 11]]) as usize;
    let mut cd_size = u32::from_le_bytes(tail[eocd + 12..eocd + 16].try_into().ok()?) as u64;
    let mut cd_offset = u32::from_le_bytes(tail[eocd + 16..eocd + 20].try_into().ok()?) as u64;

    if eocd >= 20 && &tail[eocd - 20..eocd - 16] == b"PK\x06\x07" {
        let z64_off = u64::from_le_bytes(tail[eocd - 12..eocd - 4].try_into().ok()?);
        if z64_off
            .checked_add(56)
            .is_some_and(|end| end <= total_bytes)
            && file.seek(SeekFrom::Start(z64_off)).is_ok()
        {
            let mut z64 = [0u8; 56];
            if read_up_to(file, &mut z64).ok() == Some(56) && &z64[0..4] == b"PK\x06\x06" {
                total_entries = usize::try_from(u64::from_le_bytes(z64[32..40].try_into().ok()?))
                    .unwrap_or(usize::MAX);
                cd_size = u64::from_le_bytes(z64[40..48].try_into().ok()?);
                cd_offset = u64::from_le_bytes(z64[48..56].try_into().ok()?);
            }
        }
    }

    if cd_offset >= total_bytes || cancel.load(Ordering::Relaxed) {
        return None;
    }
    let cd_in_file = cd_size.min(total_bytes - cd_offset);
    let read_cd = cd_in_file.min(4 * 1024 * 1024) as usize;
    // Every entry takes at least 46 bytes within the capped central-directory buffer.
    total_entries = total_entries.min(read_cd / 46);
    file.seek(SeekFrom::Start(cd_offset)).ok()?;
    let mut cd = vec![0u8; read_cd];
    let n = read_up_to(file, &mut cd).ok()?;
    cd.truncate(n);

    let mut builder = ArchiveListBuilder::with_capacity(total_entries);
    let mut pos = 0usize;
    while pos + 46 <= cd.len() && &cd[pos..pos + 4] == b"PK\x01\x02" {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let mut uncomp = u32::from_le_bytes(cd[pos + 24..pos + 28].try_into().ok()?) as u64;
        let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        let next = pos + 46 + name_len + extra_len + comment_len;
        if next > cd.len() {
            break;
        }
        if uncomp == u32::MAX as u64 {
            let extra = &cd[pos + 46 + name_len..pos + 46 + name_len + extra_len];
            let mut ep = 0usize;
            while ep + 4 <= extra.len() {
                let tag = u16::from_le_bytes([extra[ep], extra[ep + 1]]);
                let sz = u16::from_le_bytes([extra[ep + 2], extra[ep + 3]]) as usize;
                if ep + 4 + sz > extra.len() {
                    break;
                }
                if tag == 0x0001 && sz >= 8 {
                    uncomp =
                        u64::from_le_bytes(extra[ep + 4..ep + 12].try_into().unwrap_or([0; 8]));
                    break;
                }
                ep += 4 + sz;
            }
        }
        let name = String::from_utf8_lossy(&cd[pos + 46..pos + 46 + name_len]).into_owned();
        let is_dir = name.ends_with('/');
        builder.push(name, uncomp, is_dir);
        pos = next;
    }

    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    Some(builder.finish(label, total_entries, cd_size > read_cd as u64))
}

fn parse_tar_octal(field: &[u8]) -> u64 {
    if field.first().copied() == Some(0x80) {
        return field
            .iter()
            .skip(1)
            .take(11)
            .fold(0u64, |v, &b| (v << 8) | u64::from(b));
    }
    let s = std::str::from_utf8(field).unwrap_or("");
    u64::from_str_radix(
        s.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace()),
        8,
    )
    .unwrap_or(0)
}

fn read_exact_or_eof(r: &mut dyn Read, buf: &mut [u8]) -> bool {
    read_up_to(r, buf).ok() == Some(buf.len())
}

fn tar_header_path(hdr: &[u8; 512]) -> String {
    let name_end = hdr[0..100].iter().position(|&b| b == 0).unwrap_or(100);
    // Old GNU headers (`ustar` and a space) can hold timestamps where ustar keeps the prefix.
    let prefix_end = if hdr[262] == b' ' {
        0
    } else {
        hdr[345..500].iter().position(|&b| b == 0).unwrap_or(155)
    };
    let name = String::from_utf8_lossy(&hdr[0..name_end]);
    if prefix_end > 0 {
        format!(
            "{}/{name}",
            String::from_utf8_lossy(&hdr[345..345 + prefix_end])
        )
    } else {
        name.into_owned()
    }
}

const MAX_CSV_ROWS: usize = 80;
const MAX_CSV_COLS: usize = 14;
const MAX_CSV_CELL_CHARS: usize = 80;

struct DelimitedRecord {
    /// The first `MAX_CSV_COLS` cells, each cut to `MAX_CSV_CELL_CHARS`.
    cells: Vec<String>,
    total_columns: usize,
    /// Bytes consumed, including the line break that ends the record.
    len: usize,
    quotes_closed: bool,
}

/// Reads one record from the start of `text`. A line break inside quotes belongs to its cell and is
/// shown as a space.
fn parse_delimited_record(text: &str, delim: char) -> DelimitedRecord {
    let finish_cell = |cell: &str, cut: bool| {
        let ellipsis = if cut { "…" } else { "" };
        format!("{}{ellipsis}", cell.trim_end())
    };
    let mut cells = Vec::with_capacity(12);
    let mut total_columns = 1;
    let mut cur = String::new();
    // Characters in `cur`, and whether the cell has text beyond the limit.
    let (mut kept, mut cut) = (0, false);
    let mut in_quotes = false;
    let mut len = text.len();
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        let shown = if in_quotes {
            match c {
                '"' if chars.next_if(|&(_, next)| next == '"').is_some() => '"',
                '"' => {
                    in_quotes = false;
                    continue;
                }
                '\r' => continue,
                '\n' => ' ',
                other => other,
            }
        } else if c == '"' && cur.is_empty() {
            in_quotes = true;
            continue;
        } else if c == '\n' {
            len = at + 1;
            break;
        } else if c == delim {
            if cells.len() < MAX_CSV_COLS {
                cells.push(finish_cell(&cur, cut));
            }
            total_columns += 1;
            cur.clear();
            (kept, cut) = (0, false);
            continue;
        } else {
            c
        };
        if kept == 0 && shown.is_whitespace() {
            continue;
        }
        if kept < MAX_CSV_CELL_CHARS {
            cur.push(shown);
            kept += 1;
        } else if !shown.is_whitespace() {
            cut = true;
        }
    }
    if cells.len() < MAX_CSV_COLS {
        cells.push(finish_cell(&cur, cut));
    }
    DelimitedRecord {
        cells,
        total_columns,
        len,
        quotes_closed: !in_quotes,
    }
}

/// Spreadsheets in regions with decimal commas save `.csv` files separated by semicolons. Those have
/// a header row with semicolons and no commas, not counting text inside quotes.
fn detect_csv_delimiter(text: &str) -> char {
    let mut has_semicolon = false;
    let (mut in_quotes, mut at_cell_start) = (false, true);
    let mut chars = text.trim_start().chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if in_quotes => in_quotes = chars.next_if_eq(&'"').is_some(),
            _ if in_quotes => {}
            '"' if at_cell_start => (in_quotes, at_cell_start) = (true, false),
            '\n' => break,
            ',' => return ',',
            ';' => (has_semicolon, at_cell_start) = (true, true),
            _ => at_cell_start &= c.is_whitespace(),
        }
    }
    if has_semicolon { ';' } else { ',' }
}

fn try_parse_delimited_table(
    text: &str,
    is_tsv: bool,
    byte_truncated: bool,
    cancel: &AtomicBool,
) -> Option<PreviewBody> {
    let delim = if is_tsv {
        '\t'
    } else {
        detect_csv_delimiter(text)
    };
    let mut parsed_rows: Vec<Vec<String>> = Vec::with_capacity(64);
    let mut total_columns = 0;
    let mut more_rows = byte_truncated;
    let mut rest = text;

    while !rest.is_empty() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let line_len = rest.find('\n').map_or(rest.len(), |i| i + 1);
        if parsed_rows.is_empty() && rest[..line_len].trim().is_empty() {
            rest = &rest[line_len..];
            continue;
        }
        // The header row plus `MAX_CSV_ROWS`.
        if parsed_rows.len() > MAX_CSV_ROWS {
            more_rows = true;
            break;
        }
        let mut record = parse_delimited_record(rest, delim);
        if !record.quotes_closed && !byte_truncated {
            // A stray quote with no partner: keep it to its own line instead of the rest of the file.
            record = parse_delimited_record(&rest[..line_len], delim);
            record.len = line_len;
        }
        rest = &rest[record.len..];
        total_columns = total_columns.max(record.total_columns);
        parsed_rows.push(record.cells);
    }

    if parsed_rows.len() < 2 {
        return None;
    }
    let col_count = parsed_rows.iter().map(Vec::len).max().unwrap_or(0);
    if col_count < 2 {
        return None;
    }
    for row in &mut parsed_rows {
        row.resize(col_count, String::new());
    }
    Some(PreviewBody::Table {
        delimiter_label: if is_tsv { "TSV" } else { "CSV" },
        headers: parsed_rows.remove(0),
        rows: parsed_rows,
        total_columns,
        truncated: more_rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[cfg(unix)]
    use std::os::unix::fs::FileExt;

    #[test]
    fn csv_table_keeps_quoted_newlines_counts_all_columns_and_marks_cut_cells() {
        let cancel = AtomicBool::new(false);
        let parse = |text: &str| match try_parse_delimited_table(text, false, false, &cancel) {
            Some(PreviewBody::Table {
                headers,
                rows,
                total_columns,
                truncated,
                ..
            }) => (headers, rows, total_columns, truncated),
            _ => panic!("expected PreviewBody::Table for {text:?}"),
        };

        // A line break inside quotes stays in its cell, next to escaped quotes and commas.
        let (headers, rows, total, truncated) =
            parse("id,note\r\n1,\"first line\r\nsecond, \"\"quoted\"\"\"\r\n2,plain\r\n");
        assert_eq!(headers, ["id", "note"]);
        assert_eq!(
            rows,
            [
                vec!["1", "first line second, \"quoted\""],
                vec!["2", "plain"]
            ]
        );
        assert_eq!((total, truncated), (2, false));

        // 20 columns: the first 14 are shown and all 20 are counted.
        let wide = (1..=20).map(|i| format!("c{i}")).collect::<Vec<_>>();
        let (headers, rows, total, _) = parse(&format!("{0}\n{0}\n", wide.join(",")));
        assert_eq!((headers.len(), rows[0].len(), total), (14, 14, 20));
        assert_eq!(headers[13], "c14");

        // Cells are cut by characters, and only a cut cell gets an ellipsis.
        let (exact, long) = ("é".repeat(80), "é".repeat(81));
        let (_, rows, _, _) = parse(&format!("a,b\n{exact},{long}\n"));
        assert_eq!(rows[0][0], exact);
        assert_eq!(rows[0][1], format!("{exact}…"));

        // A quote that never closes stays on its own line instead of swallowing later rows.
        let (_, rows, _, _) = parse("a,b\n\"open,1\nnext,2\n");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1], ["next", "2"]);

        // Semicolon files keep decimal commas; a quoted comma in the header does not count.
        for header in ["data;valor;nome", "\"data\";\"valor, \"\"R$\"\"\";nome"] {
            let (headers, rows, total, _) = parse(&format!("\n{header}\n2026-01-01;2,5;Ana\n"));
            assert_eq!((headers.len(), total), (3, 3), "{header}");
            assert_eq!(rows, [["2026-01-01", "2,5", "Ana"]], "{header}");
        }
        // Any comma outside quotes keeps the usual separator.
        let (headers, _, _, _) = parse("id,\"a;b\",c;d\n1,2,3\n");
        assert_eq!(headers, ["id", "a;b", "c;d"]);
    }

    #[test]
    fn crafted_tar_and_zip64_headers_never_overflow_in_debug() {
        let cancel = AtomicBool::new(false);

        // Crafted GNU binary-size TAR: valid 0-byte ustar entry followed by u64::MAX entry (`size.div_ceil(512)` -> overflow without `checked_mul`).
        let mut tar_buf = [0u8; 1024];
        tar_buf[..6].copy_from_slice(b"ok.txt");
        tar_buf[124..135].copy_from_slice(b"00000000000");
        tar_buf[156] = b'0';
        tar_buf[257..262].copy_from_slice(b"ustar");

        tar_buf[512..520].copy_from_slice(b"huge.bin");
        tar_buf[512 + 124] = 0x80;
        tar_buf[512 + 128..512 + 136].copy_from_slice(&u64::MAX.to_be_bytes());
        tar_buf[512 + 156] = b'0';
        tar_buf[512 + 257..512 + 262].copy_from_slice(b"ustar");

        let mut tar_cur = Cursor::new(&tar_buf[..]);
        let tar_res = inspect_tar(&mut tar_cur, "TAR", 256, false, &cancel, |_, _| true);
        assert!(matches!(
            tar_res,
            Some(PreviewBody::Archive {
                total_entries: 1,
                truncated: true,
                ..
            })
        ));

        // Crafted ZIP EOCD + ZIP64 locator with `z64_off = u64::MAX` (`z64_off + 56` -> overflow without `checked_add`).
        let mut zip_buf = vec![0u8; 64];
        let loc_pos = 20usize;
        zip_buf[loc_pos..loc_pos + 4].copy_from_slice(b"PK\x06\x07");
        zip_buf[loc_pos + 8..loc_pos + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        let eocd_pos = 40usize;
        zip_buf[eocd_pos..eocd_pos + 4].copy_from_slice(b"PK\x05\x06");
        let zip_scratch = zenfind_core::TestScratchDir::new("zf-ui-prev", "zip64-overflow");
        let zip_path = zip_scratch.join("overflow.zip");
        fs::write(&zip_path, &zip_buf).unwrap();
        let mut zf = fs::File::open(&zip_path).unwrap();
        let zip_res = inspect_zip_central_dir(&mut zf, zip_buf.len() as u64, "ZIP", &cancel);
        assert!(matches!(zip_res, Some(PreviewBody::Archive { .. })));
    }

    fn build_pax_line(key: &str, val: &str) -> Vec<u8> {
        let tail = format!(" {key}={val}\n");
        let mut digits = (tail.len() + 1).to_string().len();
        while (digits + tail.len()).to_string().len() != digits {
            digits += 1;
        }
        format!("{}{tail}", digits + tail.len()).into_bytes()
    }

    fn push_ustar_header(dst: &mut Vec<u8>, name: &[u8], typeflag: u8, size: usize) {
        let mut hdr = [0u8; 512];
        let copy_len = name.len().min(100);
        hdr[..copy_len].copy_from_slice(&name[..copy_len]);
        hdr[100..107].copy_from_slice(b"0000644");
        let sz_oct = format!("{size:011o}");
        hdr[124..135].copy_from_slice(sz_oct.as_bytes());
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let csum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let csum_oct = format!("{csum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum_oct.as_bytes());
        dst.extend_from_slice(&hdr);
    }

    #[test]
    fn tar_pax_extended_header_restores_full_long_path_without_leaking() {
        let cancel = AtomicBool::new(false);
        let full_long_path = "crates/zenfind-ui/src/deeply/nested/archive_fixtures/2026_round2_audit/posix_pax_extended_header_full_entry_filename_verification.rs";
        assert!(full_long_path.len() > 120);

        let mut pax_payload = build_pax_line("mtime", "1700000000.123456789");
        pax_payload.extend_from_slice(&build_pax_line("path", full_long_path));

        let mut tar = Vec::new();
        push_ustar_header(&mut tar, b"PaxHeader/truncated", b'x', pax_payload.len());
        tar.extend_from_slice(&pax_payload);
        tar.resize(tar.len().div_ceil(512) * 512, 0);

        let body = b"fn verified() {}\n";
        push_ustar_header(&mut tar, b"truncated_old_header_name.rs", b'0', body.len());
        tar.extend_from_slice(body);
        tar.resize(tar.len().div_ceil(512) * 512, 0);

        push_ustar_header(&mut tar, b"README.md", b'0', 0);
        tar.resize(tar.len() + 1024, 0);

        let mut cur = Cursor::new(&tar);
        let res = inspect_tar(&mut cur, "TAR Archive", 256, false, &cancel, |c, n| {
            c.seek(SeekFrom::Current(n as i64)).is_ok()
        });
        let Some(PreviewBody::Archive {
            entries,
            total_entries,
            ..
        }) = res
        else {
            panic!("expected PreviewBody::Archive");
        };
        assert_eq!(total_entries, 2);
        assert_eq!(entries[0].path, full_long_path);
        assert_eq!(entries[0].size, body.len() as u64);
        assert_eq!(entries[1].path, "README.md");
    }

    #[test]
    fn tar_gnu_long_link_records_never_show_as_files() {
        let cancel = AtomicBool::new(false);
        let long_name = format!("links/{}", "n".repeat(150));
        let mut tar = Vec::new();
        // GNU tar writes the long target (`K`) and then the long name (`L`) before the symlink.
        // The first `K` is larger than any size limit in the parser.
        for (typeflag, payload) in [
            (b'K', "t".repeat(70_000)),
            (b'K', format!("{}\0", "t".repeat(180))),
            (b'L', format!("{long_name}\0")),
        ] {
            push_ustar_header(&mut tar, b"././@LongLink", typeflag, payload.len());
            tar.extend_from_slice(payload.as_bytes());
            tar.resize(tar.len().div_ceil(512) * 512, 0);
        }
        push_ustar_header(&mut tar, b"links/cut", b'2', 0);
        push_ustar_header(&mut tar, b"README.md", b'0', 0);
        tar.resize(tar.len() + 1024, 0);

        let res = inspect_tar_stream(&mut Cursor::new(&tar), "TAR.GZ Archive", &cancel);
        let Some(PreviewBody::Archive {
            entries,
            total_entries,
            truncated,
            ..
        }) = res
        else {
            panic!("expected PreviewBody::Archive");
        };
        let shown: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(shown, [long_name.as_str(), "README.md"]);
        assert_eq!((total_entries, truncated), (2, false));
    }

    #[cfg(unix)]
    #[test]
    fn sparse_tars_list_real_names_and_sizes_without_fake_entries() {
        let Some(gnu_tar) = ["gtar", "tar"].into_iter().find(|bin| {
            Command::new(bin)
                .arg("--version")
                .output()
                .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("GNU tar"))
        }) else {
            return;
        };
        let base = zenfind_core::TestScratchDir::new("zf-ui-prev", "sparse-tar");
        // 30 data regions need two extension blocks in the old GNU format. The long name goes
        // through a `path=` record or a long-name entry.
        const REGIONS: u64 = 30;
        const REAL_SIZE: u64 = 2 * 1024 * 1024;
        let long_name = format!("{}/{}.img", "d".repeat(60), "n".repeat(90));
        fs::create_dir_all(base.join(&long_name).parent().unwrap()).unwrap();
        // tar only looks for holes in files that take up less disk space than their size.
        for name in ["disk.img", &long_name] {
            let disk = fs::File::create(base.join(name)).unwrap();
            disk.set_len(REAL_SIZE).unwrap();
            for region in 0..REGIONS {
                disk.write_all_at(&[b'A'; 4096], region * 64 * 1024)
                    .unwrap();
            }
        }
        fs::write(base.join("after.txt"), b"hi\n").unwrap();

        let cancel = AtomicBool::new(false);
        let mut expected = [
            ("disk.img", REAL_SIZE),
            (long_name.as_str(), REAL_SIZE),
            ("after.txt", 3),
        ];
        expected.sort_unstable();
        for args in [
            &["--format=gnu"][..],
            // Incremental archives also store timestamps in the header.
            &["--format=gnu", "--listed-incremental=snapshot"],
            &["--format=posix", "--sparse-version=0.0"],
            &["--format=posix", "--sparse-version=0.1"],
            &["--format=posix", "--sparse-version=1.0"],
        ] {
            let status = Command::new(gnu_tar)
                .current_dir(&base)
                .args(["--sparse", "--hole-detection=raw"])
                .args(args)
                .args(["-cf", "out.tar", "disk.img", &long_name, "after.txt"])
                .status()
                .unwrap();
            assert!(status.success(), "{args:?}");
            let tar_path = base.join("out.tar");
            let bytes = fs::read(&tar_path).unwrap();
            assert!(
                (bytes.len() as u64) < REAL_SIZE,
                "{args:?} did not store holes"
            );

            let (seeked, _) = load_preview_uncanceled(&tar_path.to_string_lossy());
            let streamed = inspect_tar_stream(&mut Cursor::new(&bytes), "TAR.GZ", &cancel);
            for body in [Some(seeked.body), streamed] {
                let Some(PreviewBody::Archive {
                    entries,
                    total_entries,
                    truncated,
                    ..
                }) = body
                else {
                    panic!("expected PreviewBody::Archive for {args:?}");
                };
                let mut shown: Vec<_> = entries.iter().map(|e| (e.path.as_str(), e.size)).collect();
                shown.sort_unstable();
                assert_eq!(shown, expected, "{args:?}");
                assert_eq!((total_entries, truncated), (3, false), "{args:?}");
            }
        }
    }

    fn scratch_dir(tag: &str) -> zenfind_core::TestScratchDir {
        zenfind_core::TestScratchDir::new("zf-ui-prev", tag)
    }

    #[test]
    fn compressed_tars_are_read_from_the_open_file_not_the_path() {
        let base = scratch_dir("tar_fd");
        let cancel = AtomicBool::new(false);
        let mut tar = Vec::new();
        push_ustar_header(&mut tar, b"inside.txt", b'0', 0);
        tar.resize(tar.len() + 1024, 0);
        fs::write(base.join("plain.tar"), &tar).unwrap();

        for &(ext, suffix, _, bin, label) in TAR_DECOMPRESSORS {
            if !crate::desktop::binary_on_path(bin) {
                eprintln!("{bin} is not installed: {suffix} not checked");
                continue;
            }
            let packed = Command::new(bin)
                .arg("-c")
                .stdin(fs::File::open(base.join("plain.tar")).unwrap())
                .output()
                .unwrap();
            assert!(packed.status.success(), "{bin}");
            let path = base.join(format!("a{suffix}"));
            fs::write(&path, &packed.stdout).unwrap();
            let mut file = fs::File::open(&path).unwrap();
            // The name now belongs to something else; the open file does not.
            fs::remove_file(&path).unwrap();
            fs::write(&path, b"swapped").unwrap();
            let len = packed.stdout.len() as u64;
            let body = try_inspect_archive(&mut file, path.to_str().unwrap(), ext, len, &cancel);
            let Some(PreviewBody::Archive {
                format_label,
                entries,
                ..
            }) = body
            else {
                panic!("expected PreviewBody::Archive for {suffix}");
            };
            assert_eq!(format_label, label);
            assert_eq!(entries[0].path, "inside.txt");
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_made_up_zip64_entry_count_is_bounded_by_the_file() {
        let base = scratch_dir("zip64_count");
        // One real entry, then ZIP64 records that claim `u64::MAX` entries in `u64::MAX` bytes.
        let mut zip = vec![0u8; 46];
        zip[..4].copy_from_slice(b"PK\x01\x02");
        zip[28] = 5;
        zip.extend_from_slice(b"a.txt");
        let z64_at = zip.len() as u64;
        let mut z64 = [0u8; 56];
        z64[..4].copy_from_slice(b"PK\x06\x06");
        z64[32..48].fill(0xFF);
        zip.extend_from_slice(&z64);
        let mut locator = [0u8; 20];
        locator[..4].copy_from_slice(b"PK\x06\x07");
        locator[8..16].copy_from_slice(&z64_at.to_le_bytes());
        zip.extend_from_slice(&locator);
        let mut eocd = [0u8; 22];
        eocd[..4].copy_from_slice(b"PK\x05\x06");
        eocd[10..20].fill(0xFF);
        zip.extend_from_slice(&eocd);

        let path = base.join("bogus.zip");
        fs::write(&path, &zip).unwrap();
        let (loaded, _) = load_preview_uncanceled(path.to_str().unwrap());
        let _ = fs::remove_dir_all(&base);
        let PreviewBody::Archive {
            total_entries,
            entries,
            truncated,
            ..
        } = loaded.body
        else {
            panic!("expected PreviewBody::Archive");
        };
        assert_eq!(entries[0].path, "a.txt");
        assert_eq!((total_entries, truncated), (zip.len() / 46, true));
    }

    #[test]
    fn text_cut_inside_a_character_shows_no_replacement_marks() {
        let base = scratch_dir("utf8_cut");
        let path = base.join("notes.txt");
        // The read stops between the two bytes of the "é" that starts the second line.
        let text = format!("{}\né\n", "a".repeat(MAX_TEXT_READ_BYTES - 2));
        fs::write(&path, &text).unwrap();
        let show = |line| {
            let cancel = AtomicBool::new(false);
            let mut file = fs::File::open(&path).unwrap();
            let len = file.metadata().unwrap().len();
            match load_text_or_binary(&mut file, len, "txt", line, &cancel) {
                PreviewBody::Code { lines, .. } => lines,
                _ => panic!("expected PreviewBody::Code"),
            }
        };
        assert_eq!(show(None).len(), 1);
        // An absurd line number shows the end of the file instead of overflowing.
        assert!(show(Some(usize::MAX)).iter().any(|l| l == "é"));
        // Bytes that are wrong in the middle of a file are still marked.
        fs::write(&path, b"ok \xC3 no\n").unwrap();
        assert_eq!(show(None), ["ok \u{FFFD} no"]);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_huge_single_line_is_cut_and_the_next_line_still_counts() {
        let cancel = AtomicBool::new(false);
        let mut data = vec![b'x'; 3 * MAX_LINE_BYTES + 7];
        data.extend_from_slice(b"\nsecond\r\n\nlast");
        let mut reader = BufReader::with_capacity(64 * 1024, Cursor::new(&data));
        let mut line = Vec::new();
        assert!(read_capped_line(&mut reader, &mut line, &cancel));
        assert_eq!(line.len(), MAX_LINE_BYTES);
        assert!(line.capacity() <= 2 * MAX_LINE_BYTES);
        for want in [&b"second\r"[..], b"", b"last"] {
            assert!(read_capped_line(&mut reader, &mut line, &cancel));
            assert_eq!(line, want);
        }
        assert!(!read_capped_line(&mut reader, &mut line, &cancel));
        reader.rewind().unwrap();
        assert!(!read_capped_line(
            &mut reader,
            &mut line,
            &AtomicBool::new(true)
        ));

        let base = scratch_dir("long_line");
        let path = base.join("blob.json");
        fs::write(&path, &data).unwrap();
        let (loaded, _) = load_preview(path.to_str().unwrap(), Some(2), &cancel, |_| None);
        let _ = fs::remove_dir_all(&base);
        let PreviewBody::Code {
            first_line, lines, ..
        } = loaded.body
        else {
            panic!("expected PreviewBody::Code");
        };
        assert_eq!((first_line, lines.len()), (1, 4));
        assert!(lines[0].ends_with('…') && lines[0].len() < 1_000);
        assert_eq!(lines[1..], ["second", "", "last"]);
    }

    #[test]
    fn endless_gnu_sparse_map_stops_at_the_limit() {
        let mut tar = Vec::new();
        push_ustar_header(&mut tar, b"disk.img", b'S', 0);
        tar[482] = 1;
        // Every block claims that another one follows.
        tar.resize(512 * (MAX_SPARSE_EXT_BLOCKS + 50), 1);
        let mut cur = Cursor::new(&tar);
        let res = inspect_tar(
            &mut cur,
            "TAR",
            256,
            false,
            &AtomicBool::new(false),
            |_, _| true,
        );
        assert!(matches!(
            res,
            Some(PreviewBody::Archive {
                total_entries: 1,
                truncated: true,
                ..
            })
        ));
        assert_eq!(cur.position(), 512 * (MAX_SPARSE_EXT_BLOCKS as u64 + 1));
    }

    #[cfg(unix)]
    #[test]
    fn cancelable_pipe_reader_aborts_blocked_pipe_promptly() {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let read_file: fs::File = unsafe { std::os::unix::io::FromRawFd::from_raw_fd(fds[0]) };
        let _write_file: fs::File = unsafe { std::os::unix::io::FromRawFd::from_raw_fd(fds[1]) };
        let cancel = AtomicBool::new(false);
        let mut rdr = CancelablePipeReader::new(read_file, &cancel);
        let started = std::time::Instant::now();
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(35));
                cancel.store(true, Ordering::Relaxed);
            });
            let mut buf = [0u8; 64];
            let err = rdr.read(&mut buf).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::Other);
        });
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
    }

    #[cfg(unix)]
    #[test]
    fn cancelling_mid_archive_ends_a_streamed_tar_listing_at_once() {
        use std::io::Write as _;
        // One entry complete, then the data of a big one stops coming.
        let mut tar = Vec::new();
        push_ustar_header(&mut tar, b"first.txt", b'0', 0);
        push_ustar_header(&mut tar, b"big.bin", b'0', 8 * 1024 * 1024);
        tar.resize(tar.len() + 4_096, b'x');
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let read_end: fs::File = unsafe { std::os::unix::io::FromRawFd::from_raw_fd(fds[0]) };
        let mut write_end: fs::File = unsafe { std::os::unix::io::FromRawFd::from_raw_fd(fds[1]) };
        write_end.write_all(&tar).unwrap();

        // On its own thread, so that a listing that never ends fails the test instead of hanging it.
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let seen = std::sync::Arc::clone(&cancel);
        std::thread::spawn(move || {
            let mut reader = CancelablePipeReader::new(read_end, &seen);
            let body = inspect_tar_stream(&mut reader, "TAR.ZST Archive", &seen);
            let _ = tx.send(body.is_some());
        });
        let wait = |ms| rx.recv_timeout(std::time::Duration::from_millis(ms));
        assert!(wait(60).is_err(), "the archive is not complete yet");
        cancel.store(true, Ordering::Relaxed);
        wait(5_000).expect("a cancelled archive preview must end");
        drop(write_end);
    }

    #[test]
    fn every_member_of_a_multi_member_tar_gz_is_listed() {
        use std::io::Write as _;
        let base = zenfind_core::TestScratchDir::new("zf-ui-prev", "multi-gz");
        fs::create_dir_all(&base).unwrap();
        let mut tar = Vec::new();
        push_ustar_header(&mut tar, b"one.txt", b'0', 0);
        let first_len = tar.len();
        push_ustar_header(&mut tar, b"two.txt", b'0', 0);
        tar.resize(tar.len() + 1024, 0);
        // As `pigz -i`, `bgzip` and `cat a.gz b.gz` write it.
        let mut gz = Vec::new();
        for part in [&tar[..first_len], &tar[first_len..]] {
            let mut enc = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::fast());
            enc.write_all(part).unwrap();
            enc.finish().unwrap();
        }
        let path = base.join("multi.tar.gz");
        fs::write(&path, gz).unwrap();
        let (loaded, _) = load_preview_uncanceled(&path.to_string_lossy());
        let PreviewBody::Archive { entries, .. } = loaded.body else {
            panic!("expected PreviewBody::Archive");
        };
        let shown: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(shown, ["one.txt", "two.txt"]);
    }
}
