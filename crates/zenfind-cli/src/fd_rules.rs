//! Which paths a real `fd` walk skips: `-E` globs, `.fdignore` / `.ignore` / `.gitignore` files and
//! hidden names, in the order of the `ignore` crate that `fd` itself is built on.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[cfg(not(unix))]
use crate::shim::portable::OsStrExt;

use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use ignore::overrides::{Override, OverrideBuilder};

/// Entries that give a folder rules of its own.
pub const RULE_NAMES: [&str; 5] = [".fdignore", ".ignore", ".gitignore", ".git", ".jj"];

#[derive(Clone)]
struct Level {
    files: [Gitignore; 4],
    has_git: bool,
}

struct Frame {
    dir: Vec<u8>,
    skipped: bool,
    level: Option<Level>,
}

pub struct FdRules {
    excludes: Override,
    global: Gitignore,
    read_ignore_files: bool,
    show_hidden: bool,
    frames: Vec<Frame>,
    /// Frames up to the searched folder itself, which is never skipped.
    fixed: usize,
    /// Folders below the searched one holding any of `RULE_NAMES`, once known.
    with_rules: Option<HashSet<Vec<u8>>>,
    loaded: HashMap<Vec<u8>, Option<Level>>,
    probed_dirs: usize,
    lazy_asked: bool,
    /// Set when a file uses syntax that `fd` versions read differently.
    pub unsure: bool,
}

impl FdRules {
    /// Rules for a search of the canonical folder `target` started from `cwd`.
    pub fn new(
        target: &str,
        cwd: &Path,
        excludes: &[String],
        read_ignore_files: bool,
        show_hidden: bool,
    ) -> Result<Self, &'static str> {
        let mut builder = OverrideBuilder::new(target);
        for ex in excludes {
            builder.add(&format!("!{ex}")).map_err(|_| "bad_exclude")?;
        }
        let global = if read_ignore_files {
            let g = GitignoreBuilder::new(cwd).build_global().0;
            // Anchored patterns in the global file only mean something below the working directory.
            if !g.is_empty() && !Path::new(target).starts_with(cwd) {
                return Err("global_gitignore");
            }
            g
        } else {
            Gitignore::empty()
        };
        let mut rules = Self {
            excludes: builder.build().map_err(|_| "bad_exclude")?,
            global,
            read_ignore_files,
            show_hidden,
            frames: Vec::new(),
            fixed: 0,
            with_rules: None,
            loaded: HashMap::new(),
            probed_dirs: 0,
            lazy_asked: false,
            unsure: false,
        };
        let dirs: Vec<&Path> = Path::new(target).ancestors().collect();
        for dir in dirs.into_iter().rev() {
            let level = rules.load(dir);
            rules.frames.push(Frame {
                dir: dir.as_os_str().as_bytes().to_vec(),
                skipped: false,
                level,
            });
        }
        rules.probed_dirs = 0;
        rules.fixed = rules.frames.len();
        Ok(rules)
    }

    /// From now on, look for ignore files only in these folders.
    pub fn only_in(&mut self, dirs: HashSet<Vec<u8>>) {
        self.frames.truncate(self.fixed);
        self.with_rules = Some(dirs);
    }

    /// Install discovered rule-bearing directories mid-stream without invalidating active frames.
    pub fn set_rule_dirs_preserving(&mut self, dirs: HashSet<Vec<u8>>) {
        self.with_rules = Some(dirs);
    }

    pub fn should_lazy_fetch_rules(&mut self, threshold: usize) -> bool {
        if !self.lazy_asked
            && self.read_ignore_files
            && self.with_rules.is_none()
            && self.probed_dirs >= threshold
        {
            self.lazy_asked = true;
            true
        } else {
            false
        }
    }

    /// True if any loaded root/ancestor or global ignore file contains `!` whitelist patterns.
    pub fn has_whitelists(&self) -> bool {
        self.global.num_whitelists() > 0
            || self
                .frames
                .iter()
                .filter_map(|f| f.level.as_ref())
                .flat_map(|l| &l.files)
                .any(|g| g.num_whitelists() > 0)
    }

    /// Whether a direct child folder `<target>/<name>` is unconditionally skipped before descending.
    pub fn skips_top_dir(&self, target: &str, name: &str) -> bool {
        if self.unsure || name.is_empty() {
            return false;
        }
        let mut p = target.trim_end_matches('/').as_bytes().to_vec();
        p.push(b'/');
        p.extend_from_slice(name.as_bytes());
        self.skips(&p, true)
    }

    /// Whether a walk reaches the absolute `path` below the target and does not skip it.
    pub fn admits(&mut self, path: &[u8], is_dir: bool) -> bool {
        self.enter_parent_of(path);
        !self.frames.last().is_some_and(|f| f.skipped) && !self.skips(path, is_dir)
    }

    /// The outermost folder on the way to the folder `path` that a walk never opens.
    pub fn first_skipped(&mut self, path: &[u8]) -> Option<Vec<u8>> {
        self.enter_parent_of(&[path, b"/."].concat());
        self.frames
            .iter()
            .find(|f| f.skipped)
            .map(|f| f.dir.clone())
    }

    fn enter_parent_of(&mut self, path: &[u8]) {
        let inside = |dir: &[u8]| {
            path.strip_prefix(dir)
                .is_some_and(|rest| dir == b"/" || rest.starts_with(b"/"))
        };
        while self.frames.len() > self.fixed && !inside(&self.frames.last().unwrap().dir) {
            self.frames.pop();
        }
        let top = self.frames.last().unwrap();
        let mut at = top.dir.len().max(1) + usize::from(top.dir != b"/");
        let mut skipped = top.skipped;
        while let Some(n) = memchr::memchr(b'/', &path[at..]) {
            let dir = &path[..at + n];
            skipped = skipped || self.skips(dir, true);
            let level = (!skipped)
                .then(|| self.load(Path::new(OsStr::from_bytes(dir))))
                .flatten();
            self.frames.push(Frame {
                dir: dir.to_vec(),
                skipped,
                level,
            });
            at += n + 1;
        }
    }

    /// The verdict on one entry of a folder that is itself walked.
    fn skips(&self, path: &[u8], is_dir: bool) -> bool {
        let p = Path::new(OsStr::from_bytes(path));
        match self.excludes.matched(p, is_dir) {
            Match::Ignore(_) => return true,
            Match::Whitelist(_) => return false,
            Match::None => {}
        }
        if self.read_ignore_files
            && let Some(ignored) = self.by_ignore_files(p, is_dir)
        {
            return ignored;
        }
        let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
        !self.show_hidden && name.starts_with(b".") && name != b"." && name != b".."
    }

    fn by_ignore_files(&self, p: &Path, is_dir: bool) -> Option<bool> {
        let levels = || self.frames.iter().rev().filter_map(|f| f.level.as_ref());
        let any_git = levels().any(|l| l.has_git);
        let mut found: [Option<bool>; 4] = [None; 4];
        let mut in_repo = any_git;
        for l in levels() {
            for (i, file) in l.files.iter().enumerate() {
                if found[i].is_none() && (i < 2 || in_repo) {
                    found[i] = verdict(file, p, is_dir);
                }
            }
            // Git rules of an outer repository do not reach into an inner one.
            in_repo &= !l.has_git;
        }
        found
            .into_iter()
            .flatten()
            .next()
            .or_else(|| any_git.then(|| verdict(&self.global, p, is_dir)).flatten())
    }

    fn load(&mut self, dir: &Path) -> Option<Level> {
        if !self.read_ignore_files {
            return None;
        }
        let key = dir.as_os_str().as_bytes();
        if let Some(cached) = self.loaded.get(key) {
            return cached.clone();
        }
        if self.with_rules.as_ref().is_some_and(|w| !w.contains(key)) {
            return None;
        }
        self.probed_dirs += 1;
        let dot_git = match fs::symlink_metadata(dir.join(".git")) {
            Ok(m) if m.file_type().is_symlink() => {
                self.unsure = true;
                None
            }
            Ok(m) => Some(m),
            Err(_) => None,
        };
        let exclude = dot_git
            .as_ref()
            .and_then(|m| git_common_dir(dir, m.is_file(), &mut self.unsure))
            .map(|d| d.join("info/exclude"));
        let files = [
            self.parse(dir, Some(dir.join(".fdignore"))),
            self.parse(dir, Some(dir.join(".ignore"))),
            self.parse(dir, Some(dir.join(".gitignore"))),
            self.parse(dir, exclude),
        ];
        let has_git = dot_git.is_some() || dir.join(".jj").exists();
        let out =
            (has_git || files.iter().any(|f| !f.is_empty())).then_some(Level { files, has_git });
        self.loaded.insert(key.to_vec(), out.clone());
        out
    }

    fn parse(&mut self, dir: &Path, file: Option<PathBuf>) -> Gitignore {
        let Some(f) = file else {
            return Gitignore::empty();
        };
        let Some(text) = read_safe_ignore_bytes(&f, &mut self.unsure) else {
            return Gitignore::empty();
        };
        let Ok(utf8) = std::str::from_utf8(&text) else {
            self.unsure = true;
            return Gitignore::empty();
        };
        if text.split(|&b| b == b'\n').any(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            matches!(line.trim_ascii(), b"!" | b"/" | b"!/")
                || line.last().is_some_and(u8::is_ascii_whitespace)
                    && (line.contains(&b'\\') || !line.ends_with(b" "))
        }) {
            self.unsure = true;
        }
        let mut builder = GitignoreBuilder::new(dir);
        for line in utf8.lines() {
            if builder.add_line(Some(dir.to_path_buf()), line).is_err() {
                self.unsure = true;
                return Gitignore::empty();
            }
        }
        builder.build().unwrap_or_else(|_| Gitignore::empty())
    }
}

pub(crate) fn read_safe_ignore_bytes(path: &Path, unsure: &mut bool) -> Option<Vec<u8>> {
    const MAX_IGNORE_BYTES: u64 = 1024 * 1024;
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        // An in-repo symlinked ignore file falls back safely instead of acting as an oracle or
        // opening FIFOs/devices outside the repository.
        *unsure = true;
        return None;
    }
    if !meta.file_type().is_file() || meta.len() > MAX_IGNORE_BYTES {
        *unsure = true;
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path).ok()?;
    let fmeta = f.metadata().ok()?;
    if !fmeta.file_type().is_file() || fmeta.len() > MAX_IGNORE_BYTES {
        *unsure = true;
        return None;
    }
    let mut buf = Vec::with_capacity((fmeta.len() as usize).min(64 * 1024));
    use std::io::Read;
    if f.take(MAX_IGNORE_BYTES + 1).read_to_end(&mut buf).is_err()
        || (buf.len() as u64) > MAX_IGNORE_BYTES
    {
        *unsure = true;
        return None;
    }
    Some(buf)
}

fn verdict(rules: &Gitignore, p: &Path, is_dir: bool) -> Option<bool> {
    match rules.matched(p, is_dir) {
        Match::None => None,
        Match::Ignore(_) => Some(true),
        Match::Whitelist(_) => Some(false),
    }
}

/// Where a repository, submodule, or linked `git worktree` keeps `info/exclude`.
fn git_common_dir(dir: &Path, dot_git_is_file: bool, unsure: &mut bool) -> Option<PathBuf> {
    let first_line = |p: &Path, uns: &mut bool| {
        let bytes = read_safe_ignore_bytes(p, uns)?;
        let line = bytes.split(|&b| b == b'\n').next()?;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        std::str::from_utf8(line).ok().map(str::to_owned)
    };
    let dot_git = dir.join(".git");
    if !dot_git_is_file {
        return Some(dot_git);
    }
    let gd_line = first_line(&dot_git, unsure)?;
    let raw_gd = gd_line.strip_prefix("gitdir: ")?.trim();
    if raw_gd.is_empty() || raw_gd.starts_with(r"\\") {
        *unsure = true;
        return None;
    }
    let raw_gitdir = PathBuf::from(raw_gd);
    let git_dir = if raw_gitdir.is_relative() {
        dir.join(raw_gitdir)
    } else {
        raw_gitdir
    };
    let common_file = git_dir.join("commondir");
    let resolved = if fs::symlink_metadata(&common_file).is_ok() {
        let common = first_line(&common_file, unsure)?;
        let trimmed = common.trim();
        if trimmed.is_empty() || trimmed.starts_with(r"\\") {
            *unsure = true;
            return None;
        }
        let common_pb = PathBuf::from(trimmed);
        if common_pb.is_relative() {
            git_dir.join(common_pb)
        } else {
            common_pb
        }
    } else {
        git_dir
    };
    if fs::symlink_metadata(&resolved).is_ok_and(|m| m.file_type().is_symlink()) {
        *unsure = true;
        return None;
    }
    resolved.is_dir().then_some(resolved)
}
