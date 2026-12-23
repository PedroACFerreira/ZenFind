//! Which paths a real `fd` walk skips: `-E` globs, `.fdignore` / `.ignore` / `.gitignore` files and
//! hidden names, in the order of the `ignore` crate that `fd` itself is built on.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use ignore::overrides::{Override, OverrideBuilder};

/// Entries that give a folder rules of its own.
pub const RULE_NAMES: [&str; 5] = [".fdignore", ".ignore", ".gitignore", ".git", ".jj"];

/// What one folder contributes.
struct Level {
    fdignore: Gitignore,
    ignore: Gitignore,
    gitignore: Gitignore,
    exclude: Gitignore,
    has_git: bool,
}

/// A folder on the way from `/` to the path being judged.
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
        let mut rules = Self {
            excludes: builder.build().map_err(|_| "bad_exclude")?,
            global: Gitignore::empty(),
            read_ignore_files,
            show_hidden,
            frames: Vec::new(),
            fixed: 0,
            with_rules: None,
            unsure: false,
        };
        if read_ignore_files {
            rules.global = GitignoreBuilder::new(cwd).build_global().0;
            // Anchored patterns in the global file only mean something below the working directory.
            if !rules.global.is_empty() && !Path::new(target).starts_with(cwd) {
                return Err("global_gitignore");
            }
        }
        let mut dirs: Vec<&Path> = Path::new(target).ancestors().collect();
        dirs.reverse();
        for dir in dirs {
            let level = rules.load(dir);
            rules.frames.push(Frame {
                dir: dir.as_os_str().as_bytes().to_vec(),
                skipped: false,
                level,
            });
        }
        rules.fixed = rules.frames.len();
        Ok(rules)
    }

    /// From now on, look for ignore files only in these folders.
    pub fn only_in(&mut self, dirs: HashSet<Vec<u8>>) {
        self.frames.truncate(self.fixed);
        self.with_rules = Some(dirs);
    }

    /// Whether a walk reaches the absolute `path` below the target and does not skip it.
    pub fn admits(&mut self, path: &[u8], is_dir: bool) -> bool {
        self.enter_parent_of(path);
        !self.frames.last().is_some_and(|f| f.skipped) && !self.skips(path, is_dir)
    }

    /// The outermost folder on the way to the folder `path` that a walk never opens.
    pub fn first_skipped(&mut self, path: &[u8]) -> Option<Vec<u8>> {
        self.enter_parent_of(&[path, b"/."].concat());
        let skipped = self.frames.iter().find(|f| f.skipped);
        skipped.map(|f| f.dir.clone())
    }

    fn enter_parent_of(&mut self, path: &[u8]) {
        let inside = |dir: &[u8]| {
            path.strip_prefix(dir)
                .is_some_and(|rest| dir == b"/" || rest.starts_with(b"/"))
        };
        while self.frames.len() > self.fixed && !inside(&self.frames[self.frames.len() - 1].dir) {
            self.frames.pop();
        }
        let top = &self.frames[self.frames.len() - 1];
        let (mut at, mut skipped) = (top.dir.len().max(1), top.skipped);
        if top.dir != b"/" {
            at += 1;
        }
        while let Some(n) = memchr::memchr(b'/', &path[at..]) {
            let dir = &path[..at + n];
            skipped = skipped || self.skips(dir, true);
            let level = if skipped {
                None
            } else {
                self.load(Path::new(OsStr::from_bytes(dir)))
            };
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
        // The library behind `fd` takes names ending in a dot for `.` or `..`, never for hidden ones.
        !self.show_hidden && name.starts_with(b".") && !name.ends_with(b".")
    }

    fn by_ignore_files(&self, p: &Path, is_dir: bool) -> Option<bool> {
        let levels = || self.frames.iter().rev().filter_map(|f| f.level.as_ref());
        let any_git = levels().any(|l| l.has_git);
        // Verdicts so far of `.fdignore`, `.ignore`, `.gitignore` and `.git/info/exclude`: within each
        // kind the innermost folder with an opinion wins.
        let mut found: [Option<bool>; 4] = [None; 4];
        let mut in_repo = any_git;
        for l in levels() {
            let files = [&l.fdignore, &l.ignore, &l.gitignore, &l.exclude];
            for (i, file) in files.into_iter().enumerate() {
                if found[i].is_none() && (i < 2 || in_repo) {
                    found[i] = verdict(file, p, is_dir);
                }
            }
            // Git rules of an outer repository do not reach into an inner one.
            in_repo &= !l.has_git;
        }
        let local = found.into_iter().flatten().next();
        local.or_else(|| any_git.then(|| verdict(&self.global, p, is_dir)).flatten())
    }

    fn load(&mut self, dir: &Path) -> Option<Level> {
        if !self.read_ignore_files
            || self
                .with_rules
                .as_ref()
                .is_some_and(|w| !w.contains(dir.as_os_str().as_bytes()))
        {
            return None;
        }
        let dot_git = fs::metadata(dir.join(".git")).ok();
        let exclude = match &dot_git {
            Some(m) => git_common_dir(dir, m.is_file()).map(|d| d.join("info/exclude")),
            None => None,
        };
        let level = Level {
            fdignore: self.parse(dir, Some(dir.join(".fdignore"))),
            ignore: self.parse(dir, Some(dir.join(".ignore"))),
            gitignore: self.parse(dir, Some(dir.join(".gitignore"))),
            exclude: self.parse(dir, exclude),
            has_git: dot_git.is_some() || dir.join(".jj").exists(),
        };
        let files = [
            &level.fdignore,
            &level.ignore,
            &level.gitignore,
            &level.exclude,
        ];
        (level.has_git || files.iter().any(|f| !f.is_empty())).then_some(level)
    }

    fn parse(&mut self, dir: &Path, file: Option<PathBuf>) -> Gitignore {
        let Some(text) = file.as_ref().and_then(|f| fs::read(f).ok()) else {
            return Gitignore::empty();
        };
        self.unsure |= std::str::from_utf8(&text).is_err()
            || text.split(|&b| b == b'\n').any(|line| {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                let bare = line.trim_ascii();
                matches!(bare, b"!" | b"/" | b"!/")
                    || line.last().is_some_and(|b| b.is_ascii_whitespace())
                        && (line.contains(&b'\\') || !line.ends_with(b" "))
            });
        let mut builder = GitignoreBuilder::new(dir);
        if let Some(f) = file {
            builder.add(f);
        }
        builder.build().unwrap_or_else(|_| Gitignore::empty())
    }
}

fn verdict(rules: &Gitignore, p: &Path, is_dir: bool) -> Option<bool> {
    match rules.matched(p, is_dir) {
        Match::None => None,
        Match::Ignore(_) => Some(true),
        Match::Whitelist(_) => Some(false),
    }
}

/// Where a repository or linked worktree keeps `info/exclude`.
fn git_common_dir(dir: &Path, dot_git_is_file: bool) -> Option<PathBuf> {
    let first_line = |p: PathBuf| BufReader::new(File::open(p).ok()?).lines().next()?.ok();
    let dot_git = dir.join(".git");
    if !dot_git_is_file {
        return Some(dot_git);
    }
    let git_dir = PathBuf::from(first_line(dot_git)?.strip_prefix("gitdir: ")?);
    let common = first_line(git_dir.join("commondir"))?;
    Some(if common.starts_with('.') {
        git_dir.join(common)
    } else {
        PathBuf::from(common)
    })
}
