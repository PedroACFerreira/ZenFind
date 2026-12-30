//! GNU `find` AST parser, symbolic/octal `-perm`, `-printf`, `-H` root resolution, and evaluator for `zf-shim`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, IsTerminal, Write};
#[cfg(unix)]
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::Path;
#[cfg(unix)]
use std::sync::OnceLock;

use crate::common::{
    days_from_civil, is_digits, is_trivial_pattern, next_str, os_args_to_str, split_find_size,
    split_sign,
};
use crate::fd_engine::{TYPE_DIR, TYPE_FILE, TYPE_SYMLINK, flag_reason};
use zenfind_core::paths::slash_depth;
use zenfind_core::query::glob_match_fnmatch;
use zenfind_core::search::IGNORED_DIR_NAMES;

use super::listing::{
    ALL_TYPES, Listing, STAT_CAP, Target, Verdict, below, has_overlap, has_umbrella, is_closed,
    logical_cwd, resolve_maxdepth0_target, resolve_target, type_of,
};
#[cfg(not(unix))]
use super::portable::{MetadataExt, OsStrExt, R_OK, W_OK, X_OK};
use super::{
    ProgKind, Sink, Stop, any_of, base_name, is_portable_glob, resolve_real_bin, superset_glob,
};
#[cfg(unix)]
use libc::{R_OK, W_OK, X_OK};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cmp {
    Gt(u64),
    Lt(u64),
    Eq(u64),
}

impl Cmp {
    fn signed(sign: char, n: u64) -> Self {
        match sign {
            '+' => Self::Gt(n),
            '-' => Self::Lt(n),
            _ => Self::Eq(n),
        }
    }

    fn matches(self, v: u64) -> bool {
        match self {
            Self::Gt(n) => v > n,
            Self::Lt(n) => v < n,
            Self::Eq(n) => v == n,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum TimeField {
    Mtime,
    Atime,
    Ctime,
}

impl TimeField {
    fn ns(self, m: &fs::Metadata) -> i128 {
        let (s, ns) = match self {
            Self::Mtime => (m.mtime(), m.mtime_nsec()),
            Self::Atime => (m.atime(), m.atime_nsec()),
            Self::Ctime => (m.ctime(), m.ctime_nsec()),
        };
        (s as i128) * 1_000_000_000 + (ns as i128)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PermOp {
    Exact,
    All,
    Any,
}

#[derive(Clone, Debug)]
pub(super) enum StatPred {
    Size {
        cmp: Cmp,
        unit: u64,
    },
    TimeMin {
        field: TimeField,
        cmp: Cmp,
    },
    TimeDay {
        field: TimeField,
        cmp: Cmp,
    },
    NewerNs(i128),
    Empty,
    Access(i32),
    Perm {
        op: PermOp,
        mask: u32,
    },
    Number {
        of: fn(&fs::Metadata) -> u64,
        cmp: Cmp,
    },
    Lname {
        pat: String,
        case_fold: bool,
    },
}

#[derive(Clone, Debug)]
pub(super) enum FindExpr {
    True,
    False,
    Name { pat: String, case_fold: bool },
    Path { pat: String, case_fold: bool },
    Type(u8),
    Stat(StatPred),
    Not(Box<FindExpr>),
    And(Box<FindExpr>, Box<FindExpr>),
    Or(Box<FindExpr>, Box<FindExpr>),
}

impl FindExpr {
    fn any(&self, pred: &impl Fn(&Self) -> bool) -> bool {
        pred(self)
            || match self {
                Self::Not(x) => x.any(pred),
                Self::And(a, b) | Self::Or(a, b) => a.any(pred) || b.any(pred),
                _ => false,
            }
    }

    fn has_stat(&self) -> bool {
        self.any(&|x| matches!(x, Self::Stat(_)))
    }

    /// Whether a type test tells some of the non-folder types in `nondir` from the others.
    fn splits(&self, nondir: u8) -> bool {
        self.any(&|x| matches!(x, Self::Type(m) if m & nondir != 0 && m & nondir != nondir))
    }

    fn mentions_path(&self) -> bool {
        self.any(&|x| matches!(x, Self::Path { .. } | Self::False))
    }

    fn has_empty(&self) -> bool {
        self.any(&|x| matches!(x, Self::Stat(StatPred::Empty)))
    }

    /// What this comes to, given what `leaf` says about each name, path, type and stat test; `None`
    /// means it cannot be told. A side that settles the result leaves the other one unasked.
    fn eval<E>(
        &self,
        leaf: &mut impl FnMut(&Self) -> Result<Option<bool>, E>,
    ) -> Result<Option<bool>, E> {
        match self {
            Self::True => Ok(Some(true)),
            Self::False => Ok(Some(false)),
            Self::Not(x) => Ok(x.eval(leaf)?.map(|v| !v)),
            Self::And(a, b) | Self::Or(a, b) => {
                let settles = Some(matches!(self, Self::Or(..)));
                let first = a.eval(leaf)?;
                if first == settles {
                    return Ok(first);
                }
                let second = b.eval(leaf)?;
                Ok(second.filter(|_| first.is_some() || second == settles))
            }
            _ => leaf(self),
        }
    }

    /// [`Self::eval`] with a `leaf` that cannot fail.
    pub(super) fn decide(&self, leaf: impl Fn(&Self) -> Option<bool>) -> Option<bool> {
        let Ok(v) = self.eval::<Infallible>(&mut |e| Ok(leaf(e)));
        v
    }

    /// A name, path or type test, answered from the listing.
    fn listed(&self, path: &[u8], name: &[u8], kind: u8) -> Option<bool> {
        match self {
            Self::Name { pat, case_fold } => {
                Some(glob_match_fnmatch(pat.as_bytes(), name, !*case_fold))
            }
            Self::Path { pat, case_fold } => {
                Some(glob_match_fnmatch(pat.as_bytes(), path, !*case_fold))
            }
            Self::Type(m) => Some(m & kind != 0),
            _ => None,
        }
    }

    /// The result every entry with a type in `wanted` gets, if types alone decide it.
    fn always(&self, wanted: u8) -> Option<bool> {
        self.decide(|e| match e {
            Self::Type(m) if wanted & !*m == 0 => Some(true),
            Self::Type(m) if wanted & *m == 0 => Some(false),
            _ => None,
        })
    }

    /// Whether no entry can come out as `v` without at least one `lstat`.
    fn implies_stat(&self, v: bool) -> bool {
        match self {
            // `-lname` is false for a folder without looking.
            Self::Stat(sp) => v || !matches!(sp, StatPred::Lname { .. }),
            Self::Not(x) => x.implies_stat(!v),
            Self::And(a, b) | Self::Or(a, b) if v == matches!(self, Self::Or(..)) => {
                a.implies_stat(v) && b.implies_stat(v)
            }
            Self::And(a, b) | Self::Or(a, b) => a.implies_stat(v) || b.implies_stat(v),
            _ => false,
        }
    }

    pub(super) fn expr_always_needs_stat(&self, wanted: u8) -> bool {
        match self {
            Self::Stat(StatPred::Lname { .. }) => (wanted & TYPE_DIR) == 0,
            Self::Stat(_) => true,
            Self::Not(x) => x.expr_always_needs_stat(wanted),
            Self::And(a, b) | Self::Or(a, b) => {
                a.expr_always_needs_stat(wanted)
                    || a.always(wanted) == Some(matches!(self, Self::And(..)))
                        && b.expr_always_needs_stat(wanted)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum PrintfKind {
    Path,
    File,
    Head,
    RelPath,
    Depth,
    Size,
    Blocks1K,
    Ino,
    Nlink,
    ModeOct,
    TypeChar,
    LinkTarget,
    MtimeSec,
    MtimePlus,
    AtimeSec,
    CtimeSec,
}

#[derive(Clone, Debug)]
pub(super) enum PrintfItem {
    Lit(Vec<u8>),
    Field {
        kind: PrintfKind,
        width: u16,
        left_align: bool,
    },
}

impl PrintfItem {
    fn needs_stat(&self) -> bool {
        matches!(
            self,
            Self::Field {
                kind: PrintfKind::Size
                    | PrintfKind::Blocks1K
                    | PrintfKind::Ino
                    | PrintfKind::Nlink
                    | PrintfKind::ModeOct
                    | PrintfKind::TypeChar
                    | PrintfKind::LinkTarget
                    | PrintfKind::MtimeSec
                    | PrintfKind::MtimePlus
                    | PrintfKind::AtimeSec
                    | PrintfKind::CtimeSec,
                ..
            }
        )
    }

    fn uses_raw_slashes(&self) -> bool {
        matches!(
            self,
            Self::Field {
                kind: PrintfKind::File | PrintfKind::Head,
                ..
            }
        )
    }
}

#[derive(Clone, Debug)]
pub(super) enum FindAction {
    Print { print0: bool },
    Printf(Vec<PrintfItem>),
}

#[derive(Clone, Debug)]
pub(super) struct PruneSpec {
    expr: FindExpr,
    prints_self: bool,
}

pub(super) struct FindPlan {
    pub(super) targets: Vec<Target>,
    pub(super) expr: FindExpr,
    prune: Option<PruneSpec>,
    action: FindAction,
    pub(super) type_mask: u8,
    pub(super) max_depth: Option<usize>,
    min_depth: Option<usize>,
    follow_cmdline_links: bool,
    xdev: bool,
    pub(super) quit_first: bool,
    perm_zero_warnings: Vec<String>,
    start_ns: i128,
}

impl FindPlan {
    pub(super) fn print0(&self) -> bool {
        matches!(self.action, FindAction::Print { print0: true })
    }

    /// Whether `test` holds for the search expression or the pruning one.
    fn either(&self, test: impl Fn(&FindExpr) -> bool) -> bool {
        test(&self.expr) || self.prune.as_ref().is_some_and(|p| test(&p.expr))
    }

    fn printf_needs_stat(&self) -> bool {
        matches!(&self.action, FindAction::Printf(items) if items.iter().any(PrintfItem::needs_stat))
    }

    pub(super) fn needs_hold_flush(&self) -> bool {
        self.xdev
            || self.expr.has_stat()
            || self.either(|e| e.splits(self.type_mask & !TYPE_DIR))
            || self.printf_needs_stat()
    }
}

fn is_find_exec_or_side_effect(tok: &str) -> bool {
    matches!(
        tok,
        "-exec"
            | "-execdir"
            | "-ok"
            | "-okdir"
            | "-delete"
            | "-fls"
            | "-fprint"
            | "-fprint0"
            | "-fprintf"
    )
}

fn find_takes_one_arg(tok: &str) -> bool {
    matches!(
        tok,
        "-maxdepth"
            | "-mindepth"
            | "-name"
            | "-iname"
            | "-path"
            | "-wholename"
            | "-ipath"
            | "-iwholename"
            | "-lname"
            | "-ilname"
            | "-regex"
            | "-iregex"
            | "-regextype"
            | "-type"
            | "-xtype"
            | "-size"
            | "-mmin"
            | "-amin"
            | "-cmin"
            | "-mtime"
            | "-atime"
            | "-ctime"
            | "-newer"
            | "-anewer"
            | "-cnewer"
            | "-newermt"
            | "-perm"
            | "-links"
            | "-inum"
            | "-uid"
            | "-gid"
            | "-user"
            | "-group"
            | "-samefile"
            | "-used"
            | "-fstype"
            | "-context"
            | "-printf"
    )
}

#[rustfmt::skip]
fn unsupported_find_flag_reason(tok: &str) -> &'static str {
    // `-newerXY` has many spellings.
    let any_newer = tok.starts_with("-newer") && tok != "-newermt";
    flag_reason!(
        "unsupported_predicate:", if any_newer { "-newer" } else { tok },
        "-ls", "-samefile", "-xtype", "-regex", "-iregex", "-regextype", "-user", "-group", "-nouser",
        "-nogroup", "-daystart", "-follow", "-printf", "-prune", "-perm", "-newermt", "-size", "-links",
        "-inum", "-uid", "-gid", "-used", "-fstype", "-context", "-noleaf",
        "-lname" | "-ilname",
        "-xdev" | "-mount",
        "-depth" | "-d",
        "-newer" | "-anewer" | "-cnewer",
        "-mmin" | "-amin" | "-cmin",
        "-mtime" | "-atime" | "-ctime",
        "-warn" | "-nowarn",
    )
}

fn parse_cmp_u64(raw: &str) -> Option<(Cmp, u64)> {
    let (sign, digits) = split_sign(raw);
    let n = digits.parse().ok().filter(|_| is_digits(digits))?;
    Some((Cmp::signed(sign, n), n))
}

/// Reads the current process umask safely from `/proc/self/status` (`Umask:`) without calling `umask(2)`.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub(super) fn read_proc_self_umask() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Umask:") {
            return u32::from_str_radix(rest.trim(), 8).ok();
        }
    }
    None
}

/// Evaluates comma-separated POSIX symbolic permission clauses `[ugoa]*([+-=][rwxst]*)+` starting from
/// mode `0`. Per POSIX.1-2017 `find -perm` and GNU findutils (`mode_adjust(0, false, 0, ...)`),
/// `find -perm` ignores the process creation mask (`umask_value = 0`), so omitted `who` targets `0o7777`
/// (`a`) without mutating or depending on `umask(2)`. Clauses containing `X`, copy-bits (`u=g`), or
/// legacy `+0111` return `None` to delegate cleanly.
fn parse_symbolic_perm_mask(rest: &str) -> Option<u32> {
    let mut mode = 0u32;
    for clause in rest.split(',') {
        if clause.is_empty() {
            return None;
        }
        let bytes = clause.as_bytes();
        let mut i = 0usize;
        let mut who = 0u32;
        while i < bytes.len() {
            who |= match bytes[i] {
                b'u' => 0o4700,
                b'g' => 0o2070,
                b'o' => 0o1007,
                b'a' => 0o7777,
                _ => break,
            };
            i += 1;
        }
        if who == 0 {
            who = 0o7777;
        }
        if i == bytes.len() {
            return None;
        }
        while i < bytes.len() {
            let action = bytes[i];
            if !matches!(action, b'+' | b'-' | b'=') {
                return None;
            }
            i += 1;
            let mut bits = 0u32;
            while i < bytes.len() && !matches!(bytes[i], b'+' | b'-' | b'=') {
                bits |= match bytes[i] {
                    b'r' => 0o0444,
                    b'w' => 0o0222,
                    b'x' => 0o0111,
                    b's' => 0o6000,
                    b't' => 0o1000,
                    _ => return None,
                };
                i += 1;
            }
            let affected = bits & who;
            match action {
                b'+' => mode |= affected,
                b'-' => mode &= !affected,
                b'=' => mode = (mode & !who) | affected,
                _ => unreachable!(),
            }
        }
    }
    Some(mode & 0o7777)
}

/// Parses octal (`[-|/]0..7{1,4}`), `/0` (`/000`, `/0000` -> `FindExpr::True`), and symbolic `-perm` specs.
/// Returns `(expr, warn_slash_zero)`.
pub(super) fn parse_perm_spec(spec: &str) -> Option<(FindExpr, bool)> {
    let (op, rest) = if let Some(r) = spec.strip_prefix('-') {
        (PermOp::All, r)
    } else if let Some(r) = spec.strip_prefix('/') {
        (PermOp::Any, r)
    } else {
        (PermOp::Exact, spec)
    };
    if rest.is_empty() {
        return None;
    }
    let mask = if rest.len() <= 4 && rest.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        u32::from_str_radix(rest, 8).ok().filter(|&m| m <= 0o7777)?
    } else {
        parse_symbolic_perm_mask(rest)?
    };
    if matches!(op, PermOp::Any) && mask == 0 {
        return Some((FindExpr::True, true));
    }
    Some((FindExpr::Stat(StatPred::Perm { op, mask }), false))
}

fn is_leap_year(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn parse_frac_ns(frac: &str) -> Option<i128> {
    if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut ns = 0i128;
    for k in 0..9 {
        ns = ns * 10 + frac.as_bytes().get(k).map_or(0, |&b| (b - b'0') as i128);
    }
    Some(ns)
}

pub(super) fn parse_newermt_ns(spec: &str) -> Option<i128> {
    if let Some(epoch_s) = spec.strip_prefix('@') {
        let (sec, ns) = match epoch_s.split_once('.') {
            Some((sec, _)) if sec.starts_with('-') => return None,
            Some((sec, frac)) => (sec, parse_frac_ns(frac)?),
            None => (epoch_s, 0),
        };
        return Some((sec.parse::<i64>().ok()? as i128) * 1_000_000_000 + ns);
    }

    // The `len` digits at `at`.
    let num = |s: &str, at: usize, len: usize| -> Option<u32> {
        s.get(at..at + len).filter(|d| is_digits(d))?.parse().ok()
    };
    let b = spec.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year = num(spec, 0, 4)? as i32;
    let (month, day) = (num(spec, 5, 2)?, num(spec, 8, 2)?);
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=max_day).contains(&day) {
        return None;
    }

    let tail = &spec[10..];
    let (hour, min, sec, nsec, is_utc) = if tail.is_empty() {
        (0u32, 0u32, 0u32, 0i128, false)
    } else {
        if !matches!(tail.as_bytes()[0], b'T' | b' ') {
            return None;
        }
        let rest = &tail[1..];
        let (rest, is_utc) = match rest.strip_suffix('Z') {
            Some(s) => (s, true),
            None => (rest, false),
        };
        let (hms, nsec) = match rest.split_once('.') {
            Some((h, f)) => (h, parse_frac_ns(f)?),
            None => (rest, 0i128),
        };
        let hb = hms.as_bytes();
        let (hh, mm, ss) = match hb.len() {
            5 if hb[2] == b':' => (num(hms, 0, 2)?, num(hms, 3, 2)?, 0),
            8 if hb[2] == b':' && hb[5] == b':' => {
                (num(hms, 0, 2)?, num(hms, 3, 2)?, num(hms, 6, 2)?)
            }
            _ => return None,
        };
        if hh > 23 || mm > 59 || ss > 59 {
            return None;
        }
        (hh, mm, ss, nsec, is_utc)
    };

    if is_utc {
        let days = days_from_civil(year as i64, month as i64, day as i64);
        let epoch = days * 86_400 + (hour as i64) * 3_600 + (min as i64) * 60 + (sec as i64);
        return Some((epoch as i128) * 1_000_000_000 + nsec);
    }

    let epoch = local_epoch((
        year - 1900,
        month as i32 - 1,
        day as i32,
        hour as i32,
        min as i32,
        sec as i32,
    ))?;
    Some((epoch as i128) * 1_000_000_000 + nsec)
}

/// The moment a local clock shows `expected` (a `tm`'s year, month, day, hour, minute, second), unless
/// it skips that time or shows it twice.
#[cfg(unix)]
fn local_epoch(expected: (i32, i32, i32, i32, i32, i32)) -> Option<i64> {
    static TZ_INIT: OnceLock<()> = OnceLock::new();
    TZ_INIT.get_or_init(|| unsafe {
        libc::tzset();
    });
    let try_mk = |isdst: i32| -> Option<i64> {
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        tm.tm_year = expected.0;
        tm.tm_mon = expected.1;
        tm.tm_mday = expected.2;
        tm.tm_hour = expected.3;
        tm.tm_min = expected.4;
        tm.tm_sec = expected.5;
        tm.tm_isdst = isdst;
        // 32-bit on some systems.
        #[allow(clippy::unnecessary_cast)]
        let t = unsafe { libc::mktime(&mut tm) } as i64;
        (t != -1
            && (
                tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec,
            ) == expected)
            .then_some(t)
    };
    let t_auto = try_mk(-1)?;
    if let (Some(t0), Some(t1)) = (try_mk(0), try_mk(1))
        && t0 != t1
    {
        return None;
    }
    Some(t_auto)
}

#[cfg(not(unix))]
fn local_epoch(_expected: (i32, i32, i32, i32, i32, i32)) -> Option<i64> {
    None
}

pub(super) fn parse_printf_fmt(fmt: &str) -> Result<Vec<PrintfItem>, &'static str> {
    const BAD: &str = "unsupported_predicate:-printf";
    let (mut items, mut lit) = (Vec::new(), Vec::new());
    let mut rest = fmt.bytes().peekable();
    while let Some(ch) = rest.next() {
        let item = match ch {
            b'\\' => {
                lit.push(match rest.next().ok_or(BAD)? {
                    b'n' => b'\n',
                    b't' => b'\t',
                    b'\\' => b'\\',
                    b'0' if !rest.peek().is_some_and(|nx| matches!(nx, b'0'..=b'7')) => 0,
                    _ => return Err(BAD),
                });
                continue;
            }
            b'%' => {
                if rest.next_if_eq(&b'%').is_some() {
                    lit.push(b'%');
                    continue;
                }
                let left_align = rest.next_if_eq(&b'-').is_some();
                if rest.peek().is_some_and(|&d| d == b'0') {
                    return Err(BAD);
                }
                let mut width = 0u16;
                while let Some(d) = rest.next_if(u8::is_ascii_digit) {
                    width = width
                        .checked_mul(10)
                        .and_then(|w| w.checked_add(u16::from(d - b'0')))
                        .filter(|&w| w <= 4096)
                        .ok_or(BAD)?;
                }
                let kind = match rest.next().ok_or(BAD)? {
                    b'T' => match rest.next().ok_or(BAD)? {
                        b'@' => PrintfKind::MtimeSec,
                        b'+' => PrintfKind::MtimePlus,
                        _ => return Err(BAD),
                    },
                    b'A' if rest.next() == Some(b'@') => PrintfKind::AtimeSec,
                    b'C' if rest.next() == Some(b'@') => PrintfKind::CtimeSec,
                    b'p' => PrintfKind::Path,
                    b'f' => PrintfKind::File,
                    b'h' => PrintfKind::Head,
                    b'P' => PrintfKind::RelPath,
                    b'd' => PrintfKind::Depth,
                    b's' => PrintfKind::Size,
                    b'k' => PrintfKind::Blocks1K,
                    b'i' => PrintfKind::Ino,
                    b'n' => PrintfKind::Nlink,
                    b'm' => PrintfKind::ModeOct,
                    b'y' => PrintfKind::TypeChar,
                    b'l' => PrintfKind::LinkTarget,
                    _ => return Err(BAD),
                };
                PrintfItem::Field {
                    kind,
                    width,
                    left_align,
                }
            }
            _ => {
                lit.push(ch);
                continue;
            }
        };
        if !lit.is_empty() {
            items.push(PrintfItem::Lit(std::mem::take(&mut lit)));
        }
        items.push(item);
    }
    if !lit.is_empty() {
        items.push(PrintfItem::Lit(lit));
    }
    Ok(items)
}

/// Puts the side the listing can answer first, saving `lstat` calls. `-empty` also opens folders, which
/// can fail, so it keeps its place.
fn stat_last(a: FindExpr, b: FindExpr) -> (Box<FindExpr>, Box<FindExpr>) {
    let swap = a.has_stat() && !b.has_stat() && !a.has_empty();
    let (first, second) = if swap { (b, a) } else { (a, b) };
    (Box::new(first), Box::new(second))
}

fn make_and(a: FindExpr, b: FindExpr) -> FindExpr {
    match (a, b) {
        (FindExpr::True, other) | (other, FindExpr::True) => other,
        (a, b) => {
            let (a, b) = stat_last(a, b);
            FindExpr::And(a, b)
        }
    }
}

fn make_or(a: FindExpr, b: FindExpr) -> FindExpr {
    match (a, b) {
        (FindExpr::Type(x), FindExpr::Type(y)) => FindExpr::Type(x | y),
        (FindExpr::False, other) | (other, FindExpr::False) => other,
        (a, b) => {
            let (a, b) = stat_last(a, b);
            FindExpr::Or(a, b)
        }
    }
}

/// What a branch of `-o` does with the entries its tests accept.
#[derive(Clone, Copy, PartialEq)]
enum Act<'a> {
    Test,
    Print { print0: bool, quit: bool },
    Printf { fmt: &'a str, quit: bool },
    Prune,
}

struct Branch<'a> {
    preds: &'a [&'a str],
    act: Act<'a>,
}

fn classify_find_branch<'a>(b: &'a [&'a str]) -> Result<Branch<'a>, &'static str> {
    // Each action with its position and where the predicates before it end: `X -a -print` is `X -print`.
    let mut actions: Vec<(usize, &'a str, usize)> = Vec::new();
    let (mut i, mut pdepth, mut last_and) = (0usize, 0i32, None);
    while i < b.len() {
        let tok = b[i];
        match tok {
            "(" => pdepth += 1,
            ")" => pdepth -= 1,
            "-a" | "-and" => last_and = Some(i),
            "-print" | "-print0" | "-quit" | "-prune" | "-printf" => {
                if pdepth != 0 {
                    return Err(match tok {
                        "-prune" | "-printf" => unsupported_find_flag_reason(tok),
                        _ => "mid_action",
                    });
                }
                let joined = i >= 2
                    && last_and == Some(i - 1)
                    && !matches!(b[i - 2], "-a" | "-and" | "(" | "!" | "-not");
                actions.push((i, tok, i - usize::from(joined)));
                if tok == "-printf" && i + 1 < b.len() {
                    i += 1;
                }
            }
            _ if find_takes_one_arg(tok) && i + 1 < b.len() => i += 1,
            _ => {}
        }
        i += 1;
    }

    let print = |act: &str, quit| Act::Print {
        print0: act == "-print0",
        quit,
    };
    let (act, end) = match actions.as_slice() {
        [] => (Act::Test, b.len()),
        &[(pos, "-prune", end)] if pos + 1 == b.len() && pos > 0 => (Act::Prune, end),
        &[(_, "-prune", _), ..] => return Err("unsupported_predicate:-prune"),
        &[(pos, act @ ("-print" | "-print0"), end)] if pos + 1 == b.len() => {
            (print(act, false), end)
        }
        &[(p1, act @ ("-print" | "-print0"), end), (p2, "-quit", _)]
            if p1 + 1 == p2 && p2 + 1 == b.len() =>
        {
            (print(act, true), end)
        }
        &[(pos, "-printf", end)] if pos + 2 == b.len() => (
            Act::Printf {
                fmt: b[pos + 1],
                quit: false,
            },
            end,
        ),
        &[(p1, "-printf", end), (p2, "-quit", _)] if p1 + 2 == p2 && p2 + 1 == b.len() => (
            Act::Printf {
                fmt: b[p1 + 1],
                quit: true,
            },
            end,
        ),
        other => {
            return Err(["-printf", "-prune"]
                .into_iter()
                .find(|t| other.iter().any(|a| a.1 == *t))
                .map_or("mid_action", unsupported_find_flag_reason));
        }
    };
    Ok(Branch {
        preds: &b[..end],
        act,
    })
}

fn is_pure_prune_expr(e: &FindExpr) -> bool {
    !e.any(&|x| match x {
        FindExpr::Stat(_) => true,
        FindExpr::Type(m) => *m != TYPE_DIR && *m != (ALL_TYPES & !TYPE_DIR),
        _ => false,
    })
}

pub(super) fn parse_find_args(
    raw_args: &[OsString],
    start_ns: i128,
) -> Result<FindPlan, &'static str> {
    let args = os_args_to_str(raw_args)?;
    let mut follow_cmdline_links = false;
    let mut idx = 0usize;
    while let Some(&a) = args.get(idx) {
        match a {
            "-P" | "-H" => follow_cmdline_links = a == "-H",
            "-L" | "--help" | "--version" => return Err("mode_or_help"),
            s if s.starts_with("-D") || s.starts_with("-O") => return Err("debug_or_opt"),
            _ => break,
        }
        idx += 1;
    }

    let mut raw_roots: Vec<&str> = Vec::new();
    while idx < args.len() {
        let a = args[idx];
        if matches!(a, "!" | "(" | ",") || (a.starts_with('-') && a.len() > 1) {
            break;
        }
        raw_roots.push(a);
        idx += 1;
    }
    if raw_roots.is_empty() {
        raw_roots.push(".");
    }

    let expr_tokens = &args[idx..];
    let (mut depth_parens, mut pi) = (0i32, 0usize);
    while pi < expr_tokens.len() {
        let tok = expr_tokens[pi];
        if is_find_exec_or_side_effect(tok) {
            return Err("exec_flag");
        }
        match tok {
            "(" => depth_parens += 1,
            ")" => depth_parens -= 1,
            "," => return Err("comma_operator"),
            _ if find_takes_one_arg(tok) && pi + 1 < expr_tokens.len() => pi += 1,
            _ => {}
        }
        if !(0..=256).contains(&depth_parens) {
            return Err("deep_or_unbalanced_parens");
        }
        pi += 1;
    }
    if depth_parens != 0 {
        return Err("unbalanced_parens");
    }

    let mut raw_branches: Vec<Vec<&str>> = Vec::new();
    let mut cur_branch: Vec<&str> = Vec::with_capacity(expr_tokens.len());
    let (mut max_depth, mut min_depth) = (None::<usize>, None::<usize>);
    let (mut ti, mut pdepth, mut xdev) = (0usize, 0i32, false);
    let (mut saw_non_option, mut warn_enabled) = (false, std::io::stdin().is_terminal());
    while ti < expr_tokens.len() {
        let tok = expr_tokens[ti];
        let negated = matches!(cur_branch.last().copied(), Some("!" | "-not"));
        match tok {
            "(" | ")" => {
                saw_non_option = true;
                pdepth += if tok == "(" { 1 } else { -1 };
                cur_branch.push(tok);
            }
            "-o" | "-or" if pdepth == 0 => {
                saw_non_option = true;
                if cur_branch.is_empty() {
                    return Err("nested_depth_opt");
                }
                raw_branches.push(std::mem::take(&mut cur_branch));
            }
            // These apply to the whole walk wherever they stand, and as a test they are simply true.
            "-xdev" | "-mount" | "-maxdepth" | "-mindepth" | "-noleaf" | "-nowarn" => {
                let depth_opt = tok.ends_with("depth");
                if pdepth != 0 || negated {
                    return Err(if depth_opt {
                        "nested_depth_opt"
                    } else {
                        unsupported_find_flag_reason(tok)
                    });
                }
                if tok == "-nowarn" {
                    warn_enabled = false;
                } else if saw_non_option && warn_enabled {
                    return Err("late_global_opt_tty_warn");
                }
                if depth_opt {
                    let v = next_str(expr_tokens, &mut ti, "missing_depth")?;
                    let d = v.parse().ok().filter(|_| is_digits(v)).ok_or("bad_depth")?;
                    *(if tok == "-maxdepth" {
                        &mut max_depth
                    } else {
                        &mut min_depth
                    }) = Some(d);
                }
                xdev |= matches!(tok, "-xdev" | "-mount");
                // After an action, `-true` would only hide that the action ends the branch.
                if !matches!(
                    cur_branch[..],
                    [.., "-prune" | "-print" | "-print0" | "-quit"] | [.., "-printf", _]
                ) {
                    cur_branch.push("-true");
                }
            }
            _ => {
                saw_non_option = true;
                cur_branch.push(tok);
                if find_takes_one_arg(tok) && ti + 1 < expr_tokens.len() {
                    ti += 1;
                    cur_branch.push(expr_tokens[ti]);
                }
            }
        }
        ti += 1;
    }
    if !raw_branches.is_empty() && cur_branch.is_empty() {
        return Err("trailing_tokens");
    }
    raw_branches.push(cur_branch);

    let branches: Vec<Branch<'_>> = raw_branches
        .iter()
        .map(|b| classify_find_branch(b))
        .collect::<Result<_, _>>()?;
    let mut perm_zero_warnings: Vec<String> = Vec::new();
    let parsed_preds: Vec<FindExpr> = branches
        .iter()
        .map(|b| FindParser::parse(b.preds, follow_cmdline_links, &mut perm_zero_warnings))
        .collect::<Result<_, _>>()?;
    let quits = |b: &Branch<'_>| {
        matches!(
            b.act,
            Act::Print { quit: true, .. } | Act::Printf { quit: true, .. }
        )
    };
    let action_of = |b: &Branch<'_>| match b.act {
        Act::Printf { fmt, .. } => {
            let items = parse_printf_fmt(fmt)?;
            if raw_roots.iter().any(|r| r.contains("//"))
                && items.iter().any(PrintfItem::uses_raw_slashes)
            {
                return Err("unsupported_predicate:-printf");
            }
            Ok(FindAction::Printf(items))
        }
        Act::Print { print0, .. } => Ok(FindAction::Print { print0 }),
        Act::Test | Act::Prune => Ok(FindAction::Print { print0: false }),
    };

    let (last, before) = branches.split_last().ok_or("mid_action")?;
    let mut expr = FindExpr::False;
    let (prune, action) = if branches.iter().any(|b| b.act == Act::Prune) {
        if last.act == Act::Prune || before.iter().any(|b| b.act != Act::Prune) {
            return Err("unsupported_predicate:-prune");
        }
        for pruned in &parsed_preds[..before.len()] {
            if !is_pure_prune_expr(pruned) {
                return Err("unsupported_predicate:-prune");
            }
            expr = make_or(expr, pruned.clone());
        }
        if quits(last) {
            return Err("mid_action");
        }
        let action = action_of(last)?;
        let found = parsed_preds[before.len()].clone();
        let prune = PruneSpec {
            expr: expr.clone(),
            prints_self: last.act == Act::Test,
        };
        expr = if prune.prints_self {
            make_or(expr, found)
        } else {
            found
        };
        (Some(prune), action)
    } else if before.is_empty() || branches.iter().all(|b| b.act == Act::Test) {
        let action = action_of(last)?;
        for pred in parsed_preds {
            expr = make_or(expr, pred);
        }
        (None, action)
    } else {
        if branches.iter().any(|b| matches!(b.act, Act::Printf { .. })) {
            return Err("unsupported_predicate:-printf");
        }
        let mut ends = branches.iter().filter_map(|b| match b.act {
            Act::Print { print0, .. } => Some(print0),
            _ => None,
        });
        let print0 = ends.next().ok_or("mid_action")?;
        if branches.iter().any(quits) || ends.any(|p| p != print0) {
            return Err("mid_action");
        }
        for (b, test) in branches.iter().zip(parsed_preds).rev() {
            expr = match (b.act, expr) {
                (Act::Print { .. }, rest) => make_or(test, rest),
                (_, FindExpr::False) => FindExpr::False,
                (_, rest) => make_and(FindExpr::Not(Box::new(test)), rest),
            };
        }
        (None, FindAction::Print { print0 })
    };

    let (targets, type_mask) = if max_depth == Some(0) {
        let targets = raw_roots
            .iter()
            .map(|raw| resolve_maxdepth0_target(raw, follow_cmdline_links))
            .collect::<Result<Vec<_>, _>>()?;
        (targets, ALL_TYPES)
    } else {
        let cwd = logical_cwd()?;
        let targets = raw_roots
            .iter()
            .map(|raw| resolve_target(raw, &cwd, follow_cmdline_links))
            .collect::<Result<Vec<_>, _>>()?;
        // An entry in two of the folders has a different depth in each, so one listing cannot serve both.
        if (max_depth.is_some() || min_depth.is_some()) && has_overlap(&targets) {
            return Err("overlapping_targets");
        }
        let has_narrow = max_depth.is_some_and(|d| d <= 2) || expr_has_narrowing(&expr);
        if !has_narrow && has_umbrella(&targets) {
            return Err("umbrella_root");
        }
        (targets, possible_types(&expr))
    };
    Ok(FindPlan {
        targets,
        expr,
        prune,
        action,
        type_mask,
        max_depth,
        min_depth,
        follow_cmdline_links,
        xdev,
        quit_first: quits(last),
        perm_zero_warnings,
        start_ns,
    })
}

/// Parses the tests of one branch.
struct FindParser<'a, 'w> {
    toks: &'a [&'a str],
    pos: usize,
    follow_cmdline_links: bool,
    perm_zero_warnings: &'w mut Vec<String>,
}

type Parsed = Result<FindExpr, &'static str>;

impl<'a, 'w> FindParser<'a, 'w> {
    fn parse(
        toks: &'a [&'a str],
        follow_cmdline_links: bool,
        perm_zero_warnings: &'w mut Vec<String>,
    ) -> Parsed {
        if toks.is_empty() {
            return Ok(FindExpr::True);
        }
        let mut p = Self {
            toks,
            pos: 0,
            follow_cmdline_links,
            perm_zero_warnings,
        };
        let parsed = p.any_of()?;
        if p.pos != toks.len() {
            return Err("trailing_tokens");
        }
        Ok(parsed)
    }

    fn pull(&mut self, err: &'static str) -> Result<&'a str, &'static str> {
        let tok = self.toks.get(self.pos).copied().ok_or(err)?;
        self.pos += 1;
        Ok(tok)
    }

    /// Steps over the next token if it is one of `toks`.
    fn skip(&mut self, toks: &[&str]) -> bool {
        let found = self.toks.get(self.pos).is_some_and(|t| toks.contains(t));
        self.pos += usize::from(found);
        found
    }

    fn any_of(&mut self) -> Parsed {
        let mut lhs = self.all_of()?;
        while self.skip(&["-o", "-or"]) {
            lhs = make_or(lhs, self.all_of()?);
        }
        Ok(lhs)
    }

    fn all_of(&mut self) -> Parsed {
        let mut lhs = self.negated()?;
        while let Some(tok) = self.toks.get(self.pos)
            && !matches!(*tok, ")" | "-o" | "-or")
        {
            self.skip(&["-a", "-and"]);
            lhs = make_and(lhs, self.negated()?);
        }
        Ok(lhs)
    }

    fn negated(&mut self) -> Parsed {
        let mut negations = 0usize;
        while self.skip(&["!", "-not"]) {
            negations += 1;
            if negations > 256 {
                return Err("deep_not_chain");
            }
        }
        let expr = self.atom()?;
        Ok(if negations % 2 == 1 {
            FindExpr::Not(Box::new(expr))
        } else {
            expr
        })
    }

    fn atom(&mut self) -> Parsed {
        let tok = self.pull("unexpected_eof")?;
        let bad = unsupported_find_flag_reason(tok);
        let stat = match tok {
            "(" => {
                let inner = self.any_of()?;
                if self.pull("missing_rparen")? != ")" {
                    return Err("missing_rparen");
                }
                return Ok(inner);
            }
            "-true" => return Ok(FindExpr::True),
            "-false" => return Ok(FindExpr::False),
            "-name" | "-iname" | "-path" | "-wholename" | "-ipath" | "-iwholename" | "-lname"
            | "-ilname" => {
                let case_fold = tok.starts_with("-i");
                let test = &tok[1 + usize::from(case_fold)..];
                let is_path = matches!(test, "path" | "wholename");
                let pat = self.pull(match test {
                    "name" => "missing_name_arg",
                    "lname" => bad,
                    _ => "missing_path_arg",
                })?;
                if case_fold && !pat.is_ascii() {
                    return Err("unicode_fold");
                }
                if is_path && pat.ends_with('/') {
                    return Err("trailing_slash_path");
                }
                if (test == "name" && pat.contains('/')) || !is_portable_glob(pat) {
                    return Err("complex_glob");
                }
                let pat = pat.to_string();
                match test {
                    "name" => return Ok(FindExpr::Name { pat, case_fold }),
                    "lname" => StatPred::Lname { pat, case_fold },
                    _ => return Ok(FindExpr::Path { pat, case_fold }),
                }
            }
            "-type" => {
                let mut mask = 0u8;
                for part in self.pull("missing_type_arg")?.split(',') {
                    let bit = match part {
                        "f" => TYPE_FILE,
                        "d" => TYPE_DIR,
                        "l" => TYPE_SYMLINK,
                        _ => return Err("unsupported_type"),
                    };
                    if mask & bit != 0 {
                        return Err("duplicate_type");
                    }
                    mask |= bit;
                }
                return Ok(FindExpr::Type(mask));
            }
            "-size" => {
                let (sign, n, unit) = split_find_size(self.pull(bad)?).ok_or(bad)?;
                let cmp = Cmp::signed(sign, n);
                StatPred::Size { cmp, unit }
            }
            "-mmin" | "-amin" | "-cmin" | "-mtime" | "-atime" | "-ctime" => {
                let (cmp, n) = parse_cmp_u64(self.pull(bad)?).ok_or(bad)?;
                if n > 1_000_000_000 {
                    return Err(bad);
                }
                let field = match tok.as_bytes()[1] {
                    b'm' => TimeField::Mtime,
                    b'a' => TimeField::Atime,
                    _ => TimeField::Ctime,
                };
                if tok.ends_with("min") {
                    StatPred::TimeMin { field, cmp }
                } else {
                    StatPred::TimeDay { field, cmp }
                }
            }
            "-newer" => {
                let file = self.pull(bad)?;
                let meta = if self.follow_cmdline_links {
                    fs::metadata(file)
                } else {
                    fs::symlink_metadata(file)
                };
                StatPred::NewerNs(TimeField::Mtime.ns(&meta.map_err(|_| bad)?))
            }
            "-newermt" => StatPred::NewerNs(parse_newermt_ns(self.pull(bad)?).ok_or(bad)?),
            "-empty" => StatPred::Empty,
            "-executable" => StatPred::Access(X_OK),
            "-readable" => StatPred::Access(R_OK),
            "-writable" => StatPred::Access(W_OK),
            "-perm" => {
                let spec = self.pull(bad)?;
                let (expr, warn_zero) = parse_perm_spec(spec).ok_or(bad)?;
                if warn_zero {
                    self.perm_zero_warnings.push(spec.to_string());
                }
                return Ok(expr);
            }
            "-links" | "-inum" | "-uid" | "-gid" => {
                let (cmp, _) = parse_cmp_u64(self.pull(bad)?).ok_or(bad)?;
                let of: fn(&fs::Metadata) -> u64 = match tok {
                    "-links" => |m| m.nlink(),
                    "-inum" => |m| m.ino(),
                    "-uid" => |m| m.uid().into(),
                    _ => |m| m.gid().into(),
                };
                StatPred::Number { of, cmp }
            }
            _ => return Err(bad),
        };
        Ok(FindExpr::Stat(stat))
    }
}

fn possible_types(e: &FindExpr) -> u8 {
    match e {
        FindExpr::Type(m) => *m,
        FindExpr::False => 0,
        FindExpr::Stat(StatPred::Lname { .. }) => TYPE_SYMLINK,
        FindExpr::Stat(StatPred::Empty) => TYPE_FILE | TYPE_DIR,
        FindExpr::True | FindExpr::Name { .. } | FindExpr::Path { .. } | FindExpr::Stat(_) => {
            ALL_TYPES
        }
        // `-empty` opens each folder it is asked about, so a later test must not hide folders from it.
        FindExpr::And(a, b) if a.has_empty() => possible_types(a) & (possible_types(b) | TYPE_DIR),
        FindExpr::And(a, b) => possible_types(a) & possible_types(b),
        FindExpr::Or(a, b) => possible_types(a) | possible_types(b),
        FindExpr::Not(inner) => match &**inner {
            FindExpr::Type(m) => ALL_TYPES & !*m,
            FindExpr::True => 0,
            FindExpr::False => ALL_TYPES,
            FindExpr::Or(a, b) => {
                possible_types(&FindExpr::Not(a.clone()))
                    & possible_types(&FindExpr::Not(b.clone()))
            }
            _ => ALL_TYPES,
        },
    }
}

fn eval_pure_expr(e: &FindExpr, path: &[u8], name: &[u8], kind: u8) -> bool {
    e.decide(|x| x.listed(path, name, kind)) == Some(true)
}

/// Whether `-type` with this mask is settled by a listing, which only tells folders from the rest.
fn type_is_listed(mask: u8, kind: u8, wanted_nondir: u8) -> bool {
    let nd = mask & wanted_nondir;
    kind == TYPE_DIR || nd == 0 || nd == wanted_nondir
}

fn charge_stat(stat_calls: &std::cell::Cell<usize>) -> Result<(), &'static str> {
    let cur = stat_calls.get();
    if cur >= STAT_CAP {
        return Err("stat_cap");
    }
    stat_calls.set(cur + 1);
    Ok(())
}

enum EvalErr {
    Vanished,
    Stop(Stop),
}

impl From<Stop> for EvalErr {
    fn from(s: Stop) -> Self {
        Self::Stop(s)
    }
}

impl EvalErr {
    fn io(e: &io::Error, reason: &'static str) -> Self {
        if e.kind() == io::ErrorKind::NotFound {
            Self::Vanished
        } else {
            Self::Stop(Stop::Source(reason))
        }
    }
}

struct CandCtx<'a> {
    path: &'a [u8],
    name: &'a [u8],
    entry_kind: u8,
    known_exact_kind: bool,
    follow_link: bool,
    start_ns: i128,
    stat_calls: &'a std::cell::Cell<usize>,
    lmeta: Option<fs::Metadata>,
    link_target: Option<Option<OsString>>,
}

impl<'a> CandCtx<'a> {
    fn bump_stat(&self) -> Result<(), EvalErr> {
        charge_stat(self.stat_calls).map_err(|r| Stop::Source(r).into())
    }

    fn lmeta(&mut self) -> Result<&fs::Metadata, EvalErr> {
        if self.lmeta.is_none() {
            self.bump_stat()?;
            let p = Path::new(OsStr::from_bytes(self.path));
            let res = if self.follow_link {
                fs::metadata(p)
            } else {
                fs::symlink_metadata(p)
            };
            self.lmeta = Some(res.map_err(|e| EvalErr::io(&e, "lstat_error"))?);
        }
        Ok(self.lmeta.as_ref().unwrap())
    }

    fn exact_kind(&mut self) -> Result<u8, EvalErr> {
        if self.known_exact_kind {
            return Ok(self.entry_kind);
        }
        self.entry_kind = type_of(self.lmeta()?.file_type());
        self.known_exact_kind = true;
        Ok(self.entry_kind)
    }

    fn read_link_bytes(&mut self) -> Result<Option<&[u8]>, EvalErr> {
        if self.entry_kind == TYPE_DIR {
            return Ok(None);
        }
        if self.link_target.is_none() {
            if !self.lmeta()?.file_type().is_symlink() {
                self.link_target = Some(None);
            } else {
                self.bump_stat()?;
                let target = fs::read_link(Path::new(OsStr::from_bytes(self.path)))
                    .map_err(|e| EvalErr::io(&e, "readlink_error"))?;
                self.link_target = Some(Some(target.into_os_string()));
            }
        }
        Ok(self
            .link_target
            .as_ref()
            .unwrap()
            .as_ref()
            .map(|s| s.as_os_str().as_bytes()))
    }
}

#[cfg(unix)]
fn may_access(path: &[u8], mode: i32) -> bool {
    #[cfg(target_os = "android")]
    const ACCESS_FLAGS: libc::c_int = 0;
    #[cfg(not(target_os = "android"))]
    const ACCESS_FLAGS: libc::c_int = libc::AT_EACCESS;
    let path = [path, b"\0"].concat();
    unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr().cast(), mode, ACCESS_FLAGS) == 0 }
}

#[cfg(not(unix))]
fn may_access(path: &[u8], _mode: i32) -> bool {
    Path::new(OsStr::from_bytes(path)).exists()
}

fn eval_stat_pred(sp: &StatPred, ctx: &mut CandCtx<'_>) -> Result<bool, EvalErr> {
    const SEC_NS: i128 = 1_000_000_000;
    const MIN_NS: i128 = 60 * SEC_NS;
    const DAY_NS: i128 = 86_400 * SEC_NS;

    match sp {
        StatPred::Size { cmp, unit } => {
            let blocks = ctx.lmeta()?.len().div_ceil(*unit);
            Ok(cmp.matches(blocks))
        }
        StatPred::TimeMin { field, cmp } => {
            let t = field.ns(ctx.lmeta()?);
            let s = ctx.start_ns;
            Ok(match *cmp {
                Cmp::Lt(n) => t > s - (n as i128) * MIN_NS,
                Cmp::Gt(n) => t <= s - (n as i128) * MIN_NS,
                Cmp::Eq(n) => {
                    let lo = s - (n as i128) * MIN_NS;
                    t > lo && t <= lo + MIN_NS
                }
            })
        }
        StatPred::TimeDay { field, cmp } => {
            let t = field.ns(ctx.lmeta()?);
            let s = ctx.start_ns;
            Ok(match *cmp {
                Cmp::Lt(n) => t > s - (n as i128) * DAY_NS - SEC_NS,
                Cmp::Gt(n) => t <= s - (n as i128 + 1) * DAY_NS,
                Cmp::Eq(n) => {
                    let hi = s - (n as i128) * DAY_NS;
                    t > hi - DAY_NS && t <= hi
                }
            })
        }
        StatPred::NewerNs(ref_ns) => Ok(TimeField::Mtime.ns(ctx.lmeta()?) > *ref_ns),
        StatPred::Empty => {
            let ft = ctx.lmeta()?.file_type();
            if ft.is_file() {
                Ok(ctx.lmeta()?.len() == 0)
            } else if ft.is_dir() {
                ctx.bump_stat()?;
                let mut rd = fs::read_dir(Path::new(OsStr::from_bytes(ctx.path)))
                    .map_err(|e| EvalErr::io(&e, "unreadable_empty_dir"))?;
                match rd.next() {
                    None => Ok(true),
                    Some(Ok(_)) => Ok(false),
                    Some(Err(_)) => Err(Stop::Source("readdir_error").into()),
                }
            } else {
                Ok(false)
            }
        }
        StatPred::Access(mode) => {
            if ctx.path.contains(&0) {
                return Err(Stop::Source("nul_in_path").into());
            }
            ctx.bump_stat()?;
            Ok(may_access(ctx.path, *mode))
        }
        StatPred::Perm { op, mask } => {
            let m = ctx.lmeta()?.mode() & 0o7777;
            Ok(match op {
                PermOp::Exact => m == *mask,
                PermOp::All => (m & *mask) == *mask,
                PermOp::Any => (m & *mask) != 0,
            })
        }
        StatPred::Number { of, cmp } => Ok(cmp.matches(of(ctx.lmeta()?))),
        StatPred::Lname { pat, case_fold } => match ctx.read_link_bytes()? {
            Some(tgt) => Ok(glob_match_fnmatch(pat.as_bytes(), tgt, !*case_fold)),
            None => Ok(false),
        },
    }
}

fn eval_find_expr(e: &FindExpr, ctx: &mut CandCtx<'_>, wanted_nondir: u8) -> Result<bool, EvalErr> {
    let v = e.eval(&mut |x| match x {
        FindExpr::Stat(sp) => eval_stat_pred(sp, ctx).map(Some),
        FindExpr::Type(m)
            if !ctx.known_exact_kind && !type_is_listed(*m, ctx.entry_kind, wanted_nondir) =>
        {
            Ok(Some(m & ctx.exact_kind()? != 0))
        }
        _ => Ok(x.listed(ctx.path, ctx.name, ctx.entry_kind)),
    })?;
    Ok(v == Some(true))
}

/// The letter `find -printf %y` prints for a type.
fn type_char(ft: fs::FileType) -> u8 {
    match type_of(ft) {
        TYPE_FILE => return b'f',
        TYPE_DIR => return b'd',
        TYPE_SYMLINK => return b'l',
        _ => {}
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        for (is, letter) in [
            (ft.is_fifo(), b'p'),
            (ft.is_socket(), b's'),
            (ft.is_block_device(), b'b'),
            (ft.is_char_device(), b'c'),
        ] {
            if is {
                return letter;
            }
        }
    }
    b'U'
}

#[cfg(unix)]
fn write_local_plus_time(sec: i64, nsec: i64, out: &mut Vec<u8>) -> Result<(), EvalErr> {
    static TZ_INIT: OnceLock<()> = OnceLock::new();
    TZ_INIT.get_or_init(|| unsafe {
        libc::tzset();
    });
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    #[allow(deprecated)]
    let t = sec as libc::time_t;
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return Err(Stop::Source("localtime_error").into());
    }
    let ns = nsec.clamp(0, 999_999_999);
    let _ = write!(
        out,
        "{:04}-{:02}-{:02}+{:02}:{:02}:{:02}.{ns:09}0",
        i64::from(tm.tm_year) + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
    );
    Ok(())
}

#[cfg(not(unix))]
fn write_local_plus_time(_sec: i64, _nsec: i64, _out: &mut Vec<u8>) -> Result<(), EvalErr> {
    Err(Stop::Source("localtime_error").into())
}

fn write_printf_text_field(
    raw: &[u8],
    tty_guard: bool,
    out_sent: bool,
    buf: &mut Vec<u8>,
) -> Result<io::Result<()>, EvalErr> {
    if tty_guard && zenfind_core::has_tty_control_bytes(raw) {
        if !out_sent {
            return Err(Stop::Source("tty_control_char").into());
        }
        buf.extend(raw.iter().map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b
            } else {
                b'?'
            }
        }));
        return Ok(Ok(()));
    }
    Ok(buf.write_all(raw))
}

fn render_printf_into(
    items: &[PrintfItem],
    ctx: &mut CandCtx<'_>,
    rel: &[u8],
    depth: usize,
    tty_guard: bool,
    out_sent: bool,
    buf: &mut Vec<u8>,
) -> Result<(), EvalErr> {
    buf.clear();
    let path = ctx.path;
    for item in items {
        let (kind, width, left_align) = match item {
            PrintfItem::Lit(bytes) => {
                let _ = buf.write_all(bytes);
                continue;
            }
            PrintfItem::Field {
                kind,
                width,
                left_align,
            } => (*kind, usize::from(*width), *left_align),
        };
        let start = buf.len();
        // Writing to a `Vec` cannot fail.
        let _ = match kind {
            PrintfKind::Path => write_printf_text_field(path, tty_guard, out_sent, buf)?,
            PrintfKind::File | PrintfKind::Head => {
                let end = path.iter().rposition(|&b| b != b'/').map_or(0, |k| k + 1);
                let slash = path[..end].iter().rposition(|&b| b == b'/');
                let slice = match (kind, slash) {
                    (PrintfKind::File, _) if end == 0 => &b"/"[..],
                    (PrintfKind::File, slash) => &path[slash.map_or(0, |s| s + 1)..],
                    _ if end == 0 => &b""[..],
                    (_, slash) => slash.map_or(&b"."[..], |s| &path[..s]),
                };
                write_printf_text_field(slice, tty_guard, out_sent, buf)?
            }
            PrintfKind::RelPath => {
                let clean = rel
                    .iter()
                    .position(|&b| b != b'/')
                    .map_or(&b""[..], |i| &rel[i..]);
                write_printf_text_field(clean, tty_guard, out_sent, buf)?
            }
            PrintfKind::Depth => write!(buf, "{depth}"),
            PrintfKind::Size => write!(buf, "{}", ctx.lmeta()?.len()),
            PrintfKind::Blocks1K => write!(buf, "{}", ctx.lmeta()?.blocks().div_ceil(2)),
            PrintfKind::Ino => write!(buf, "{}", ctx.lmeta()?.ino()),
            PrintfKind::Nlink => write!(buf, "{}", ctx.lmeta()?.nlink()),
            PrintfKind::ModeOct => write!(buf, "{:o}", ctx.lmeta()?.mode() & 0o7777),
            PrintfKind::TypeChar => buf.write_all(&[type_char(ctx.lmeta()?.file_type())]),
            PrintfKind::LinkTarget => {
                let link = ctx.read_link_bytes()?.unwrap_or(b"");
                write_printf_text_field(link, tty_guard, out_sent, buf)?
            }
            PrintfKind::MtimeSec => {
                let m = ctx.lmeta()?;
                let ns = m.mtime_nsec().clamp(0, 999_999_999);
                write!(buf, "{}.{ns:09}0", m.mtime())
            }
            PrintfKind::MtimePlus => {
                let m = ctx.lmeta()?;
                write_local_plus_time(m.mtime(), m.mtime_nsec(), buf)?;
                Ok(())
            }
            PrintfKind::AtimeSec => {
                let m = ctx.lmeta()?;
                let ns = m.atime_nsec().clamp(0, 999_999_999);
                write!(buf, "{}.{ns:09}0", m.atime())
            }
            PrintfKind::CtimeSec => {
                let m = ctx.lmeta()?;
                let ns = m.ctime_nsec().clamp(0, 999_999_999);
                write!(buf, "{}.{ns:09}0", m.ctime())
            }
        };
        let rendered_len = buf.len() - start;
        if rendered_len < width {
            let pad = width - rendered_len;
            buf.resize(buf.len() + pad, b' ');
            if !left_align {
                buf[start..].rotate_right(pad);
            }
        }
    }
    Ok(())
}

fn expr_has_narrowing(e: &FindExpr) -> bool {
    match e {
        FindExpr::Name { pat, .. } | FindExpr::Path { pat, .. } => {
            !is_trivial_pattern(&superset_glob(pat))
        }
        FindExpr::And(a, b) => expr_has_narrowing(a) || expr_has_narrowing(b),
        FindExpr::Or(a, b) => expr_has_narrowing(a) && expr_has_narrowing(b),
        _ => false,
    }
}

fn required_name_globs(e: &FindExpr) -> Option<Vec<String>> {
    match e {
        FindExpr::Name { pat, .. } => {
            Some(vec![superset_glob(pat)]).filter(|g| !is_trivial_pattern(&g[0]))
        }
        FindExpr::And(a, b) => required_name_globs(a).or_else(|| required_name_globs(b)),
        FindExpr::Or(a, b) => {
            let mut globs = required_name_globs(a)?;
            globs.extend(required_name_globs(b)?);
            Some(globs)
        }
        _ => None,
    }
}

/// The result `e` has for every entry inside `folder`, or inside any folder ending in it if `anywhere`.
pub(super) fn value_inside(e: &FindExpr, folder: &[u8], anywhere: bool) -> Option<bool> {
    e.decide(|x| match x {
        FindExpr::Path { pat, case_fold } => (pat.ends_with('*')
            && !pat.ends_with("\\*")
            && (!anywhere || pat.starts_with('*'))
            && glob_match_fnmatch(pat.as_bytes(), folder, !*case_fold))
        .then_some(true),
        _ => None,
    })
}

/// The `find` that comes with macOS is not the GNU one the rest of this file speaks for.
pub(super) fn real_find_is_bsd() -> bool {
    cfg!(target_os = "macos")
        && resolve_real_bin(ProgKind::Find)
            .and_then(|(p, _)| fs::canonicalize(p).ok())
            .is_some_and(|p| p == Path::new("/usr/bin/find") || p == Path::new("/bin/find"))
}

/// Whether BSD and GNU `find` print the same for `args`. They differ in rounding sizes and ages, in
/// regular expressions, in printing `dir//file` for `dir/`, in needing a folder, and more. So this only
/// lets through what is known to be alike.
pub(super) fn is_alike_in_bsd_find(args: &[OsString]) -> bool {
    let Ok(args) = os_args_to_str(args) else {
        return false;
    };
    let sym_flags = args.iter().take_while(|&&a| a == "-P").count();
    let after_flags = &args[sym_flags..];
    let roots = after_flags
        .iter()
        .take_while(|a| !a.starts_with(['-', '(', '!']))
        .count();
    let (roots, mut tests) = after_flags.split_at(roots);
    if roots.is_empty()
        || roots
            .iter()
            .any(|r| r.is_empty() || r.ends_with('/') || r.contains("//"))
    {
        return false;
    }
    while let [test, rest @ ..] = tests {
        tests = match (*test, rest) {
            ("(" | ")" | "!" | "-not" | "-a" | "-and" | "-o" | "-or", _)
            | ("-print" | "-print0" | "-prune" | "-empty", _) => rest,
            (
                "-name" | "-iname" | "-path" | "-newer" | "-maxdepth" | "-mindepth",
                [_, rest @ ..],
            ) => rest,
            ("-type", [kind, rest @ ..]) if kind.len() == 1 => rest,
            _ => return false,
        };
    }
    true
}

fn error_quotes() -> Option<[&'static str; 2]> {
    let messages = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|k| env::var(k).ok().filter(|v| !v.is_empty()))
        .unwrap_or_default();
    let lang = messages.split(['.', '@']).next().unwrap_or("");
    if !matches!(lang, "" | "C" | "POSIX" | "en_US")
        || env::var_os("LANGUAGE").is_some_and(|v| !v.is_empty())
    {
        return None;
    }
    #[cfg(all(unix, not(target_os = "android"), not(target_env = "musl")))]
    let utf8 = unsafe {
        if libc::setlocale(libc::LC_ALL, c"".as_ptr()).is_null() {
            return None;
        }
        let cs = libc::nl_langinfo(libc::CODESET);
        !cs.is_null() && {
            let b = std::ffi::CStr::from_ptr(cs).to_bytes();
            b.eq_ignore_ascii_case(b"UTF-8") || b.eq_ignore_ascii_case(b"UTF8")
        }
    };
    #[cfg(not(all(unix, not(target_os = "android"), not(target_env = "musl"))))]
    let utf8 = crate::shim::is_utf8_locale();
    Some(if utf8 {
        ["\u{2018}", "\u{2019}"]
    } else {
        ["'", "'"]
    })
}

fn has_pruned_ancestor(pr: &PruneSpec, t: &Target, rel: &[u8], min_depth: usize) -> bool {
    let mut anc_buf: Vec<u8> = Vec::new();
    for (anc_depth, pos) in (1usize..).zip(memchr::memchr_iter(b'/', rel)) {
        if anc_depth >= min_depth {
            let anc_rel = &rel[..pos];
            t.write_printed(anc_rel, &mut anc_buf);
            if eval_pure_expr(&pr.expr, &anc_buf, base_name(anc_rel), TYPE_DIR) {
                return true;
            }
        }
    }
    false
}

fn emit_perm_zero_warnings(prog: &str, warnings: &[String]) {
    for spec in warnings {
        eprintln!(
            "{prog}: warning: you have specified a mode pattern {spec} (which is equivalent to /000). The meaning of -perm /000 has now been changed to be consistent with -perm -000; that is, while it used to match no files, it now matches all files."
        );
    }
}

pub(super) fn run_find(plan: &FindPlan, argv0: &OsStr, sink: &mut Sink) -> Result<i32, Stop> {
    if !plan.perm_zero_warnings.is_empty()
        && error_quotes().filter(|_| !real_find_is_bsd()).is_none()
    {
        return Err(Stop::Source("localized_errors"));
    }
    let stat_calls = std::cell::Cell::new(0usize);
    let out = RefCell::new(sink);
    let printf_buf = RefCell::new(Vec::<u8>::with_capacity(256));
    let wanted = plan.type_mask;
    let non_dir_bits = wanted & !TYPE_DIR;
    let rep_non_dir = if non_dir_bits != 0 {
        1u8 << non_dir_bits.trailing_zeros()
    } else {
        0
    };
    let exact_nondir = non_dir_bits.count_ones() <= 1;
    let min_d = plan.min_depth.unwrap_or(0);
    let prog = argv0.to_string_lossy();

    let emit = |ctx: &mut CandCtx<'_>, rel: &[u8], depth: usize| -> Result<bool, EvalErr> {
        match &plan.action {
            FindAction::Print { .. } => out.borrow_mut().line(&[ctx.path])?,
            FindAction::Printf(items) => {
                let (tty_guard, out_sent) = {
                    let s = out.borrow();
                    (s.is_tty_guarded(), s.has_sent())
                };
                let mut pbuf = printf_buf.borrow_mut();
                render_printf_into(items, ctx, rel, depth, tty_guard, out_sent, &mut pbuf)?;
                out.borrow_mut().raw_formatted(&pbuf)?;
            }
        }
        Ok(!plan.quit_first)
    };
    // `false` ends the search.
    let emit_if_match = |path: &[u8],
                         name: &[u8],
                         rel: &[u8],
                         depth: usize,
                         entry_kind: u8,
                         known_exact_kind: bool|
     -> Result<bool, Stop> {
        let mut ctx = CandCtx {
            path,
            name,
            entry_kind,
            known_exact_kind,
            follow_link: depth == 0 && plan.follow_cmdline_links,
            start_ns: plan.start_ns,
            stat_calls: &stat_calls,
            lmeta: None,
            link_target: None,
        };
        let mut judge = || -> Result<bool, EvalErr> {
            if let Some(ref pr) = plan.prune {
                let kind = if !known_exact_kind && pr.expr.splits(non_dir_bits) {
                    ctx.exact_kind()?
                } else {
                    entry_kind
                };
                if eval_pure_expr(&pr.expr, path, name, kind) {
                    return if pr.prints_self {
                        emit(&mut ctx, rel, depth)
                    } else {
                        Ok(true)
                    };
                }
            }
            Ok(!eval_find_expr(&plan.expr, &mut ctx, non_dir_bits)? || emit(&mut ctx, rel, depth)?)
        };
        match judge() {
            Ok(more) => Ok(more),
            Err(EvalErr::Vanished) => Ok(true),
            Err(EvalErr::Stop(s)) => Err(s),
        }
    };

    if plan.max_depth == Some(0) {
        let mut res = Ok(());
        for t in plan.targets.iter().filter(|_| min_d == 0) {
            match emit_if_match(t.raw.as_bytes(), t.name(), b"", 0, t.root_kind, true) {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    res = Err(e);
                    break;
                }
            }
        }
        if matches!(res, Ok(()) | Err(Stop::Pipe)) {
            emit_perm_zero_warnings(&prog, &plan.perm_zero_warnings);
        }
        return res.map(|()| 0);
    }

    if wanted == 0 {
        return Err(Stop::Source("impossible_type"));
    }
    let req_globs = required_name_globs(&plan.expr);
    let narrow = req_globs.as_deref().map_or_else(String::new, any_of);
    let req_lower: Option<Vec<_>> = req_globs.as_ref().map(|gs| {
        gs.iter()
            .map(|g| g.to_ascii_lowercase().into_bytes())
            .collect()
    });
    let has_path = plan.either(FindExpr::mentions_path);
    let has_stat = plan.expr.has_stat();
    let list_root = min_d == 0 && (wanted & TYPE_DIR) != 0;

    let filtered = IGNORED_DIR_NAMES
        .iter()
        .filter(|n| {
            value_inside(&plan.expr, &[b"/", **n, b"/"].concat(), true) == Some(false)
                || plan.prune.as_ref().is_some_and(|pr| {
                    let by_name = |x: &FindExpr| match x {
                        FindExpr::Path { .. } => None,
                        _ => x.listed(b"", n, TYPE_DIR),
                    };
                    !pr.prints_self && min_d <= 1 && pr.expr.decide(by_name) == Some(true)
                })
        })
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect();

    let root_pruned = |t: &Target| {
        min_d == 0
            && plan
                .prune
                .as_ref()
                .is_some_and(|pr| eval_pure_expr(&pr.expr, t.raw.as_bytes(), t.name(), TYPE_DIR))
    };
    let is_dir_pruned = |pr: &PruneSpec, t: &Target, rel: &str| {
        let rel_b = rel.as_bytes();
        root_pruned(t)
            || has_pruned_ancestor(pr, t, rel_b, min_d)
            || 1 + slash_depth(rel) >= min_d
                && eval_pure_expr(&pr.expr, &t.printed(rel_b), base_name(rel_b), TYPE_DIR)
    };

    // `-xdev`: `find` lists a folder on another device but never opens it, so an entry shows only when
    // every folder strictly between it and the target is on the target's device.
    let dir_devs: RefCell<HashMap<Vec<u8>, Option<u64>>> = RefCell::new(HashMap::new());
    let dir_dev = |dir: &[u8]| -> Result<Option<u64>, &'static str> {
        if let Some(&dev) = dir_devs.borrow().get(dir) {
            return Ok(dev);
        }
        charge_stat(&stat_calls)?;
        let dev = match fs::symlink_metadata(Path::new(OsStr::from_bytes(dir))) {
            Ok(m) => m.file_type().is_dir().then(|| m.dev()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                None
            }
            Err(_) => return Err("lstat_error"),
        };
        dir_devs.borrow_mut().insert(dir.to_vec(), dev);
        Ok(dev)
    };
    // Whether the folder `rel` and every folder above it, up to the target, is on the target's device.
    let on_target_dev = |t: &Target, rel: &[u8]| -> Result<bool, &'static str> {
        let mut full = Vec::with_capacity(t.canon.len() + 1 + rel.len());
        t.write_canon(rel, &mut full);
        let base = full.len() - rel.len();
        for end in memchr::memchr_iter(b'/', rel).chain([rel.len()]) {
            if dir_dev(&full[..base + end])? != Some(t.dev) {
                return Ok(false);
            }
        }
        Ok(true)
    };

    let mut denied: Vec<Vec<u8>> = Vec::new();
    let mut seen_denied_canon: HashSet<String> = HashSet::new();
    let mut quotes = ["", ""];
    let judge = |canon: &str, closed: bool| {
        let deeper = |rel: &str| plan.max_depth.is_none_or(|m| slash_depth(rel) + 1 < m);
        let inside = plan
            .targets
            .iter()
            .filter_map(|t| Some((t, below(t, canon)?)));
        let is_target = plan.targets.iter().any(|t| t.canon == canon);
        // Per target, whether `find -xdev` stops at or above this folder.
        let beyond = |t: &Target, rel: &str| -> Result<bool, &'static str> {
            Ok(plan.xdev && !on_target_dev(t, rel.as_bytes())?)
        };
        if plan.xdev && !is_target {
            let mut opened = false;
            for (t, rel) in inside.clone() {
                if closed && plan.expr.has_empty() {
                    let parent = match rel.rfind('/') {
                        Some(p) => &rel.as_bytes()[..p],
                        None => b"",
                    };
                    if (parent.is_empty() || on_target_dev(t, parent)?)
                        && plan.max_depth.is_none_or(|m| slash_depth(rel) < m)
                    {
                        return Err("unreadable_folder");
                    }
                }
                opened |= !beyond(t, rel)?;
            }
            if !opened {
                return Ok(Verdict::Skipped(canon.to_string()));
            }
        }
        if !closed {
            if !is_target
                && let Some(ref pr) = plan.prune
                && !pr.prints_self
                && inside.clone().all(|(t, rel)| is_dir_pruned(pr, t, rel))
            {
                return Ok(Verdict::Filtered);
            }
            let settled = !is_target
                && inside.clone().all(|(t, rel)| {
                    let folder = [&t.printed(rel.as_bytes())[..], b"/"].concat();
                    !deeper(rel) || value_inside(&plan.expr, &folder, false) == Some(false)
                });
            return Ok(if settled {
                Verdict::Filtered
            } else {
                Verdict::Walk(canon.to_string())
            });
        }
        if plan.expr.has_empty() {
            return Err("unreadable_folder");
        }
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"/._-+@:,=% ".contains(&b);
        if is_target || plan.quit_first || !is_closed(canon) || !canon.bytes().all(plain) {
            return Err("unreadable_folder");
        }
        let mut new_denied = Vec::new();
        for (t, rel) in inside.filter(|(_, rel)| deeper(rel)) {
            if plan
                .prune
                .as_ref()
                .is_some_and(|pr| is_dir_pruned(pr, t, rel))
            {
                continue;
            }
            if !t.raw.bytes().all(plain) {
                return Err("unreadable_folder");
            }
            if beyond(t, rel)? {
                continue;
            }
            new_denied.push(t.printed(rel.as_bytes()));
        }
        if !new_denied.is_empty() {
            // The BSD one neither quotes nor translates.
            if !real_find_is_bsd() {
                quotes = error_quotes().ok_or("localized_errors")?;
            }
            if seen_denied_canon.insert(canon.to_string()) {
                denied.extend(new_denied);
            }
        }
        Ok(Verdict::Skipped(canon.to_string()))
    };

    // Listings are sorted, so entries of one folder mostly arrive together.
    let mut last_parent: (usize, Vec<u8>, bool) = (usize::MAX, Vec::new(), false);
    let mut parent_on_dev = |t: &Target, parent: &[u8]| -> Result<bool, Stop> {
        let id = std::ptr::from_ref(t).addr();
        if last_parent.0 != id || last_parent.1 != parent {
            let ok = on_target_dev(t, parent).map_err(Stop::Source)?;
            last_parent = (id, parent.to_vec(), ok);
        }
        Ok(last_parent.2)
    };

    let cur_root_pruned = std::cell::Cell::new(false);
    let mut path_buf: Vec<u8> = Vec::with_capacity(512);
    let walk_keep = |name: &[u8], entry_kind: u8| -> bool {
        entry_kind & wanted != 0
            && if !has_path && !has_stat && plan.prune.is_none() && exact_nondir {
                eval_pure_expr(&plan.expr, b"", name, entry_kind)
            } else {
                req_lower
                    .as_ref()
                    .is_none_or(|gs| gs.iter().any(|g| glob_match_fnmatch(g, name, false)))
            }
    };
    let walk_pruned_fn = |full_canon: &[u8], name: &[u8], depth: usize| -> bool {
        let Some(pr) = plan.prune.as_ref() else {
            return false;
        };
        if depth < min_d {
            return false;
        }
        let Ok(canon_str) = std::str::from_utf8(full_canon) else {
            return false;
        };
        let mut any_target = false;
        plan.targets.iter().all(|t| {
            if t.canon == canon_str {
                any_target = true;
                depth == 0 && eval_pure_expr(&pr.expr, t.raw.as_bytes(), t.name(), TYPE_DIR)
            } else if let Some(rel) = below(t, canon_str) {
                any_target = true;
                eval_pure_expr(&pr.expr, &t.printed(rel.as_bytes()), name, TYPE_DIR)
            } else {
                true
            }
        }) && any_target
    };
    let mut listing = Listing::for_targets(&plan.targets, &walk_keep);
    if plan.prune.is_some() {
        listing.walk_pruned = Some(&walk_pruned_fn);
    }
    listing.type_mask = wanted;
    listing.narrow = &narrow;
    listing.min_depth = plan.min_depth;
    listing.max_depth = plan.max_depth;
    listing.collapse_ignored = !has_path && plan.prune.is_none();
    listing.filtered = filtered;
    let printf_needs_stat = plan.printf_needs_stat();
    let always_stats = plan.expr.expr_always_needs_stat(wanted)
        || (printf_needs_stat && plan.expr.always(wanted) == Some(true));
    if always_stats && plan.prune.is_none() && !plan.quit_first {
        listing.stat_calls = Some(&stat_calls);
    }
    listing.xdev = plan.xdev;
    let probe_buf = RefCell::new(Vec::<u8>::with_capacity(512));
    let may_match = |t: &Target, rel: &[u8], is_dir: bool| -> bool {
        let mut buf = probe_buf.borrow_mut();
        t.write_printed(rel, &mut buf);
        let kind = if is_dir { TYPE_DIR } else { rep_non_dir };
        let without_stat = |x: &FindExpr| match x {
            FindExpr::Type(m) if !type_is_listed(*m, kind, non_dir_bits) => None,
            FindExpr::Stat(StatPred::Lname { .. }) if is_dir => Some(false),
            _ => x.listed(&buf, base_name(rel), kind),
        };
        plan.expr.decide(without_stat) != Some(false)
    };
    if listing.stat_calls.is_none()
        && plan.prune.is_none()
        && !plan.quit_first
        && (printf_needs_stat || plan.expr.implies_stat(true))
    {
        listing.stat_probe = Some((&stat_calls, &may_match));
    }
    let run_res = listing.run(
        judge,
        |t| {
            cur_root_pruned.set(root_pruned(t));
            if !list_root {
                return Ok(true);
            }
            emit_if_match(t.raw.as_bytes(), t.name(), b"", 0, TYPE_DIR, true)
        },
        |t, rel, is_dir, known_kind| {
            if cur_root_pruned.get() {
                return Ok(true);
            }
            if let Some(ref pr) = plan.prune
                && has_pruned_ancestor(pr, t, rel, min_d)
            {
                return Ok(true);
            }
            if plan.xdev
                && let Some(slash) = memchr::memrchr(b'/', rel)
                && (!may_match(t, rel, is_dir) || !parent_on_dev(t, &rel[..slash])?)
            {
                return Ok(true);
            }
            t.write_printed(rel, &mut path_buf);
            let entry_kind = known_kind.unwrap_or(if is_dir { TYPE_DIR } else { rep_non_dir });
            let depth = 1 + memchr::memchr_iter(b'/', rel).count();
            emit_if_match(
                &path_buf,
                base_name(rel),
                rel,
                depth,
                entry_kind,
                known_kind.is_some() || is_dir || exact_nondir,
            )
        },
    );
    if matches!(run_res, Ok(()) | Err(Stop::Pipe)) {
        emit_perm_zero_warnings(&prog, &plan.perm_zero_warnings);
    }
    run_res?;
    if listing.any_direct_walked() {
        out.borrow_mut().telem_mode = "direct_walk";
    }
    let [open, close] = quotes;
    // Unquoted is how BSD does it, which also leaves out the folder it was started from.
    let prog = match prog.rsplit_once('/') {
        Some((_, name)) if open.is_empty() => name,
        _ => &prog,
    };
    for path in &denied {
        eprintln!(
            "{prog}: {open}{}{close}: Permission denied",
            String::from_utf8_lossy(path)
        );
    }
    Ok(i32::from(!denied.is_empty()))
}
