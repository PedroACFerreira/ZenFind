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

use crate::common::{
    is_digits, is_trivial_pattern, next_str, os_args_to_str, quoted, split_find_size, split_sign,
};
use crate::fd_engine::{
    TYPE_BLK, TYPE_CHR, TYPE_DIR, TYPE_FIFO, TYPE_FILE, TYPE_SOCK, TYPE_SYMLINK, flag_reason,
};
use zenfind_core::paths::slash_depth;
use zenfind_core::query::{extract_regex_required_literals_min, glob_match_fnmatch};
use zenfind_core::search::IGNORED_DIR_NAMES;

#[cfg(unix)]
use super::listing::ensure_tz_init;
use super::listing::{
    ALL_TYPES, DevTracker, Listing, Target, Verdict, below, charge_stat, gid_has_group_entry,
    has_overlap, has_umbrella, is_broken_or_loop_link_err, is_closed, is_walkable_local_dir,
    logical_cwd, lookup_gid_by_name_or_num, lookup_uid_by_name_or_num, next_local_midnight_ns,
    offset_gnu_calendar_ns, parse_frac_ns, parse_iso_datetime_ns, resolve_find_target,
    resolve_maxdepth0_target, type_of, uid_has_passwd_entry, with_slash,
};
#[cfg(not(unix))]
use super::portable::{MetadataExt, OsStrExt, R_OK, W_OK, X_OK};
use super::{
    ProgKind, Sink, Stop, any_of, base_name, is_supported_glob, longest_literal, match_posix_glob,
    resolve_real_bin, superset_glob,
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
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            b'm' => Some(Self::Mtime),
            b'a' => Some(Self::Atime),
            b'c' => Some(Self::Ctime),
            _ => None,
        }
    }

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
        origin_ns: i128,
    },
    TimeDay {
        field: TimeField,
        cmp: Cmp,
        origin_ns: i128,
    },
    Newer {
        field: TimeField,
        ns: i128,
    },
    SameFile {
        dev: u64,
        ino: u64,
    },
    Xtype(u8),
    Empty,
    Access(i32),
    Perm {
        op: PermOp,
        mask_file: u32,
        mask_dir: u32,
    },
    Number {
        of: fn(&fs::Metadata) -> u64,
        cmp: Cmp,
    },
    Lname {
        pat: String,
        case_fold: bool,
    },
    Nouser,
    Nogroup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FindRegexKind {
    Emacs,
    FindutilsDefault,
    PosixBasic,
    PosixExtended,
}

#[derive(Clone, Debug)]
pub(super) enum FindExpr {
    True,
    False,
    Name {
        pat: String,
        case_fold: bool,
    },
    Path {
        pat: String,
        case_fold: bool,
    },
    PathRegex {
        re: regex::bytes::Regex,
        narrow_lits: Vec<String>,
        ascii_locale_class: bool,
    },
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

    fn has_locale_regex(&self) -> bool {
        self.any(&|x| {
            matches!(
                x,
                Self::PathRegex {
                    ascii_locale_class: true,
                    ..
                }
            )
        })
    }

    /// Whether a type test tells some of the non-folder types in `nondir` from the others.
    fn splits(&self, nondir: u8) -> bool {
        self.any(&|x| matches!(x, Self::Type(m) if m & nondir != 0 && m & nondir != nondir))
    }

    fn mentions_path(&self) -> bool {
        self.any(&|x| matches!(x, Self::Path { .. } | Self::PathRegex { .. } | Self::False))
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
            Self::Name { pat, case_fold } => Some(match_posix_glob(pat, name, !*case_fold)),
            Self::Path { pat, case_fold } => Some(match_posix_glob(pat, path, !*case_fold)),
            Self::PathRegex {
                re,
                ascii_locale_class,
                ..
            } => (!*ascii_locale_class || path.is_ascii()).then(|| re.is_match(path)),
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
            // `-lname` and `-xtype` can settle on a folder from the listing without `lstat`.
            Self::Stat(sp) => v || !matches!(sp, StatPred::Lname { .. } | StatPred::Xtype(_)),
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
            Self::Stat(StatPred::Lname { .. } | StatPred::Xtype(_)) => (wanted & TYPE_DIR) == 0,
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
pub(super) enum PrintfTimeFmt {
    Epoch,
    Plus,
    Y,
    M,
    D,
    H,
    Min,
    S,
    F,
    R,
    T,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum PrintfKind {
    Path,
    File,
    Head,
    StartPoint,
    RelPath,
    Depth,
    Size,
    Blocks1K,
    Blocks512,
    Ino,
    Dev,
    Nlink,
    ModeOct,
    SymMode,
    UserName,
    UidNum,
    GroupName,
    GidNum,
    TypeChar,
    TargetTypeChar,
    LinkTarget,
    Time(TimeField, PrintfTimeFmt),
}

#[derive(Clone, Debug)]
pub(super) enum PrintfItem {
    Lit(Vec<u8>),
    Field {
        kind: PrintfKind,
        width: u16,
        precision: Option<u16>,
        left_align: bool,
        zero_pad: bool,
    },
}

impl PrintfItem {
    fn needs_stat(&self) -> bool {
        !matches!(
            self,
            Self::Lit(_)
                | Self::Field {
                    kind: PrintfKind::Path
                        | PrintfKind::File
                        | PrintfKind::Head
                        | PrintfKind::StartPoint
                        | PrintfKind::RelPath
                        | PrintfKind::Depth,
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
    PrintfBranches(Vec<(FindExpr, Option<Vec<PrintfItem>>)>),
    Quit,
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
    pub(super) follow_all_links: bool,
    pub(super) depth_first: bool,
    xdev: bool,
    pub(super) quit_first: bool,
    perm_zero_warnings: Vec<String>,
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
        match &self.action {
            FindAction::Printf(items) => items.iter().any(PrintfItem::needs_stat),
            FindAction::PrintfBranches(arms) => arms
                .iter()
                .filter_map(|(_, opt)| opt.as_ref())
                .any(|items| items.iter().any(PrintfItem::needs_stat)),
            _ => false,
        }
    }

    pub(super) fn needs_hold_flush(&self) -> bool {
        self.xdev
            || self.expr.has_stat()
            || self.either(FindExpr::has_locale_regex)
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
            | "-files0-from"
            | "-Bmin"
            | "-Btime"
            | "-Bnewer"
    ) || (tok.len() == 8
        && tok.starts_with("-newer")
        && matches!(tok.as_bytes()[6], b'a' | b'c' | b'm' | b'B')
        && matches!(tok.as_bytes()[7], b'a' | b'c' | b'm' | b'B' | b't'))
}

#[rustfmt::skip]
fn unsupported_find_flag_reason(tok: &str) -> &'static str {
    // `-newerXY` has many spellings.
    let any_newer = tok.starts_with("-newer") && tok != "-newermt";
    flag_reason!(
        "unsupported_predicate:", if any_newer { "-newer" } else { tok },
        "-ls", "-samefile", "-xtype", "-regex", "-iregex", "-regextype", "-user", "-group", "-nouser",
        "-nogroup", "-daystart", "-follow", "-printf", "-prune", "-perm", "-newermt", "-size", "-links",
        "-inum", "-uid", "-gid", "-used", "-fstype", "-context", "-noleaf", "-files0-from",
        "-lname" | "-ilname",
        "-xdev" | "-mount",
        "-depth" | "-d",
        "-newer" | "-anewer" | "-cnewer" | "-Bnewer",
        "-mmin" | "-amin" | "-cmin" | "-Bmin",
        "-mtime" | "-atime" | "-ctime" | "-Btime",
        "-warn" | "-nowarn",
        "-ignore_readdir_race" | "-noignore_readdir_race",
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

/// Evaluates comma-separated POSIX symbolic permission clauses `[ugoa]*([+-=]([ugo]|[rwxXst]*))+`
/// starting from mode `0` (`mode_adjust(0, is_dir, 0, spec)` in GNU findutils). Omitted `who` targets
/// `0o7777` (`a`) with `umask_value = 0`. Legacy `+0111` returns `None` to delegate cleanly.
fn parse_symbolic_perm_mask(rest: &str, is_dir: bool) -> Option<u32> {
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
            let bits = if i < bytes.len() && matches!(bytes[i], b'u' | b'g' | b'o') {
                let tri = match bytes[i] {
                    b'u' => (mode >> 6) & 0o7,
                    b'g' => (mode >> 3) & 0o7,
                    _ => mode & 0o7,
                };
                i += 1;
                if i < bytes.len() && !matches!(bytes[i], b'+' | b'-' | b'=') {
                    return None;
                }
                (tri << 6) | (tri << 3) | tri
            } else {
                let mut b = 0u32;
                let has_exec = is_dir || (mode & 0o0111) != 0;
                while i < bytes.len() && !matches!(bytes[i], b'+' | b'-' | b'=') {
                    b |= match bytes[i] {
                        b'r' => 0o0444,
                        b'w' => 0o0222,
                        b'x' => 0o0111,
                        b'X' => {
                            if has_exec {
                                0o0111
                            } else {
                                0
                            }
                        }
                        b's' => 0o6000,
                        b't' => 0o1000,
                        _ => return None,
                    };
                    i += 1;
                }
                b
            };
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
    let (mask_file, mask_dir) = if rest.len() <= 4 && rest.bytes().all(|b| matches!(b, b'0'..=b'7'))
    {
        let m = u32::from_str_radix(rest, 8).ok().filter(|&m| m <= 0o7777)?;
        (m, m)
    } else {
        (
            parse_symbolic_perm_mask(rest, false)?,
            parse_symbolic_perm_mask(rest, true)?,
        )
    };
    if matches!(op, PermOp::Any) && mask_file == 0 && mask_dir == 0 {
        return Some((FindExpr::True, true));
    }
    Some((
        FindExpr::Stat(StatPred::Perm {
            op,
            mask_file,
            mask_dir,
        }),
        false,
    ))
}

fn apply_gnu_rel_unit_ns(start_ns: i128, signed_n: i64, unit_raw: &str) -> Option<i128> {
    if signed_n.abs() > 100_000_000 {
        return None;
    }
    let n128 = i128::from(signed_n);
    match unit_raw.to_ascii_lowercase().as_str() {
        "sec" | "secs" | "second" | "seconds" => start_ns.checked_add(n128 * 1_000_000_000),
        "min" | "mins" | "minute" | "minutes" => start_ns.checked_add(n128 * 60_000_000_000),
        "hour" | "hours" => start_ns.checked_add(n128 * 3_600_000_000_000),
        "day" | "days" => offset_gnu_calendar_ns(start_ns, 0, signed_n),
        "week" | "weeks" => signed_n
            .checked_mul(7)
            .and_then(|d| offset_gnu_calendar_ns(start_ns, 0, d)),
        "fortnight" | "fortnights" => signed_n
            .checked_mul(14)
            .and_then(|d| offset_gnu_calendar_ns(start_ns, 0, d)),
        "month" | "months" => offset_gnu_calendar_ns(start_ns, signed_n, 0),
        "year" | "years" => signed_n
            .checked_mul(12)
            .and_then(|m| offset_gnu_calendar_ns(start_ns, m, 0)),
        _ => None,
    }
}

fn split_signed_num_unit(token: &str) -> Option<(i64, &str)> {
    let (sign, rest) = if let Some(r) = token.strip_prefix('-') {
        (-1i64, r)
    } else if let Some(r) = token.strip_prefix('+') {
        (1i64, r)
    } else {
        (1i64, token)
    };
    let d_end = rest
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(rest.len());
    if d_end == 0 {
        return None;
    }
    let mag: i64 = rest[..d_end].parse().ok()?;
    Some((sign.checked_mul(mag)?, &rest[d_end..]))
}

pub(super) fn parse_newermt_ns(spec: &str, start_ns: i128) -> Option<i128> {
    if let Some(epoch_s) = spec.strip_prefix('@') {
        let (sec, ns) = match epoch_s.split_once('.') {
            Some((sec, _)) if sec.starts_with('-') => return None,
            Some((sec, frac)) => (sec, parse_frac_ns(frac)?),
            None => (epoch_s, 0),
        };
        return Some((sec.parse::<i64>().ok()? as i128) * 1_000_000_000 + ns);
    }

    let trimmed = spec.trim_ascii();
    if trimmed.eq_ignore_ascii_case("now") || trimmed.eq_ignore_ascii_case("today") {
        return Some(start_ns);
    }
    if trimmed.eq_ignore_ascii_case("yesterday") {
        return offset_gnu_calendar_ns(start_ns, 0, -1);
    }
    if trimmed.eq_ignore_ascii_case("tomorrow") {
        return offset_gnu_calendar_ns(start_ns, 0, 1);
    }

    let parts: Vec<&str> = trimmed.split_ascii_whitespace().collect();
    match parts.as_slice() {
        [tok] => {
            if (tok.starts_with('-') || tok.starts_with('+'))
                && let Some((signed_n, unit)) = split_signed_num_unit(tok)
                && !unit.is_empty()
            {
                return apply_gnu_rel_unit_ns(start_ns, signed_n, unit);
            }
        }
        [first, second] => {
            if first.eq_ignore_ascii_case("last") {
                return apply_gnu_rel_unit_ns(start_ns, -1, second);
            }
            if first.eq_ignore_ascii_case("next") {
                return apply_gnu_rel_unit_ns(start_ns, 1, second);
            }
            if second.eq_ignore_ascii_case("ago")
                && let Some((signed_n, unit)) = split_signed_num_unit(first)
                && !unit.is_empty()
            {
                return apply_gnu_rel_unit_ns(start_ns, -signed_n, unit);
            }
            if (first.starts_with('-') || first.starts_with('+'))
                && let Some((signed_n, "")) = split_signed_num_unit(first)
            {
                return apply_gnu_rel_unit_ns(start_ns, signed_n, second);
            }
        }
        [n_str, unit_str, ago_str] if ago_str.eq_ignore_ascii_case("ago") => {
            if let Some((signed_n, "")) = split_signed_num_unit(n_str) {
                return apply_gnu_rel_unit_ns(start_ns, -signed_n, unit_str);
            }
        }
        _ => {}
    }

    parse_iso_datetime_ns(spec)
}

pub(super) fn parse_printf_fmt(fmt: &str) -> Result<Vec<PrintfItem>, &'static str> {
    const BAD: &str = "unsupported_predicate:-printf";
    let (mut items, mut lit) = (Vec::new(), Vec::new());
    let mut stopped = false;
    let mut rest = fmt.bytes().peekable();
    while let Some(ch) = rest.next() {
        let item = match ch {
            b'\\' => {
                let esc = match rest.next().ok_or(BAD)? {
                    b'a' => b'\x07',
                    b'b' => b'\x08',
                    b'f' => b'\x0c',
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'v' => b'\x0b',
                    b'\\' => b'\\',
                    b'c' => {
                        if !stopped && !lit.is_empty() {
                            items.push(PrintfItem::Lit(std::mem::take(&mut lit)));
                        }
                        stopped = true;
                        continue;
                    }
                    d @ b'0'..=b'7' => {
                        let mut val = u16::from(d - b'0');
                        for _ in 0..2 {
                            let Some(nx) = rest.next_if(|b| matches!(b, b'0'..=b'7')) else {
                                break;
                            };
                            val = val * 8 + u16::from(nx - b'0');
                        }
                        (val & 0xff) as u8
                    }
                    _ => return Err(BAD),
                };
                if !stopped {
                    lit.push(esc);
                }
                continue;
            }
            b'%' => {
                if rest.next_if_eq(&b'%').is_some() {
                    if !stopped {
                        lit.push(b'%');
                    }
                    continue;
                }
                let (mut left_align, mut zero_pad) = (false, false);
                loop {
                    if rest.next_if_eq(&b'-').is_some() {
                        left_align = true;
                    } else if rest.next_if_eq(&b'0').is_some() {
                        zero_pad = true;
                    } else {
                        break;
                    }
                }
                let mut width = 0u16;
                while let Some(d) = rest.next_if(u8::is_ascii_digit) {
                    width = width
                        .checked_mul(10)
                        .and_then(|w| w.checked_add(u16::from(d - b'0')))
                        .filter(|&w| w <= 4096)
                        .ok_or(BAD)?;
                }
                let precision = if rest.next_if_eq(&b'.').is_some() {
                    let mut p = 0u16;
                    while let Some(d) = rest.next_if(u8::is_ascii_digit) {
                        p = p
                            .checked_mul(10)
                            .and_then(|v| v.checked_add(u16::from(d - b'0')))
                            .filter(|&v| v <= 4096)
                            .ok_or(BAD)?;
                    }
                    Some(p)
                } else {
                    None
                };
                let kind = match rest.next().ok_or(BAD)? {
                    tc @ (b'T' | b'A' | b'C') => {
                        let tf = match tc {
                            b'T' => TimeField::Mtime,
                            b'A' => TimeField::Atime,
                            _ => TimeField::Ctime,
                        };
                        let sub = match rest.next().ok_or(BAD)? {
                            b'@' => PrintfTimeFmt::Epoch,
                            b'+' => PrintfTimeFmt::Plus,
                            b'Y' => PrintfTimeFmt::Y,
                            b'm' => PrintfTimeFmt::M,
                            b'd' => PrintfTimeFmt::D,
                            b'H' => PrintfTimeFmt::H,
                            b'M' => PrintfTimeFmt::Min,
                            b'S' => PrintfTimeFmt::S,
                            b'F' => PrintfTimeFmt::F,
                            b'R' => PrintfTimeFmt::R,
                            b'T' => PrintfTimeFmt::T,
                            _ => return Err(BAD),
                        };
                        PrintfKind::Time(tf, sub)
                    }
                    b'p' => PrintfKind::Path,
                    b'f' => PrintfKind::File,
                    b'h' => PrintfKind::Head,
                    b'H' => PrintfKind::StartPoint,
                    b'P' => PrintfKind::RelPath,
                    b'd' => PrintfKind::Depth,
                    b's' => PrintfKind::Size,
                    b'k' => PrintfKind::Blocks1K,
                    b'b' => PrintfKind::Blocks512,
                    b'i' => PrintfKind::Ino,
                    b'D' => PrintfKind::Dev,
                    b'n' => PrintfKind::Nlink,
                    b'm' => PrintfKind::ModeOct,
                    b'M' => PrintfKind::SymMode,
                    b'u' => PrintfKind::UserName,
                    b'U' => PrintfKind::UidNum,
                    b'g' => PrintfKind::GroupName,
                    b'G' => PrintfKind::GidNum,
                    b'y' => PrintfKind::TypeChar,
                    b'Y' => PrintfKind::TargetTypeChar,
                    b'l' => PrintfKind::LinkTarget,
                    _ => return Err(BAD),
                };
                PrintfItem::Field {
                    kind,
                    width,
                    precision,
                    left_align,
                    zero_pad,
                }
            }
            _ => {
                if !stopped {
                    lit.push(ch);
                }
                continue;
            }
        };
        if !stopped {
            if !lit.is_empty() {
                items.push(PrintfItem::Lit(std::mem::take(&mut lit)));
            }
            items.push(item);
        }
    }
    if !stopped && !lit.is_empty() {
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
    Quit,
    Prune,
}

struct Branch<'a> {
    preds: &'a [&'a str],
    act: Act<'a>,
}

fn unwrap_enclosing_parens<'a>(mut b: &'a [&'a str]) -> &'a [&'a str] {
    while b.len() >= 2 && b[0] == "(" && b[b.len() - 1] == ")" {
        let (mut i, mut depth, mut wraps_all) = (0usize, 0i32, true);
        while i + 1 < b.len() {
            let tok = b[i];
            if tok == "(" {
                depth += 1;
            } else if tok == ")" {
                depth -= 1;
                if depth <= 0 {
                    wraps_all = false;
                    break;
                }
            } else if find_takes_one_arg(tok) && i + 1 < b.len() {
                i += 1;
                if i == b.len() - 1 {
                    // Trailing `")"` was actually the operand of `tok`, not a closing paren!
                    wraps_all = false;
                    break;
                }
            }
            i += 1;
        }
        if wraps_all && depth == 1 {
            b = &b[1..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

fn classify_find_branch<'a>(raw_b: &'a [&'a str]) -> Result<Branch<'a>, &'static str> {
    let b = unwrap_enclosing_parens(raw_b);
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
        &[(pos, "-quit", end)] if pos + 1 == b.len() => (Act::Quit, end),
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
        FindExpr::Stat(_)
        | FindExpr::PathRegex {
            ascii_locale_class: true,
            ..
        } => true,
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
    let mut follow_all_links = false;
    let mut idx = 0usize;
    while let Some(&a) = args.get(idx) {
        match a {
            "-P" => {
                follow_cmdline_links = false;
                follow_all_links = false;
            }
            "-H" => {
                follow_cmdline_links = true;
                follow_all_links = false;
            }
            "-L" => {
                follow_cmdline_links = true;
                follow_all_links = true;
            }
            "--help" | "--version" | "-help" | "-version" => return Err("help_or_version"),
            "-O" | "-O0" | "-O1" | "-O2" | "-O3" => {}
            s if s.starts_with("-D") => return Err("debug_flag"),
            s if s.starts_with("-O") => return Err("bad_opt_level"),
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
        if matches!(tok, "--help" | "--version" | "-help" | "-version") {
            return Err("help_or_version");
        }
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
    let (mut ti, mut pdepth, mut xdev, mut depth_first) = (0usize, 0i32, false, false);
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
            "-xdev"
            | "-mount"
            | "-maxdepth"
            | "-mindepth"
            | "-noleaf"
            | "-nowarn"
            | "-warn"
            | "-ignore_readdir_race"
            | "-noignore_readdir_race"
            | "-follow"
            | "-depth"
            | "-d" => {
                let depth_opt = matches!(tok, "-maxdepth" | "-mindepth");
                if pdepth != 0 || negated {
                    return Err(if depth_opt {
                        "nested_depth_opt"
                    } else {
                        unsupported_find_flag_reason(tok)
                    });
                }
                if tok == "-nowarn" {
                    warn_enabled = false;
                } else if tok == "-warn" {
                    warn_enabled = true;
                } else if (tok == "-d" || saw_non_option) && warn_enabled {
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
                depth_first |= matches!(tok, "-depth" | "-d");
                if tok == "-follow" {
                    follow_cmdline_links = true;
                    follow_all_links = true;
                }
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
    if depth_first && branches.iter().any(|b| b.act == Act::Prune) {
        return Err("unsupported_predicate:-prune");
    }
    let mut perm_zero_warnings: Vec<String> = Vec::new();
    let mut regex_kind = FindRegexKind::Emacs;
    let mut daystart = false;
    let parsed_preds: Vec<FindExpr> = branches
        .iter()
        .map(|b| {
            FindParser::parse(
                b.preds,
                follow_cmdline_links,
                start_ns,
                &mut perm_zero_warnings,
                &mut regex_kind,
                &mut daystart,
            )
        })
        .collect::<Result<_, _>>()?;
    let quits = |b: &Branch<'_>| {
        matches!(
            b.act,
            Act::Quit | Act::Print { quit: true, .. } | Act::Printf { quit: true, .. }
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
        Act::Quit => Ok(FindAction::Quit),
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
            if branches.iter().any(quits)
                || branches
                    .iter()
                    .any(|b| matches!(b.act, Act::Print { .. } | Act::Prune))
            {
                return Err("unsupported_predicate:-printf");
            }
            let has_double_slash_root = raw_roots.iter().any(|r| r.contains("//"));
            let mut arms = Vec::with_capacity(branches.len());
            let mut first_fmt: Option<&str> = None;
            let mut all_same_fmt = true;
            for (b, pred) in branches.iter().zip(parsed_preds.iter().cloned()) {
                match b.act {
                    Act::Printf { fmt, .. } => {
                        if let Some(prev) = first_fmt {
                            if prev != fmt {
                                all_same_fmt = false;
                            }
                        } else {
                            first_fmt = Some(fmt);
                        }
                        let items = parse_printf_fmt(fmt)?;
                        if has_double_slash_root && items.iter().any(PrintfItem::uses_raw_slashes) {
                            return Err("unsupported_predicate:-printf");
                        }
                        arms.push((pred, Some(items)));
                    }
                    Act::Test => arms.push((pred, None)),
                    _ => return Err("unsupported_predicate:-printf"),
                }
            }
            let fmt = first_fmt.ok_or("unsupported_predicate:-printf")?;
            for (b, test) in branches.iter().zip(parsed_preds).rev() {
                expr = match (b.act, expr) {
                    (Act::Printf { .. }, rest) => make_or(test, rest),
                    (_, FindExpr::False) => FindExpr::False,
                    (_, rest) => make_and(FindExpr::Not(Box::new(test)), rest),
                };
            }
            let act = if all_same_fmt {
                FindAction::Printf(parse_printf_fmt(fmt)?)
            } else {
                FindAction::PrintfBranches(arms)
            };
            (None, act)
        } else {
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
        }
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
            .map(|raw| resolve_find_target(raw, &cwd, follow_cmdline_links))
            .collect::<Result<Vec<_>, _>>()?;
        // An entry in two of the folders has a different depth in each, so one listing cannot serve both.
        if (max_depth.is_some() || min_depth.is_some()) && has_overlap(&targets) {
            return Err("overlapping_targets");
        }
        let has_narrow = max_depth.is_some_and(|d| d <= 2) || expr_has_narrowing(&expr);
        if (!has_narrow || follow_all_links) && has_umbrella(&targets) {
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
        follow_all_links,
        depth_first,
        xdev,
        quit_first: quits(last),
        perm_zero_warnings,
    })
}

fn parse_type_mask(raw: &str) -> Result<u8, &'static str> {
    let mut mask = 0u8;
    for part in raw.split(',') {
        let bit = match part {
            "f" => TYPE_FILE,
            "d" => TYPE_DIR,
            "l" => TYPE_SYMLINK,
            "p" => TYPE_FIFO,
            "s" => TYPE_SOCK,
            "b" => TYPE_BLK,
            "c" => TYPE_CHR,
            _ => return Err("unsupported_type"),
        };
        if mask & bit != 0 {
            return Err("duplicate_type");
        }
        mask |= bit;
    }
    Ok(mask)
}

fn parse_newer_spec(tok: &str) -> Option<(TimeField, Option<TimeField>)> {
    match tok {
        "-newer" => Some((TimeField::Mtime, Some(TimeField::Mtime))),
        "-anewer" => Some((TimeField::Atime, Some(TimeField::Mtime))),
        "-cnewer" => Some((TimeField::Ctime, Some(TimeField::Mtime))),
        _ if tok.len() == 8 && tok.starts_with("-newer") => {
            let [x, y] = [tok.as_bytes()[6], tok.as_bytes()[7]];
            let xf = TimeField::from_byte(x)?;
            let yf = if y == b't' {
                None
            } else {
                Some(TimeField::from_byte(y)?)
            };
            Some((xf, yf))
        }
        _ => None,
    }
}

/// Parses the tests of one branch.
struct FindParser<'a, 'w> {
    toks: &'a [&'a str],
    pos: usize,
    follow_cmdline_links: bool,
    start_ns: i128,
    perm_zero_warnings: &'w mut Vec<String>,
    regex_kind: &'w mut FindRegexKind,
    daystart: &'w mut bool,
}

type Parsed = Result<FindExpr, &'static str>;

impl<'a, 'w> FindParser<'a, 'w> {
    fn parse(
        toks: &'a [&'a str],
        follow_cmdline_links: bool,
        start_ns: i128,
        perm_zero_warnings: &'w mut Vec<String>,
        regex_kind: &'w mut FindRegexKind,
        daystart: &'w mut bool,
    ) -> Parsed {
        if toks.is_empty() {
            return Ok(FindExpr::True);
        }
        let mut p = Self {
            toks,
            pos: 0,
            follow_cmdline_links,
            start_ns,
            perm_zero_warnings,
            regex_kind,
            daystart,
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
                if is_path && pat.ends_with('/') {
                    return Err("trailing_slash_path");
                }
                if test == "name" && pat.contains('/') {
                    return Err("slash_in_name");
                }
                if !is_supported_glob(pat, case_fold) {
                    return Err("complex_glob");
                }
                let pat = pat.to_string();
                match test {
                    "name" => return Ok(FindExpr::Name { pat, case_fold }),
                    "lname" => StatPred::Lname { pat, case_fold },
                    _ => return Ok(FindExpr::Path { pat, case_fold }),
                }
            }
            "-daystart" => {
                *self.daystart = true;
                return Ok(FindExpr::True);
            }
            "-regextype" => {
                let raw = self.pull(bad)?;
                *self.regex_kind = parse_find_regex_kind(raw).ok_or(bad)?;
                return Ok(FindExpr::True);
            }
            "-regex" | "-iregex" => {
                let pat = self.pull(bad)?;
                let (re, narrow_lits, ascii_locale_class) =
                    compile_find_regex(pat, *self.regex_kind, tok == "-iregex").ok_or(bad)?;
                return Ok(FindExpr::PathRegex {
                    re,
                    narrow_lits,
                    ascii_locale_class,
                });
            }
            "-type" => {
                return Ok(FindExpr::Type(parse_type_mask(
                    self.pull("missing_type_arg")?,
                )?));
            }
            "-xtype" => StatPred::Xtype(parse_type_mask(self.pull(bad)?)?),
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
                let origin_ns = if *self.daystart {
                    next_local_midnight_ns(self.start_ns).ok_or(bad)?
                } else {
                    self.start_ns
                };
                if tok.ends_with("min") {
                    StatPred::TimeMin {
                        field,
                        cmp,
                        origin_ns,
                    }
                } else {
                    StatPred::TimeDay {
                        field,
                        cmp,
                        origin_ns,
                    }
                }
            }
            "-samefile" => {
                let file = self.pull(bad)?;
                let meta = if self.follow_cmdline_links {
                    fs::metadata(file)
                } else {
                    fs::symlink_metadata(file)
                }
                .map_err(|_| bad)?;
                StatPred::SameFile {
                    dev: meta.dev(),
                    ino: meta.ino(),
                }
            }
            _ if parse_newer_spec(tok).is_some() => {
                let (field, ref_kind) = parse_newer_spec(tok).unwrap();
                let arg = self.pull(bad)?;
                let ns = match ref_kind {
                    Some(ref_field) => {
                        let meta = if self.follow_cmdline_links {
                            fs::metadata(arg)
                        } else {
                            fs::symlink_metadata(arg)
                        }
                        .map_err(|_| bad)?;
                        ref_field.ns(&meta)
                    }
                    None => parse_newermt_ns(arg, self.start_ns).ok_or(bad)?,
                };
                StatPred::Newer { field, ns }
            }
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
            "-user" => {
                let raw = self.pull(bad)?;
                let uid = lookup_uid_by_name_or_num(raw).ok_or(bad)?;
                StatPred::Number {
                    of: |m| m.uid().into(),
                    cmp: Cmp::Eq(u64::from(uid)),
                }
            }
            "-group" => {
                let raw = self.pull(bad)?;
                let gid = lookup_gid_by_name_or_num(raw).ok_or(bad)?;
                StatPred::Number {
                    of: |m| m.gid().into(),
                    cmp: Cmp::Eq(u64::from(gid)),
                }
            }
            "-nouser" => StatPred::Nouser,
            "-nogroup" => StatPred::Nogroup,
            _ => return Err(bad),
        };
        Ok(FindExpr::Stat(stat))
    }
}

fn parse_find_regex_kind(raw: &str) -> Option<FindRegexKind> {
    match raw {
        "emacs" => Some(FindRegexKind::Emacs),
        "findutils-default" => Some(FindRegexKind::FindutilsDefault),
        "posix-basic" | "grep" | "sed" => Some(FindRegexKind::PosixBasic),
        "posix-extended" | "posix-egrep" | "egrep" => Some(FindRegexKind::PosixExtended),
        _ => None,
    }
}

fn copy_find_regex_bracket(
    bytes: &[u8],
    start: usize,
    allow_posix_classes: bool,
    out: &mut String,
    saw_locale_class: &mut bool,
) -> Option<usize> {
    let n = bytes.len();
    let mut i = start + 1;
    let mut br = String::with_capacity(24);
    let mut has_posix_cls = false;
    let mut has_non_ascii = false;
    br.push('[');
    if i < n && bytes[i] == b'^' {
        br.push('^');
        i += 1;
    }
    if i < n && bytes[i] == b']' {
        br.push_str("\\]");
        i += 1;
    }
    while i < n {
        if bytes[i] == b']' {
            br.push(']');
            if has_posix_cls {
                if has_non_ascii {
                    return None;
                }
                *saw_locale_class = true;
                out.push_str("(?-u:");
                out.push_str(&br);
                out.push(')');
            } else {
                out.push_str(&br);
            }
            return Some(i + 1);
        }
        if bytes[i] == b'[' && i + 1 < n {
            let next = bytes[i + 1];
            if matches!(next, b'.' | b'=') {
                return None;
            }
            if next == b':' {
                if !allow_posix_classes {
                    return None;
                }
                let close = bytes[i + 2..].windows(2).position(|w| w == b":]")?;
                let cls = std::str::from_utf8(&bytes[i + 2..i + 2 + close]).ok()?;
                if !matches!(
                    cls,
                    "alnum"
                        | "alpha"
                        | "ascii"
                        | "blank"
                        | "cntrl"
                        | "digit"
                        | "graph"
                        | "lower"
                        | "print"
                        | "punct"
                        | "space"
                        | "upper"
                        | "xdigit"
                ) {
                    return None;
                }
                has_posix_cls = true;
                br.push_str("[:");
                br.push_str(cls);
                br.push_str(":]");
                i += close + 4;
                continue;
            }
        }
        if i + 2 < n && bytes[i + 1] == b'-' && bytes[i + 2] != b']' {
            let (lo, hi) = (bytes[i], bytes[i + 2]);
            let safe = (lo.is_ascii_lowercase() && hi.is_ascii_lowercase() && lo <= hi)
                || (lo.is_ascii_uppercase() && hi.is_ascii_uppercase() && lo <= hi)
                || (lo.is_ascii_digit() && hi.is_ascii_digit() && lo <= hi);
            if !safe {
                return None;
            }
            br.push(lo as char);
            br.push('-');
            br.push(hi as char);
            i += 3;
            continue;
        }
        let b = bytes[i];
        if b >= 0x80 {
            has_non_ascii = true;
            let s = std::str::from_utf8(&bytes[i..]).ok()?;
            let ch = s.chars().next()?;
            br.push(ch);
            i += ch.len_utf8();
        } else {
            if matches!(b, b'\\' | b'[' | b'-' | b'&' | b'~') {
                br.push('\\');
            }
            br.push(b as char);
            i += 1;
        }
    }
    None
}

fn parse_ere_brace(bytes: &[u8], open: usize) -> Option<(usize, &str)> {
    let close = open + 1 + bytes[open + 1..].iter().position(|&b| b == b'}')?;
    let inner = std::str::from_utf8(&bytes[open + 1..close]).ok()?;
    let ok = match inner.split_once(',') {
        None => !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()),
        Some((lo, hi)) => {
            !lo.is_empty()
                && lo.bytes().all(|b| b.is_ascii_digit())
                && hi.bytes().all(|b| b.is_ascii_digit())
        }
    };
    ok.then_some((close + 1, inner))
}

fn compile_find_regex(
    pat: &str,
    kind: FindRegexKind,
    case_fold: bool,
) -> Option<(regex::bytes::Regex, Vec<String>, bool)> {
    if case_fold && !pat.is_ascii() && !super::is_utf8_locale() {
        return None;
    }
    let bytes = pat.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n + 16);
    out.push_str("\\A(?:");
    let mut paren_depth = 0usize;
    let mut saw_locale_class = false;
    let mut i = 0usize;
    while i < n {
        let b = bytes[i];
        match b {
            b'\\' => {
                i += 1;
                if i >= n {
                    return None;
                }
                let esc = bytes[i];
                match (kind, esc) {
                    (_, b'1'..=b'9') => return None,
                    (
                        FindRegexKind::Emacs
                        | FindRegexKind::FindutilsDefault
                        | FindRegexKind::PosixBasic,
                        b'(',
                    ) => {
                        paren_depth += 1;
                        out.push('(');
                    }
                    (
                        FindRegexKind::Emacs
                        | FindRegexKind::FindutilsDefault
                        | FindRegexKind::PosixBasic,
                        b')',
                    ) => {
                        paren_depth = paren_depth.checked_sub(1)?;
                        out.push(')');
                    }
                    (
                        FindRegexKind::Emacs
                        | FindRegexKind::FindutilsDefault
                        | FindRegexKind::PosixBasic,
                        b'|',
                    ) => {
                        out.push('|');
                    }
                    (FindRegexKind::PosixBasic, b'+' | b'?') => out.push(esc as char),
                    (FindRegexKind::PosixBasic, b'{') => {
                        let end = i + 1 + bytes[i + 1..].windows(2).position(|w| w == b"\\}")?;
                        let inner = std::str::from_utf8(&bytes[i + 1..end]).ok()?;
                        let ok = match inner.split_once(',') {
                            None => !inner.is_empty() && inner.bytes().all(|c| c.is_ascii_digit()),
                            Some((lo, hi)) => {
                                !lo.is_empty()
                                    && lo.bytes().all(|c| c.is_ascii_digit())
                                    && hi.bytes().all(|c| c.is_ascii_digit())
                            }
                        };
                        if !ok {
                            return None;
                        }
                        out.push('{');
                        out.push_str(inner);
                        out.push('}');
                        i = end + 2;
                        continue;
                    }
                    (_, b'`') => out.push_str("\\A"),
                    (_, b'\'') => out.push_str("\\z"),
                    (_, b'<') => {
                        saw_locale_class = true;
                        out.push_str("(?-u:\\b{start})");
                    }
                    (_, b'>') => {
                        saw_locale_class = true;
                        out.push_str("(?-u:\\b{end})");
                    }
                    (_, b'b') => {
                        saw_locale_class = true;
                        out.push_str("(?-u:\\b)");
                    }
                    (_, b'B') => {
                        saw_locale_class = true;
                        out.push_str("(?-u:\\B)");
                    }
                    (_, b'w') => {
                        saw_locale_class = true;
                        out.push_str("(?-u:[[:alnum:]_])");
                    }
                    (_, b'W') => {
                        saw_locale_class = true;
                        out.push_str("(?-u:[^[:alnum:]_])");
                    }
                    (FindRegexKind::PosixBasic | FindRegexKind::PosixExtended, b's') => {
                        saw_locale_class = true;
                        out.push_str("(?-u:[[:space:]])");
                    }
                    (FindRegexKind::PosixBasic | FindRegexKind::PosixExtended, b'S') => {
                        saw_locale_class = true;
                        out.push_str("(?-u:[^[:space:]])");
                    }
                    (_, c) if c.is_ascii_punctuation() || c == b' ' => {
                        out.push('\\');
                        out.push(c as char);
                    }
                    _ => return None,
                }
                i += 1;
            }
            b'[' => {
                let allow_posix_cls = matches!(
                    kind,
                    FindRegexKind::PosixBasic | FindRegexKind::PosixExtended
                );
                i = copy_find_regex_bracket(
                    bytes,
                    i,
                    allow_posix_cls,
                    &mut out,
                    &mut saw_locale_class,
                )?;
            }
            b'.' | b'*' | b'^' | b'$' => {
                if b == b'^' {
                    if kind == FindRegexKind::PosixExtended
                        || out.len() == 5
                        || out.ends_with(['(', '|'])
                    {
                        out.push_str("\\A");
                    } else {
                        out.push_str("\\^");
                    }
                } else if b == b'$' {
                    if kind == FindRegexKind::PosixExtended
                        || i + 1 == n
                        || bytes.get(i + 1..i + 3) == Some(b"\\)")
                        || bytes.get(i + 1..i + 3) == Some(b"\\|")
                    {
                        out.push_str("\\z");
                    } else {
                        out.push_str("\\$");
                    }
                } else {
                    out.push(b as char);
                }
                i += 1;
            }
            b'+' | b'?' => {
                if matches!(
                    kind,
                    FindRegexKind::Emacs
                        | FindRegexKind::FindutilsDefault
                        | FindRegexKind::PosixExtended
                ) {
                    out.push(b as char);
                } else {
                    out.push('\\');
                    out.push(b as char);
                }
                i += 1;
            }
            b'(' | b')' | b'|' => {
                if kind == FindRegexKind::PosixExtended {
                    if b == b'(' {
                        paren_depth += 1;
                    } else if b == b')' {
                        paren_depth = paren_depth.checked_sub(1)?;
                    }
                    out.push(b as char);
                } else {
                    out.push('\\');
                    out.push(b as char);
                }
                i += 1;
            }
            b'{' => {
                if kind == FindRegexKind::PosixExtended {
                    let (next, inner) = parse_ere_brace(bytes, i)?;
                    out.push('{');
                    out.push_str(inner);
                    out.push('}');
                    i = next;
                } else {
                    out.push_str("\\{");
                    i += 1;
                }
            }
            b'}' | b']' => {
                out.push('\\');
                out.push(b as char);
                i += 1;
            }
            _ if b >= 0x80 => {
                let s = std::str::from_utf8(&bytes[i..]).ok()?;
                let ch = s.chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
            _ => {
                out.push(b as char);
                i += 1;
            }
        }
    }
    if paren_depth != 0 {
        return None;
    }
    out.push(')');
    out.push_str("\\z");
    let body = &out[5..out.len() - 3];
    let narrow_lits = extract_regex_required_literals_min(body, !case_fold, 2);
    let utf8_loc = super::is_utf8_locale();
    let re = regex::bytes::RegexBuilder::new(&out)
        .unicode(utf8_loc)
        .case_insensitive(case_fold)
        .dot_matches_new_line(kind != FindRegexKind::Emacs)
        .build()
        .ok()?;
    Some((re, narrow_lits, utf8_loc && saw_locale_class))
}

fn possible_types(e: &FindExpr) -> u8 {
    match e {
        FindExpr::Type(m) => *m,
        FindExpr::False => 0,
        FindExpr::Stat(StatPred::Lname { .. }) => TYPE_SYMLINK,
        FindExpr::Stat(StatPred::Empty) => TYPE_FILE | TYPE_DIR,
        FindExpr::True
        | FindExpr::Name { .. }
        | FindExpr::Path { .. }
        | FindExpr::PathRegex { .. }
        | FindExpr::Stat(_) => ALL_TYPES,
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
    stat_calls: &'a std::cell::Cell<usize>,
    known_uids: &'a RefCell<HashMap<u32, bool>>,
    known_gids: &'a RefCell<HashMap<u32, bool>>,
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
        StatPred::TimeMin {
            field,
            cmp,
            origin_ns,
        } => {
            let t = field.ns(ctx.lmeta()?);
            let s = *origin_ns;
            Ok(match *cmp {
                Cmp::Lt(n) => t > s - (n as i128) * MIN_NS,
                Cmp::Gt(n) => t <= s - (n as i128) * MIN_NS,
                Cmp::Eq(n) => {
                    let lo = s - (n as i128) * MIN_NS;
                    t > lo && t <= lo + MIN_NS
                }
            })
        }
        StatPred::TimeDay {
            field,
            cmp,
            origin_ns,
        } => {
            let t = field.ns(ctx.lmeta()?);
            let s = *origin_ns;
            Ok(match *cmp {
                Cmp::Lt(n) => t > s - (n as i128) * DAY_NS - SEC_NS,
                Cmp::Gt(n) => t <= s - (n as i128 + 1) * DAY_NS,
                Cmp::Eq(n) => {
                    let hi = s - (n as i128) * DAY_NS;
                    t > hi - DAY_NS && t <= hi
                }
            })
        }
        StatPred::Newer { field, ns } => Ok(field.ns(ctx.lmeta()?) > *ns),
        StatPred::SameFile { dev, ino } => {
            let m = ctx.lmeta()?;
            Ok(m.dev() == *dev && m.ino() == *ino)
        }
        StatPred::Xtype(mask) => {
            if ctx.follow_link {
                ctx.bump_stat()?;
                let p = Path::new(OsStr::from_bytes(ctx.path));
                let m = fs::symlink_metadata(p).map_err(|e| EvalErr::io(&e, "lstat_error"))?;
                return Ok(type_of(m.file_type()) & *mask != 0);
            }
            let kind = ctx.exact_kind()?;
            if kind != TYPE_SYMLINK {
                return Ok(kind & *mask != 0);
            }
            ctx.bump_stat()?;
            let p = Path::new(OsStr::from_bytes(ctx.path));
            match fs::metadata(p) {
                Ok(m) => Ok(type_of(m.file_type()) & *mask != 0),
                Err(e) if is_broken_or_loop_link_err(&e) => {
                    if e.kind() == io::ErrorKind::NotFound {
                        let _ = fs::symlink_metadata(p)
                            .map_err(|le| EvalErr::io(&le, "lstat_error"))?;
                    }
                    Ok((TYPE_SYMLINK & *mask) != 0)
                }
                Err(_) => Err(Stop::Source("xtype_error").into()),
            }
        }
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
        StatPred::Perm {
            op,
            mask_file,
            mask_dir,
        } => {
            let meta = ctx.lmeta()?;
            let m = meta.mode() & 0o7777;
            let mask = if meta.is_dir() { *mask_dir } else { *mask_file };
            Ok(match op {
                PermOp::Exact => m == mask,
                PermOp::All => (m & mask) == mask,
                PermOp::Any => mask == 0 || (m & mask) != 0,
            })
        }
        StatPred::Number { of, cmp } => Ok(cmp.matches(of(ctx.lmeta()?))),
        StatPred::Lname { pat, case_fold } => match ctx.read_link_bytes()? {
            Some(tgt) => Ok(match_posix_glob(pat, tgt, !*case_fold)),
            None => Ok(false),
        },
        StatPred::Nouser => {
            let uid = ctx.lmeta()?.uid();
            let has = *ctx
                .known_uids
                .borrow_mut()
                .entry(uid)
                .or_insert_with(|| uid_has_passwd_entry(uid));
            Ok(!has)
        }
        StatPred::Nogroup => {
            let gid = ctx.lmeta()?.gid();
            let has = *ctx
                .known_gids
                .borrow_mut()
                .entry(gid)
                .or_insert_with(|| gid_has_group_entry(gid));
            Ok(!has)
        }
    }
}

fn eval_find_expr(e: &FindExpr, ctx: &mut CandCtx<'_>, wanted_nondir: u8) -> Result<bool, EvalErr> {
    let v = e.eval(&mut |x| match x {
        FindExpr::Stat(sp) => eval_stat_pred(sp, ctx).map(Some),
        FindExpr::PathRegex {
            ascii_locale_class: true,
            ..
        } if !ctx.path.is_ascii() => Err(EvalErr::Stop(Stop::Source("unicode_regex_class"))),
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
        TYPE_FILE => b'f',
        TYPE_DIR => b'd',
        TYPE_SYMLINK => b'l',
        TYPE_FIFO => b'p',
        TYPE_SOCK => b's',
        TYPE_BLK => b'b',
        TYPE_CHR => b'c',
        _ => b'U',
    }
}

fn format_sym_mode(ft: fs::FileType, mode: u32) -> [u8; 10] {
    let tc = match type_char(ft) {
        b'f' => b'-',
        b'U' => b'?',
        other => other,
    };
    let x_or = |has_x: bool, has_special: bool, lo: u8, hi: u8| match (has_special, has_x) {
        (true, true) => lo,
        (true, false) => hi,
        (false, true) => b'x',
        (false, false) => b'-',
    };
    [
        tc,
        if mode & 0o400 != 0 { b'r' } else { b'-' },
        if mode & 0o200 != 0 { b'w' } else { b'-' },
        x_or(mode & 0o100 != 0, mode & 0o4000 != 0, b's', b'S'),
        if mode & 0o040 != 0 { b'r' } else { b'-' },
        if mode & 0o020 != 0 { b'w' } else { b'-' },
        x_or(mode & 0o010 != 0, mode & 0o2000 != 0, b's', b'S'),
        if mode & 0o004 != 0 { b'r' } else { b'-' },
        if mode & 0o002 != 0 { b'w' } else { b'-' },
        x_or(mode & 0o001 != 0, mode & 0o1000 != 0, b't', b'T'),
    ]
}

#[cfg(unix)]
fn resolve_pw_name(uid: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 1024];
    while buf.len() <= 65_536 {
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut res)
        };
        if rc == 0 && !res.is_null() && !pwd.pw_name.is_null() {
            return unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }
                .to_bytes()
                .to_vec();
        }
        if rc != libc::ERANGE {
            break;
        }
        buf.resize(buf.len() * 2, 0);
    }
    uid.to_string().into_bytes()
}

#[cfg(not(unix))]
fn resolve_pw_name(uid: u32) -> Vec<u8> {
    uid.to_string().into_bytes()
}

#[cfg(unix)]
fn resolve_gr_name(gid: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 1024];
    while buf.len() <= 65_536 {
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut res: *mut libc::group = std::ptr::null_mut();
        let rc = unsafe {
            libc::getgrgid_r(gid, &mut grp, buf.as_mut_ptr().cast(), buf.len(), &mut res)
        };
        if rc == 0 && !res.is_null() && !grp.gr_name.is_null() {
            return unsafe { std::ffi::CStr::from_ptr(grp.gr_name) }
                .to_bytes()
                .to_vec();
        }
        if rc != libc::ERANGE {
            break;
        }
        buf.resize(buf.len() * 2, 0);
    }
    gid.to_string().into_bytes()
}

#[cfg(not(unix))]
fn resolve_gr_name(gid: u32) -> Vec<u8> {
    gid.to_string().into_bytes()
}

#[cfg(unix)]
fn broken_down_local_time(sec: i64) -> Result<(i64, i32, i32, i32, i32, i32), EvalErr> {
    ensure_tz_init();
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    #[allow(deprecated)]
    let t = sec as libc::time_t;
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return Err(Stop::Source("localtime_error").into());
    }
    let year = i64::from(tm.tm_year) + 1900;
    if !(0..=9999).contains(&year) {
        return Err(Stop::Source("localtime_error").into());
    }
    Ok((
        year,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
    ))
}

#[cfg(not(unix))]
fn broken_down_local_time(_sec: i64) -> Result<(i64, i32, i32, i32, i32, i32), EvalErr> {
    Err(Stop::Source("localtime_error").into())
}

fn write_local_time_part(
    sub: PrintfTimeFmt,
    sec: i64,
    nsec: i64,
    out: &mut Vec<u8>,
) -> Result<(), EvalErr> {
    let ns = nsec.clamp(0, 999_999_999);
    if matches!(sub, PrintfTimeFmt::Epoch) {
        let _ = write!(out, "{sec}.{ns:09}0");
        return Ok(());
    }
    let (year, mon, mday, hour, min, s) = broken_down_local_time(sec)?;
    let _ = match sub {
        PrintfTimeFmt::Epoch => unreachable!(),
        PrintfTimeFmt::Plus => write!(
            out,
            "{year:04}-{mon:02}-{mday:02}+{hour:02}:{min:02}:{s:02}.{ns:09}0"
        ),
        PrintfTimeFmt::Y => write!(out, "{year:04}"),
        PrintfTimeFmt::M => write!(out, "{mon:02}"),
        PrintfTimeFmt::D => write!(out, "{mday:02}"),
        PrintfTimeFmt::H => write!(out, "{hour:02}"),
        PrintfTimeFmt::Min => write!(out, "{min:02}"),
        PrintfTimeFmt::S => write!(out, "{s:02}.{ns:09}0"),
        PrintfTimeFmt::F => write!(out, "{year:04}-{mon:02}-{mday:02}"),
        PrintfTimeFmt::R => write!(out, "{hour:02}:{min:02}"),
        PrintfTimeFmt::T => write!(out, "{hour:02}:{min:02}:{s:02}.{ns:09}0"),
    };
    Ok(())
}

fn write_c_uint(
    val: u64,
    octal: bool,
    width: usize,
    precision: Option<usize>,
    left_align: bool,
    zero_pad: bool,
    buf: &mut Vec<u8>,
) {
    if precision == Some(0) && val == 0 {
        buf.resize(buf.len() + width, b' ');
        return;
    }
    let start = buf.len();
    if octal {
        let _ = write!(buf, "{val:o}");
    } else {
        let _ = write!(buf, "{val}");
    }
    let digits = buf.len() - start;
    if let Some(prec) = precision
        && digits < prec
    {
        let zpad = prec - digits;
        buf.resize(buf.len() + zpad, b'0');
        buf[start..].rotate_right(zpad);
    }
    let rendered = buf.len() - start;
    if rendered < width {
        let pad = width - rendered;
        let pad_ch = if zero_pad && !left_align && precision.is_none() {
            b'0'
        } else {
            b' '
        };
        buf.resize(buf.len() + pad, pad_ch);
        if !left_align {
            buf[start..].rotate_right(pad);
        }
    }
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

#[allow(clippy::too_many_arguments)]
fn render_printf_into(
    items: &[PrintfItem],
    ctx: &mut CandCtx<'_>,
    start_point: &[u8],
    rel: &[u8],
    depth: usize,
    tty_guard: bool,
    out_sent: bool,
    uid_cache: &mut HashMap<u32, Vec<u8>>,
    gid_cache: &mut HashMap<u32, Vec<u8>>,
    buf: &mut Vec<u8>,
) -> Result<(), EvalErr> {
    buf.clear();
    let path = ctx.path;
    for item in items {
        let (kind, width, precision, left_align, zero_pad) = match item {
            PrintfItem::Lit(bytes) => {
                let _ = buf.write_all(bytes);
                continue;
            }
            PrintfItem::Field {
                kind,
                width,
                precision,
                left_align,
                zero_pad,
            } => (
                *kind,
                usize::from(*width),
                precision.map(usize::from),
                *left_align,
                *zero_pad,
            ),
        };
        if matches!(kind, PrintfKind::Depth | PrintfKind::ModeOct) {
            let (val, octal) = match kind {
                PrintfKind::Depth => (depth as u64, false),
                PrintfKind::ModeOct => (u64::from(ctx.lmeta()?.mode() & 0o7777), true),
                _ => unreachable!(),
            };
            write_c_uint(val, octal, width, precision, left_align, zero_pad, buf);
            continue;
        }
        let start = buf.len();
        // Writing to a `Vec` cannot fail.
        let _ = match kind {
            PrintfKind::Path => write_printf_text_field(path, tty_guard, out_sent, buf)?,
            PrintfKind::StartPoint => {
                write_printf_text_field(start_point, tty_guard, out_sent, buf)?
            }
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
            PrintfKind::Size => write!(buf, "{}", ctx.lmeta()?.len()),
            PrintfKind::Blocks1K => write!(buf, "{}", ctx.lmeta()?.blocks().div_ceil(2)),
            PrintfKind::Blocks512 => write!(buf, "{}", ctx.lmeta()?.blocks()),
            PrintfKind::Ino => write!(buf, "{}", ctx.lmeta()?.ino()),
            PrintfKind::Dev => write!(buf, "{}", ctx.lmeta()?.dev()),
            PrintfKind::Nlink => write!(buf, "{}", ctx.lmeta()?.nlink()),
            PrintfKind::SymMode => {
                let m = ctx.lmeta()?;
                buf.write_all(&format_sym_mode(m.file_type(), m.mode()))
            }
            PrintfKind::UserName => {
                let uid = ctx.lmeta()?.uid();
                let name = uid_cache.entry(uid).or_insert_with(|| resolve_pw_name(uid));
                write_printf_text_field(name, tty_guard, out_sent, buf)?
            }
            PrintfKind::UidNum => write!(buf, "{}", ctx.lmeta()?.uid()),
            PrintfKind::GroupName => {
                let gid = ctx.lmeta()?.gid();
                let name = gid_cache.entry(gid).or_insert_with(|| resolve_gr_name(gid));
                write_printf_text_field(name, tty_guard, out_sent, buf)?
            }
            PrintfKind::GidNum => write!(buf, "{}", ctx.lmeta()?.gid()),
            PrintfKind::TypeChar => buf.write_all(&[type_char(ctx.lmeta()?.file_type())]),
            PrintfKind::TargetTypeChar => {
                let lm = ctx.lmeta()?;
                let ch = if !lm.file_type().is_symlink() {
                    type_char(lm.file_type())
                } else {
                    ctx.bump_stat()?;
                    let p = Path::new(OsStr::from_bytes(ctx.path));
                    match fs::metadata(p) {
                        Ok(tm) => type_char(tm.file_type()),
                        Err(e) if is_broken_or_loop_link_err(&e) => {
                            #[cfg(unix)]
                            let is_loop = e.raw_os_error() == Some(libc::ELOOP);
                            #[cfg(not(unix))]
                            let is_loop = false;
                            if is_loop { b'L' } else { b'N' }
                        }
                        Err(_) if !out_sent => {
                            return Err(Stop::Source("printf_target_stat").into());
                        }
                        Err(_) => b'?',
                    }
                };
                buf.write_all(&[ch])
            }
            PrintfKind::LinkTarget => {
                let link = ctx.read_link_bytes()?.unwrap_or(b"");
                write_printf_text_field(link, tty_guard, out_sent, buf)?
            }
            PrintfKind::Time(tf, sub) => {
                let m = ctx.lmeta()?;
                let (sec, nsec) = match tf {
                    TimeField::Mtime => (m.mtime(), m.mtime_nsec()),
                    TimeField::Atime => (m.atime(), m.atime_nsec()),
                    TimeField::Ctime => (m.ctime(), m.ctime_nsec()),
                };
                write_local_time_part(sub, sec, nsec, buf)?;
                Ok(())
            }
            PrintfKind::Depth | PrintfKind::ModeOct => unreachable!(),
        };
        if let Some(prec) = precision
            && buf.len() - start > prec
        {
            buf.truncate(start + prec);
        }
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
        FindExpr::PathRegex { narrow_lits, .. } => narrow_lits
            .iter()
            .any(|l| l.strip_prefix('.').unwrap_or(l).len() >= 2),
        FindExpr::And(a, b) => expr_has_narrowing(a) || expr_has_narrowing(b),
        FindExpr::Or(a, b) => expr_has_narrowing(a) && expr_has_narrowing(b),
        _ => false,
    }
}

fn target_allows_canon_path_literals(t: &Target) -> bool {
    if t.root_kind != TYPE_DIR {
        return true;
    }
    if matches!(t.raw.as_str(), "." | "./") {
        return true;
    }
    if t.raw.contains("//") || t.raw.split('/').any(|c| c == "." || c == "..") {
        return false;
    }
    let clean_raw = t.raw.trim_start_matches("./");
    with_slash(&t.canon).ends_with(&with_slash(clean_raw))
}

fn required_path_literals(e: &FindExpr) -> Vec<String> {
    match e {
        FindExpr::Path { pat, .. } => {
            let sup = superset_glob(pat);
            let lit = longest_literal(&sup);
            let safe = lit.strip_prefix('.').unwrap_or(&lit);
            if safe.len() >= 2 {
                vec![safe.to_string()]
            } else {
                Vec::new()
            }
        }
        FindExpr::PathRegex { narrow_lits, .. } => narrow_lits
            .iter()
            .filter_map(|l| {
                let s = l.strip_prefix('.').unwrap_or(l);
                (s.len() >= 2).then(|| s.to_string())
            })
            .collect(),
        FindExpr::And(a, b) => {
            let mut lits = required_path_literals(a);
            for l in required_path_literals(b) {
                if !lits.contains(&l) {
                    lits.push(l);
                }
            }
            lits
        }
        _ => Vec::new(),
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

/// The `find` that comes with macOS, the BSDs, Solaris/illumos, and Android is not the GNU one
/// the rest of this file speaks for.
pub(super) fn real_find_is_bsd() -> bool {
    cfg!(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "illumos",
        target_os = "solaris",
        target_os = "android",
    )) && resolve_real_bin(ProgKind::Find)
        .and_then(|(p, _)| fs::canonicalize(p).ok())
        .is_some_and(|p| {
            matches!(
                p.to_str(),
                Some("/usr/bin/find" | "/bin/find" | "/system/bin/find" | "/system/bin/toybox")
            )
        })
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
    let cur_start = RefCell::new(Vec::<u8>::with_capacity(64));
    let set_start = |raw: &str| {
        let mut s = cur_start.borrow_mut();
        s.clear();
        s.extend_from_slice(raw.as_bytes());
    };
    let uid_cache: RefCell<HashMap<u32, Vec<u8>>> = RefCell::new(HashMap::new());
    let gid_cache: RefCell<HashMap<u32, Vec<u8>>> = RefCell::new(HashMap::new());
    let known_uids: RefCell<HashMap<u32, bool>> = RefCell::new(HashMap::new());
    let known_gids: RefCell<HashMap<u32, bool>> = RefCell::new(HashMap::new());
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

    let emit_printf = |items: &[PrintfItem],
                       ctx: &mut CandCtx<'_>,
                       rel: &[u8],
                       depth: usize|
     -> Result<(), EvalErr> {
        let (tty_guard, out_sent) = {
            let s = out.borrow();
            (s.is_tty_guarded(), s.has_sent())
        };
        let mut pbuf = printf_buf.borrow_mut();
        let start_pt = cur_start.borrow();
        render_printf_into(
            items,
            ctx,
            &start_pt,
            rel,
            depth,
            tty_guard,
            out_sent,
            &mut uid_cache.borrow_mut(),
            &mut gid_cache.borrow_mut(),
            &mut pbuf,
        )?;
        out.borrow_mut().raw_formatted(&pbuf)?;
        Ok(())
    };

    let emit = |ctx: &mut CandCtx<'_>, rel: &[u8], depth: usize| -> Result<bool, EvalErr> {
        match &plan.action {
            FindAction::Print { .. } => out.borrow_mut().line(&[ctx.path])?,
            FindAction::Printf(items) => emit_printf(items, ctx, rel, depth)?,
            FindAction::PrintfBranches(arms) => {
                for (arm_expr, arm_items) in arms {
                    if eval_find_expr(arm_expr, ctx, non_dir_bits)? {
                        if let Some(items) = arm_items {
                            emit_printf(items, ctx, rel, depth)?;
                        }
                        break;
                    }
                }
            }
            FindAction::Quit => {}
        }
        Ok(!plan.quit_first)
    };
    // `false` ends the search.
    let emit_if_match_ext = |path: &[u8],
                             name: &[u8],
                             rel: &[u8],
                             depth: usize,
                             entry_kind: u8,
                             known_exact_kind: bool,
                             follow_link: bool,
                             lmeta: Option<fs::Metadata>|
     -> Result<bool, Stop> {
        let mut ctx = CandCtx {
            path,
            name,
            entry_kind,
            known_exact_kind,
            follow_link,
            stat_calls: &stat_calls,
            known_uids: &known_uids,
            known_gids: &known_gids,
            lmeta,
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
    let emit_if_match = |path: &[u8],
                         name: &[u8],
                         rel: &[u8],
                         depth: usize,
                         entry_kind: u8,
                         known_exact_kind: bool|
     -> Result<bool, Stop> {
        emit_if_match_ext(
            path,
            name,
            rel,
            depth,
            entry_kind,
            known_exact_kind,
            (depth == 0 && plan.follow_cmdline_links) || plan.follow_all_links,
            None,
        )
    };

    if plan.max_depth == Some(0) || plan.targets.iter().all(|t| t.root_kind != TYPE_DIR) {
        let mut res = Ok(());
        for t in plan.targets.iter().filter(|_| min_d == 0) {
            set_start(&t.raw);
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

    if plan.follow_all_links {
        let res = run_find_follow_links(plan, min_d, &stat_calls, &set_start, &emit_if_match_ext);
        if matches!(res, Ok(()) | Err(Stop::Pipe)) {
            emit_perm_zero_warnings(&prog, &plan.perm_zero_warnings);
            out.borrow_mut().telem_mode = "direct_walk";
        }
        return res.map(|()| 0);
    }
    let req_globs = required_name_globs(&plan.expr);
    let mut narrow = req_globs.as_deref().map_or_else(String::new, any_of);
    if plan.targets.iter().all(target_allows_canon_path_literals) {
        for lit in required_path_literals(&plan.expr) {
            if !narrow.is_empty() {
                narrow.push(' ');
            }
            narrow.push_str(&quoted("path:lit", &lit));
        }
    }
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
                        FindExpr::Path { .. } | FindExpr::PathRegex { .. } => None,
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
    let devs = DevTracker::new(&stat_calls);

    let mut denied: Vec<Vec<u8>> = Vec::new();
    let mut seen_denied_canon: HashSet<String> = HashSet::new();
    let mut quotes = ["", ""];
    let judge = |canon: &str, closed: bool| {
        let deeper = |rel: &str| plan.max_depth.is_none_or(|m| slash_depth(rel) + 1 < m);
        let inside = plan
            .targets
            .iter()
            .filter_map(|t| Some((t, below(t, canon)?)));
        let is_target = plan
            .targets
            .iter()
            .any(|t| t.root_kind == TYPE_DIR && t.canon == canon);
        // Per target, whether `find -xdev` stops at or above this folder.
        let beyond = |t: &Target, rel: &str| -> Result<bool, &'static str> {
            Ok(plan.xdev && !devs.on_target_dev(t, rel.as_bytes())?)
        };
        if plan.xdev && !is_target {
            let mut opened = false;
            for (t, rel) in inside.clone() {
                if closed && plan.expr.has_empty() {
                    let parent = match rel.rfind('/') {
                        Some(p) => &rel.as_bytes()[..p],
                        None => b"",
                    };
                    if (parent.is_empty() || devs.on_target_dev(t, parent)?)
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

    let cur_root_pruned = std::cell::Cell::new(false);
    let path_buf: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(512));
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
                !(t.root_kind == TYPE_DIR
                    && (canon_str == "/"
                        || (t.canon.starts_with(canon_str)
                            && t.canon.as_bytes().get(canon_str.len()) == Some(&b'/'))))
            }
        }) && any_target
    };
    let single_canon_strip = (has_path
        && !has_stat
        && !plan.expr.has_locale_regex()
        && plan.prune.is_none()
        && exact_nondir
        && plan.targets.len() == 1
        && plan.targets[0].root_kind == TYPE_DIR)
        .then(|| with_slash(&plan.targets[0].canon));
    let walk_keep_canon_fn = |full_canon: &[u8], name: &[u8], entry_kind: u8| -> bool {
        let Some(strip) = single_canon_strip.as_deref() else {
            return true;
        };
        let t0 = &plan.targets[0];
        if full_canon == t0.canon.as_bytes() {
            return eval_pure_expr(&plan.expr, t0.raw.as_bytes(), t0.name(), entry_kind);
        }
        let Some(rel) = full_canon.strip_prefix(strip).filter(|r| !r.is_empty()) else {
            return true;
        };
        let mut printed = Vec::with_capacity(t0.prefix.len() + rel.len());
        printed.extend_from_slice(&t0.prefix);
        printed.extend_from_slice(rel);
        eval_pure_expr(&plan.expr, &printed, name, entry_kind)
    };
    let mut listing = Listing::for_targets(&plan.targets, &walk_keep);
    if single_canon_strip.is_some() {
        listing.walk_keep_canon = Some(&walk_keep_canon_fn);
    }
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
    let dir_stack: RefCell<Vec<(Vec<u8>, Option<u8>)>> = RefCell::new(Vec::new());
    let emit_rel_entry =
        |t: &Target, rel: &[u8], is_dir: bool, known_kind: Option<u8>| -> Result<bool, Stop> {
            if let Some(ref pr) = plan.prune
                && has_pruned_ancestor(pr, t, rel, min_d)
            {
                return Ok(true);
            }
            if plan.xdev
                && let Some(slash) = memchr::memrchr(b'/', rel)
                && (!may_match(t, rel, is_dir) || !devs.parent_on_dev(t, &rel[..slash])?)
            {
                return Ok(true);
            }
            let mut pb = path_buf.borrow_mut();
            t.write_printed(rel, &mut pb);
            let entry_kind = known_kind.unwrap_or(if is_dir { TYPE_DIR } else { rep_non_dir });
            let depth = 1 + memchr::memchr_iter(b'/', rel).count();
            emit_if_match(
                &pb,
                base_name(rel),
                rel,
                depth,
                entry_kind,
                known_kind.is_some() || is_dir || exact_nondir,
            )
        };
    let run_res = listing.run_with_post(
        judge,
        |t| {
            set_start(&t.raw);
            dir_stack.borrow_mut().clear();
            if t.root_kind != TYPE_DIR {
                cur_root_pruned.set(false);
                return if min_d == 0 {
                    emit_if_match(t.raw.as_bytes(), t.name(), b"", 0, t.root_kind, true)
                } else {
                    Ok(true)
                };
            }
            cur_root_pruned.set(root_pruned(t));
            if !list_root || plan.depth_first {
                return Ok(true);
            }
            emit_if_match(t.raw.as_bytes(), t.name(), b"", 0, TYPE_DIR, true)
        },
        |t, rel, is_dir, known_kind| {
            if cur_root_pruned.get() {
                return Ok(true);
            }
            if plan.depth_first {
                loop {
                    let should_pop = dir_stack.borrow().last().is_some_and(|(d_rel, _)| {
                        !rel.starts_with(d_rel.as_slice())
                            || rel.get(d_rel.len()).is_some_and(|&b| b > b'/')
                    });
                    if !should_pop {
                        break;
                    }
                    let (d_rel, d_known) = dir_stack.borrow_mut().pop().unwrap();
                    if !emit_rel_entry(t, &d_rel, true, d_known)? {
                        return Ok(false);
                    }
                }
                if is_dir {
                    dir_stack.borrow_mut().push((rel.to_vec(), known_kind));
                    return Ok(true);
                }
            }
            emit_rel_entry(t, rel, is_dir, known_kind)
        },
        |t| {
            if !plan.depth_first {
                return Ok(true);
            }
            while let Some((d_rel, d_known)) = dir_stack.borrow_mut().pop() {
                if !emit_rel_entry(t, &d_rel, true, d_known)? {
                    return Ok(false);
                }
            }
            if list_root && !cur_root_pruned.get() {
                return emit_if_match(t.raw.as_bytes(), t.name(), b"", 0, TYPE_DIR, true);
            }
            Ok(true)
        },
    );
    if matches!(run_res, Ok(()) | Err(Stop::Pipe)) {
        emit_perm_zero_warnings(&prog, &plan.perm_zero_warnings);
    }
    run_res?;
    if listing.any_direct_walked() {
        out.borrow_mut().telem_mode = "direct_walk";
    } else if listing.any_settled_walk() {
        out.borrow_mut().telem_mode = "daemon_settled_walk";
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

fn run_find_follow_links<S, F>(
    plan: &FindPlan,
    min_d: usize,
    stat_calls: &std::cell::Cell<usize>,
    set_start: &S,
    emit_if_match_ext: &F,
) -> Result<(), Stop>
where
    S: Fn(&str),
    F: Fn(&[u8], &[u8], &[u8], usize, u8, bool, bool, Option<fs::Metadata>) -> Result<bool, Stop>,
{
    #[allow(clippy::too_many_arguments)]
    fn walk_dir<F>(
        plan: &FindPlan,
        target: &Target,
        cur_dir: &Path,
        rel_buf: &mut Vec<u8>,
        printed_buf: &mut Vec<u8>,
        depth: usize,
        min_d: usize,
        ancestors: &mut Vec<(u64, u64)>,
        stat_calls: &std::cell::Cell<usize>,
        emit_if_match_ext: &F,
    ) -> Result<bool, Stop>
    where
        F: Fn(
            &[u8],
            &[u8],
            &[u8],
            usize,
            u8,
            bool,
            bool,
            Option<fs::Metadata>,
        ) -> Result<bool, Stop>,
    {
        charge_stat(stat_calls).map_err(Stop::Source)?;
        let rd = fs::read_dir(cur_dir).map_err(|_| Stop::Source("unreadable_folder"))?;
        let rel_base = rel_buf.len();
        for entry in rd {
            let entry = entry.map_err(|_| Stop::Source("readdir_error"))?;
            charge_stat(stat_calls).map_err(Stop::Source)?;
            let name_os = entry.file_name();
            let name_b = name_os.as_bytes();
            rel_buf.truncate(rel_base);
            if rel_base > 0 {
                rel_buf.push(b'/');
            }
            rel_buf.extend_from_slice(name_b);
            let child_path = cur_dir.join(&name_os);
            let ft = entry.file_type().map_err(|_| Stop::Source("lstat_error"))?;
            let (kind, pre_meta, dir_id) = if ft.is_symlink() {
                charge_stat(stat_calls).map_err(Stop::Source)?;
                match fs::metadata(&child_path) {
                    Ok(m) => {
                        let k = type_of(m.file_type());
                        let id = (k == TYPE_DIR).then(|| (m.dev(), m.ino()));
                        (k, Some(m), id)
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        charge_stat(stat_calls).map_err(Stop::Source)?;
                        match fs::symlink_metadata(&child_path) {
                            Ok(lm) => (TYPE_SYMLINK, Some(lm), None),
                            Err(le) if le.kind() == io::ErrorKind::NotFound => continue,
                            Err(_) => return Err(Stop::Source("lstat_error")),
                        }
                    }
                    Err(_) => return Err(Stop::Source("symlink_loop")),
                }
            } else {
                let k = type_of(ft);
                let (m_opt, id) = if k == TYPE_DIR {
                    charge_stat(stat_calls).map_err(Stop::Source)?;
                    match fs::metadata(&child_path) {
                        Ok(m) => {
                            let id = (m.dev(), m.ino());
                            (Some(m), Some(id))
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(_) => return Err(Stop::Source("lstat_error")),
                    }
                } else {
                    (None, None)
                };
                (k, m_opt, id)
            };
            target.write_printed(rel_buf, printed_buf);
            if kind == TYPE_DIR {
                let id = dir_id.unwrap();
                if ancestors.contains(&id) {
                    return Err(Stop::Source("symlink_loop"));
                }
                let pruned = depth >= min_d
                    && plan
                        .prune
                        .as_ref()
                        .is_some_and(|pr| eval_pure_expr(&pr.expr, printed_buf, name_b, TYPE_DIR));
                if !plan.depth_first
                    && depth >= min_d
                    && !emit_if_match_ext(
                        printed_buf,
                        name_b,
                        rel_buf,
                        depth,
                        TYPE_DIR,
                        true,
                        true,
                        pre_meta.clone(),
                    )?
                {
                    return Ok(false);
                }
                let xdev_stop = plan.xdev && id.0 != target.dev;
                if !pruned && !xdev_stop && plan.max_depth.is_none_or(|m| depth < m) {
                    ancestors.push(id);
                    let keep_going = walk_dir(
                        plan,
                        target,
                        &child_path,
                        rel_buf,
                        printed_buf,
                        depth + 1,
                        min_d,
                        ancestors,
                        stat_calls,
                        emit_if_match_ext,
                    )?;
                    ancestors.pop();
                    if !keep_going {
                        return Ok(false);
                    }
                }
                if plan.depth_first && depth >= min_d {
                    rel_buf.truncate(rel_base);
                    if rel_base > 0 {
                        rel_buf.push(b'/');
                    }
                    rel_buf.extend_from_slice(name_b);
                    target.write_printed(rel_buf, printed_buf);
                    if !emit_if_match_ext(
                        printed_buf,
                        name_b,
                        rel_buf,
                        depth,
                        TYPE_DIR,
                        true,
                        true,
                        pre_meta,
                    )? {
                        return Ok(false);
                    }
                }
            } else if depth >= min_d
                && !emit_if_match_ext(
                    printed_buf,
                    name_b,
                    rel_buf,
                    depth,
                    kind,
                    true,
                    true,
                    pre_meta,
                )?
            {
                return Ok(false);
            }
        }
        rel_buf.truncate(rel_base);
        Ok(true)
    }

    let mut rel_buf = Vec::with_capacity(256);
    let mut printed_buf = Vec::with_capacity(512);
    let mut ancestors = Vec::with_capacity(32);
    for t in &plan.targets {
        set_start(&t.raw);
        if t.root_kind != TYPE_DIR {
            if min_d == 0
                && !emit_if_match_ext(
                    t.raw.as_bytes(),
                    t.name(),
                    b"",
                    0,
                    t.root_kind,
                    true,
                    true,
                    None,
                )?
            {
                return Ok(());
            }
            continue;
        }
        if !is_walkable_local_dir(&t.canon) {
            return Err(Stop::Source("unwalkable_fs"));
        }
        charge_stat(stat_calls).map_err(Stop::Source)?;
        let root_meta = fs::metadata(&t.canon).map_err(|_| Stop::Source("lstat_error"))?;
        let pruned = min_d == 0
            && plan
                .prune
                .as_ref()
                .is_some_and(|pr| eval_pure_expr(&pr.expr, t.raw.as_bytes(), t.name(), TYPE_DIR));
        if !plan.depth_first
            && min_d == 0
            && !emit_if_match_ext(
                t.raw.as_bytes(),
                t.name(),
                b"",
                0,
                TYPE_DIR,
                true,
                true,
                Some(root_meta.clone()),
            )?
        {
            return Ok(());
        }
        if !pruned && plan.max_depth != Some(0) {
            rel_buf.clear();
            ancestors.clear();
            ancestors.push((root_meta.dev(), root_meta.ino()));
            if !walk_dir(
                plan,
                t,
                Path::new(&t.canon),
                &mut rel_buf,
                &mut printed_buf,
                1,
                min_d,
                &mut ancestors,
                stat_calls,
                emit_if_match_ext,
            )? {
                return Ok(());
            }
        }
        if plan.depth_first
            && min_d == 0
            && !emit_if_match_ext(
                t.raw.as_bytes(),
                t.name(),
                b"",
                0,
                TYPE_DIR,
                true,
                true,
                Some(root_meta),
            )?
        {
            return Ok(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod round1_find_regex_tests {
    use super::*;

    #[test]
    fn find_regex_handles_contextual_anchors_word_boundaries_and_awk_fallback() {
        assert!(parse_find_regex_kind("awk").is_none());
        assert!(parse_find_regex_kind("posix-awk").is_none());

        let (re_emacs, _, _) = compile_find_regex(".*a$b", FindRegexKind::Emacs, false).unwrap();
        assert!(re_emacs.is_match(b"./a$b"));

        let (re_bre, _, _) = compile_find_regex(".*a$b", FindRegexKind::PosixBasic, false).unwrap();
        assert!(re_bre.is_match(b"./a$b"));

        let (re_ere, _, _) =
            compile_find_regex(".*a$b", FindRegexKind::PosixExtended, false).unwrap();
        assert!(!re_ere.is_match(b"./a$b"));

        let (re_word, _, _) =
            compile_find_regex(r".*\<foo\>.*", FindRegexKind::Emacs, false).unwrap();
        assert!(re_word.is_match(b"./foo-bar"));
        assert!(!re_word.is_match(b"./foobar"));
        assert!(!re_word.is_match(b"./xfoo"));
    }
}
