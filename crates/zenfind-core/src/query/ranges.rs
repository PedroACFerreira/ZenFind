//! Numeric, byte-size, and calendar/relative date range filters and parsers.

#[derive(Clone, Copy, Debug)]
pub struct RangeFilter<T> {
    pub min: Option<T>,
    pub max: Option<T>,
}

impl<T: PartialOrd + Ord + Copy> RangeFilter<T> {
    #[inline(always)]
    pub fn matches(&self, val: T) -> bool {
        if let Some(lo) = self.min
            && val < lo
        {
            return false;
        }
        if let Some(hi) = self.max
            && val > hi
        {
            return false;
        }
        true
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        matches!((self.min, self.max), (Some(lo), Some(hi)) if lo > hi)
    }

    #[inline]
    pub fn intersect(self, other: Self) -> Self {
        let min = match (self.min, other.min) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let max = match (self.max, other.max) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Self { min, max }
    }
}

/// Negated closed range filter (e.g., `!dm:2026`, `!size:1mb..10mb`, `!depth:2..4`).
#[derive(Clone, Copy, Debug)]
pub enum NegatedRange {
    Size(RangeFilter<u64>),
    Mtime(RangeFilter<i64>),
    Len(RangeFilter<usize>),
    Depth(RangeFilter<u8>),
    ChildCount(RangeFilter<u32>),
    ChildFileCount(RangeFilter<u32>),
    ChildFolderCount(RangeFilter<u32>),
}

/// Shared range parser (`a..b`, `>=a`, `>a`, `<=b`, `<b`, exact `v`) parameterized by scalar parser.
pub(crate) fn parse_u64_range_with<F: Fn(&str) -> Option<u64>>(
    s: &str,
    parse_val: F,
) -> Option<RangeFilter<u64>> {
    let s = s.trim();
    let parse_lo = |v: &str| -> Option<u64> {
        if let Some(r) = v.strip_prefix(">=") {
            parse_val(r)
        } else if let Some(r) = v.strip_prefix('>') {
            Some(parse_val(r)?.saturating_add(1))
        } else {
            parse_val(v)
        }
    };
    let parse_hi = |v: &str| -> Option<Result<u64, ()>> {
        if let Some(r) = v.strip_prefix("<=") {
            Some(Ok(parse_val(r)?))
        } else if let Some(r) = v.strip_prefix('<') {
            let x = parse_val(r)?;
            Some(if x == 0 { Err(()) } else { Ok(x - 1) })
        } else {
            Some(Ok(parse_val(v)?))
        }
    };
    let empty = RangeFilter {
        min: Some(1),
        max: Some(0),
    };
    if let Some((a, b)) = s.split_once("..") {
        let (a, b) = (a.trim(), b.trim());
        let min = if a.is_empty() {
            None
        } else {
            Some(parse_lo(a)?)
        };
        let max = if b.is_empty() {
            None
        } else {
            match parse_hi(b)? {
                Ok(v) => Some(v),
                Err(()) => return Some(empty),
            }
        };
        return Some(RangeFilter { min, max });
    }
    if s.starts_with('>') {
        return Some(RangeFilter {
            min: Some(parse_lo(s)?),
            max: None,
        });
    }
    if s.starts_with('<') {
        return Some(match parse_hi(s)? {
            Ok(v) => RangeFilter {
                min: None,
                max: Some(v),
            },
            Err(()) => empty,
        });
    }
    let exact = parse_val(s)?;
    Some(RangeFilter {
        min: Some(exact),
        max: Some(exact),
    })
}

pub(crate) fn parse_u64_range(s: &str) -> Option<RangeFilter<u64>> {
    parse_u64_range_with(s, |v| v.trim().parse::<u64>().ok())
}

pub fn parse_size_bytes(s: &str) -> Option<u64> {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num: f64 = s[..split].parse().ok()?;
    if !num.is_finite() || num < 0.0 {
        return None;
    }
    let mult: f64 = match s[split..].trim() {
        "" | "b" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    let val = num * mult;
    if !val.is_finite() || val > u64::MAX as f64 {
        return None;
    }
    Some(val as u64)
}

pub(crate) fn parse_size_range(s: &str) -> Option<RangeFilter<u64>> {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    let preset = match s.trim().to_ascii_lowercase().as_str() {
        "empty" => Some((Some(0), Some(0))),
        "tiny" => Some((Some(1), Some(10 * KB))),
        "small" => Some((Some(10 * KB), Some(100 * KB))),
        "medium" => Some((Some(100 * KB), Some(MB))),
        "large" => Some((Some(MB), Some(16 * MB))),
        "huge" => Some((Some(16 * MB), Some(128 * MB))),
        "gigantic" => Some((Some(128 * MB + 1), None)),
        _ => None,
    };
    if let Some((min, max)) = preset {
        return Some(RangeFilter { min, max });
    }
    parse_u64_range_with(s, parse_size_bytes)
}

/// Inclusive `(start, end)` bounds for named calendar periods (`today`, `yesterday`, `thisweek`, ...).
fn parse_named_date_bounds(s: &str, now_sec: i64) -> Option<(i64, i64)> {
    const DAY: i64 = 86_400;
    let today_start = || local_midnight_epoch(now_sec, 0).unwrap_or(now_sec - DAY);
    match s.trim() {
        "today" => {
            let ts = today_start();
            let tomorrow_start = local_midnight_epoch(now_sec, 1).unwrap_or(ts + DAY);
            Some((ts, tomorrow_start - 1))
        }
        "yesterday" => {
            let ts = today_start();
            let ys = local_midnight_epoch(now_sec, -1).unwrap_or(ts - DAY);
            Some((ys, ts - 1))
        }
        "week" | "thisweek" => Some((now_sec - 7 * DAY, now_sec)),
        "lastweek" => Some((now_sec - 14 * DAY, now_sec - 7 * DAY)),
        "month" | "thismonth" => Some((now_sec - 30 * DAY, now_sec)),
        "lastmonth" => Some((now_sec - 60 * DAY, now_sec - 30 * DAY)),
        "year" | "thisyear" => Some((now_sec - 365 * DAY, now_sec)),
        "lastyear" => Some((now_sec - 730 * DAY, now_sec - 365 * DAY)),
        _ => None,
    }
}

pub(crate) fn parse_date_range(s: &str, now_sec: i64) -> Option<RangeFilter<i64>> {
    const DAY: i64 = 86_400;
    let low = s.trim().to_ascii_lowercase();
    let preset = match low.as_str() {
        "today" => Some((
            Some(local_midnight_epoch(now_sec, 0).unwrap_or(now_sec - DAY)),
            None,
        )),
        "yesterday" => {
            let today_start = local_midnight_epoch(now_sec, 0).unwrap_or(now_sec - DAY);
            let yest_start = local_midnight_epoch(now_sec, -1).unwrap_or(today_start - DAY);
            Some((Some(yest_start), Some(today_start - 1)))
        }
        "week" | "thisweek" | "7d" => Some((Some(now_sec - 7 * DAY), None)),
        "lastweek" => Some((Some(now_sec - 14 * DAY), Some(now_sec - 7 * DAY))),
        "month" | "thismonth" | "30d" => Some((Some(now_sec - 30 * DAY), None)),
        "lastmonth" => Some((Some(now_sec - 60 * DAY), Some(now_sec - 30 * DAY))),
        "year" | "thisyear" | "365d" => Some((Some(now_sec - 365 * DAY), None)),
        "lastyear" => Some((Some(now_sec - 730 * DAY), Some(now_sec - 365 * DAY))),
        _ => None,
    };
    if let Some((min, max)) = preset {
        return Some(RangeFilter { min, max });
    }

    if let Some(rest) = low
        .strip_prefix("before")
        .or_else(|| low.strip_prefix("older"))
    {
        if let Some((start, _)) = parse_named_date_bounds(rest, now_sec) {
            return Some(RangeFilter {
                min: None,
                max: Some(start.saturating_sub(1)),
            });
        }
        if let Some(secs) = parse_relative_secs(rest) {
            return Some(RangeFilter {
                min: None,
                max: Some(now_sec.saturating_sub(secs)),
            });
        }
        if let Some(ts) = parse_date_start(rest, now_sec) {
            return Some(RangeFilter {
                min: None,
                max: Some(ts.saturating_sub(1)),
            });
        }
    }

    let rel = low
        .strip_prefix("past")
        .or_else(|| low.strip_prefix("last"))
        .unwrap_or(&low);
    if let Some(secs) = parse_relative_secs(rel) {
        return Some(RangeFilter {
            min: Some(now_sec.saturating_sub(secs)),
            max: None,
        });
    }

    // Relative duration comparisons (`dm:>7d` = older than 7d, `dm:<1h` = within the last 1h)
    // vs calendar/epoch date comparisons (`dm:>2026-01-01`, `dm:>yesterday`, `dm:<today`).
    let (min, max) = if let Some(r) = low.strip_prefix(">=") {
        if let Some(secs) = parse_relative_secs(r) {
            (None, Some(now_sec.saturating_sub(secs)))
        } else {
            (Some(parse_date_start(r, now_sec)?), None)
        }
    } else if let Some(r) = low.strip_prefix('>') {
        if let Some(secs) = parse_relative_secs(r) {
            (None, Some(now_sec.saturating_sub(secs).saturating_sub(1)))
        } else {
            (Some(parse_date_end(r, now_sec)?.saturating_add(1)), None)
        }
    } else if let Some(r) = low.strip_prefix("<=") {
        if let Some(secs) = parse_relative_secs(r) {
            (Some(now_sec.saturating_sub(secs)), None)
        } else {
            (None, Some(parse_date_end(r, now_sec)?))
        }
    } else if let Some(r) = low.strip_prefix('<') {
        if let Some(secs) = parse_relative_secs(r) {
            (Some(now_sec.saturating_sub(secs).saturating_add(1)), None)
        } else {
            (None, Some(parse_date_start(r, now_sec)?.saturating_sub(1)))
        }
    } else if let Some((a, b)) = low.split_once("..") {
        let (a, b) = (a.trim(), b.trim());
        let a_rel = (!a.is_empty()).then(|| parse_relative_secs(a)).flatten();
        let b_rel = (!b.is_empty()).then(|| parse_relative_secs(b)).flatten();
        if let (Some(sa), Some(sb)) = (a_rel, b_rel) {
            let ta = now_sec.saturating_sub(sa);
            let tb = now_sec.saturating_sub(sb);
            (Some(ta.min(tb)), Some(ta.max(tb)))
        } else {
            let lo = if a.is_empty() {
                None
            } else {
                a_rel
                    .map(|sa| now_sec.saturating_sub(sa))
                    .or_else(|| parse_date_start(a, now_sec))
            };
            let hi = if b.is_empty() {
                None
            } else {
                b_rel
                    .map(|sb| now_sec.saturating_sub(sb))
                    .or_else(|| parse_date_end(b, now_sec))
            };
            if (!a.is_empty() && lo.is_none()) || (!b.is_empty() && hi.is_none()) {
                return None;
            }
            (lo, hi)
        }
    } else {
        (
            Some(parse_date_start(&low, now_sec)?),
            parse_date_end(&low, now_sec),
        )
    };
    Some(RangeFilter { min, max })
}

fn parse_relative_secs(rel: &str) -> Option<i64> {
    let clean: String = rel.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let clean = clean.strip_suffix("ago").unwrap_or(&clean);
    if clean.is_empty() {
        return None;
    }
    let bytes = clean.as_bytes();
    let mut i = 0usize;
    let mut total: i64 = 0;
    let mut any = false;
    while i < bytes.len() {
        let d_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == d_start {
            return None;
        }
        let n: i64 = clean[d_start..i].parse().ok().filter(|&n| n >= 0)?;
        let u_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        if i == u_start {
            return None;
        }
        let mult: i64 = match &clean[u_start..i] {
            "years" | "year" | "yrs" | "yr" | "y" => 365 * 86_400,
            "months" | "month" => 30 * 86_400,
            "weeks" | "week" | "w" => 7 * 86_400,
            "days" | "day" | "d" => 86_400,
            "hours" | "hour" | "hrs" | "hr" | "h" => 3_600,
            "minutes" | "minute" | "mins" | "min" | "m" => 60,
            "seconds" | "second" | "secs" | "sec" | "s" => 1,
            _ => return None,
        };
        total = total.saturating_add(n.saturating_mul(mult));
        any = true;
    }
    any.then_some(total)
}

enum YmdParts {
    Epoch(i64),
    Y(i64),
    Ym(i64, i64),
    Ymd(i64, i64, i64),
    YmdHms(i64, i64, i64, i64, i64, Option<i64>),
}

fn parse_hms(t: &str) -> Option<(i64, i64, Option<i64>)> {
    let mut parts = t.trim().trim_end_matches('z').split(':');
    let h: i64 = parts
        .next()?
        .parse()
        .ok()
        .filter(|&v| (0..=23).contains(&v))?;
    let m: i64 = parts
        .next()?
        .parse()
        .ok()
        .filter(|&v| (0..=59).contains(&v))?;
    let sec = match parts.next() {
        Some(raw_s) => {
            let int_s = raw_s.split('.').next().unwrap_or(raw_s);
            Some(
                int_s
                    .parse::<i64>()
                    .ok()
                    .filter(|&v| (0..=60).contains(&v))?,
            )
        }
        None => None,
    };
    parts.next().is_none().then_some((h, m, sec))
}

fn parse_ymd_parts(s: &str) -> Option<YmdParts> {
    let trimmed = s.trim();
    if let Some(ep) = trimmed.strip_prefix('@') {
        return ep.parse::<i64>().ok().map(YmdParts::Epoch);
    }
    let (date_part, time_part) = trimmed
        .split_once(['t', 'T', ' '])
        .map_or((trimmed, None), |(d, t)| (d.trim(), Some(t.trim())));
    let mut it = date_part.split('-');
    let p0 = it.next()?;
    let y: i64 = p0.parse().ok()?;
    let Some(p1) = it.next() else {
        return (time_part.is_none() && p0.len() == 4).then_some(YmdParts::Y(y));
    };
    let m: i64 = p1.parse().ok()?;
    let Some(p2) = it.next() else {
        return time_part.is_none().then_some(YmdParts::Ym(y, m));
    };
    if it.next().is_some() {
        return None;
    }
    let d: i64 = p2.parse().ok()?;
    if let Some(tp) = time_part {
        let (hh, mm, ss) = parse_hms(tp)?;
        Some(YmdParts::YmdHms(y, m, d, hh, mm, ss))
    } else {
        Some(YmdParts::Ymd(y, m, d))
    }
}

/// Supports named periods (`today`, `yesterday`, ...), `@epoch`, `YYYY`, `YYYY-MM`, `YYYY-MM-DD`,
/// and `YYYY-MM-DD[T ]HH:MM[:SS]`.
fn parse_date_start(s: &str, now_sec: i64) -> Option<i64> {
    if let Some((start, _)) = parse_named_date_bounds(s, now_sec) {
        return Some(start);
    }
    match parse_ymd_parts(s)? {
        YmdParts::Epoch(ts) => Some(ts),
        YmdParts::Y(y) => ymd_to_epoch(y, 1, 1),
        YmdParts::Ym(y, m) => ymd_to_epoch(y, m, 1),
        YmdParts::Ymd(y, m, d) => ymd_to_epoch(y, m, d),
        YmdParts::YmdHms(y, m, d, hh, mm, ss) => {
            Some(ymd_to_epoch(y, m, d)? + hh * 3_600 + mm * 60 + ss.unwrap_or(0))
        }
    }
}

fn parse_date_end(s: &str, now_sec: i64) -> Option<i64> {
    if let Some((_, end)) = parse_named_date_bounds(s, now_sec) {
        return Some(end);
    }
    match parse_ymd_parts(s)? {
        YmdParts::Epoch(ts) => Some(ts),
        YmdParts::Y(y) => ymd_to_epoch(y + 1, 1, 1).map(|t| t - 1),
        YmdParts::Ym(y, m) => {
            let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
            ymd_to_epoch(ny, nm, 1).map(|t| t - 1)
        }
        YmdParts::Ymd(y, m, d) => {
            let start = ymd_to_epoch(y, m, d)?;
            let (ny, nm, nd) = if d < days_in_month(y, m) {
                (y, m, d + 1)
            } else if m < 12 {
                (y, m + 1, 1)
            } else {
                (y + 1, 1, 1)
            };
            Some(ymd_to_epoch(ny, nm, nd).map_or(start + 86_399, |t| t - 1))
        }
        YmdParts::YmdHms(y, m, d, hh, mm, ss) => {
            let base = ymd_to_epoch(y, m, d)? + hh * 3_600 + mm * 60;
            Some(match ss {
                Some(sec) => base + sec,
                None => base + 59,
            })
        }
    }
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

/// Local calendar time at `t`.
#[cfg(any(unix, windows, test))]
pub(crate) fn local_tm(t: i64) -> Option<libc::tm> {
    #[allow(deprecated)]
    let t = t as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    #[cfg(unix)]
    let ok = unsafe { !libc::localtime_r(&t, &mut tm).is_null() };
    #[cfg(windows)]
    let ok = unsafe { libc::localtime_s(&mut tm, &t) == 0 };
    #[cfg(not(any(unix, windows)))]
    let ok = false;
    ok.then_some(tm)
}

/// Epoch of local midnight on a calendar day. `day` may lie outside the month.
#[cfg(unix)]
pub(crate) fn local_midnight(year: i64, month: i64, day: i64) -> Option<i64> {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = (year - 1900) as libc::c_int;
    tm.tm_mon = (month - 1) as libc::c_int;
    tm.tm_mday = day as libc::c_int;
    tm.tm_isdst = -1;
    let out = unsafe { libc::mktime(&mut tm) };
    (out != -1).then_some(out as i64)
}

#[cfg(not(unix))]
pub(crate) use local_midnight_by_offset as local_midnight;

/// [`local_midnight`] without `mktime`, which the `libc` crate lacks on Windows.
#[cfg(any(not(unix), test))]
pub(crate) fn local_midnight_by_offset(year: i64, month: i64, day: i64) -> Option<i64> {
    let wanted = days_from_civil(year, month, day) * 86_400;
    let mut t = wanted;
    // The second pass corrects the UTC offset when a clock change lies in between. Where the clocks skip
    // midnight itself, the third moves on to the first moment of the day.
    for pass in 0..3 {
        let tm = local_tm(t)?;
        let days = days_from_civil(
            tm.tm_year as i64 + 1900,
            tm.tm_mon as i64 + 1,
            tm.tm_mday as i64,
        );
        let secs = tm.tm_hour as i64 * 3_600 + tm.tm_min as i64 * 60 + tm.tm_sec as i64;
        let missing = wanted - (days * 86_400 + secs);
        if pass < 2 || missing > 0 {
            t += missing;
        }
    }
    Some(t)
}

fn local_midnight_epoch(now_sec: i64, day_offset: i32) -> Option<i64> {
    let tm = local_tm(now_sec)?;
    local_midnight(
        tm.tm_year as i64 + 1900,
        tm.tm_mon as i64 + 1,
        tm.tm_mday as i64 + day_offset as i64,
    )
}

/// Days from 1970-01-01 to a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn ymd_to_epoch(y: i64, m: i64, d: i64) -> Option<i64> {
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) {
        return None;
    }
    let max_d = days_in_month(y, m);
    if d < 1 || d > max_d {
        return None;
    }
    // Use local timezone midnight for modern dates so `dm:2026-12-21` matches user's local calendar day.
    if (1970..=2099).contains(&y)
        && let Some(t) = local_midnight(y, m, d)
    {
        return Some(t);
    }
    days_from_civil(y, m, d).checked_mul(86_400)
}
