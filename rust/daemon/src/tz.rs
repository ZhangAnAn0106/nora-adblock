// Timezone resolution for last_run in ipblock.state. Port of the
// Go timezone.go (which mirrors daemon/timezone.go).
//
// Android has no /etc/localtime and no zoneinfo, so the fallbacks
// do the real work on-device. Order (first hit wins):
//   1. persist.sys.timezone (property file, else getprop), via
//      zoneinfo when available, else `date +%z`, else known table.
//      Beats TZ: an exported TZ=UTC must not drag last_run to UTC.
//   2. TZ env: IANA name or POSIX offset (CST-8, IST-5:30, EST5).
//   3. /etc/localtime symlink target zone name.
//   4. System `date +%z` probe with TZ stripped.
//   5. /etc/localtime TZif file itself (Go time.Local), else UTC.
//
// Zoneinfo is parsed directly (TZif v1/v2/v3 + POSIX footer rules
// past the last transition); no tzdata is embedded.

use std::path::{Path, PathBuf};
use std::time::Duration;

pub fn known_zone_offset_minutes(name: &str) -> Option<i64> {
    Some(match name {
        "Asia/Shanghai" | "Asia/Chongqing" | "Asia/Taipei" | "Asia/Hong_Kong"
        | "Asia/Singapore" | "Asia/Manila" | "Asia/Kuala_Lumpur"
        | "Australia/Perth" => 8 * 60,
        "Asia/Tokyo" | "Asia/Seoul" => 9 * 60,
        "Asia/Bangkok" | "Asia/Jakarta" | "Asia/Ho_Chi_Minh" => 7 * 60,
        "Asia/Dhaka" => 6 * 60,
        "Asia/Kolkata" | "Asia/Colombo" => 5 * 60 + 30,
        "Asia/Karachi" => 5 * 60,
        "Asia/Dubai" => 4 * 60,
        "Europe/Moscow" | "Europe/Istanbul" => 3 * 60,
        "Europe/Berlin" | "Europe/Paris" | "Europe/Madrid" | "Europe/Rome"
        | "Europe/Amsterdam" | "Europe/Warsaw" => 60,
        "Europe/London" | "Europe/Dublin" | "Europe/Lisbon" | "UTC"
        | "Etc/UTC" | "GMT" | "Etc/GMT" => 0,
        "America/New_York" | "America/Toronto" => -5 * 60,
        "America/Chicago" | "America/Mexico_City" => -6 * 60,
        "America/Denver" => -7 * 60,
        "America/Los_Angeles" => -8 * 60,
        "America/Anchorage" => -9 * 60,
        "Pacific/Honolulu" => -10 * 60,
        "America/Sao_Paulo" => -3 * 60,
        "Australia/Sydney" => 10 * 60,
        "Pacific/Auckland" => 12 * 60,
        _ => return None,
    })
}

/// A resolved zone: fixed offset, or a TZif transition table.
pub enum Zone {
    Fixed(i64), // seconds east of UTC
    Tzif(Tzif),
}

impl Zone {
    pub fn offset_at(&self, epoch: i64) -> i64 {
        match self {
            Zone::Fixed(off) => *off,
            Zone::Tzif(t) => t.offset_at(epoch),
        }
    }
}

pub struct Tzif {
    transitions: Vec<(i64, usize)>, // (epoch, ttinfo index)
    ttinfos: Vec<(i64, bool)>,      // (offset secs, is_dst)
    footer: Option<PosixRule>,
}

impl Tzif {
    fn offset_at(&self, epoch: i64) -> i64 {
        if self.ttinfos.is_empty() {
            return 0;
        }
        if let Some(&(last_t, _)) = self.transitions.last() {
            if epoch > last_t {
                if let Some(rule) = &self.footer {
                    return rule.offset_at(epoch);
                }
            }
        }
        // Binary search: last transition at or before epoch.
        let idx = match self.transitions.binary_search_by(|(t, _)| t.cmp(&epoch)) {
            Ok(i) => Some(self.transitions[i].1),
            Err(0) => None,
            Err(i) => Some(self.transitions[i - 1].1),
        };
        match idx {
            Some(i) => self.ttinfos[i.min(self.ttinfos.len() - 1)].0,
            None => {
                // Before first transition: first standard-time
                // ttinfo if any (Go behaviour), else first.
                self.ttinfos
                    .iter()
                    .find(|(_, dst)| !dst)
                    .unwrap_or(&self.ttinfos[0])
                    .0
            }
        }
    }
}

fn be32(b: &[u8], off: usize) -> Option<i64> {
    Some(i32::from_be_bytes([*b.get(off)?, *b.get(off + 1)?, *b.get(off + 2)?, *b.get(off + 3)?]) as i64)
}
fn be64(b: &[u8], off: usize) -> Option<i64> {
    let mut v = [0u8; 8];
    v.copy_from_slice(b.get(off..off + 8)?);
    Some(i64::from_be_bytes(v))
}

/// Parse one TZif block at `off`; returns (tzif-ish data, bytes used).
fn parse_tzif_block(
    b: &[u8],
    off: usize,
    wide: bool,
) -> Option<(Vec<(i64, usize)>, Vec<(i64, bool)>, usize)> {
    if b.get(off..off + 4)? != b"TZif" {
        return None;
    }
    let count = |i: usize| -> Option<usize> { be32(b, off + 20 + i * 4).map(|v| v as usize) };
    let (isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt) =
        (count(0)?, count(1)?, count(2)?, count(3)?, count(4)?, count(5)?);
    let mut p = off + 44;
    let tsz = if wide { 8 } else { 4 };
    let mut times = Vec::with_capacity(timecnt);
    for _ in 0..timecnt {
        times.push(if wide { be64(b, p)? } else { be32(b, p)? });
        p += tsz;
    }
    let mut idxs = Vec::with_capacity(timecnt);
    for _ in 0..timecnt {
        idxs.push(*b.get(p)? as usize);
        p += 1;
    }
    let mut ttinfos = Vec::with_capacity(typecnt);
    for _ in 0..typecnt {
        let offset = be32(b, p)?;
        let is_dst = *b.get(p + 4)? != 0;
        ttinfos.push((offset, is_dst));
        p += 6;
    }
    p += charcnt;
    p += leapcnt * (tsz + 4);
    p += isstdcnt + isutcnt;
    if p > b.len() {
        return None;
    }
    let transitions = times.into_iter().zip(idxs).collect();
    Some((transitions, ttinfos, p - off))
}

pub fn parse_tzif(b: &[u8]) -> Option<Tzif> {
    if b.len() < 44 || &b[0..4] != b"TZif" {
        return None;
    }
    let version = b[4];
    let (mut transitions, mut ttinfos, used) = parse_tzif_block(b, 0, false)?;
    let mut footer = None;
    if version >= b'2' {
        // Second (64-bit) block follows the first.
        if let Some((t2, tt2, used2)) = parse_tzif_block(b, used, true) {
            transitions = t2;
            ttinfos = tt2;
            let rest = &b[used + used2..];
            // Footer: \n<POSIX TZ string>\n
            if rest.len() >= 2 && rest[0] == b'\n' {
                if let Some(end) = rest[1..].iter().position(|&c| c == b'\n') {
                    let s = String::from_utf8_lossy(&rest[1..1 + end]).into_owned();
                    footer = parse_posix_rule(&s);
                }
            }
        }
    }
    Some(Tzif { transitions, ttinfos, footer })
}

/// Load an IANA zone from system zoneinfo (Go LoadLocation paths).
pub fn load_location(name: &str) -> Option<Zone> {
    if name == "UTC" || name.is_empty() {
        return Some(Zone::Fixed(0));
    }
    if name == "Local" {
        return load_localtime_file();
    }
    // Go rejects absolute paths and ".." elements.
    if name.starts_with('/') || name.split('/').any(|p| p == ".." || p.is_empty()) {
        return None;
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(z) = std::env::var("ZONEINFO") {
        if !z.is_empty() {
            dirs.push(PathBuf::from(z));
        }
    }
    for d in [
        "/usr/share/zoneinfo/",
        "/usr/share/lib/zoneinfo/",
        "/usr/lib/locale/TZ/",
        "/etc/zoneinfo/",
    ] {
        dirs.push(PathBuf::from(d));
    }
    for dir in dirs {
        if let Ok(bytes) = std::fs::read(dir.join(name)) {
            if let Some(tz) = parse_tzif(&bytes) {
                return Some(Zone::Tzif(tz));
            }
        }
    }
    None
}

fn load_localtime_file() -> Option<Zone> {
    let bytes = std::fs::read("/etc/localtime").ok()?;
    parse_tzif(&bytes).map(Zone::Tzif)
}

// ---------- POSIX TZ strings ----------

/// Parse the std-offset head ("CST-8", "IST-5:30", "EST5EDT,...",
/// "<-08>8") -> (abbrev, offset east of UTC in seconds).
/// POSIX sign is inverted: CST-8 means UTC+8.
pub fn parse_posix_tz(s: &str) -> Option<(String, i64)> {
    let (name, rest) = if let Some(r) = s.strip_prefix('<') {
        let end = r.find('>')?;
        (r[..end].to_string(), &r[end + 1..])
    } else {
        let i = s.bytes().take_while(|b| b.is_ascii_alphabetic()).count();
        if i < 3 {
            return None;
        }
        (s[..i].to_string(), &s[i..])
    };
    let (sign, rest) = if let Some(r) = rest.strip_prefix('-') {
        (-1i64, r)
    } else if let Some(r) = rest.strip_prefix('+') {
        (1i64, r)
    } else {
        (1i64, rest)
    };
    let j = rest
        .bytes()
        .take_while(|b| b.is_ascii_digit() || *b == b':')
        .count();
    let parts: Vec<&str> = rest[..j].split(':').collect();
    if parts.len() > 3 || parts[0].is_empty() {
        return None;
    }
    let mut vals = [0i64; 3];
    for (i, p) in parts.iter().enumerate() {
        let v: i64 = p.parse().ok()?;
        if v < 0 || (i > 0 && v >= 60) {
            return None;
        }
        vals[i] = v;
    }
    let total = vals[0] * 3600 + vals[1] * 60 + vals[2];
    if total > 14 * 3600 {
        return None;
    }
    Some((name, -sign * total))
}

/// Full POSIX rule with DST, for TZif footers past the last
/// transition: std offset [dst [offset][,start[/time],end[/time]]].
struct PosixRule {
    std_off: i64,
    dst_off: Option<i64>,
    start: Option<(RuleDay, i64)>, // day, local seconds
    end: Option<(RuleDay, i64)>,
}

#[derive(Clone, Copy)]
enum RuleDay {
    MonthWeekDay(u32, u32, u32), // month 1-12, week 1-5, weekday 0=Sun
    Julian(u32),                 // Jn: 1-365, Feb 29 never counted
    DayOfYear(u32),              // n: 0-365, Feb 29 counted
}

fn parse_rule_day(s: &str) -> Option<(RuleDay, i64)> {
    let (day, time) = match s.split_once('/') {
        Some((d, t)) => (d, parse_posix_time(t)?),
        None => (s, 2 * 3600),
    };
    if let Some(m) = day.strip_prefix('M') {
        let p: Vec<&str> = m.split('.').collect();
        if p.len() != 3 {
            return None;
        }
        let (mo, wk, wd): (u32, u32, u32) =
            (p[0].parse().ok()?, p[1].parse().ok()?, p[2].parse().ok()?);
        if !(1..=12).contains(&mo) || !(1..=5).contains(&wk) || wd > 6 {
            return None;
        }
        Some((RuleDay::MonthWeekDay(mo, wk, wd), time))
    } else if let Some(j) = day.strip_prefix('J') {
        let n: u32 = j.parse().ok()?;
        if !(1..=365).contains(&n) {
            return None;
        }
        Some((RuleDay::Julian(n), time))
    } else {
        let n: u32 = day.parse().ok()?;
        if n > 365 {
            return None;
        }
        Some((RuleDay::DayOfYear(n), time))
    }
}

/// Signed hh[:mm[:ss]] for rule transition times (can exceed 24h).
fn parse_posix_time(s: &str) -> Option<i64> {
    let (sign, s) = if let Some(r) = s.strip_prefix('-') {
        (-1i64, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (1i64, r)
    } else {
        (1i64, s)
    };
    let p: Vec<&str> = s.split(':').collect();
    if p.len() > 3 || p[0].is_empty() {
        return None;
    }
    let mut vals = [0i64; 3];
    for (i, x) in p.iter().enumerate() {
        vals[i] = x.parse().ok()?;
    }
    Some(sign * (vals[0] * 3600 + vals[1] * 60 + vals[2]))
}

fn parse_posix_rule(s: &str) -> Option<PosixRule> {
    let (_name, std_off) = parse_posix_tz(s)?;
    // Re-scan to find where the std offset token ends.
    let rest = {
        let after_name = if let Some(r) = s.strip_prefix('<') {
            &r[r.find('>')? + 1..]
        } else {
            &s[s.bytes().take_while(|b| b.is_ascii_alphabetic()).count()..]
        };
        let after_sign = after_name
            .strip_prefix(['-', '+'])
            .unwrap_or(after_name);
        let j = after_sign
            .bytes()
            .take_while(|b| b.is_ascii_digit() || *b == b':')
            .count();
        &after_sign[j..]
    };
    if rest.is_empty() {
        return Some(PosixRule { std_off, dst_off: None, start: None, end: None });
    }
    // DST name, optional offset (default std - 1h in POSIX terms,
    // i.e. one hour east), optional ,start,end.
    let (dst_part, rules) = match rest.split_once(',') {
        Some((d, r)) => (d, Some(r)),
        None => (rest, None),
    };
    let dst_off = if dst_part.bytes().any(|b| b.is_ascii_digit()) {
        parse_posix_tz(dst_part).map(|(_, o)| o)?
    } else {
        std_off + 3600
    };
    let (start, end) = match rules {
        Some(r) => {
            let (a, b) = r.split_once(',')?;
            (Some(parse_rule_day(a)?), Some(parse_rule_day(b)?))
        }
        None => (None, None),
    };
    Some(PosixRule { std_off, dst_off: Some(dst_off), start, end })
}

impl PosixRule {
    fn offset_at(&self, epoch: i64) -> i64 {
        let (dst_off, start, end) = match (self.dst_off, self.start, self.end) {
            (Some(d), Some(s), Some(e)) => (d, s, e),
            _ => return self.std_off,
        };
        let (year, _, _) = civil_from_days(epoch.div_euclid(86400));
        // Transition instants in UTC: local wall time minus the
        // offset in effect before the transition.
        let start_utc = rule_day_epoch(year, start.0) + start.1 - self.std_off;
        let end_utc = rule_day_epoch(year, end.0) + end.1 - dst_off;
        let in_dst = if start_utc < end_utc {
            epoch >= start_utc && epoch < end_utc
        } else {
            epoch >= start_utc || epoch < end_utc
        };
        if in_dst { dst_off } else { self.std_off }
    }
}

/// Epoch of 00:00 UTC on the rule day in `year`.
fn rule_day_epoch(year: i64, day: RuleDay) -> i64 {
    let days = match day {
        RuleDay::MonthWeekDay(month, week, weekday) => {
            let first = days_from_civil(year, month, 1);
            // Weekday of epoch day: 1970-01-01 was Thursday (4).
            let first_wd = (first + 4).rem_euclid(7) as u32;
            let mut d = first + ((weekday + 7 - first_wd) % 7) as i64 + (week as i64 - 1) * 7;
            // Week 5 = last occurrence: step back if past month end.
            let (_, m2, _) = civil_from_days(d);
            if m2 != month as i64 {
                d -= 7;
            }
            d
        }
        RuleDay::Julian(n) => {
            let mut d = days_from_civil(year, 1, 1) + (n as i64 - 1);
            if is_leap(year) && n > 59 {
                d += 1;
            }
            d
        }
        RuleDay::DayOfYear(n) => days_from_civil(year, 1, 1) + n as i64,
    };
    days * 86400
}

pub fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Howard Hinnant's civil <-> days algorithms.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---------- resolution ----------

pub struct TzInputs<'a> {
    pub property: String,
    pub tz_env: String,
    pub localtime_link: String,
    pub date_probe: Option<&'a dyn Fn() -> Option<i64>>,
}

pub fn resolve_timezone(in_: &TzInputs) -> Option<Zone> {
    // 1. Phone's own setting beats everything, including TZ=UTC.
    let name = in_.property.trim();
    if !name.is_empty() {
        if let Some(z) = load_location(name) {
            return Some(z);
        }
        if let Some(probe) = in_.date_probe {
            if let Some(off) = probe() {
                return Some(Zone::Fixed(off));
            }
        }
        if let Some(mins) = known_zone_offset_minutes(name) {
            return Some(Zone::Fixed(mins * 60));
        }
        // Fall through: usable TZ/localtime beats nothing.
    }
    // 2. TZ environment.
    if let Some(z) = location_from_tz_env(&in_.tz_env) {
        return Some(z);
    }
    // 3. /etc/localtime symlink.
    let link_name = zone_name_from_localtime_link(&in_.localtime_link);
    if !link_name.is_empty() {
        if let Some(z) = load_location(&link_name) {
            return Some(z);
        }
        if let Some(mins) = known_zone_offset_minutes(&link_name) {
            return Some(Zone::Fixed(mins * 60));
        }
    }
    // 4. System date offset probe.
    if let Some(probe) = in_.date_probe {
        if let Some(off) = probe() {
            return Some(Zone::Fixed(off));
        }
    }
    None
}

pub fn location_from_tz_env(tz: &str) -> Option<Zone> {
    let tz = tz.trim().strip_prefix(':').unwrap_or(tz.trim()).trim();
    if tz.is_empty() {
        return None;
    }
    if tz.contains('/') {
        if let Some(z) = load_location(tz) {
            return Some(z);
        }
        if let Some(mins) = known_zone_offset_minutes(tz) {
            return Some(Zone::Fixed(mins * 60));
        }
        return None;
    }
    if let Some(mins) = known_zone_offset_minutes(tz) {
        return Some(Zone::Fixed(mins * 60));
    }
    parse_posix_tz(tz).map(|(_, off)| Zone::Fixed(off))
}

/// `date +%z` output ("+0800", "-0530", "+08:00") -> secs east.
pub fn parse_date_offset(z: &str) -> Option<i64> {
    let z = z.trim();
    let bytes = z.as_bytes();
    if bytes.len() < 3 || (bytes[0] != b'+' && bytes[0] != b'-') {
        return None;
    }
    let digits = z[1..].replacen(':', "", 1);
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let h: i64 = digits[..2].parse().ok()?;
    let m: i64 = digits[2..].parse().ok()?;
    if h > 14 || m >= 60 || (h == 14 && m != 0) {
        return None;
    }
    let off = h * 3600 + m * 60;
    Some(if bytes[0] == b'-' { -off } else { off })
}

pub fn zone_name_from_localtime_link(link: &str) -> String {
    let link = link.trim();
    match link.rfind("zoneinfo/") {
        Some(i) => link[i + "zoneinfo/".len()..].to_string(),
        None => String::new(),
    }
}

pub fn valid_zone_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b'.'))
}

fn run_tz_command(bin: &str, args: &[&str], strip_tz: bool) -> Option<String> {
    let mut cmd = std::process::Command::new(bin);
    cmd.args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    if strip_tz {
        cmd.env_clear();
        for (k, v) in std::env::vars_os() {
            if k != "TZ" {
                cmd.env(k, v);
            }
        }
    }
    let mut child = cmd.spawn().ok()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut out = String::new();
                if let Some(mut so) = child.stdout.take() {
                    use std::io::Read;
                    let _ = so.read_to_string(&mut out);
                }
                return Some(out);
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
}

pub fn read_persist_timezone() -> String {
    if let Ok(b) = std::fs::read("/data/property/persist.sys.timezone") {
        let name = String::from_utf8_lossy(&b).trim().to_string();
        if valid_zone_name(&name) {
            return name;
        }
    }
    for bin in ["getprop", "/system/bin/getprop"] {
        if let Some(out) = run_tz_command(bin, &["persist.sys.timezone"], false) {
            let name = out.trim().to_string();
            if valid_zone_name(&name) {
                return name;
            }
        }
    }
    String::new()
}

pub fn probe_system_date_offset() -> Option<i64> {
    for bin in ["date", "/system/bin/date"] {
        if let Some(out) = run_tz_command(bin, &["+%z"], true) {
            if let Some(off) = parse_date_offset(&out) {
                return Some(off);
            }
        }
    }
    None
}

/// Offset (seconds east) for formatting `epoch` as phone-local time.
pub fn local_offset_at(epoch: i64) -> i64 {
    let link = std::fs::read_link("/etc/localtime")
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let probe = || probe_system_date_offset();
    let inputs = TzInputs {
        property: read_persist_timezone(),
        tz_env: std::env::var("TZ").unwrap_or_default(),
        localtime_link: link,
        date_probe: Some(&probe),
    };
    if let Some(z) = resolve_timezone(&inputs) {
        return z.offset_at(epoch);
    }
    // Go time.Local fallback: /etc/localtime file, else UTC.
    match load_localtime_file() {
        Some(z) => z.offset_at(epoch),
        None => 0,
    }
}

/// "2006-01-02 15:04:05" in phone-local time.
pub fn format_last_run(epoch: i64) -> String {
    let local = epoch + local_offset_at(epoch);
    format_civil(local)
}

pub fn format_civil(local_epoch: i64) -> String {
    let days = local_epoch.div_euclid(86400);
    let secs = local_epoch.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

// Path import kept for load_location signature stability.
#[allow(dead_code)]
fn _p(_: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_and_date_offsets() {
        assert_eq!(parse_posix_tz("CST-8").unwrap().1, 8 * 3600);
        assert_eq!(parse_posix_tz("IST-5:30").unwrap().1, 5 * 3600 + 1800);
        assert_eq!(parse_posix_tz("EST5").unwrap().1, -5 * 3600);
        assert_eq!(parse_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap().1, -5 * 3600);
        assert_eq!(parse_posix_tz("<-08>8").unwrap().1, -8 * 3600);
        assert!(parse_posix_tz("AB1").is_none());
        assert_eq!(parse_date_offset("+0800"), Some(8 * 3600));
        assert_eq!(parse_date_offset("-0530"), Some(-(5 * 3600 + 1800)));
        assert_eq!(parse_date_offset("+08:00"), Some(8 * 3600));
        assert_eq!(parse_date_offset("+1460"), None);
        assert_eq!(parse_date_offset("0800"), None);
    }

    #[test]
    fn resolve_order_property_beats_tz() {
        let probe = || Some(9 * 3600);
        let inputs = TzInputs {
            property: "Asia/Shanghai".into(),
            tz_env: "UTC".into(),
            localtime_link: String::new(),
            date_probe: Some(&probe),
        };
        // Zoneinfo present -> +8; absent -> date probe (+9 in this
        // fake). Either way TZ=UTC must not win.
        let off = resolve_timezone(&inputs).unwrap().offset_at(1767225600);
        assert!(off == 8 * 3600 || off == 9 * 3600, "off={off}");

        let no_probe = TzInputs {
            property: String::new(),
            tz_env: "CST-8".into(),
            localtime_link: String::new(),
            date_probe: None,
        };
        assert_eq!(resolve_timezone(&no_probe).unwrap().offset_at(0), 8 * 3600);

        let link = TzInputs {
            property: String::new(),
            tz_env: String::new(),
            localtime_link: "../usr/share/zoneinfo/Asia/Tokyo".into(),
            date_probe: None,
        };
        assert_eq!(resolve_timezone(&link).unwrap().offset_at(1767225600), 9 * 3600);
    }

    #[test]
    fn civil_roundtrip() {
        assert_eq!(format_civil(0), "1970-01-01 00:00:00");
        assert_eq!(format_civil(1767225600), "2026-01-01 00:00:00");
        for (y, m, d) in [(2026, 12, 16), (2000, 2, 29), (1900, 3, 1), (2038, 1, 19)] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m as i64, d as i64));
        }
    }

    #[test]
    fn posix_rule_dst() {
        let rule = parse_posix_rule("EST5EDT,M3.2.0,M11.1.0").unwrap();
        // 2026-07-01 UTC: EDT (-4); 2026-01-01 UTC: EST (-5).
        assert_eq!(rule.offset_at(1782864000), -4 * 3600);
        assert_eq!(rule.offset_at(1767225600), -5 * 3600);
    }
}

// ---- daemon cached zone (resolve once; local_offset_at re-probes
// getprop/date on every call, which the daemon hot paths cannot do) ----
static CACHED_ZONE: std::sync::OnceLock<Zone> = std::sync::OnceLock::new();

pub fn init_timezone() {
    let _ = CACHED_ZONE.get_or_init(|| {
        let link = std::fs::read_link("/etc/localtime")
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let probe = || probe_system_date_offset();
        let inputs = TzInputs {
            property: read_persist_timezone(),
            tz_env: std::env::var("TZ").unwrap_or_default(),
            localtime_link: link,
            date_probe: Some(&probe),
        };
        if let Some(z) = resolve_timezone(&inputs) {
            return z;
        }
        load_localtime_file().unwrap_or(Zone::Fixed(0))
    });
}

pub fn cached_offset_at(epoch: i64) -> i64 {
    init_timezone();
    CACHED_ZONE.get().map(|z| z.offset_at(epoch)).unwrap_or(0)
}

/// Local civil parts for epoch: (year, month, day, hour, min, sec).
pub fn local_parts(epoch: i64) -> (i64, i64, i64, i64, i64, i64) {
    let local = epoch + cached_offset_at(epoch);
    let days = local.div_euclid(86400);
    let secs = local.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    (y, m, d, secs / 3600, (secs % 3600) / 60, secs % 60)
}

pub fn format_local(epoch: i64) -> String {
    let (y, mo, d, h, mi, s) = local_parts(epoch);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

pub fn format_local_date(epoch: i64) -> String {
    let (y, mo, d, ..) = local_parts(epoch);
    format!("{y:04}-{mo:02}-{d:02}")
}

/// Epoch of local midnight containing `epoch` (approx via offset at epoch;
/// DST-transition days may be off by the shift, same as Go Truncate on
/// time.Local date construction is exact — iterate once to converge).
pub fn local_midnight(epoch: i64) -> i64 {
    let off = cached_offset_at(epoch);
    let local = epoch + off;
    let mut mid = local.div_euclid(86400) * 86400 - off;
    let off2 = cached_offset_at(mid);
    if off2 != off {
        mid = local.div_euclid(86400) * 86400 - off2;
    }
    mid
}
