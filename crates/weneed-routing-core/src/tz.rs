// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Timezone resolution (IANA `TZif` v1/v2/v3, POSIX TZ rules, Android `tzdata`,
//! Windows local timezone, fixed offsets) and `[start, end)` `route.rules[].when.timeWindow`
//! evaluation.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::tz_iana_data::lookup_iana_posix;
#[cfg(any(windows, test))]
use crate::tz_iana_data::lookup_windows_posix;

/// Day-of-week bit flags (`Mon=0 .. Sun=6`) for `timeWindow.days`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[repr(u8)]
pub enum Weekday {
    /// Monday (`"mon"`).
    Mon = 0,
    /// Tuesday (`"tue"`).
    Tue = 1,
    /// Wednesday (`"wed"`).
    Wed = 2,
    /// Thursday (`"thu"`).
    Thu = 3,
    /// Friday (`"fri"`).
    Fri = 4,
    /// Saturday (`"sat"`).
    Sat = 5,
    /// Sunday (`"sun"`).
    Sun = 6,
}

impl Weekday {
    /// All 7 days enabled bitmask (`0b0111_1111`).
    pub const ALL_MASK: u8 = 0x7f;

    /// Parses ASCII case-insensitive `"mon"`..`"sun"`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.eq_ignore_ascii_case("mon") {
            Some(Self::Mon)
        } else if raw.eq_ignore_ascii_case("tue") {
            Some(Self::Tue)
        } else if raw.eq_ignore_ascii_case("wed") {
            Some(Self::Wed)
        } else if raw.eq_ignore_ascii_case("thu") {
            Some(Self::Thu)
        } else if raw.eq_ignore_ascii_case("fri") {
            Some(Self::Fri)
        } else if raw.eq_ignore_ascii_case("sat") {
            Some(Self::Sat)
        } else if raw.eq_ignore_ascii_case("sun") {
            Some(Self::Sun)
        } else {
            None
        }
    }

    /// Canonical lowercase configuration string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mon => "mon",
            Self::Tue => "tue",
            Self::Wed => "wed",
            Self::Thu => "thu",
            Self::Fri => "fri",
            Self::Sat => "sat",
            Self::Sun => "sun",
        }
    }

    /// Bit flag in `days_mask`.
    #[must_use]
    pub const fn bit(self) -> u8 {
        1_u8 << (self as u8)
    }

    /// Previous weekday (used for cross-midnight `timeWindow` spillover).
    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::Mon => Self::Sun,
            Self::Tue => Self::Mon,
            Self::Wed => Self::Tue,
            Self::Thu => Self::Wed,
            Self::Fri => Self::Thu,
            Self::Sat => Self::Fri,
            Self::Sun => Self::Sat,
        }
    }

    /// Computes [`Weekday`] from days since Unix epoch (`1970-01-01` = Thursday).
    #[must_use]
    pub const fn from_unix_days(days: i64) -> Self {
        match (days + 3).rem_euclid(7) {
            0 => Self::Mon,
            1 => Self::Tue,
            2 => Self::Wed,
            3 => Self::Thu,
            4 => Self::Fri,
            5 => Self::Sat,
            _ => Self::Sun,
        }
    }
}

/// Parses `"HH:MM"` (24-hour `00:00..=23:59`) into minute-of-day (`0..1440`).
///
/// # Errors
/// Returns an error message when the format or range is invalid.
pub fn parse_hh_mm(raw: &str) -> Result<u16, String> {
    let Ok([h0, h1, colon, m0, m1]) = <[u8; 5]>::try_from(raw.as_bytes()) else {
        return Err(format!("time must use 24-hour HH:MM format, got {raw:?}"));
    };
    if colon != b':' {
        return Err(format!("time must use 24-hour HH:MM format, got {raw:?}"));
    }
    if !h0.is_ascii_digit()
        || !h1.is_ascii_digit()
        || !m0.is_ascii_digit()
        || !m1.is_ascii_digit()
    {
        return Err(format!("time must use 24-hour HH:MM digits, got {raw:?}"));
    }
    let hh = u16::from(h0 - b'0') * 10 + u16::from(h1 - b'0');
    let mm = u16::from(m0 - b'0') * 10 + u16::from(m1 - b'0');
    if hh > 23 || mm > 59 {
        return Err(format!("time must be between 00:00 and 23:59, got {raw:?}"));
    }
    Ok(hh * 60 + mm)
}

/// Parsed timezone transition record from a `TZif` binary file.
#[derive(Clone, Debug, Eq, PartialEq)]
struct TzifTypeInfo {
    gmtoff_secs: i32,
    is_dst: bool,
}

/// Compiled `TZif` zone containing historical transitions and optional POSIX footer rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TzifZone {
    transitions: Vec<i64>,
    transition_types: Vec<u8>,
    types: Vec<TzifTypeInfo>,
    posix_footer: Option<PosixTzRule>,
}

/// POSIX TZ DST rule date specification (`Mm.n.d`, `Jn`, or `n`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PosixRuleDate {
    /// 1-based Julian day `1..=365`, ignoring Feb 29.
    JulianNoLeap(u16),
    /// 0-based Julian day `0..=365`, counting Feb 29 in leap years.
    JulianZeroBased(u16),
    /// `Mm.n.d`: month `1..=12`, week `1..=5` (`5` = last), weekday `0..=6` (`0` = Sunday).
    MonthWeekDay { month: u32, week: u32, weekday: u8 },
}

/// Single POSIX TZ transition rule (`date[/time]`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PosixTransition {
    date: PosixRuleDate,
    /// Seconds relative to local wall `00:00:00` of the matched day (can be negative or `>= 86400` in `TZif` v3).
    time_secs: i32,
}

/// Parsed RFC 8536 POSIX TZ rule string (for fixed zones and DST transitions).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PosixTzRule {
    std_offset_secs: i32,
    dst: Option<(i32, PosixTransition, PosixTransition)>,
}

/// Compiled timezone evaluator backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompiledTimeZone {
    /// Constant UTC offset in seconds (east positive).
    Fixed(i32),
    /// Pure POSIX TZ rule (`CST-8`, `EST5EDT,M3.2.0,M11.1.0`, etc.).
    Posix(PosixTzRule),
    /// Parsed RFC 8536 `TZif` binary file with transitions + optional POSIX footer.
    Tzif(TzifZone),
}

impl CompiledTimeZone {
    /// Returns the active UTC offset in seconds (east positive) at `utc_secs`.
    #[must_use]
    pub fn offset_secs_at(&self, utc_secs: i64) -> i32 {
        match self {
            Self::Fixed(secs) => *secs,
            Self::Posix(rule) => rule.offset_secs_at(utc_secs),
            Self::Tzif(tzif) => tzif.offset_secs_at(utc_secs),
        }
    }
}

/// Validated `timeWindow[].timezone` specification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TimeZoneSpec {
    /// Dynamically tracks host OS local timezone (cached with short TTL).
    Local,
    /// Fixed UTC offset (`"UTC"`, `"+08:00"`, `"-05:30"`).
    Fixed {
        /// Original validated name for diagnostics.
        label: Box<str>,
        /// Offset east of UTC in seconds.
        offset_secs: i32,
    },
    /// Compiled IANA / `TZif` / POSIX timezone.
    Compiled {
        /// Original validated timezone identifier.
        name: Box<str>,
        /// Compiled transition evaluator.
        zone: Arc<CompiledTimeZone>,
    },
}

impl TimeZoneSpec {
    /// Parses and validates `timezone` (`"local"`, `"UTC"`, `"[+-]HH:MM"`, or IANA tzdb name).
    ///
    /// # Errors
    /// Returns a configuration error message when `raw` is empty, malformed, or unknown.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() {
            return Err("timezone must not be empty".to_owned());
        }
        if raw == "local" {
            return Ok(Self::Local);
        }
        if raw == "UTC" {
            return Ok(Self::Fixed {
                label: raw.into(),
                offset_secs: 0,
            });
        }
        if raw.starts_with('+') || raw.starts_with('-') {
            let secs = parse_fixed_utc_offset(raw)?;
            return Ok(Self::Fixed {
                label: raw.into(),
                offset_secs: secs,
            });
        }
        if !is_safe_iana_zone_name(raw) {
            return Err(format!("invalid or unknown timezone {raw:?}"));
        }

        if let Some(zone) = resolve_iana_zone(raw) {
            return Ok(Self::Compiled {
                name: raw.into(),
                zone: Arc::new(zone),
            });
        }

        Err(format!("unknown IANA timezone {raw:?}"))
    }

    /// Resolves the UTC offset in seconds (east positive) at `utc_secs`.
    #[must_use]
    pub fn offset_secs_at(&self, utc_secs: i64) -> i32 {
        match self {
            Self::Local => resolve_local_timezone().offset_secs_at(utc_secs),
            Self::Fixed { offset_secs, .. } => *offset_secs,
            Self::Compiled { zone, .. } => zone.offset_secs_at(utc_secs),
        }
    }
}

/// Validated `route.rules[].when.timeWindow[]` entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimeWindowRule {
    /// Bitmask of enabled local weekdays (`Weekday::ALL_MASK` when omitted).
    pub days_mask: u8,
    /// Start minute-of-day (`0..1440`), inclusive.
    pub start_minute: u16,
    /// End minute-of-day (`0..1440`), exclusive (`start_minute != end_minute`).
    pub end_minute: u16,
    /// Timezone used to map UTC clock to local weekday + `HH:MM`.
    pub timezone: TimeZoneSpec,
}

impl TimeWindowRule {
    /// Parses and validates a single `timeWindow` object.
    ///
    /// # Errors
    /// Returns an error string when days, start/end format, `start == end`, or timezone is invalid.
    pub fn parse(
        days: Option<&[String]>,
        start: &str,
        end: &str,
        timezone: Option<&str>,
    ) -> Result<Self, String> {
        let days_mask = match days {
            None => Weekday::ALL_MASK,
            Some([]) => return Err("timeWindow.days must not be empty".to_owned()),
            Some(items) => {
                let mut mask = 0_u8;
                for item in items {
                    let Some(wd) = Weekday::parse(item) else {
                        return Err(format!("unknown timeWindow weekday {item:?}"));
                    };
                    if mask & wd.bit() != 0 {
                        return Err(format!("duplicate timeWindow weekday {item:?}"));
                    }
                    mask |= wd.bit();
                }
                mask
            }
        };

        let start_minute = parse_hh_mm(start)?;
        let end_minute = parse_hh_mm(end)?;
        if start_minute == end_minute {
            return Err(format!(
                "timeWindow start ({start}) and end ({end}) must not be equal"
            ));
        }

        let tz_spec = match timezone {
            None => TimeZoneSpec::Local,
            Some(raw) => TimeZoneSpec::parse(raw)?,
        };

        Ok(Self {
            days_mask,
            start_minute,
            end_minute,
            timezone: tz_spec,
        })
    }

    /// Evaluates `[start, end)` (with cross-midnight spillover when `start > end`) against `unix_ms`.
    #[must_use]
    pub fn matches_unix_ms(&self, unix_ms: i64) -> bool {
        let utc_secs = unix_ms.div_euclid(1000);
        let offset_secs = self.timezone.offset_secs_at(utc_secs);
        let local_secs = utc_secs.saturating_add(i64::from(offset_secs));
        let local_days = local_secs.div_euclid(86_400);
        let sec_of_day = local_secs.rem_euclid(86_400);
        let minute_of_day = u16::try_from(sec_of_day / 60).unwrap_or(1439);
        let today = Weekday::from_unix_days(local_days);

        if self.start_minute < self.end_minute {
            (self.days_mask & today.bit() != 0)
                && minute_of_day >= self.start_minute
                && minute_of_day < self.end_minute
        } else {
            let yesterday = today.prev();
            ((self.days_mask & today.bit() != 0) && minute_of_day >= self.start_minute)
                || ((self.days_mask & yesterday.bit() != 0) && minute_of_day < self.end_minute)
        }
    }
}

fn parse_fixed_utc_offset(raw: &str) -> Result<i32, String> {
    if raw == "-00:00" {
        return Err("fixed UTC offset -00:00 is ambiguous; use UTC or +00:00".to_owned());
    }
    let Ok([sign_b, h0, h1, colon, m0, m1]) = <[u8; 6]>::try_from(raw.as_bytes()) else {
        return Err(format!(
            "fixed timezone offset must use ±HH:MM format, got {raw:?}"
        ));
    };
    if colon != b':' {
        return Err(format!(
            "fixed timezone offset must use ±HH:MM format, got {raw:?}"
        ));
    }
    let sign = match sign_b {
        b'+' => 1_i32,
        b'-' => -1_i32,
        _ => {
            return Err(format!(
                "fixed timezone offset must start with + or -, got {raw:?}"
            ));
        }
    };
    if !h0.is_ascii_digit()
        || !h1.is_ascii_digit()
        || !m0.is_ascii_digit()
        || !m1.is_ascii_digit()
    {
        return Err(format!("invalid digits in fixed timezone offset {raw:?}"));
    }
    let hh = i32::from(h0 - b'0') * 10 + i32::from(h1 - b'0');
    let mm = i32::from(m0 - b'0') * 10 + i32::from(m1 - b'0');
    if hh > 23 || mm > 59 {
        return Err(format!("fixed timezone offset out of range: {raw:?}"));
    }
    Ok(sign * (hh * 3600 + mm * 60))
}

fn is_safe_iana_zone_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 {
        return false;
    }
    for segment in name.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
        {
            return false;
        }
    }
    true
}

fn iana_cache() -> &'static Mutex<HashMap<Box<str>, Arc<CompiledTimeZone>>> {
    static CACHE: OnceLock<Mutex<HashMap<Box<str>, Arc<CompiledTimeZone>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn resolve_iana_zone(name: &str) -> Option<CompiledTimeZone> {
    if let Ok(guard) = iana_cache().lock()
        && let Some(hit) = guard.get(name)
    {
        return Some((**hit).clone());
    }

    let resolved = load_host_tzif(name).or_else(|| {
        lookup_iana_posix(name)
            .and_then(|posix| PosixTzRule::parse(posix).ok())
            .map(CompiledTimeZone::Posix)
    })?;

    if let Ok(mut guard) = iana_cache().lock() {
        if guard.len() >= 1024 {
            guard.clear();
        }
        guard.insert(name.into(), Arc::new(resolved.clone()));
    }
    Some(resolved)
}

fn load_host_tzif(name: &str) -> Option<CompiledTimeZone> {
    if !is_safe_iana_zone_name(name) {
        return None;
    }

    if let Some(tzdir) = std::env::var_os("TZDIR") {
        let mut candidate = Path::new(&tzdir).to_path_buf();
        for seg in name.split('/') {
            candidate.push(seg);
        }
        if let Ok(bytes) = std::fs::read(&candidate)
            && let Ok(tzif) = TzifZone::parse(&bytes)
        {
            return Some(CompiledTimeZone::Tzif(tzif));
        }
    }

    for base in [
        "/usr/share/zoneinfo",
        "/usr/share/lib/zoneinfo",
        "/etc/zoneinfo",
    ] {
        let mut candidate = Path::new(base).to_path_buf();
        for seg in name.split('/') {
            candidate.push(seg);
        }
        if let Ok(bytes) = std::fs::read(&candidate)
            && let Ok(tzif) = TzifZone::parse(&bytes)
        {
            return Some(CompiledTimeZone::Tzif(tzif));
        }
    }

    for tzdata_path in [
        "/apex/com.android.tzdata/etc/tz/tzdata",
        "/system/usr/share/zoneinfo/tzdata",
    ] {
        if let Ok(blob) = std::fs::read(tzdata_path)
            && let Some(tzif_bytes) = lookup_android_tzdata(&blob, name)
            && let Ok(tzif) = TzifZone::parse(tzif_bytes)
        {
            return Some(CompiledTimeZone::Tzif(tzif));
        }
    }

    None
}

fn lookup_android_tzdata<'a>(blob: &'a [u8], name: &str) -> Option<&'a [u8]> {
    const ENTRY_LEN: usize = 52;
    let hdr = blob.first_chunk::<24>()?;
    if !hdr.starts_with(b"tzdata") {
        return None;
    }
    let index_offset = usize::try_from(u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]])).ok()?;
    let data_offset = usize::try_from(u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]])).ok()?;
    let _zone_tab_offset =
        usize::try_from(u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]])).ok()?;

    let index_slice = blob.get(index_offset..data_offset)?;
    if !index_slice.len().is_multiple_of(ENTRY_LEN) {
        return None;
    }
    let (chunks, _) = index_slice.as_chunks::<ENTRY_LEN>();
    for chunk in chunks {
        let name_end = chunk[..40].iter().position(|&b| b == 0).unwrap_or(40);
        let Ok(entry_name) = std::str::from_utf8(chunk.get(..name_end)?) else {
            continue;
        };
        if entry_name == name {
            let rel_start = usize::try_from(u32::from_be_bytes([
                chunk[40], chunk[41], chunk[42], chunk[43],
            ]))
            .ok()?;
            let length = usize::try_from(u32::from_be_bytes([
                chunk[44], chunk[45], chunk[46], chunk[47],
            ]))
            .ok()?;
            let start = data_offset.checked_add(rel_start)?;
            let end = start.checked_add(length)?;
            return blob.get(start..end);
        }
    }
    None
}

struct CachedLocalTz {
    refreshed_at: Instant,
    zone: Arc<CompiledTimeZone>,
}

fn local_tz_cache() -> &'static Mutex<Option<CachedLocalTz>> {
    static CACHE: OnceLock<Mutex<Option<CachedLocalTz>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// Resolves the host OS local timezone with a 60-second TTL cache.
#[must_use]
pub fn resolve_local_timezone() -> Arc<CompiledTimeZone> {
    const LOCAL_TZ_TTL: Duration = Duration::from_secs(60);
    let now = Instant::now();
    if let Ok(guard) = local_tz_cache().lock()
        && let Some(cached) = guard.as_ref()
        && now.saturating_duration_since(cached.refreshed_at) < LOCAL_TZ_TTL
    {
        return Arc::clone(&cached.zone);
    }

    let zone = Arc::new(probe_local_timezone());
    if let Ok(mut guard) = local_tz_cache().lock() {
        *guard = Some(CachedLocalTz {
            refreshed_at: now,
            zone: Arc::clone(&zone),
        });
    }
    zone
}

fn probe_local_timezone() -> CompiledTimeZone {
    if let Ok(raw_tz) = std::env::var("TZ")
        && !raw_tz.is_empty()
    {
        let stripped = raw_tz.strip_prefix(':').unwrap_or(&raw_tz);
        if let Some(zone) = resolve_iana_zone(stripped) {
            return zone;
        }
        if let Ok(bytes) = std::fs::read(stripped)
            && let Ok(tzif) = TzifZone::parse(&bytes)
        {
            return CompiledTimeZone::Tzif(tzif);
        }
        if let Ok(rule) = PosixTzRule::parse(stripped) {
            return CompiledTimeZone::Posix(rule);
        }
    }

    if cfg!(windows)
        && let Some(zone) = probe_windows_local_timezone()
    {
        return zone;
    }

    if cfg!(target_os = "android")
        && let Some(zone) = probe_android_local_timezone()
    {
        return zone;
    }

    if let Ok(bytes) = std::fs::read("/etc/localtime")
        && let Ok(tzif) = TzifZone::parse(&bytes)
    {
        return CompiledTimeZone::Tzif(tzif);
    }

    if let Ok(raw_name) = std::fs::read_to_string("/etc/timezone") {
        let name = raw_name.trim();
        if let Some(zone) = resolve_iana_zone(name) {
            return zone;
        }
    }

    CompiledTimeZone::Fixed(0)
}

#[cfg(target_os = "android")]
fn probe_android_local_timezone() -> Option<CompiledTimeZone> {
    let out = std::process::Command::new("/system/bin/getprop")
        .arg("persist.sys.timezone")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let name = std::str::from_utf8(&out.stdout).ok()?.trim();
    resolve_iana_zone(name)
}

#[cfg(not(target_os = "android"))]
fn probe_android_local_timezone() -> Option<CompiledTimeZone> {
    None
}

#[cfg(windows)]
fn probe_windows_local_timezone() -> Option<CompiledTimeZone> {
    if let Ok(out) = std::process::Command::new("reg.exe")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
        ])
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(zone) = parse_windows_tz_registry_output(&text) {
            return Some(zone);
        }
    }

    if let Ok(out) = std::process::Command::new("tzutil.exe").arg("/g").output()
        && out.status.success()
    {
        let key = String::from_utf8_lossy(&out.stdout);
        let key = key.trim();
        if let Some(posix) = lookup_windows_posix(key)
            && let Ok(rule) = PosixTzRule::parse(posix)
        {
            return Some(CompiledTimeZone::Posix(rule));
        }
    }

    None
}

#[cfg(not(windows))]
fn probe_windows_local_timezone() -> Option<CompiledTimeZone> {
    None
}

/// Parses `reg query HKLM\...\TimeZoneInformation` output in pure Safe Rust.
#[cfg(any(windows, test))]
fn parse_windows_tz_registry_output(text: &str) -> Option<CompiledTimeZone> {
    let mut key_name: Option<&str> = None;
    let mut bias_mins: Option<i32> = None;
    let mut std_bias_mins: i32 = 0;
    let mut dlt_bias_mins: Option<i32> = None;
    let mut dlt_disabled = false;
    let mut std_start: Option<[u8; 16]> = None;
    let mut dlt_start: Option<[u8; 16]> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        let mut parts = trimmed.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let Some(reg_type) = parts.next() else {
            continue;
        };
        let rest: String = parts.collect::<Vec<_>>().join(" ");
        match (name, reg_type) {
            ("TimeZoneKeyName", "REG_SZ") => {
                // Keep exact slice from original line so spaces in Windows timezone names remain intact.
                if let Some(pos) = trimmed.find("REG_SZ")
                    && let Some(raw_val) = trimmed.get(pos + "REG_SZ".len()..)
                {
                    let val = raw_val.trim();
                    if !val.is_empty() {
                        key_name = Some(val);
                    }
                }
            }
            ("Bias", "REG_DWORD") => bias_mins = parse_reg_dword_signed(&rest),
            ("StandardBias", "REG_DWORD") => {
                if let Some(v) = parse_reg_dword_signed(&rest) {
                    std_bias_mins = v;
                }
            }
            ("DaylightBias", "REG_DWORD") => dlt_bias_mins = parse_reg_dword_signed(&rest),
            ("DynamicDaylightTimeDisabled", "REG_DWORD") => {
                if let Some(v) = parse_reg_dword_signed(&rest) {
                    dlt_disabled = v != 0;
                }
            }
            ("StandardStart", "REG_BINARY") => std_start = parse_hex_16(&rest),
            ("DaylightStart", "REG_BINARY") => dlt_start = parse_hex_16(&rest),
            _ => {}
        }
    }

    if !dlt_disabled
        && let Some(key) = key_name
        && let Some(posix) = lookup_windows_posix(key)
        && let Ok(rule) = PosixTzRule::parse(posix)
    {
        return Some(CompiledTimeZone::Posix(rule));
    }

    let base_bias = bias_mins?;
    let std_offset_secs = -(base_bias.saturating_add(std_bias_mins)).saturating_mul(60);
    if !dlt_disabled
        && let (Some(dlt_bias), Some(std_sys), Some(dlt_sys)) = (dlt_bias_mins, std_start, dlt_start)
        && let (Some(std_trans), Some(dlt_trans)) = (
            parse_windows_systemtime_transition(&std_sys),
            parse_windows_systemtime_transition(&dlt_sys),
        )
    {
        let dst_offset_secs = -(base_bias.saturating_add(dlt_bias)).saturating_mul(60);
        return Some(CompiledTimeZone::Posix(PosixTzRule {
            std_offset_secs,
            dst: Some((dst_offset_secs, dlt_trans, std_trans)),
        }));
    }

    Some(CompiledTimeZone::Fixed(std_offset_secs))
}

#[cfg(any(windows, test))]
fn parse_reg_dword_signed(raw: &str) -> Option<i32> {
    let token = raw.split_whitespace().next()?;
    let hex = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))?;
    let bits = u32::from_str_radix(hex, 16).ok()?;
    Some(bits.cast_signed())
}

#[cfg(any(windows, test))]
fn parse_hex_16(raw: &str) -> Option<[u8; 16]> {
    let hex = raw.split_whitespace().next()?;
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0_u8; 16];
    let (chunks, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() || chunks.len() != 16 {
        return None;
    }
    for (slot, chunk) in out.iter_mut().zip(chunks) {
        let pair = std::str::from_utf8(chunk).ok()?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

#[cfg(any(windows, test))]
fn parse_windows_systemtime_transition(bytes: &[u8; 16]) -> Option<PosixTransition> {
    let month = u32::from(u16::from_le_bytes([bytes[2], bytes[3]]));
    if !(1..=12).contains(&month) {
        return None;
    }
    let day_of_week = u8::try_from(u16::from_le_bytes([bytes[4], bytes[5]])).ok()?;
    let week = u32::from(u16::from_le_bytes([bytes[6], bytes[7]]));
    if !(1..=5).contains(&week) || day_of_week > 6 {
        return None;
    }
    let hour = i32::from(u16::from_le_bytes([bytes[8], bytes[9]]));
    let minute = i32::from(u16::from_le_bytes([bytes[10], bytes[11]]));
    let second = i32::from(u16::from_le_bytes([bytes[12], bytes[13]]));
    Some(PosixTransition {
        date: PosixRuleDate::MonthWeekDay {
            month,
            week,
            weekday: day_of_week,
        },
        time_secs: hour * 3600 + minute * 60 + second,
    })
}

impl TzifZone {
    /// Parses an RFC 8536 `TZif` v1, v2, or v3 byte stream.
    ///
    /// # Errors
    /// Returns a descriptive error string when header magic, version, or counts are malformed.
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let (v1_hdr, mut cursor) = parse_tzif_header(data, 0)?;
        if v1_hdr.version == 0 {
            return parse_tzif_body(data, cursor, &v1_hdr, false);
        }

        // Skip v1 32-bit block to locate the v2/v3 64-bit block immediately after it.
        let v1_body_len = tzif_body_len(&v1_hdr, false)?;
        cursor = cursor
            .checked_add(v1_body_len)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| "truncated TZif v1 compatibility block".to_owned())?;

        let (v2_hdr, v2_cursor) = parse_tzif_header(data, cursor)?;
        let v2_body_len = tzif_body_len(&v2_hdr, true)?;
        let footer_start = v2_cursor
            .checked_add(v2_body_len)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| "truncated TZif v2/v3 data block".to_owned())?;

        let mut zone = parse_tzif_body(data, v2_cursor, &v2_hdr, true)?;
        if let Some(footer_slice) = data.get(footer_start..)
            && let Some(inner) = footer_slice
                .strip_prefix(b"\n")
                .and_then(|s| s.strip_suffix(b"\n"))
            && !inner.is_empty()
            && let Ok(text) = std::str::from_utf8(inner)
            && let Ok(posix) = PosixTzRule::parse(text)
        {
            zone.posix_footer = Some(posix);
        }
        Ok(zone)
    }

    /// Evaluates active UTC offset in seconds at `utc_secs`.
    #[must_use]
    pub fn offset_secs_at(&self, utc_secs: i64) -> i32 {
        let idx = self.transitions.partition_point(|&t| t <= utc_secs);
        if idx == self.transitions.len()
            && let Some(posix) = &self.posix_footer
        {
            return posix.offset_secs_at(utc_secs);
        }
        if let Some(type_idx) = idx
            .checked_sub(1)
            .and_then(|prev| self.transition_types.get(prev))
            .map(|&b| usize::from(b))
            && let Some(info) = self.types.get(type_idx)
        {
            return info.gmtoff_secs;
        }
        if let Some(posix) = &self.posix_footer {
            return posix.offset_secs_at(utc_secs);
        }
        self.types
            .iter()
            .find(|info| !info.is_dst)
            .or_else(|| self.types.first())
            .map_or(0, |info| info.gmtoff_secs)
    }
}

struct TzifHeader {
    version: u8,
    isut_cnt: usize,
    isstd_cnt: usize,
    leap_cnt: usize,
    time_cnt: usize,
    type_cnt: usize,
    char_cnt: usize,
}

fn parse_tzif_header(data: &[u8], offset: usize) -> Result<(TzifHeader, usize), String> {
    let hdr: &[u8; 44] = data
        .get(offset..offset.saturating_add(44))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| "TZif header shorter than 44 bytes".to_owned())?;
    if &hdr[..4] != b"TZif" {
        return Err("missing TZif magic header".to_owned());
    }
    let version = hdr[4];
    if !matches!(version, 0 | b'2' | b'3' | b'4') {
        return Err(format!("unsupported TZif version byte 0x{version:02x}"));
    }

    let read_u32 = |idx: usize| -> Result<usize, String> {
        let start = 20 + idx * 4;
        let bytes: [u8; 4] = hdr
            .get(start..start + 4)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| "bad header slice".to_owned())?;
        let val = u32::from_be_bytes(bytes);
        usize::try_from(val).map_err(|_| "count overflows usize".to_owned())
    };

    let isut_cnt = read_u32(0)?;
    let isstd_cnt = read_u32(1)?;
    let leap_cnt = read_u32(2)?;
    let time_cnt = read_u32(3)?;
    let type_cnt = read_u32(4)?;
    let char_cnt = read_u32(5)?;

    if type_cnt == 0 || time_cnt > 65_536 || type_cnt > 4096 || leap_cnt > 4096 || char_cnt > 65_536
    {
        return Err("TZif header counts out of bounds".to_owned());
    }

    Ok((
        TzifHeader {
            version,
            isut_cnt,
            isstd_cnt,
            leap_cnt,
            time_cnt,
            type_cnt,
            char_cnt,
        },
        offset + 44,
    ))
}

fn tzif_body_len(hdr: &TzifHeader, is_v2: bool) -> Result<usize, String> {
    let time_bytes = if is_v2 { 8 } else { 4 };
    let leap_bytes = if is_v2 { 12 } else { 8 };
    hdr.time_cnt
        .checked_mul(time_bytes + 1)
        .and_then(|v| v.checked_add(hdr.type_cnt * 6))
        .and_then(|v| v.checked_add(hdr.char_cnt))
        .and_then(|v| v.checked_add(hdr.leap_cnt * leap_bytes))
        .and_then(|v| v.checked_add(hdr.isstd_cnt))
        .and_then(|v| v.checked_add(hdr.isut_cnt))
        .ok_or_else(|| "TZif section length overflow".to_owned())
}

fn parse_tzif_body(
    data: &[u8],
    start: usize,
    hdr: &TzifHeader,
    is_v2: bool,
) -> Result<TzifZone, String> {
    let time_size = if is_v2 { 8 } else { 4 };
    let mut cursor = start;

    let trans_bytes = data
        .get(cursor..cursor + hdr.time_cnt * time_size)
        .ok_or_else(|| "truncated TZif transition timestamps".to_owned())?;
    cursor += hdr.time_cnt * time_size;

    let mut transitions = Vec::with_capacity(hdr.time_cnt);
    for chunk in trans_bytes.chunks_exact(time_size) {
        let ts = if is_v2 {
            i64::from_be_bytes(chunk.try_into().map_err(|_| "bad i64 slice".to_owned())?)
        } else {
            i64::from(i32::from_be_bytes(
                chunk.try_into().map_err(|_| "bad i32 slice".to_owned())?,
            ))
        };
        transitions.push(ts);
    }

    let transition_types = data
        .get(cursor..cursor + hdr.time_cnt)
        .ok_or_else(|| "truncated TZif transition type indices".to_owned())?
        .to_vec();
    cursor += hdr.time_cnt;

    for &idx in &transition_types {
        if usize::from(idx) >= hdr.type_cnt {
            return Err("TZif transition type index out of range".to_owned());
        }
    }

    let ttinfo_bytes = data
        .get(cursor..cursor + hdr.type_cnt * 6)
        .ok_or_else(|| "truncated TZif ttinfo entries".to_owned())?;

    let mut types = Vec::with_capacity(hdr.type_cnt);
    let (chunks, _) = ttinfo_bytes.as_chunks::<6>();
    for chunk in chunks {
        let gmtoff_secs = i32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let is_dst = chunk[4] != 0;
        types.push(TzifTypeInfo { gmtoff_secs, is_dst });
    }

    Ok(TzifZone {
        transitions,
        transition_types,
        types,
        posix_footer: None,
    })
}

impl PosixTzRule {
    /// Parses a POSIX TZ string (RFC 8536 §3.3 / POSIX.1-2017).
    ///
    /// # Errors
    /// Returns an error string when abbreviations, offsets, or transition rules are invalid.
    pub fn parse(input: &str) -> Result<Self, String> {
        let bytes = input.as_bytes();
        let mut pos = parse_posix_abbr(bytes, 0)?;
        let (std_offset_secs, next_pos) = parse_posix_offset(bytes, pos)?;
        pos = next_pos;

        if pos == bytes.len() {
            return Ok(Self {
                std_offset_secs,
                dst: None,
            });
        }

        // DST section present
        pos = parse_posix_abbr(bytes, pos)?;
        let dst_offset_secs = if bytes.get(pos).is_some_and(|&b| b != b',') {
            let (off, after_off) = parse_posix_offset(bytes, pos)?;
            pos = after_off;
            off
        } else {
            std_offset_secs.saturating_add(3600)
        };

        if bytes.get(pos) != Some(&b',') {
            return Err(format!("missing DST transition rules in POSIX TZ {input:?}"));
        }
        pos += 1;
        let rest_bytes = bytes
            .get(pos..)
            .ok_or_else(|| format!("missing DST transition rules in POSIX TZ {input:?}"))?;
        let rest = std::str::from_utf8(rest_bytes)
            .map_err(|_| "non-UTF8 POSIX TZ transition rule".to_owned())?;
        let Some((start_raw, end_raw)) = rest.split_once(',') else {
            return Err(format!("missing end rule in POSIX TZ {input:?}"));
        };
        if end_raw.contains(',') {
            return Err(format!("unexpected extra comma in POSIX TZ {input:?}"));
        }

        let start_rule = parse_posix_transition(start_raw)?;
        let end_rule = parse_posix_transition(end_raw)?;

        Ok(Self {
            std_offset_secs,
            dst: Some((dst_offset_secs, start_rule, end_rule)),
        })
    }

    /// Evaluates active UTC offset in seconds (east positive) at `utc_secs`.
    #[must_use]
    pub fn offset_secs_at(&self, utc_secs: i64) -> i32 {
        let Some((dst_offset_secs, start_rule, end_rule)) = self.dst else {
            return self.std_offset_secs;
        };

        // Determine approximate UTC year and scan adjacent years [y-1, y+1] so boundary
        // transitions (including negative/24+/Dec31/Jan1 times) are exact.
        let approx_days = utc_secs.div_euclid(86_400);
        let (approx_year, _, _) = civil_from_days(approx_days);

        let mut transitions = Vec::with_capacity(6);
        for year in [approx_year - 1, approx_year, approx_year + 1] {
            let start_local_secs = start_rule.local_wall_seconds_in_year(year);
            let start_utc = start_local_secs - i64::from(self.std_offset_secs);
            transitions.push((start_utc, dst_offset_secs));

            let end_local_secs = end_rule.local_wall_seconds_in_year(year);
            let end_utc = end_local_secs - i64::from(dst_offset_secs);
            transitions.push((end_utc, self.std_offset_secs));
        }

        transitions.sort_by_key(|(utc, _)| *utc);

        let idx = transitions.partition_point(|(utc, _)| *utc <= utc_secs);
        if let Some(&(_, offset)) = idx.checked_sub(1).and_then(|prev| transitions.get(prev)) {
            offset
        } else {
            // Before all transitions in [y-1, y+1]; pick the complement of the first transition.
            if transitions
                .first()
                .is_some_and(|&(_, offset)| offset == dst_offset_secs)
            {
                self.std_offset_secs
            } else {
                dst_offset_secs
            }
        }
    }
}

fn parse_posix_abbr(bytes: &[u8], start: usize) -> Result<usize, String> {
    let Some(&first) = bytes.get(start) else {
        return Err("missing POSIX TZ abbreviation".to_owned());
    };
    if first == b'<' {
        let mut pos = start + 1;
        while let Some(&byte) = bytes.get(pos) {
            if byte == b'>' {
                break;
            }
            if !matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'-') {
                return Err("invalid character inside quoted POSIX TZ abbreviation".to_owned());
            }
            pos += 1;
        }
        if bytes.get(pos) != Some(&b'>') || pos == start + 1 {
            return Err("unterminated or empty quoted POSIX TZ abbreviation".to_owned());
        }
        return Ok(pos + 1);
    }
    let mut pos = start;
    while bytes.get(pos).is_some_and(u8::is_ascii_alphabetic) {
        pos += 1;
    }
    if pos < start + 3 {
        return Err("POSIX TZ unquoted abbreviation must have at least 3 ASCII letters".to_owned());
    }
    Ok(pos)
}

fn parse_posix_offset(bytes: &[u8], mut pos: usize) -> Result<(i32, usize), String> {
    let Some(&first) = bytes.get(pos) else {
        return Err("missing POSIX TZ offset".to_owned());
    };
    // POSIX TZ offset sign is west-positive, so east-positive UTC offset negates it.
    let west_sign = match first {
        b'+' => {
            pos += 1;
            1_i32
        }
        b'-' => {
            pos += 1;
            -1_i32
        }
        _ => 1_i32,
    };
    let (secs, next_pos) = parse_hms_duration(bytes, pos, 167)?;
    Ok((-(west_sign * secs), next_pos))
}

fn parse_hms_duration(bytes: &[u8], start: usize, max_hours: i32) -> Result<(i32, usize), String> {
    let mut pos = start;
    let mut hours = 0_i32;
    let h_start = pos;
    while let Some(&byte) = bytes.get(pos) {
        if !byte.is_ascii_digit() {
            break;
        }
        hours = hours
            .checked_mul(10)
            .and_then(|v| v.checked_add(i32::from(byte - b'0')))
            .ok_or_else(|| "POSIX TZ hour overflow".to_owned())?;
        if hours > max_hours {
            return Err("POSIX TZ hour out of range".to_owned());
        }
        pos += 1;
    }
    if pos == h_start {
        return Err("missing hours in POSIX TZ time".to_owned());
    }
    let mut mins = 0_i32;
    let mut secs = 0_i32;
    if bytes.get(pos) == Some(&b':') {
        pos += 1;
        mins = parse_two_digit_lt60(bytes, &mut pos)?;
        if bytes.get(pos) == Some(&b':') {
            pos += 1;
            secs = parse_two_digit_lt60(bytes, &mut pos)?;
        }
    }
    Ok((hours * 3600 + mins * 60 + secs, pos))
}

fn parse_two_digit_lt60(bytes: &[u8], pos: &mut usize) -> Result<i32, String> {
    let start = *pos;
    let mut val = 0_i32;
    while (*pos - start) < 2
        && let Some(&byte) = bytes.get(*pos)
        && byte.is_ascii_digit()
    {
        val = val * 10 + i32::from(byte - b'0');
        *pos += 1;
    }
    if *pos == start || val >= 60 {
        return Err("invalid minutes/seconds in POSIX TZ".to_owned());
    }
    Ok(val)
}

fn parse_posix_transition(raw: &str) -> Result<PosixTransition, String> {
    let (date_raw, time_raw) = match raw.split_once('/') {
        Some((d, t)) => (d, Some(t)),
        None => (raw, None),
    };

    let date = if let Some(rest) = date_raw.strip_prefix('M') {
        let mut parts = rest.split('.');
        let month: u32 = parts
            .next()
            .and_then(|v| v.parse().ok())
            .filter(|&m| (1..=12).contains(&m))
            .ok_or_else(|| format!("invalid month in POSIX rule {raw:?}"))?;
        let week: u32 = parts
            .next()
            .and_then(|v| v.parse().ok())
            .filter(|&w| (1..=5).contains(&w))
            .ok_or_else(|| format!("invalid week in POSIX rule {raw:?}"))?;
        let weekday: u8 = parts
            .next()
            .and_then(|v| v.parse().ok())
            .filter(|&d| d <= 6)
            .ok_or_else(|| format!("invalid weekday in POSIX rule {raw:?}"))?;
        if parts.next().is_some() {
            return Err(format!("trailing components in POSIX rule {raw:?}"));
        }
        PosixRuleDate::MonthWeekDay {
            month,
            week,
            weekday,
        }
    } else if let Some(j) = date_raw.strip_prefix('J') {
        let day: u16 = j
            .parse()
            .ok()
            .filter(|&d| (1..=365).contains(&d))
            .ok_or_else(|| format!("invalid Jn day in POSIX rule {raw:?}"))?;
        PosixRuleDate::JulianNoLeap(day)
    } else {
        let day: u16 = date_raw
            .parse()
            .ok()
            .filter(|&d| d <= 365)
            .ok_or_else(|| format!("invalid Julian day in POSIX rule {raw:?}"))?;
        PosixRuleDate::JulianZeroBased(day)
    };

    let time_secs = if let Some(t) = time_raw {
        let tb = t.as_bytes();
        let (sign, start) = match tb.first() {
            Some(b'+') => (1_i32, 1),
            Some(b'-') => (-1_i32, 1),
            _ => (1_i32, 0),
        };
        let (dur, end_pos) = parse_hms_duration(tb, start, 167)?;
        if end_pos != tb.len() {
            return Err(format!("trailing characters in POSIX time {raw:?}"));
        }
        sign * dur
    } else {
        2 * 3600
    };

    Ok(PosixTransition { date, time_secs })
}

impl PosixTransition {
    fn local_wall_seconds_in_year(self, year: i64) -> i64 {
        let jan1_days = days_from_civil(year, 1, 1);
        let day_in_epoch = match self.date {
            PosixRuleDate::JulianZeroBased(n) => jan1_days + i64::from(n),
            PosixRuleDate::JulianNoLeap(j) => {
                // J60 is always March 1 regardless of leap year.
                let mut offset = i64::from(j - 1);
                if is_leap_year(year) && j >= 60 {
                    offset += 1;
                }
                jan1_days + offset
            }
            PosixRuleDate::MonthWeekDay {
                month,
                week,
                weekday,
            } => {
                let first_day = days_from_civil(year, month, 1);
                // Unix epoch weekday with Sunday = 0 .. Saturday = 6.
                let first_sun0 = (first_day + 4).rem_euclid(7);
                let target_sun0 = i64::from(weekday);
                let first_match = first_day + (target_sun0 - first_sun0).rem_euclid(7);
                if week == 5 {
                    let dim = i64::from(days_in_month(year, month));
                    let month_end = first_day + dim - 1;
                    let mut candidate = first_match;
                    while candidate + 7 <= month_end {
                        candidate += 7;
                    }
                    candidate
                } else {
                    first_match + i64::from(week - 1) * 7
                }
            }
        };
        day_in_epoch * 86_400 + i64::from(self.time_secs)
    }
}

/// Howard Hinnant proleptic Gregorian `days_from_civil` (days since 1970-01-01).
#[must_use]
pub const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse proleptic Gregorian mapping from Unix days to `(year, month 1..=12, day 1..=31)`.
#[must_use]
pub const fn civil_from_days(days: i64) -> (i64, u32, u32) {
    const fn non_negative_i64_to_u32(value: i64) -> u32 {
        if value <= 0 {
            0
        } else if value > u32::MAX as i64 {
            u32::MAX
        } else {
            let [b0, b1, b2, b3, ..] = value.to_le_bytes();
            u32::from_le_bytes([b0, b1, b2, b3])
        }
    }
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (
        year,
        non_negative_i64_to_u32(m),
        non_negative_i64_to_u32(d),
    )
}

#[must_use]
const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

#[must_use]
const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tz_iana_data::{IANA_POSIX_ZONES, WINDOWS_TZ_TO_POSIX};

    #[test]
    fn embedded_tables_are_strictly_sorted_for_binary_search() {
        for pair in IANA_POSIX_ZONES.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "IANA table out of order: {:?} vs {:?}",
                pair[0].0,
                pair[1].0
            );
            PosixTzRule::parse(pair[0].1)
                .unwrap_or_else(|err| panic!("bad embedded POSIX for {}: {err}", pair[0].0));
        }
        if let Some(last) = IANA_POSIX_ZONES.last() {
            PosixTzRule::parse(last.1)
                .unwrap_or_else(|err| panic!("bad embedded POSIX for {}: {err}", last.0));
        }

        for pair in WINDOWS_TZ_TO_POSIX.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "Windows TZ table out of order: {:?} vs {:?}",
                pair[0].0,
                pair[1].0
            );
            PosixTzRule::parse(pair[0].1)
                .unwrap_or_else(|err| panic!("bad Windows POSIX for {}: {err}", pair[0].0));
        }
    }

    #[test]
    fn validates_time_window_syntax_and_boundaries() {
        assert!(TimeWindowRule::parse(None, "09:00", "09:00", Some("UTC")).is_err());
        assert!(TimeWindowRule::parse(None, "24:00", "01:00", Some("UTC")).is_err());
        assert!(TimeWindowRule::parse(None, "09:00", "18:00", Some("Mars/Olympus")).is_err());
        assert!(TimeWindowRule::parse(None, "09:00", "18:00", Some("../etc/passwd")).is_err());
        assert!(TimeWindowRule::parse(None, "09:00", "18:00", Some("-00:00")).is_err());
        assert!(TimeWindowRule::parse(Some(&[]), "09:00", "18:00", Some("UTC")).is_err());
        assert!(
            TimeWindowRule::parse(
                Some(&["mon".to_owned(), "MON".to_owned()]),
                "09:00",
                "18:00",
                Some("UTC"),
            )
            .is_err()
        );

        let tw = TimeWindowRule::parse(
            Some(&["Mon".to_owned(), "fri".to_owned()]),
            "09:00",
            "18:00",
            Some("+08:00"),
        )
        .expect("valid timeWindow");

        // 2026-11-30 is Monday. 09:00 +08:00 == 01:00 UTC.
        let mon_0859_utc = (days_from_civil(2026, 11, 30) * 86_400 + 59 * 60) * 1000;
        let mon_0900_utc = (days_from_civil(2026, 11, 30) * 86_400 + 3600) * 1000;
        let mon_1759_utc = (days_from_civil(2026, 11, 30) * 86_400 + 9 * 3600 + 59 * 60) * 1000;
        let mon_1800_utc = (days_from_civil(2026, 11, 30) * 86_400 + 10 * 3600) * 1000;
        assert!(!tw.matches_unix_ms(mon_0859_utc));
        assert!(tw.matches_unix_ms(mon_0900_utc));
        assert!(tw.matches_unix_ms(mon_1759_utc));
        assert!(!tw.matches_unix_ms(mon_1800_utc));

        // Cross-midnight window Fri 22:00..02:00 matches Friday 23:30 and Saturday 01:59, not Saturday 02:00.
        let cross = TimeWindowRule::parse(
            Some(&["fri".to_owned()]),
            "22:00",
            "02:00",
            Some("Asia/Shanghai"),
        )
        .expect("cross midnight window");
        // 2026-12-04 is Friday. 22:00 CST (+08) = 14:00 UTC.
        let fri_2200_cst = (days_from_civil(2026, 12, 4) * 86_400 + 14 * 3600) * 1000;
        // 2026-12-05 is Saturday 01:59 CST = Friday 17:59 UTC.
        let sat_0159_cst = (days_from_civil(2026, 12, 4) * 86_400 + 17 * 3600 + 59 * 60) * 1000;
        let sat_0200_cst = (days_from_civil(2026, 12, 4) * 86_400 + 18 * 3600) * 1000;
        let thu_2300_cst = (days_from_civil(2026, 12, 3) * 86_400 + 15 * 3600) * 1000;
        assert!(cross.matches_unix_ms(fri_2200_cst));
        assert!(cross.matches_unix_ms(sat_0159_cst));
        assert!(!cross.matches_unix_ms(sat_0200_cst));
        assert!(!cross.matches_unix_ms(thu_2300_cst));
    }

    #[test]
    fn evaluates_dst_transitions_and_windows_registry() {
        let ny = TimeZoneSpec::parse("America/New_York").expect("New_York exists");
        // 2026-03-08: US DST springs forward at 02:00 EST (07:00 UTC) from -5h to -4h.
        let before_spring = days_from_civil(2026, 3, 8) * 86_400 + 6 * 3600 + 59 * 60;
        let at_spring = days_from_civil(2026, 3, 8) * 86_400 + 7 * 3600;
        assert_eq!(ny.offset_secs_at(before_spring), -5 * 3600);
        assert_eq!(ny.offset_secs_at(at_spring), -4 * 3600);

        // Southern hemisphere: Sydney switches from AEDT (+11h) to AEST (+10h) on first Sunday of April (2026-04-05 03:00 AEDT = 2026-04-04 16:00 UTC).
        let syd = TimeZoneSpec::parse("Australia/Sydney").expect("Sydney exists");
        let before_fall = days_from_civil(2026, 4, 4) * 86_400 + 15 * 3600 + 59 * 60;
        let at_fall = days_from_civil(2026, 4, 4) * 86_400 + 16 * 3600;
        assert_eq!(syd.offset_secs_at(before_fall), 11 * 3600);
        assert_eq!(syd.offset_secs_at(at_fall), 10 * 3600);

        let reg_sample = "\
HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation\r\n\
    Bias    REG_DWORD    0xfffffe20\r\n\
    StandardBias    REG_DWORD    0x0\r\n\
    DaylightBias    REG_DWORD    0xffffffc4\r\n\
    TimeZoneKeyName    REG_SZ    China Standard Time\r\n\
    DynamicDaylightTimeDisabled    REG_DWORD    0x0\r\n";
        let win_tz = parse_windows_tz_registry_output(reg_sample).expect("windows registry tz");
        assert_eq!(win_tz.offset_secs_at(0), 8 * 3600);
    }

    #[test]
    fn parses_minimal_tzif_v2_stream() {
        // Minimal TZif2 payload with 1 transition at t=1000 switching from +01:00 to +02:00.
        let mut blob = Vec::new();
        let write_hdr = |buf: &mut Vec<u8>, ver: u8, timecnt: u32, typecnt: u32| {
            buf.extend_from_slice(b"TZif");
            buf.push(ver);
            buf.extend_from_slice(&[0_u8; 15]);
            buf.extend_from_slice(&0_u32.to_be_bytes());
            buf.extend_from_slice(&0_u32.to_be_bytes());
            buf.extend_from_slice(&0_u32.to_be_bytes());
            buf.extend_from_slice(&timecnt.to_be_bytes());
            buf.extend_from_slice(&typecnt.to_be_bytes());
            buf.extend_from_slice(&4_u32.to_be_bytes());
        };
        // v1 compatibility block (0 transitions, 1 type, 4 char)
        write_hdr(&mut blob, b'2', 0, 1);
        blob.extend_from_slice(&3600_i32.to_be_bytes());
        blob.push(0);
        blob.push(0);
        blob.extend_from_slice(b"CET\0");

        // v2 block: 1 transition at t=1000 to type 1 (+7200)
        write_hdr(&mut blob, b'2', 1, 2);
        blob.extend_from_slice(&1000_i64.to_be_bytes());
        blob.push(1);
        blob.extend_from_slice(&3600_i32.to_be_bytes());
        blob.push(0);
        blob.push(0);
        blob.extend_from_slice(&7200_i32.to_be_bytes());
        blob.push(1);
        blob.push(0);
        blob.extend_from_slice(b"CET\0");
        blob.extend_from_slice(b"\nCET-1CEST,M3.5.0,M10.5.0/3\n");

        let parsed = TzifZone::parse(&blob).expect("valid tzif2");
        assert_eq!(parsed.offset_secs_at(999), 3600);
        // After t=1000 (1970-01-01 00:16:40 UTC), beyond transitions[0] falls back to POSIX footer.
        let winter_2026 = days_from_civil(2026, 1, 15) * 86_400;
        let summer_2026 = days_from_civil(2026, 7, 15) * 86_400;
        assert_eq!(parsed.offset_secs_at(winter_2026), 3600);
        assert_eq!(parsed.offset_secs_at(summer_2026), 7200);
    }
}
