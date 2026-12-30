use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

#[cfg(feature = "zones")]
pub mod zone;

/// Seconds between 1601-01-01 (FILETIME epoch) and 1970-01-01 (Unix epoch).
const FILETIME_UNIX_OFFSET_SECS: i64 = 11_644_473_600;

/// Microseconds between 1601-01-01 (FILETIME / WebKit epoch) and 1970-01-01.
const WEBKIT_UNIX_OFFSET_MICROS: i64 = FILETIME_UNIX_OFFSET_SECS * 1_000_000;

/// FILETIME for 9999-12-31T23:59:59.9999999Z (.NET DateTime.MaxValue).
/// Anything later cannot be a real Windows timestamp and cannot be
/// rendered as plain 4-digit-year ISO 8601; it is treated as unset.
const FILETIME_MAX: u64 = 2_650_467_743_999_999_999;

/// A UTC timestamp with 100-nanosecond precision, serialized as ISO 8601
/// terminated by `Z` with exactly seven fractional digits (spec section 3.4).
/// `None` represents an unset/invalid/sentinel source value and serializes
/// as JSON null / empty CSV field. The implementation never invents a
/// timestamp or substitutes the epoch for an unset value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinTimestamp(Option<DateTime<Utc>>);

impl WinTimestamp {
    pub fn none() -> Self {
        WinTimestamp(None)
    }

    pub fn is_none(&self) -> bool {
        self.0.is_none()
    }

    /// The instant, or `None` when unset.
    pub fn datetime(&self) -> Option<DateTime<Utc>> {
        self.0
    }

    /// From a file-system time (`std::fs::Metadata::created` and friends),
    /// at full nanosecond precision. A time before 1970 borrows a second so
    /// the nanoseconds stay non-negative; anything `from_unix_nanos` cannot
    /// hold (before 1601, after 9999) maps to None.
    pub fn from_system_time(t: std::time::SystemTime) -> Self {
        match t.duration_since(std::time::SystemTime::UNIX_EPOCH) {
            Ok(d) => match i64::try_from(d.as_secs()) {
                Ok(secs) => Self::from_unix_nanos(secs, d.subsec_nanos()),
                Err(_) => WinTimestamp(None),
            },
            Err(e) => {
                let d = e.duration();
                let Ok(secs) = i64::try_from(d.as_secs()) else {
                    return WinTimestamp(None);
                };
                match d.subsec_nanos() {
                    0 => Self::from_unix_nanos(secs.saturating_neg(), 0),
                    n => Self::from_unix_nanos(
                        secs.saturating_neg().saturating_sub(1),
                        1_000_000_000 - n,
                    ),
                }
            }
        }
    }

    /// From Windows FILETIME (100ns ticks since 1601-01-01). 0 is the
    /// conventional "unset" sentinel and maps to None, as does any value
    /// outside chrono's representable range.
    pub fn from_filetime(ft: u64) -> Self {
        if ft == 0 {
            return WinTimestamp(None);
        }
        if ft > FILETIME_MAX {
            return WinTimestamp(None);
        }
        let secs = (ft / 10_000_000) as i64 - FILETIME_UNIX_OFFSET_SECS;
        let nanos = ((ft % 10_000_000) * 100) as u32;
        WinTimestamp(DateTime::from_timestamp(secs, nanos))
    }

    /// From Unix epoch seconds. Values before -11_644_473_600 (1601-01-01,
    /// the FILETIME epoch — no Windows artifact predates it) or after
    /// 253_402_300_799 (9999-12-31T23:59:59Z) are out-of-range and map to
    /// None.
    pub fn from_unix(secs: i64) -> Self {
        if !(-FILETIME_UNIX_OFFSET_SECS..=253_402_300_799).contains(&secs) {
            return WinTimestamp(None);
        }
        WinTimestamp(DateTime::from_timestamp(secs, 0))
    }

    /// From Unix epoch seconds plus sub-second nanoseconds (full precision,
    /// e.g. converted from a `std::time::SystemTime`). Same bounds policy as
    /// `from_unix`: before 1601-01-01 or after 9999-12-31T23:59:59 maps to
    /// None. `nanos` beyond 999_999_999 is invalid and also maps to None.
    pub fn from_unix_nanos(secs: i64, nanos: u32) -> Self {
        if !(-FILETIME_UNIX_OFFSET_SECS..=253_402_300_799).contains(&secs) {
            return WinTimestamp(None);
        }
        WinTimestamp(DateTime::from_timestamp(secs, nanos))
    }

    /// From a WebKit/Chrome timestamp: microseconds since 1601-01-01 UTC, i.e.
    /// `base::Time::ToDeltaSinceWindowsEpoch().InMicroseconds()`. This is the
    /// FILETIME epoch with a 1000x coarser tick, used by Chromium's
    /// `urls.last_visit_time`, `visits.visit_time`, `downloads.*_time`,
    /// `cookies.*_utc`, `logins.date_*`, and the `date_added` fields in
    /// `Bookmarks`/`Preferences` JSON.
    ///
    /// 0 is Chromium's universal "unset" sentinel and maps to None, as does any
    /// negative value (it would predate the epoch) or anything out of range.
    pub fn from_webkit_micros(micros: i64) -> Self {
        if micros <= 0 {
            return WinTimestamp(None);
        }
        // micros > 0, so this cannot underflow.
        Self::from_unix_micros_allowing_zero(micros - WEBKIT_UNIX_OFFSET_MICROS)
    }

    /// From Mozilla PRTime: microseconds since 1970-01-01 UTC. Used by
    /// `moz_places.last_visit_date`, `moz_historyvisits.visit_date`,
    /// `moz_cookies.creationTime`/`lastAccessed`, `moz_formhistory.firstUsed`/
    /// `lastUsed`, and `moz_bookmarks.dateAdded`/`lastModified`.
    ///
    /// 0 maps to None (Firefox's "never"); same bounds policy as `from_unix`.
    pub fn from_unix_micros(micros: i64) -> Self {
        if micros == 0 {
            return WinTimestamp(None);
        }
        Self::from_unix_micros_allowing_zero(micros)
    }

    /// From Unix epoch milliseconds. Used by Firefox `logins.json`
    /// (`timeCreated`/`timeLastUsed`/`timePasswordChanged`), `extensions.json`
    /// (`installDate`/`updateDate`), and `moz_places_metadata`.
    ///
    /// 0 maps to None; same bounds policy as `from_unix`.
    pub fn from_unix_millis(millis: i64) -> Self {
        if millis == 0 {
            return WinTimestamp(None);
        }
        // Euclidean, not truncating: for -1 ms the answer is
        // 1969-12-31T23:59:59.999, and truncating division would instead give
        // secs = 0 with a negative remainder, which is not representable.
        let secs = millis.div_euclid(1_000);
        let nanos = (millis.rem_euclid(1_000) as u32) * 1_000_000;
        Self::from_unix_nanos(secs, nanos)
    }

    /// Shared microsecond split, without the zero-sentinel check. Private so
    /// that each public constructor applies its own sentinel policy exactly
    /// once, and so the range check stays solely in `from_unix_nanos`.
    fn from_unix_micros_allowing_zero(micros: i64) -> Self {
        let secs = micros.div_euclid(1_000_000);
        let nanos = (micros.rem_euclid(1_000_000) as u32) * 1_000;
        Self::from_unix_nanos(secs, nanos)
    }
}

// ---------------------------------------------------------------------------
// Shared FILETIME decoding for the `chrono`-based callers
//
// Every RECmd plugin used to carry its own copy of these three functions,
// byte-identical across ~25 files. A decode rule that is copy-pasted is a
// decode rule that gets corrected in one place and left wrong in twenty-four,
// so they live here and the plugins import them.
// ---------------------------------------------------------------------------

/// A Windows FILETIME expressed in 100ns ticks since 1601-01-01 UTC.
///
/// Takes `i128` so both representations pass unchanged: registry values read
/// as `i64` and `$MFT`/artifact fields read as `u64`. A negative tick count is
/// not a time — it is a misread field — and maps to `None` rather than to a
/// plausible-looking pre-1601 instant. Anything past 9999-12-31 maps to `None`
/// for the same reason and because it cannot be rendered with a 4-digit year.
///
/// Tick 0 is *not* treated as unset here: callers differ (Chromium's 0 means
/// "never", a registry LastWrite of 0 means the 1601 epoch), so each applies
/// its own sentinel policy before calling. `WinTimestamp::from_filetime` is the
/// variant that maps 0 to absent.
pub fn filetime_to_datetime(ticks: i128) -> Option<DateTime<Utc>> {
    if ticks < 0 || ticks > FILETIME_MAX as i128 {
        return None;
    }
    let secs = i64::try_from(ticks / 10_000_000).ok()? - FILETIME_UNIX_OFFSET_SECS;
    // ticks >= 0, so the remainder is non-negative and the cast cannot wrap.
    let nanos = u32::try_from((ticks % 10_000_000) * 100).ok()?;
    DateTime::from_timestamp(secs, nanos)
}

/// The suite's standard rendering: ISO 8601 UTC, 7 fractional digits, `Z`.
pub fn dt_to_iso8601(dt: DateTime<Utc>) -> String {
    WinTimestamp::from_unix_nanos(dt.timestamp(), dt.timestamp_subsec_nanos()).to_string()
}

/// The clock, now, in the suite's standard rendering (`dt_to_iso8601`).
/// For machine-readable event times; the run manifest keeps its own
/// `manifest::now_iso`.
pub fn now_utc_iso8601() -> String {
    dt_to_iso8601(Utc::now())
}

/// A `SystemTime` (a file's mtime, the clock) as a UTC instant. `None` when it
/// falls outside the range `WinTimestamp::from_unix_nanos` accepts (before
/// 1601-01-01 or after 9999-12-31), never a panic: chrono's own
/// `From<SystemTime>` panics on out-of-range values, and an mtime is whatever
/// the filesystem says it is.
pub fn system_time_to_datetime(t: std::time::SystemTime) -> Option<DateTime<Utc>> {
    let (secs, nanos) = match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(after) => (i64::try_from(after.as_secs()).ok()?, after.subsec_nanos()),
        Err(before) => {
            let before = before.duration();
            let whole = i64::try_from(before.as_secs()).ok()?;
            match before.subsec_nanos() {
                0 => (whole.checked_neg()?, 0),
                n => (whole.checked_neg()?.checked_sub(1)?, 1_000_000_000 - n),
            }
        }
    };
    WinTimestamp::from_unix_nanos(secs, nanos).0
}

/// Whole days from `earlier` to `later`, truncated toward zero (negative when
/// `later` is the earlier one). `None` when either is out of range for
/// `system_time_to_datetime`.
pub fn whole_days_between(
    earlier: std::time::SystemTime,
    later: std::time::SystemTime,
) -> Option<i64> {
    let earlier = system_time_to_datetime(earlier)?;
    let later = system_time_to_datetime(later)?;
    Some(later.signed_duration_since(earlier).num_days())
}

/// RECmd's literal `yyyy-MM-dd HH:mm:ss.fffffff` (UTC, no zone marker), which
/// is C#'s `.ToString("yyyy-MM-dd HH:mm:ss.fffffff")`.
///
/// Required verbatim for timestamps embedded in free-text columns
/// (`ValueData`/`ValueData2`/detail cells): the compat harness normalizes only
/// standalone timestamp columns, so an embedded one must match byte for byte.
/// chrono has no `%.7f`, hence the explicit 100ns tick formatting.
pub fn dt_to_recmd_literal(dt: DateTime<Utc>) -> String {
    let ticks = dt.timestamp_subsec_nanos() / 100;
    format!("{}.{:07}", dt.format("%Y-%m-%d %H:%M:%S"), ticks)
}

/// Ticks between 0001-01-01 (the .NET `DateTime` epoch) and 1601-01-01 (the
/// FILETIME epoch).
const DOTNET_FILETIME_OFFSET_TICKS: i128 = 504_911_232_000_000_000;

/// .NET `DateTime.MaxValue.Ticks` (9999-12-31T23:59:59.9999999).
const DOTNET_MAX_TICKS: i128 = 3_155_378_975_999_999_999;

/// .NET `DateTime` ticks (100ns since 0001-01-01 UTC) as an instant: C#'s
/// `new DateTimeOffset(ticks, TimeSpan.Zero)`. `None` outside
/// `0..=DateTime.MaxValue.Ticks`, where .NET throws.
///
/// Unlike [`filetime_to_datetime`] this reaches back before 1601: MFTECmd
/// renders version-1 GUID times (from 1582) through it.
pub fn dotnet_ticks_to_datetime(ticks: i128) -> Option<DateTime<Utc>> {
    if !(0..=DOTNET_MAX_TICKS).contains(&ticks) {
        return None;
    }
    let unix_ticks =
        ticks - DOTNET_FILETIME_OFFSET_TICKS - i128::from(FILETIME_UNIX_OFFSET_SECS) * 10_000_000;
    let secs = i64::try_from(unix_ticks.div_euclid(10_000_000)).ok()?;
    let nanos = u32::try_from(unix_ticks.rem_euclid(10_000_000) * 100).ok()?;
    DateTime::from_timestamp(secs, nanos)
}

/// .NET ticks straight to the RECmd literal form. `None` on any tick count
/// [`dotnet_ticks_to_datetime`] rejects.
pub fn dotnet_ticks_to_recmd_literal(ticks: i128) -> Option<String> {
    dotnet_ticks_to_datetime(ticks).map(dt_to_recmd_literal)
}

/// Seconds between 0001-01-01 and 1970-01-01.
const DOTNET_UNIX_OFFSET_SECS: i128 = 62_135_596_800;

/// C#'s `DateTimeOffset.FromUnixTimeSeconds(secs)`: `None` outside years 1
/// to 9999 (`-62_135_596_800..=253_402_300_799`), where .NET throws.
///
/// Unlike [`WinTimestamp::from_unix`] this reaches back before 1601, as .NET
/// does: AmcacheTriage's old-format `LinkDate` renders whatever .NET accepts.
pub fn dotnet_unix_seconds_to_datetime(secs: i64) -> Option<DateTime<Utc>> {
    dotnet_ticks_to_datetime((i128::from(secs) + DOTNET_UNIX_OFFSET_SECS) * 10_000_000)
}

/// The suite's ISO 8601 rendering (7 fractional digits, `Z`) for any instant
/// .NET's `DateTimeOffset` can hold: years 1 to 9999. `None` outside them.
///
/// [`dt_to_iso8601`] goes through `WinTimestamp`, which stops at 1601; this
/// one reaches back to year 1, for values .NET decodes and prints there
/// (`FromUnixTimeSeconds`). Inside 1601..=9999 the two agree.
pub fn dotnet_dt_to_iso8601(dt: DateTime<Utc>) -> Option<String> {
    if !(1..=9999).contains(&dt.year()) {
        return None;
    }
    let ticks = dt.timestamp_subsec_nanos() / 100;
    Some(format!("{}.{:07}Z", dt.format("%Y-%m-%dT%H:%M:%S"), ticks))
}

/// C#'s `DateTimeOffset.FromUnixTimeSeconds(secs)` in the RECmd literal
/// form. `None` outside years 1 to 9999, where .NET throws.
pub fn dotnet_unix_seconds_to_recmd_literal(secs: i64) -> Option<String> {
    dotnet_unix_seconds_to_datetime(secs).map(dt_to_recmd_literal)
}

/// FILETIME ticks straight to the RECmd literal form. `None` on any tick count
/// [`filetime_to_datetime`] rejects.
pub fn filetime_to_recmd_literal(ticks: i128) -> Option<String> {
    filetime_to_datetime(ticks).map(dt_to_recmd_literal)
}

/// An unset timestamp. Spelled out rather than derived so it is unmistakable
/// that the default is "absent", never the 1601 or 1970 epoch — the same rule
/// the constructors follow for their zero sentinels.
impl Default for WinTimestamp {
    fn default() -> Self {
        WinTimestamp(None)
    }
}

impl fmt::Display for WinTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            None => Ok(()),
            Some(dt) => {
                let ticks = dt.timestamp_subsec_nanos() / 100;
                write!(f, "{}.{:07}Z", dt.format("%Y-%m-%dT%H:%M:%S"), ticks)
            }
        }
    }
}

impl serde::Serialize for WinTimestamp {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            None => s.serialize_none(),
            Some(_) => s.serialize_str(&self.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// `time`-crate ISO 8601 helpers
//
// The suite's standard rendering for Windows timestamps that carry 100ns
// precision: `yyyy-MM-ddTHH:mm:ss.fffffffZ` (7 fractional digits, trailing Z).
// `WinTimestamp` above is the `chrono`-based equivalent used by the ESE-derived
// tools (SRUM/SUM/WxT); these helpers serve the `time`-crate parsers (EvtxTriage,
// MFTriage) so the format and FILETIME math live in exactly one place rather
// than being copy-pasted per crate.
//
// NOTE: unlike `WinTimestamp::from_filetime`, `filetime_to_iso8601` renders a 0
// tick value as the 1601 epoch (not "absent"); callers that treat 0 as empty
// must guard before calling. This preserves the historical MFTriage behavior.
// ---------------------------------------------------------------------------

/// ISO 8601 UTC with 7 fractional digits and a trailing `Z`.
pub const ISO8601_UTC: &[time::format_description::FormatItem<'_>] = time::macros::format_description!(
    "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:7]Z"
);

/// Render a `time::OffsetDateTime` as ISO 8601 UTC (7 fractional digits, `Z`).
pub fn format_iso8601(dt: time::OffsetDateTime) -> String {
    dt.format(ISO8601_UTC).unwrap_or_default()
}

/// Convert a Windows FILETIME (100ns ticks since 1601-01-01) to an ISO 8601 UTC
/// string. Callers pass `filetime as i128` (matching both the `i64` USN-journal
/// and `u64` $MFT representations exactly). Returns `None` only when the instant
/// is outside the representable range.
pub fn filetime_to_iso8601(filetime_ticks: i128) -> Option<String> {
    const FILETIME_UNIX_EPOCH_DELTA_SECS: i128 = 11_644_473_600;
    const NANOS_PER_SEC: i128 = 1_000_000_000;
    const NANOS_PER_FILETIME_TICK: i128 = 100;
    let unix_nanos =
        filetime_ticks * NANOS_PER_FILETIME_TICK - FILETIME_UNIX_EPOCH_DELTA_SECS * NANOS_PER_SEC;
    Some(format_iso8601(
        time::OffsetDateTime::from_unix_timestamp_nanos(unix_nanos).ok()?,
    ))
}

/// An inclusive UTC time window for a run. A missing bound is unbounded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeRange {
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
}

/// Parse an RFC 3339 timestamp to UTC. Empty or unparseable text is `None`.
pub fn parse_rfc3339_utc(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

impl TimeRange {
    /// Build a range from the `--sd`/`--ed` flag values (RFC 3339). The error
    /// text names the offending flag, or both when `--ed` precedes `--sd`.
    pub fn from_flags(sd: Option<&str>, ed: Option<&str>) -> Result<TimeRange, String> {
        let bound = |flag: &str, v: Option<&str>| {
            v.map(|v| parse_rfc3339_utc(v).ok_or_else(|| format!("invalid {flag} date: {v}")))
                .transpose()
        };
        let range = TimeRange {
            start: bound("--sd", sd)?,
            end: bound("--ed", ed)?,
        };
        if let (Some(s), Some(e)) = (range.start, range.end) {
            if e < s {
                return Err("--ed is before --sd".into());
            }
        }
        Ok(range)
    }

    pub fn is_unbounded(&self) -> bool {
        self.start.is_none() && self.end.is_none()
    }

    /// `start <= ts <= end`, a missing bound always satisfied.
    pub fn contains(&self, ts: DateTime<Utc>) -> bool {
        self.start.is_none_or(|s| ts >= s) && self.end.is_none_or(|e| ts <= e)
    }

    /// Like `contains`, but an undated record (`None`) is kept.
    pub fn keeps(&self, ts: Option<DateTime<Utc>>) -> bool {
        ts.is_none_or(|t| self.contains(t))
    }

    /// Whether the closed interval `[from, to]` intersects this range.
    pub fn overlaps(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> bool {
        self.start.is_none_or(|s| to >= s) && self.end.is_none_or(|e| from <= e)
    }

    /// Whether every instant of `other` lies in `self` (a missing bound is
    /// infinite).
    pub fn covers(&self, other: &TimeRange) -> bool {
        let start_ok = match (self.start, other.start) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(a), Some(b)) => a <= b,
        };
        let end_ok = match (self.end, other.end) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(a), Some(b)) => a >= b,
        };
        start_ok && end_ok
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn from_flags_cases() {
        assert!(TimeRange::from_flags(None, None).unwrap().is_unbounded());
        let r = TimeRange::from_flags(Some("2026-04-23T00:00:00Z"), Some("2026-04-24T00:00:00Z"))
            .unwrap();
        assert!(r.start.is_some() && r.end.is_some());
        let e = TimeRange::from_flags(Some("yesterday"), None).unwrap_err();
        assert!(e.contains("--sd") && e.contains("yesterday"), "{e}");
        let e = TimeRange::from_flags(None, Some("")).unwrap_err();
        assert!(e.contains("--ed"), "{e}");
        let e = TimeRange::from_flags(Some("2026-04-24T00:00:00Z"), Some("2026-04-23T00:00:00Z"))
            .unwrap_err();
        assert!(e.contains("--sd") && e.contains("--ed"), "{e}");
    }

    use super::*;

    fn at(h: u32, m: u32, s: u32) -> DateTime<Utc> {
        use chrono::TimeZone;
        Utc.with_ymd_and_hms(2026, 1, 1, h, m, s).unwrap()
    }

    fn range(start: Option<DateTime<Utc>>, end: Option<DateTime<Utc>>) -> TimeRange {
        TimeRange { start, end }
    }

    #[test]
    fn range_is_inclusive_at_both_ends() {
        let r = range(Some(at(10, 0, 0)), Some(at(12, 0, 0)));
        assert!(r.contains(at(10, 0, 0)));
        assert!(r.contains(at(12, 0, 0)));
        assert!(!r.contains(at(9, 59, 59)));
        assert!(!r.contains(at(12, 0, 1)));
    }

    #[test]
    fn missing_bounds_are_unbounded() {
        use chrono::TimeZone;
        let far = Utc.with_ymd_and_hms(2099, 1, 1, 0, 0, 0).unwrap();
        assert!(range(Some(at(10, 0, 0)), None).contains(far));
        let d = TimeRange::default();
        assert!(d.is_unbounded());
        assert!(d.contains(far) && d.contains(at(0, 0, 0)));
    }

    #[test]
    fn undated_is_kept() {
        let r = range(Some(at(10, 0, 0)), Some(at(12, 0, 0)));
        assert!(r.keeps(None));
        assert!(r.keeps(Some(at(11, 0, 0))));
        assert!(!r.keeps(Some(at(13, 0, 0))));
    }

    #[test]
    fn overlap_is_closed() {
        let r = range(Some(at(10, 0, 0)), Some(at(12, 0, 0)));
        assert!(r.overlaps(at(12, 0, 0), at(13, 0, 0)));
        assert!(!r.overlaps(at(12, 0, 1), at(13, 0, 0)));
        assert!(r.overlaps(at(8, 0, 0), at(10, 0, 0)));
        assert!(!r.overlaps(at(8, 0, 0), at(9, 59, 59)));
    }

    #[test]
    fn covers_treats_missing_bound_as_infinite() {
        let any = TimeRange::default();
        let bounded = range(Some(at(11, 0, 0)), Some(at(12, 0, 0)));
        assert!(any.covers(&bounded));
        assert!(any.covers(&any));
        let from10 = range(Some(at(10, 0, 0)), None);
        assert!(from10.covers(&bounded));
        assert!(!from10.covers(&any));
        let closed = range(Some(at(10, 0, 0)), Some(at(12, 0, 0)));
        assert!(!closed.covers(&range(None, Some(at(11, 0, 0)))));
    }

    #[test]
    fn range_round_trips_through_serde() {
        let r = range(Some(at(10, 0, 0)), None);
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<TimeRange>(&json).unwrap(), r);
    }

    /// A `SystemTime` `secs` seconds from the epoch, or `None` where the
    /// platform's `SystemTime` cannot represent it.
    fn system_time(secs: i64) -> Option<std::time::SystemTime> {
        let magnitude = std::time::Duration::from_secs(secs.unsigned_abs());
        if secs >= 0 {
            std::time::UNIX_EPOCH.checked_add(magnitude)
        } else {
            std::time::UNIX_EPOCH.checked_sub(magnitude)
        }
    }

    /// The clock in the suite's rendering, bracketed by two readings of the
    /// same clock so the assertion cannot race a second boundary.
    #[test]
    fn now_utc_iso8601_is_the_suite_rendering_of_the_clock() {
        let before = chrono::Utc::now();
        let now = now_utc_iso8601();
        let after = chrono::Utc::now();
        assert_eq!(now.len(), 28, "{now}");
        assert!(now.ends_with('Z'), "{now}");
        assert_eq!(&now[19..20], ".", "{now}");
        let parsed = chrono::DateTime::parse_from_rfc3339(&now)
            .unwrap_or_else(|e| panic!("{now}: {e}"))
            .with_timezone(&chrono::Utc);
        assert!(
            before - chrono::Duration::microseconds(1) <= parsed,
            "{now}"
        );
        assert!(parsed <= after, "{now}");
    }

    #[test]
    fn system_time_to_datetime_is_total() {
        use triage_testkit::boundary::{assert_total, EXTREME_I64};
        assert_total("timestamp::system_time_to_datetime", EXTREME_I64, |secs| {
            system_time(secs).map(system_time_to_datetime)
        });
        assert_total("timestamp::whole_days_between", EXTREME_I64, |secs| {
            system_time(secs).map(|t| whole_days_between(std::time::UNIX_EPOCH, t))
        });
    }

    #[test]
    fn system_time_to_datetime_keeps_subsecond_precision_on_both_sides_of_the_epoch() {
        let after = std::time::UNIX_EPOCH + std::time::Duration::new(1_737_619_867, 939_003_300);
        assert_eq!(
            dt_to_iso8601(system_time_to_datetime(after).unwrap()),
            "2025-01-23T08:11:07.9390033Z"
        );
        // Half a second before the epoch is 1969-12-31T23:59:59.5, not -0.5 s
        // folded onto the wrong second.
        let before = std::time::UNIX_EPOCH - std::time::Duration::from_millis(500);
        assert_eq!(
            dt_to_iso8601(system_time_to_datetime(before).unwrap()),
            "1969-12-31T23:59:59.5000000Z"
        );
    }

    #[test]
    fn whole_days_between_truncates() {
        let day = std::time::Duration::from_secs(86_400);
        let t0 = std::time::UNIX_EPOCH + day * 20_000;
        assert_eq!(whole_days_between(t0, t0 + day * 31), Some(31));
        assert_eq!(
            whole_days_between(t0, t0 + day * 30 - std::time::Duration::from_secs(1)),
            Some(29)
        );
        assert_eq!(whole_days_between(t0 + day * 2, t0), Some(-2));
    }

    #[test]
    fn filetime_renders_iso8601_utc_with_seven_fractional_digits() {
        // 2025-01-23T08:11:07.9390033Z as FILETIME (100ns ticks since 1601-01-01)
        // (1737619867 + 11644473600) * 10_000_000 + 9_390_033
        let ft: u64 = 133_820_934_679_390_033;
        let ts = WinTimestamp::from_filetime(ft);
        assert_eq!(ts.to_string(), "2025-01-23T08:11:07.9390033Z");
    }

    #[test]
    fn filetime_to_iso8601_renders_full_100ns_precision() {
        // Shared `time`-based path: same instant the MFTriage/USN tests assert,
        // proving the consolidated helper matches the old per-crate formatters.
        assert_eq!(
            filetime_to_iso8601(134_214_381_591_095_084).as_deref(),
            Some("2026-04-23T17:15:59.1095084Z"),
        );
    }

    #[test]
    fn filetime_to_iso8601_out_of_range_is_none() {
        // The realistic upper bound a caller can produce: a u64::MAX FILETIME
        // cast to i128 (as the $MFT/USN call sites do). It is far beyond year
        // 9999, so the datetime is out of range -> None, matching the previous
        // per-crate behavior. (i128::MAX itself is not a valid input — it would
        // overflow the *100 tick conversion; real ticks come from i64/u64.)
        assert_eq!(filetime_to_iso8601(u64::MAX as i128), None);
        assert_eq!(filetime_to_iso8601(i64::MAX as i128), None);
    }

    #[test]
    fn zero_filetime_is_none_and_renders_empty() {
        let ts = WinTimestamp::from_filetime(0);
        assert!(ts.is_none());
        assert_eq!(ts.to_string(), "");
    }

    #[test]
    fn unix_seconds_render_with_zero_fraction() {
        let ts = WinTimestamp::from_unix(1_700_000_000);
        assert_eq!(ts.to_string(), "2023-11-14T22:13:20.0000000Z");
    }

    #[test]
    fn unix_nanos_preserve_subsecond_precision() {
        let ts = WinTimestamp::from_unix_nanos(1_700_000_000, 123_456_789);
        // 123_456_789 ns = 1_234_567 ticks (truncated to 100ns precision)
        assert_eq!(ts.to_string(), "2023-11-14T22:13:20.1234567Z");
        // zero nanos behaves exactly like from_unix
        assert_eq!(
            WinTimestamp::from_unix_nanos(1_700_000_000, 0),
            WinTimestamp::from_unix(1_700_000_000)
        );
        // bounds match from_unix: pre-1601 and post-9999 are None
        assert!(WinTimestamp::from_unix_nanos(-11_644_473_601, 0).is_none());
        assert!(WinTimestamp::from_unix_nanos(253_402_300_800, 0).is_none());
        assert_eq!(
            WinTimestamp::from_unix_nanos(253_402_300_799, 999_999_999).to_string(),
            "9999-12-31T23:59:59.9999999Z"
        );
        // invalid nanos (>= 2 seconds' worth) is None, never a wrong time
        assert!(WinTimestamp::from_unix_nanos(0, 2_000_000_000).is_none());
    }

    #[test]
    fn out_of_range_values_are_none() {
        assert!(WinTimestamp::from_filetime(u64::MAX).is_none());
        assert!(WinTimestamp::from_filetime(FILETIME_MAX + 1).is_none());
        // max valid FILETIME renders as a plain 4-digit year
        assert_eq!(
            WinTimestamp::from_filetime(FILETIME_MAX).to_string(),
            "9999-12-31T23:59:59.9999999Z"
        );
        assert!(WinTimestamp::from_unix(253_402_300_800).is_none());
        assert!(WinTimestamp::from_unix(-11_644_473_601).is_none());
        // FILETIME epoch itself is valid
        assert_eq!(
            WinTimestamp::from_unix(-11_644_473_600).to_string(),
            "1601-01-01T00:00:00.0000000Z"
        );
    }

    #[test]
    fn serializes_as_string_or_null() {
        #[derive(serde::Serialize)]
        struct Row {
            t: WinTimestamp,
        }
        let some = Row {
            t: WinTimestamp::from_unix(0),
        };
        let none = Row {
            t: WinTimestamp::none(),
        };
        assert_eq!(
            serde_json::to_string(&some).unwrap(),
            r#"{"t":"1970-01-01T00:00:00.0000000Z"}"#
        );
        assert_eq!(serde_json::to_string(&none).unwrap(), r#"{"t":null}"#);
    }

    #[test]
    fn none_is_bare_empty_csv_cell_and_json_null() {
        #[derive(serde::Serialize)]
        struct Row {
            #[serde(rename = "A")]
            a: u32,
            #[serde(rename = "Ts")]
            ts: WinTimestamp,
            #[serde(rename = "B")]
            b: u32,
        }
        let row = Row {
            a: 1,
            ts: WinTimestamp::none(),
            b: 2,
        };
        let mut buf = Vec::new();
        {
            let mut w = csv::Writer::from_writer(&mut buf);
            w.serialize(&row).unwrap();
            w.flush().unwrap();
        }
        assert_eq!(String::from_utf8(buf).unwrap(), "A,Ts,B\n1,,2\n");
        assert_eq!(
            serde_json::to_string(&row).unwrap(),
            r#"{"A":1,"Ts":null,"B":2}"#
        );
        // Some(_) round-trips through CSV intact
        let row2 = Row {
            a: 1,
            ts: WinTimestamp::from_unix(0),
            b: 2,
        };
        let mut buf2 = Vec::new();
        {
            let mut w = csv::Writer::from_writer(&mut buf2);
            w.serialize(&row2).unwrap();
            w.flush().unwrap();
        }
        assert_eq!(
            String::from_utf8(buf2).unwrap(),
            "A,Ts,B\n1,1970-01-01T00:00:00.0000000Z,2\n"
        );
    }

    #[test]
    fn webkit_micros_match_a_known_chrome_timestamp() {
        // Unix 1_700_000_000s expressed on the 1601 epoch in microseconds.
        assert_eq!(
            WinTimestamp::from_webkit_micros(13_344_473_600_000_000).to_string(),
            "2023-11-14T22:13:20.0000000Z"
        );
        // Sub-second precision survives, unlike SQLECmd's `datetime(...)` maps.
        assert_eq!(
            WinTimestamp::from_webkit_micros(13_344_473_600_123_456).to_string(),
            "2023-11-14T22:13:20.1234560Z"
        );
    }

    #[test]
    fn webkit_one_microsecond_is_just_past_the_1601_epoch() {
        assert_eq!(
            WinTimestamp::from_webkit_micros(1).to_string(),
            "1601-01-01T00:00:00.0000010Z"
        );
    }

    #[test]
    fn webkit_zero_and_negative_are_none() {
        assert!(WinTimestamp::from_webkit_micros(0).is_none());
        assert!(WinTimestamp::from_webkit_micros(-1).is_none());
    }

    #[test]
    fn prtime_micros_round_trip_and_zero_is_none() {
        assert_eq!(
            WinTimestamp::from_unix_micros(1_700_000_000_123_456).to_string(),
            "2023-11-14T22:13:20.1234560Z"
        );
        assert!(WinTimestamp::from_unix_micros(0).is_none());
        assert_eq!(
            WinTimestamp::from_unix_micros(1_700_000_000_000_000),
            WinTimestamp::from_unix(1_700_000_000)
        );
    }

    #[test]
    fn unix_millis_round_trip_and_zero_is_none() {
        assert_eq!(
            WinTimestamp::from_unix_millis(1_700_000_000_123).to_string(),
            "2023-11-14T22:13:20.1230000Z"
        );
        assert!(WinTimestamp::from_unix_millis(0).is_none());
        assert_eq!(
            WinTimestamp::from_unix_millis(1_700_000_000_000),
            WinTimestamp::from_unix(1_700_000_000)
        );
    }

    /// Regression: truncating division would give secs = 0 with a negative
    /// remainder here, which is not representable as (secs, nanos).
    #[test]
    fn negative_sub_second_values_floor_correctly() {
        assert_eq!(
            WinTimestamp::from_unix_micros(-1).to_string(),
            "1969-12-31T23:59:59.9999990Z"
        );
        assert_eq!(
            WinTimestamp::from_unix_millis(-1).to_string(),
            "1969-12-31T23:59:59.9990000Z"
        );
    }

    #[test]
    fn out_of_range_values_are_none_for_every_epoch() {
        for extreme in [i64::MAX, i64::MIN] {
            assert!(WinTimestamp::from_webkit_micros(extreme).is_none());
            assert!(WinTimestamp::from_unix_micros(extreme).is_none());
            assert!(WinTimestamp::from_unix_millis(extreme).is_none());
        }
    }

    /// File-system times (the `Source*` columns of LE/JLE/PE/RFC): full
    /// nanosecond precision, pre-1970 times included, out-of-range unset.
    #[test]
    fn system_time_keeps_nanoseconds_on_both_sides_of_1970() {
        use std::time::{Duration, SystemTime};
        let at = |t: SystemTime| WinTimestamp::from_system_time(t).to_string();
        assert_eq!(at(SystemTime::UNIX_EPOCH), "1970-01-01T00:00:00.0000000Z");
        assert_eq!(
            at(SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_700)),
            "2023-11-14T22:13:20.1234567Z"
        );
        assert_eq!(
            at(SystemTime::UNIX_EPOCH - Duration::new(1, 500_000_000)),
            "1969-12-31T23:59:58.5000000Z"
        );
        assert_eq!(
            at(SystemTime::UNIX_EPOCH - Duration::from_secs(86_400)),
            "1969-12-31T00:00:00.0000000Z"
        );
        // Before 1601: unset, as every other constructor.
        let before_1601 = SystemTime::UNIX_EPOCH
            .checked_sub(Duration::from_secs(FILETIME_UNIX_OFFSET_SECS as u64 + 1));
        if let Some(t) = before_1601 {
            assert_eq!(WinTimestamp::from_system_time(t), WinTimestamp::none());
        }
    }

    #[test]
    fn dotnet_ticks_cover_the_whole_dotnet_range() {
        let literal = dotnet_ticks_to_recmd_literal;
        assert_eq!(literal(0).as_deref(), Some("0001-01-01 00:00:00.0000000"));
        // The Gregorian start version-1 GUID times count from.
        assert_eq!(
            literal(499_163_040_000_000_000).as_deref(),
            Some("1582-10-15 00:00:00.0000000")
        );
        assert_eq!(
            literal(DOTNET_FILETIME_OFFSET_TICKS + 133_820_934_679_390_033).as_deref(),
            Some("2025-01-23 08:11:07.9390033")
        );
        assert_eq!(
            literal(DOTNET_MAX_TICKS).as_deref(),
            Some("9999-12-31 23:59:59.9999999")
        );
        assert_eq!(literal(-1), None);
        assert_eq!(literal(DOTNET_MAX_TICKS + 1), None);
        let unix = dotnet_unix_seconds_to_recmd_literal;
        assert_eq!(unix(0).as_deref(), Some("1970-01-01 00:00:00.0000000"));
        assert_eq!(
            unix(1_600_000_000).as_deref(),
            Some("2020-09-13 12:26:40.0000000")
        );
        assert_eq!(
            unix(-62_135_596_800).as_deref(),
            Some("0001-01-01 00:00:00.0000000")
        );
        assert_eq!(
            unix(253_402_300_799).as_deref(),
            Some("9999-12-31 23:59:59.0000000")
        );
        assert_eq!(unix(-62_135_596_801), None);
        assert_eq!(unix(253_402_300_800), None);
    }

    #[test]
    fn dotnet_dt_to_iso8601_reaches_year_one_and_agrees_with_dt_to_iso8601() {
        let year_one = dotnet_unix_seconds_to_datetime(-62_135_596_800).unwrap();
        assert_eq!(
            dotnet_dt_to_iso8601(year_one).as_deref(),
            Some("0001-01-01T00:00:00.0000000Z")
        );
        let last = dotnet_ticks_to_datetime(DOTNET_MAX_TICKS).unwrap();
        assert_eq!(
            dotnet_dt_to_iso8601(last).as_deref(),
            Some("9999-12-31T23:59:59.9999999Z")
        );
        let modern = DateTime::from_timestamp(1_700_000_000, 123_456_789).unwrap();
        assert_eq!(dotnet_dt_to_iso8601(modern), Some(dt_to_iso8601(modern)));
        // Outside .NET's range (year 0 and before, year 10000 and after).
        let year_zero = DateTime::from_timestamp(-62_135_596_801, 0).unwrap();
        assert_eq!(dotnet_dt_to_iso8601(year_zero), None);
        let year_10000 = DateTime::from_timestamp(253_402_300_800, 0).unwrap();
        assert_eq!(dotnet_dt_to_iso8601(year_10000), None);
    }
}
