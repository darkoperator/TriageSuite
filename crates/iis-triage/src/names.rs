//! Which days an IIS access-log file name can cover.
//!
//! IIS names rollover files `u_exYYMMDD.log` (daily), `u_exYYMMDDHH.log`
//! (hourly), `u_exYYMM.log` (monthly) and the ANSI `ex...` variants. The name
//! alone lets a run with a time range skip a file that cannot hold a row in
//! range. A wrong "outside" answer loses evidence, so every doubtful name is
//! treated as unknown and never skipped.

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveTime, Utc};
use triage_core::timestamp::TimeRange;

/// First and last day the file name may cover, before the safety margin.
/// `None`: not an access-log name, or coverage unknown.
///
/// 8 digits are one hour of one day, 6 digits a whole month (the day part is
/// not trusted, YYMM decides), 4 digits a whole month. Two-digit years are
/// 20YY. Matching is case-insensitive and ignores directory components.
pub fn access_log_coverage(file_name: &str) -> Option<(NaiveDate, NaiveDate)> {
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    let lower = base.to_ascii_lowercase();
    let stem = lower.strip_suffix(".log")?;
    let digits = stem
        .strip_prefix("u_ex")
        .or_else(|| stem.strip_prefix("ex"))?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<u32> { digits.get(range)?.parse().ok() };
    match digits.len() {
        4 | 6 => month_span(num(0..2)?, num(2..4)?),
        8 => {
            if num(6..8)? > 23 {
                return None;
            }
            let day = NaiveDate::from_ymd_opt(2000 + num(0..2)? as i32, num(2..4)?, num(4..6)?)?;
            Some((day, day))
        }
        _ => None,
    }
}

fn month_span(yy: u32, month: u32) -> Option<(NaiveDate, NaiveDate)> {
    let first = NaiveDate::from_ymd_opt(2000 + yy as i32, month, 1)?;
    let next = if month == 12 {
        NaiveDate::from_ymd_opt(first.year() + 1, 1, 1)?
    } else {
        NaiveDate::from_ymd_opt(first.year(), month + 1, 1)?
    };
    Some((first, next.pred_opt()?))
}

/// True only when the name's coverage is known and, widened by one day each
/// side, cannot overlap `range`.
pub fn name_outside_range(file_name: &str, range: &TimeRange) -> bool {
    let Some((first, last)) = access_log_coverage(file_name) else {
        return false;
    };
    let (Some(from_day), Some(to_day)) = (first.pred_opt(), last.succ_opt()) else {
        return false;
    };
    let from: DateTime<Utc> = from_day.and_time(NaiveTime::MIN).and_utc();
    let to: DateTime<Utc> = to_day.and_time(NaiveTime::MIN).and_utc() + Duration::days(1)
        - Duration::milliseconds(1);
    !range.overlaps(from, to)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(y: i32, m: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, day).unwrap()
    }

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn daily_name_covers_its_month() {
        assert_eq!(
            access_log_coverage("u_ex261202.log"),
            Some((d(2026, 12, 1), d(2026, 12, 31)))
        );
    }

    #[test]
    fn hourly_name_covers_its_day() {
        assert_eq!(
            access_log_coverage("u_ex26120214.log"),
            Some((d(2026, 12, 2), d(2026, 12, 2)))
        );
    }

    #[test]
    fn monthly_name_covers_its_month() {
        assert_eq!(
            access_log_coverage("u_ex2612.log"),
            Some((d(2026, 12, 1), d(2026, 12, 31)))
        );
        assert_eq!(
            access_log_coverage("ex2602.log"),
            Some((d(2026, 2, 1), d(2026, 2, 28)))
        );
    }

    #[test]
    fn name_rule_is_case_insensitive() {
        assert_eq!(
            access_log_coverage("U_EX261202.LOG"),
            access_log_coverage("u_ex261202.log")
        );
        assert!(access_log_coverage("U_EX261202.LOG").is_some());
    }

    #[test]
    fn unknown_names_have_no_coverage() {
        for n in [
            "httperr1.log",
            "u_ex.log",
            "u_ex26120.log",
            "u_ex261302.log",
            "u_ex260002.log",
            "foo.log",
        ] {
            assert_eq!(access_log_coverage(n), None, "{n}");
        }
    }

    #[test]
    fn outside_uses_one_day_margin() {
        let from = |s| TimeRange {
            start: Some(at(s)),
            end: None,
        };
        assert!(!name_outside_range("u_ex261202.log", &from("2027-01-01T00:00:00Z")));
        assert!(name_outside_range("u_ex261202.log", &from("2027-01-02T00:00:00Z")));
        assert!(!name_outside_range("u_ex26120214.log", &from("2026-12-03T12:00:00Z")));
        assert!(name_outside_range("u_ex26120214.log", &from("2026-12-04T00:00:01Z")));
    }

    #[test]
    fn end_only_range() {
        let to = |s| TimeRange {
            start: None,
            end: Some(at(s)),
        };
        assert!(name_outside_range("u_ex261202.log", &to("2026-11-29T23:59:59Z")));
        assert!(!name_outside_range("u_ex261202.log", &to("2026-11-30T00:00:00Z")));
    }

    #[test]
    fn unknown_names_are_never_outside() {
        let r = TimeRange {
            start: Some(at("2030-01-01T00:00:00Z")),
            end: None,
        };
        assert!(!name_outside_range("httperr1.log", &r));
        assert!(!name_outside_range("", &r));
    }

    #[test]
    fn directory_components_are_ignored() {
        assert_eq!(
            access_log_coverage("W3SVC1\\u_ex26120214.log"),
            Some((d(2026, 12, 2), d(2026, 12, 2)))
        );
        assert_eq!(
            access_log_coverage("a/b/u_ex2612.log"),
            Some((d(2026, 12, 1), d(2026, 12, 31)))
        );
    }

    #[test]
    fn name_reader_is_total() {
        let cases: [(&str, Option<(NaiveDate, NaiveDate)>); 9] = [
            ("", None),
            ("u_ex", None),
            ("u_ex99999999.log", None),
            // invalid day in a 6-digit name: YYMM still decides
            ("u_ex260230.log", Some((d(2026, 2, 1), d(2026, 2, 28)))),
            ("u_ex26023.log", None),
            ("u_exé61202.log", None),
            ("u_ex-1-1-1.log", None),
            // Feb 30 in an hourly name is an invalid day: unknown
            ("u_ex26023014.log", None),
            // hour 24 is not a valid hour: unknown
            ("u_ex26120224.log", None),
        ];
        for (name, want) in cases {
            assert_eq!(access_log_coverage(name), want, "{name:?}");
        }
    }
}
