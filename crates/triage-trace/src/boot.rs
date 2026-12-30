//! Boot boundaries. Logon and process IDs are reused after a restart, so
//! every key that uses one also carries the boot.

use crate::RawEvent;
use chrono::{DateTime, TimeDelta, Utc};

/// Start-up events closer than this to a boundary belong to it.
const SAME_BOOT: TimeDelta = TimeDelta::seconds(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Boot {
    /// How many boundaries lie at or before the time.
    pub index: u32,
    /// False before the first live `System` record, and in a hole between two
    /// `System` logs: records that are gone may have held a boundary.
    pub certain: bool,
}

/// Whether two times fall in one boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameBoot {
    Yes,
    /// A boundary lies between them.
    No,
    /// No boundary is known, but `System` records that are gone or unread
    /// could have held one.
    Unknown,
}

/// The boots of one host.
#[derive(Debug, Clone, Default)]
pub struct BootMap {
    boundaries: Vec<DateTime<Utc>>,
    first_system: Option<DateTime<Utc>>,
    /// Times strictly inside one of these are covered by no `System` log.
    holes: Vec<(DateTime<Utc>, DateTime<Utc>)>,
    /// What each `System` file spans, damaged or not.
    spans: Vec<(DateTime<Utc>, DateTime<Utc>)>,
    /// Times strictly inside one of these are next to what was read of a
    /// damaged file, and no intact one covers them.
    unread: Vec<(DateTime<Utc>, DateTime<Utc>)>,
    /// What damaged `System` files span.
    damaged: Vec<(DateTime<Utc>, DateTime<Utc>)>,
    /// A damaged `System` file had no readable span.
    damaged_anywhere: bool,
}

impl BootMap {
    /// `events` are one host's, in any order.
    pub fn from_events(events: &[RawEvent]) -> BootMap {
        let mut starts: Vec<_> = events
            .iter()
            .filter(|e| is_start(e))
            .map(|e| e.time)
            .collect();
        starts.sort_unstable();
        let mut boundaries: Vec<DateTime<Utc>> = Vec::new();
        for time in starts {
            if boundaries
                .last()
                .is_none_or(|&last| time.signed_duration_since(last) > SAME_BOOT)
            {
                boundaries.push(time);
            }
        }
        // A recovered record is left over from earlier: evidence that what it
        // reports happened, so a recovered start is a boundary above, but not
        // that the log still covers that time. It can be far older than the
        // live log, with boots lost in between.
        let first_system = events
            .iter()
            .filter(|e| !e.recovered && e.channel.eq_ignore_ascii_case("System"))
            .map(|e| e.time)
            .min();
        BootMap {
            boundaries,
            first_system,
            holes: Vec::new(),
            spans: Vec::new(),
            unread: Vec::new(),
            damaged: Vec::new(),
            damaged_anywhere: false,
        }
    }

    /// [`BootMap::from_events`], taking what the `System` log covers from
    /// `spans`, the first and last record of each `System` file, because
    /// `events` holds only some of its records.
    pub fn with_system_spans(
        events: &[RawEvent],
        spans: &[(DateTime<Utc>, DateTime<Utc>)],
    ) -> BootMap {
        let mut spans = spans.to_vec();
        spans.sort_unstable();
        let mut holes = Vec::new();
        let mut covered_to = None;
        for &(first, last) in &spans {
            if let Some(end) = covered_to.filter(|&end| end < first) {
                holes.push((end, first));
            }
            covered_to = covered_to.max(Some(last));
        }
        BootMap {
            first_system: spans.first().map(|&(first, _)| first),
            holes,
            spans,
            ..BootMap::from_events(events)
        }
    }

    /// Records the `System` files that had an error or skipped data, each
    /// with the span of what was read from it, if anything was. Such a file
    /// could have held anything on either side of its span, up to where an
    /// intact file's records take over.
    pub fn with_damaged(mut self, files: &[Option<(DateTime<Utc>, DateTime<Utc>)>]) -> BootMap {
        self.damaged.extend(files.iter().flatten());
        self.damaged_anywhere |= files.iter().any(Option::is_none);
        let mut intact = self.spans.clone();
        for span in &self.damaged {
            if let Some(found) = intact.iter().position(|s| s == span) {
                intact.swap_remove(found);
            }
        }
        for &(first, last) in &self.damaged {
            let earlier = intact.iter().filter(|s| s.0 < first);
            let from = earlier.map(|s| s.1).max();
            let later = intact.iter().filter(|s| s.1 > last);
            let to = later.map(|s| s.0).min();
            let zones = [
                (from.unwrap_or(DateTime::<Utc>::MIN_UTC), first),
                (last, to.unwrap_or(DateTime::<Utc>::MAX_UTC)),
            ];
            self.unread.extend(zones.iter().filter(|(a, b)| a < b));
        }
        self
    }

    /// Whether `a` and `b`, in either order, fall in one boot. A link that
    /// rests on a logon or process ID is exact only on `Yes`.
    pub fn same_boot(&self, a: DateTime<Utc>, b: DateTime<Utc>) -> SameBoot {
        let (from, to) = (a.min(b), a.max(b));
        if self.at(from).index != self.at(to).index {
            return SameBoot::No;
        }
        let lost = self.damaged_anywhere
            || self.first_system.is_none_or(|first| from < first)
            || self
                .holes
                .iter()
                .chain(&self.unread)
                .any(|&(s, e)| s < to && from < e)
            || self.damaged.iter().any(|&(s, e)| s <= to && from <= e);
        if lost {
            SameBoot::Unknown
        } else {
            SameBoot::Yes
        }
    }

    pub fn at(&self, t: DateTime<Utc>) -> Boot {
        let passed = self.boundaries.partition_point(|&b| b <= t);
        Boot {
            index: u32::try_from(passed).unwrap_or(u32::MAX),
            certain: self.first_system.is_some_and(|first| first <= t)
                && !self.holes.iter().any(|&(from, to)| from < t && t < to),
        }
    }
}

/// Written when Windows starts: 6008 reports, at start-up, that the previous
/// shutdown was unexpected. 6006 is a shutdown, so it is not one.
fn is_start(e: &RawEvent) -> bool {
    let system = e.channel.eq_ignore_ascii_case("System");
    match e.event_id {
        4608 => e.channel.eq_ignore_ascii_case("Security"),
        // Other providers use ID 12 too.
        12 => system && e.provider == "Microsoft-Windows-Kernel-General",
        6005 | 6008 => system,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::ev;
    use crate::RawEvent;
    use chrono::{DateTime, Utc};
    use triage_core::timestamp::parse_rfc3339_utc;

    fn at(map: &BootMap, clock: &str) -> Boot {
        map.at(time(clock))
    }

    fn time(clock: &str) -> DateTime<Utc> {
        parse_rfc3339_utc(&format!("2026-03-11T{clock}Z")).unwrap()
    }

    fn event(channel: &str, id: u32, clock: &str) -> RawEvent {
        ev(channel, id, &format!("2026-03-11T{clock}Z"), &[])
    }

    #[test]
    fn the_events_of_one_start_are_one_boundary_at_the_earliest() {
        // Out of order, as events from several files arrive.
        let map = BootMap::from_events(&[
            event("System", 6005, "10:00:40"),
            event("Security", 4608, "10:00:20"),
            event("System", 12, "10:00:00"),
        ]);
        assert_eq!(at(&map, "09:59:00").index, 0);
        assert_eq!(at(&map, "10:00:00").index, 1);
        assert_eq!(at(&map, "10:01:00").index, 1);
    }

    #[test]
    fn starts_more_than_120_seconds_apart_are_two_boundaries() {
        let map = BootMap::from_events(&[
            event("System", 6005, "10:00:00"),
            event("System", 6008, "10:02:00"),
            event("System", 6005, "10:02:01"),
        ]);
        assert_eq!(at(&map, "10:02:00").index, 1);
        assert_eq!(at(&map, "10:02:01").index, 2);
    }

    #[test]
    fn shutdowns_other_ids_and_other_providers_are_not_boots() {
        let mut power = event("System", 12, "11:00:00");
        power.provider = "Microsoft-Windows-UserModePowerService".to_owned();
        let map = BootMap::from_events(&[
            power,
            event("System", 6006, "12:00:00"),
            event("System", 4608, "13:00:00"),
            event("Security", 6005, "14:00:00"),
        ]);
        assert_eq!(at(&map, "15:00:00").index, 0);
    }

    #[test]
    fn a_time_before_the_system_log_starts_is_uncertain() {
        let map = BootMap::from_events(&[
            event("Security", 4608, "08:00:00"),
            event("System", 7045, "09:00:00"),
        ]);
        assert!(!at(&map, "08:59:59").certain);
        assert!(at(&map, "09:00:00").certain);
        assert!(at(&map, "10:00:00").certain);
    }

    #[test]
    fn with_no_boot_or_system_records_everything_is_an_uncertain_boot_0() {
        let map = BootMap::from_events(&[event("Security", 4624, "10:00:00")]);
        assert_eq!(
            at(&map, "11:00:00"),
            Boot {
                index: 0,
                certain: false
            }
        );
    }

    #[test]
    fn a_recovered_system_record_adds_no_certainty() {
        let mut slack = event("System", 7045, "08:00:00");
        slack.recovered = true;
        let map = BootMap::from_events(&[slack, event("System", 7045, "12:00:00")]);
        assert!(!at(&map, "10:00:00").certain);
        assert!(at(&map, "12:00:00").certain);
    }

    #[test]
    fn a_recovered_boot_still_makes_a_boundary() {
        let mut slack = event("System", 6005, "08:00:00");
        slack.recovered = true;
        let map = BootMap::from_events(&[slack]);
        assert_eq!(
            at(&map, "09:00:00"),
            Boot {
                index: 1,
                certain: false
            }
        );
    }

    fn system_map(spans: &[(&str, &str)], damaged: &[Option<(&str, &str)>]) -> BootMap {
        let span = |&(a, b): &(&str, &str)| (time(a), time(b));
        let spans: Vec<_> = spans.iter().map(span).collect();
        let damaged: Vec<_> = damaged.iter().map(|d| d.as_ref().map(span)).collect();
        BootMap::with_system_spans(&[event("System", 6005, "10:00:00")], &spans)
            .with_damaged(&damaged)
    }

    fn same(map: &BootMap, a: &str, b: &str) -> SameBoot {
        assert_eq!(
            map.same_boot(time(a), time(b)),
            map.same_boot(time(b), time(a))
        );
        map.same_boot(time(a), time(b))
    }

    #[test]
    fn a_boundary_between_two_times_is_two_boots() {
        let map = system_map(&[("08:00:00", "12:00:00")], &[]);
        assert_eq!(same(&map, "09:00:00", "11:00:00"), SameBoot::No);
        assert_eq!(same(&map, "09:00:00", "10:00:00"), SameBoot::No);
        assert_eq!(same(&map, "10:00:00", "11:00:00"), SameBoot::Yes);
        assert_eq!(same(&map, "11:00:00", "13:00:00"), SameBoot::Yes);
        // Known to differ even where records are missing.
        assert_eq!(same(&map, "07:00:00", "11:00:00"), SameBoot::No);
    }

    #[test]
    fn lost_system_records_between_two_times_make_it_unknown() {
        let map = system_map(&[("08:00:00", "12:00:00")], &[]);
        assert_eq!(same(&map, "07:00:00", "09:00:00"), SameBoot::Unknown);
        assert_eq!(same(&map, "07:00:00", "07:00:00"), SameBoot::Unknown);
        let hole = system_map(&[("10:30:00", "11:00:00"), ("13:00:00", "14:00:00")], &[]);
        assert_eq!(same(&hole, "11:00:00", "13:00:00"), SameBoot::Unknown);
        assert_eq!(same(&hole, "12:00:00", "12:00:00"), SameBoot::Unknown);
        assert_eq!(same(&hole, "13:00:00", "14:00:00"), SameBoot::Yes);
        let none = system_map(&[], &[]);
        assert_eq!(same(&none, "11:00:00", "11:00:00"), SameBoot::Unknown);
    }

    #[test]
    fn beyond_a_damaged_file_is_unknown_until_an_intact_one_covers_it() {
        // Only the damaged file.
        let map = system_map(
            &[("08:00:00", "12:00:00")],
            &[Some(("08:00:00", "12:00:00"))],
        );
        assert_eq!(same(&map, "13:00:00", "17:00:00"), SameBoot::Unknown);
        assert_eq!(same(&map, "07:00:00", "07:30:00"), SameBoot::Unknown);
        // Intact files on both sides: unknown only between them and it.
        let map = system_map(
            &[
                ("06:00:00", "07:00:00"),
                ("10:30:00", "12:00:00"),
                ("14:00:00", "18:00:00"),
            ],
            &[Some(("10:30:00", "12:00:00"))],
        );
        assert_eq!(same(&map, "06:00:00", "07:00:00"), SameBoot::Yes);
        assert_eq!(same(&map, "07:30:00", "08:00:00"), SameBoot::Unknown);
        assert_eq!(same(&map, "13:00:00", "13:30:00"), SameBoot::Unknown);
        assert_eq!(same(&map, "14:00:00", "18:00:00"), SameBoot::Yes);
        assert_eq!(same(&map, "19:00:00", "20:00:00"), SameBoot::Yes);
    }

    #[test]
    fn a_damaged_system_file_makes_its_span_unknown() {
        let map = system_map(
            &[("08:00:00", "18:00:00")],
            &[Some(("12:00:00", "13:00:00"))],
        );
        assert_eq!(same(&map, "11:00:00", "11:59:59"), SameBoot::Yes);
        assert_eq!(same(&map, "11:00:00", "12:00:00"), SameBoot::Unknown);
        assert_eq!(same(&map, "11:00:00", "14:00:00"), SameBoot::Unknown);
        assert_eq!(same(&map, "14:00:00", "15:00:00"), SameBoot::Yes);
        // With no readable span it could have covered any time.
        let map = system_map(&[("08:00:00", "18:00:00")], &[None]);
        assert_eq!(same(&map, "14:00:00", "15:00:00"), SameBoot::Unknown);
        assert_eq!(same(&map, "09:00:00", "11:00:00"), SameBoot::No);
    }
}
