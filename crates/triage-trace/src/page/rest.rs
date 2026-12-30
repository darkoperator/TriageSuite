//! NEXT and GAPS.

use super::logons::Entries;
use super::order::{COMMAND, GAPS, HOSTS};
use super::text::{brief, list, number, Page};
use crate::{NextHost, Trace};
use std::net::IpAddr;

pub(super) fn is_collected(trace: &Trace) -> bool {
    let mut hosts = trace.collected.iter();
    hosts.any(|host| host.eq_ignore_ascii_case(&trace.lead))
}

pub(super) fn next(page: &mut Page, trace: &Trace, entries: &Entries) {
    let next = entries.next(trace);
    let mut text = if trace.next.is_empty() {
        "none found: no other host that was not collected with more than routine contact".to_owned()
    } else {
        let hosts = number(trace.next.len(), "host");
        // Said only where it is so.
        if !next
            .iter()
            .map(|host| &host.name)
            .eq(trace.next.iter().map(|host| &host.name))
        {
            format!(
                "{hosts} to collect, those whose logons did something notable first, then those \
                 most in contact"
            )
        } else {
            format!("{hosts} to collect, those most in contact first")
        }
    };
    if !is_collected(trace) {
        let lead = brief(&trace.lead, COMMAND);
        let first = if trace.lead.parse::<IpAddr>().is_ok() {
            ": find which computers had it at these times"
        } else {
            ", and is the first to collect"
        };
        text = format!("{lead} itself was not collected{first}. Besides it, {text}");
    }
    page.section("NEXT", &text);
    let (shown, cut) = next.split_at(next.len().min(HOSTS));
    for host in shown {
        let NextHost {
            inbound,
            reconnects,
            outbound,
            failed,
            ..
        } = **host;
        let counts = [
            (inbound, "logon", " in from it"),
            (reconnects, "reconnection", " from it"),
            (outbound, "connection", " or tickets to it"),
        ];
        let counts = counts.into_iter().filter(|(count, ..)| *count > 0);
        let mut counts: Vec<String> = counts
            .map(|(count, one, way)| number(count as usize, one) + way)
            .collect();
        if failed > 0 {
            counts.push(format!("{failed} failed"));
        }
        // A host with none of these has its only contact in the note.
        let counts = Some(counts.join(", ")).filter(|counts| !counts.is_empty());
        let note = Some(host.note.clone()).filter(|note| !note.is_empty());
        let parts: Vec<String> = counts.into_iter().chain(note).collect();
        let text = format!("{}: {}", brief(&host.name, COMMAND), parts.join("; "));
        page.text(2, &text);
    }
    if !cut.is_empty() {
        let is_failed = |host: &&&NextHost| {
            host.failed > 0 && host.inbound + host.reconnects + host.outbound == 0
        };
        let failed = cut.iter().filter(is_failed).count();
        let text = format!(
            "+{} more, {failed} of them with failures only (trace.json)",
            cut.len()
        );
        page.text(2, &text);
    }
    if !trace.also_seen.is_empty() {
        let seen = trace.also_seen.iter();
        let seen = seen.map(|(name, count)| format!("{} ({count})", brief(name, COMMAND)));
        let text = format!("also seen, in routine traffic alone: {}", list(seen, HOSTS));
        page.text(2, &text);
    }
    let accounts = ["computer_account_from", "account_like_computer"];
    let named = trace.gaps.iter().filter(|g| accounts.contains(&g.kind));
    let logons: u64 = named.filter_map(|gap| gap.count).sum();
    if logons > 0 {
        let logons = number(
            usize::try_from(logons).unwrap_or(usize::MAX),
            "more routine logon",
        );
        let text =
            format!("GAPS names the addresses of {logons}, of accounts named like a computer's");
        page.text(2, &text);
    }
}

pub(super) fn gaps(page: &mut Page, trace: &Trace, entries: &Entries, all: bool) {
    let text = if trace.gaps.is_empty() {
        "none found".to_owned()
    } else {
        format!(
            "{} things that the evidence cannot show, or to know when reading it",
            trace.gaps.len()
        )
    };
    page.section("GAPS", &text);
    let (shown, cut) = trace.gaps.split_at(trace.gaps.len().min(GAPS));
    for gap in shown {
        let mut text = gap.summary.clone();
        if !gap.basis.is_empty() {
            text += &format!(" ({})", gap.basis);
        }
        page.text(2, &format!("- {text}"));
    }
    if !cut.is_empty() {
        page.text(2, &format!("+{} more (gaps.csv)", cut.len()));
    }
    if !all && !entries.hidden.is_empty() {
        let hidden = entries.hidden.iter();
        let hidden: Vec<String> = hidden
            .map(|(reason, tally)| format!("{reason}: {tally}"))
            .collect();
        let text = format!(
            "hidden as routine (--all shows them): {}",
            hidden.join("; ")
        );
        page.text(2, &text);
    }
}
