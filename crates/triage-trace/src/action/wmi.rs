//! WMI: event subscriptions, what other computers did, and the records that
//! only back up a process.

use super::find::Present;
use super::process::Processes;
use super::text::{is_named, one_line, SUMMARY};
use super::{ActionKind, Draft, Finder};
use crate::routine::Own;
use crate::session::clean;
use crate::starts::process_id;
use crate::{RawEvent, SourceRef};
use std::collections::BTreeMap;

/// Adds an action for each subscription and each operation from another
/// computer, and other records to the process they name. Returns how many of those name none that is known.
pub(super) fn wmi(
    finder: &Finder,
    events: &[&RawEvent],
    processes: &Processes,
    drafts: &mut Vec<Draft>,
) -> BTreeMap<u32, usize> {
    let host = finder.host;
    let own = Own::of(host);
    let mut present = Present::new(finder);
    let mut unplaced = BTreeMap::new();
    for e in events {
        let get = |name| clean(e.fields.get(name));
        // A client on another computer has its process ID there.
        let client =
            |field| process_id(get(field)).filter(|_| own.is_called(get("ClientMachine"), e.time));
        let user = finder.user(get("User"));
        let machine = get("ClientMachine");
        let remote = !machine.is_empty() && !own.is_called(machine, e.time);
        if matches!(e.event_id, 5857 | 5858) && !remote {
            let process = if e.event_id == 5857 {
                process_id(get("ProcessID"))
                    .and_then(|pid| processes.running(host, pid, e.time))
                    .filter(|p| is_named(&drafts[p.draft].action.image, get("HostProcess")))
            } else {
                client("ClientProcessId")
                    .and_then(|pid| processes.of_user(finder, drafts, (pid, &user), e.time))
                    .and_then(|(process, compared)| compared.then_some(process))
            };
            match process {
                Some(p) => drafts[p.draft].action.sources.push(SourceRef::of(host, e)),
                None => *unplaced.entry(e.event_id).or_default() += 1,
            }
            continue;
        }

        let mut draft = Draft::new(host, e, ActionKind::Wmi);
        let a = &mut draft.action;
        a.account = get("User").to_owned();
        let (text, summary) = match e.event_id {
            5857 => {
                let provider = get("ProviderName");
                let summary = format!("WMI provider loaded for {machine}: {provider}");
                (provider, summary)
            }
            5858 => {
                let operation = get("Operation");
                let summary = format!("WMI operation from {machine} failed: {operation}");
                (operation, summary)
            }
            5860 => (get("Query"), format!("WMI event query: {}", get("Query"))),
            _ => (
                get("PossibleCause"),
                format!(
                    "WMI subscription: {} for filter {}",
                    get("CONSUMER"),
                    get("ESS")
                ),
            ),
        };
        a.command_line = text.to_owned();
        a.summary = one_line(&summary, SUMMARY);
        a.pid = if remote { None } else { client("Processid") };
        let pid = a.pid;
        draft.link_to_client((pid, ""), &user, (finder, processes, &mut present), drafts);
        drafts.push(draft);
    }
    unplaced
}
