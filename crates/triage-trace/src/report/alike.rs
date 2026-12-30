//! One line for logons that were used alike.

use super::files::client;
use super::fold::{plain, said, Said};
use super::{Group, Trace};
use crate::action::programs::is_outside;
use crate::action::text::{file_name, Drive};
use crate::{Action, ActionKind, EdgeState, Method, Partial, Session};
use chrono::{DateTime, Utc};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// How many commands that not all logons have a line gives.
const ODD: usize = 5;

/// Logons of one account from one source in which the same programs ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alike {
    pub host: String,
    /// Those of a logon whose start is not in the logs are those of what ran
    /// in it, joined with `, `.
    pub account: String,
    /// The client's address, with its name when known, or the name it gave. ""
    /// when there is none.
    pub source: String,
    pub remote: bool,
    /// Whether the logs hold their start. When not, `source` is what the
    /// records of shares give, if there are any.
    pub logged: bool,
    /// Whether these are the actions and edges of no known logon at all.
    pub unplaced: bool,
    pub failed: bool,
    pub reconnect: bool,
    /// What is known of them, where no record shows their beginning.
    pub partial: Option<Partial>,
    pub methods: BTreeSet<Method>,
    /// Why all of it is hidden by default.
    pub routine: Option<&'static str>,
    /// How many logons.
    pub count: usize,
    /// How many of them are the other half of an elevated logon: the two are one
    /// logon, or one reconnection.
    pub halves: usize,
    /// When the first began, by the first thing known of it, and when the
    /// last thing known of any was.
    pub first: DateTime<Utc>,
    pub last: DateTime<Utc>,
    /// The programs that ran in each of them: with their folder when that is
    /// outside of \Windows and \Program Files, or two of one name were found.
    pub programs: Vec<String>,
    /// How many different forms their command lines have, over all of them.
    /// See [`super::Listed`].
    pub forms: usize,
    /// How many processes have no command line in the records.
    pub unrecorded: usize,
    /// What else was done in them.
    pub others: BTreeMap<ActionKind, usize>,
    /// How many different texts there are of each kind of action: of a process
    /// the program and its command, of a script all of it. They can differ
    /// where the line does not say so.
    pub different_by_kind: BTreeMap<ActionKind, u32>,
    /// Up to 5 commands, scripts or names that are not in each of its logons,
    /// with the number of logons they are in, those in the fewest first. A page has to print them, and `odd_more`:
    /// how many others there are.
    pub odd: Vec<(String, usize)>,
    pub odd_more: usize,
    /// Where they went on to.
    pub targets: BTreeSet<String>,
    /// How many routine actions and edges are in none of the above.
    pub hidden: usize,
    /// Their indexes in the groups given.
    pub groups: Vec<usize>,
}

/// A kind of action, the program or the name, and the form of the command.
type Item = (ActionKind, String, String);

/// What was done in the logons of a line.
#[derive(Default)]
struct Done {
    /// In how many logons each was, when last, and one text for it.
    items: HashMap<Item, (usize, DateTime<Utc>, String)>,
    /// All texts, but for case and spaces.
    texts: HashSet<(ActionKind, String)>,
}

impl Done {
    fn add(&mut self, a: &Action, path: &str) {
        let Said { name, line, form } = said(a);
        let (item, text) = match a.kind {
            ActionKind::Process if line.is_empty() => (path, a.image.clone()),
            ActionKind::Process => (path, line),
            ActionKind::Script | ActionKind::Wmi if line.is_empty() => (&*name, a.summary.clone()),
            ActionKind::Script | ActionKind::Wmi => (&*name, line),
            _ if line.is_empty() => (&*name, name.clone()),
            _ => (&*name, format!("{name}: {line}")),
        };
        self.texts
            .insert((a.kind, format!("{path}\n{}", plain(&text))));
        let item = (a.kind, item.to_lowercase(), form);
        self.items.insert(item, (1, a.time, text));
    }

    fn merge(&mut self, other: Done) {
        self.texts.extend(other.texts);
        for (item, (count, time, text)) in other.items {
            let known = self.items.entry(item).or_insert((0, time, String::new()));
            known.0 += count;
            if time >= known.1 {
                (known.1, known.2) = (time, text);
            }
        }
    }

    fn finish(self, line: &mut Alike) {
        let is_command = |(kind, _, form): &&Item| *kind == ActionKind::Process && !form.is_empty();
        line.forms = self.items.keys().filter(is_command).count();
        for (kind, _) in self.texts {
            *line.different_by_kind.entry(kind).or_default() += 1;
        }
        let odd = self.items.into_values().filter(|&(n, ..)| n < line.count);
        let mut odd: Vec<_> = odd.collect();
        odd.sort_by(|a, b| (a.0, Reverse(a.1), &a.2).cmp(&(b.0, Reverse(b.1), &b.2)));
        line.odd_more = odd.len().saturating_sub(ODD);
        line.odd = odd
            .into_iter()
            .take(ODD)
            .map(|(n, _, text)| (text, n))
            .collect();
    }
}

/// Two logons with one of these are alike.
#[derive(PartialEq, Eq, Hash)]
struct Key {
    host: String,
    /// In lower case, as records differ in that. So are the programs.
    account: String,
    source: String,
    remote: bool,
    logged: bool,
    unplaced: bool,
    failed: bool,
    reconnect: bool,
    partial: Option<Partial>,
    /// Of a reconnection, the desktop that it is to.
    desktop: Option<(u32, u32)>,
    methods: BTreeSet<Method>,
    /// Of one on the host itself: at its logon screen, in another session, or a
    /// desktop with no record of from where.
    made: (bool, bool, bool),
    routine: Option<&'static str>,
    programs: BTreeSet<String>,
    others: BTreeSet<ActionKind>,
    /// Services, tasks and shares, by name, command and what is new with them.
    named: BTreeSet<(ActionKind, String, String)>,
    targets: BTreeSet<(String, EdgeState)>,
}

/// Puts the logons of one account from one source, by the same means, with the
/// same programs, on one line. So are the services, tasks and shares, and where
/// they went on to. What of the rest is not the same in all is in `odd`, or
/// counted in `odd_more`; numbers alone, only in `different_by_kind`. Each group
/// is in one line, and they are in the order of time.
pub fn alike(trace: &Trace, groups: &[Group]) -> Vec<Alike> {
    let mut lines: Vec<(Alike, Done)> = Vec::new();
    let mut places: HashMap<Key, usize> = HashMap::new();
    for (index, group) in groups.iter().enumerate() {
        let Some((key, one, ran)) = line_of(trace, group) else {
            continue;
        };
        let place = *places.entry(key).or_insert_with(|| {
            lines.push((
                Alike {
                    count: 0,
                    halves: 0,
                    unrecorded: 0,
                    hidden: 0,
                    others: BTreeMap::new(),
                    ..one.clone()
                },
                Done::default(),
            ));
            lines.len() - 1
        });
        let (line, done) = &mut lines[place];
        line.count += 1;
        line.halves += one.halves;
        line.first = line.first.min(one.first);
        line.last = line.last.max(one.last);
        line.unrecorded += one.unrecorded;
        line.hidden += one.hidden;
        for (kind, number) in one.others {
            *line.others.entry(kind).or_default() += number;
        }
        line.groups.push(index);
        done.merge(ran);
    }
    let done = lines.into_iter().map(|(mut line, done)| {
        done.finish(&mut line);
        line
    });
    let mut done: Vec<Alike> = done.collect();
    name_programs(&mut done);
    done.sort_by_key(|line| (line.first, line.groups.first().copied()));
    done
}

/// The line of one group, with what was done in it. `None`
/// for a group with nothing in it.
fn line_of(trace: &Trace, group: &Group) -> Option<(Key, Alike, Done)> {
    let session: Option<&Session> = group.session.and_then(|at| trace.sessions.get(at));
    let actions = group.actions.iter().filter_map(|&at| trace.actions.get(at));
    let edges = group.edges.iter().filter_map(|&at| trace.edges.get(at));
    let starts = session.map(|s| s.start);
    let ran = actions.clone().map(|a| a.time);
    let went = edges.clone().flat_map(|e| [e.first, e.last]);
    let times = starts.into_iter().chain(ran).chain(went);
    let (first, last) = (times.clone().min()?, times.max()?);

    let shown: Vec<&Action> = actions.clone().filter(|a| a.routine.is_none()).collect();
    let went_on: Vec<_> = edges.clone().filter(|e| e.routine.is_none()).collect();
    let hidden = group.actions.len() + group.edges.len() - shown.len() - went_on.len();
    let mut programs: BTreeMap<String, String> = BTreeMap::new();
    let mut done = Done::default();
    let mut named = BTreeSet::new();
    let mut others = BTreeMap::new();
    let mut unrecorded = 0;
    for a in &shown {
        let path = match a.kind {
            ActionKind::Process if a.image.is_empty() => a.summary.clone(),
            ActionKind::Process => a.image.clone(),
            _ => String::new(),
        };
        let lower = path.to_lowercase();
        done.add(a, &lower);
        if a.kind == ActionKind::Process {
            unrecorded += usize::from(a.command_line.trim().is_empty());
            programs.entry(lower).or_insert(path);
            continue;
        }
        *others.entry(a.kind).or_default() += 1;
        let Said { name, form, .. } = said(a);
        let what = match a.kind {
            ActionKind::Service | ActionKind::Task => format!("{form}\n{}", a.run_as),
            // Which files is in `odd`.
            ActionKind::Share => (a.written > 0).to_string(),
            _ => continue,
        };
        named.insert((a.kind, name.to_lowercase(), what.to_lowercase()));
    }
    let account = session.map_or_else(
        || {
            let of_actions = actions.clone().map(|a| &*a.account);
            let all = of_actions.chain(edges.clone().map(|e| &*e.account));
            // A shell is in the group of the session that started it.
            let shells = group.logon.map(|logon| trace.started_in(logon, last));
            let all = all.chain(shells.into_iter().flatten().map(|a| &*a.account));
            let mut names: BTreeMap<String, &str> = BTreeMap::new();
            for name in all.filter(|name| !name.is_empty()) {
                names.entry(name.to_lowercase()).or_insert(name);
            }
            names.into_values().collect::<Vec<_>>().join(", ")
        },
        |s| s.account.clone(),
    );
    let lost = trace.lost_client(group);
    let of_lost = || {
        let known = lost.into_iter().flatten();
        let texts = known.map(|(&ip, host)| crate::session::client(Some(ip), host.as_deref(), ""));
        texts.collect::<Vec<_>>().join(", ")
    };
    let line = Alike {
        host: group.host.clone(),
        account,
        source: session.map_or_else(of_lost, |s| {
            client(s, trace.clients.get(&s.id).map(String::as_str))
        }),
        remote: session.is_some_and(Session::is_remote) || lost.is_some(),
        logged: session.is_some(),
        unplaced: session.is_none() && group.logon.is_none(),
        failed: session.is_some_and(|s| s.failed),
        reconnect: session.is_some_and(|s| s.reconnect),
        partial: session.and_then(|s| s.partial),
        methods: session.map_or_else(BTreeSet::new, |s| s.methods.clone()),
        routine: if !shown.is_empty() || !went_on.is_empty() {
            None
        } else if let Some(s) = session {
            s.routine
        } else {
            actions
                .clone()
                .find_map(|a| a.routine)
                .or_else(|| edges.clone().find_map(|e| e.routine))
        },
        count: 1,
        halves: session.map_or(0, |s| usize::from(s.is_second_half)),
        first,
        last,
        programs: programs.values().cloned().collect(),
        forms: 0,
        unrecorded,
        others,
        different_by_kind: BTreeMap::new(),
        odd: Vec::new(),
        odd_more: 0,
        targets: went_on.iter().map(|e| e.to.to_string()).collect(),
        hidden,
        groups: Vec::new(),
    };
    let key = Key {
        host: line.host.clone(),
        account: line.account.to_lowercase(),
        source: line.source.to_lowercase(),
        remote: line.remote,
        logged: line.logged,
        unplaced: line.unplaced,
        failed: line.failed,
        reconnect: line.reconnect,
        partial: line.partial,
        desktop: session
            .filter(|s| s.reconnect)
            .and_then(|s| Some((s.boot, s.desktop?))),
        methods: line.methods.clone(),
        made: session.map_or((false, false, false), |s| {
            (s.at_screen, s.made_in.is_some(), s.is_unsourced_desktop())
        }),
        routine: line.routine,
        programs: programs.into_keys().collect(),
        others: line.others.keys().copied().collect(),
        named,
        targets: went_on
            .iter()
            .map(|e| (e.to.to_string(), e.state))
            .collect(),
    };
    Some((key, line, done))
}

/// Shortens the path of each program to its name, where that is in \Windows or
/// \Program Files and no other has that name.
fn name_programs(lines: &mut [Alike]) {
    let mut paths: HashMap<String, BTreeSet<String>> = HashMap::new();
    for path in lines.iter().flat_map(|line| &line.programs) {
        let name = file_name(path).to_lowercase();
        paths.entry(name).or_default().insert(path.to_lowercase());
    }
    for path in lines.iter_mut().flat_map(|line| &mut line.programs) {
        let name = file_name(path);
        let is_only = paths
            .get(&name.to_lowercase())
            .is_some_and(|all| all.len() == 1);
        if is_only && !is_outside(Drive::ANY, path) {
            *path = name.to_owned();
        }
    }
}
