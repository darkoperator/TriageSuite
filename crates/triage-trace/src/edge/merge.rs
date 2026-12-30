//! Parts that are one connection, made one edge.
//!
//! Parts with an account come first. A record without one, such as Sysmon's,
//! joins them when it can only be of one account.

use super::attach::attach;
use super::client::CAN_ACT;
use super::lead::{is_half_of, OnLead, DURING_LOGOFF, SEVERAL};
use super::maker;
use super::names::{Names, Who};
use super::part::{origin_of, Cause, Origin, Part, Whose};
use super::server::{within, BOTH_HALVES};
use super::{Edge, EdgeState, Target};
use crate::{Link, LogonId, Method, Session, SourceRef};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Records this close to one another are of one connection.
pub(super) const GAP: TimeDelta = TimeDelta::minutes(5);
/// How many of the rules behind an edge are written out.
const NOTES: usize = 10;
/// How many of the logons that an edge can be of are.
const WRITTEN: usize = 8;

/// The methods that are named only with evidence.
fn named(methods: &BTreeSet<Method>) -> BTreeSet<Method> {
    let evident = [
        Method::WinRm,
        Method::Wmi,
        Method::Rdp,
        Method::Ssh,
        Method::Smb,
    ];
    evident
        .into_iter()
        .filter(|method| methods.contains(method))
        .collect()
}

pub(super) fn agree(a: &BTreeSet<Method>, b: &BTreeSet<Method>) -> bool {
    a.is_empty() || b.is_empty() || !a.is_disjoint(b)
}

/// A part in an edge, and what it may say there.
#[derive(Debug, Clone, Copy)]
pub(super) struct Member {
    pub part: usize,
    /// Whether it also fits another edge, or is of another account's program,
    /// so that its session is not certain to be this edge's.
    pub unsure: bool,
}

/// An edge in the making.
#[derive(Debug, Clone)]
pub(super) struct Draft {
    pub members: Vec<Member>,
    pub first: DateTime<Utc>,
    pub last: DateTime<Utc>,
    pub methods: BTreeSet<Method>,
    /// Which account of its target it is of.
    pub account: usize,
    notes: Vec<String>,
    /// The sessions that some of it fits equally well, and whether each has a
    /// record of its own.
    doubts: BTreeSet<(Origin, bool)>,
    /// Whether the target's clock is known to be wrong.
    skewed: bool,
    /// The users that a service can have acted for when it opened this.
    pub can_be_for: Option<String>,
}

impl Draft {
    fn new(parts: &[Part], members: &[usize], account: usize) -> Option<Draft> {
        let times = || members.iter().map(|&i| parts[i].at);
        let sets = members.iter().map(|&i| named(&parts[i].methods));
        Some(Draft {
            first: times().min()?,
            last: members.iter().map(|&i| parts[i].until).max()?,
            methods: sets.flatten().collect(),
            members: members
                .iter()
                .map(|&part| Member {
                    part,
                    unsure: false,
                })
                .collect(),
            account,
            notes: Vec::new(),
            doubts: BTreeSet::new(),
            skewed: false,
            can_be_for: None,
        })
    }

    pub fn add(&mut self, other: &Draft, unsure: bool) {
        let more = other.members.iter().map(|member| Member {
            part: member.part,
            unsure: unsure || member.unsure,
        });
        self.members.extend(more);
        self.methods.extend(other.methods.iter().copied());
        self.first = self.first.min(other.first);
        self.last = self.last.max(other.last);
        self.notes.extend(other.notes.iter().cloned());
    }

    /// How long lies between this and a time range; zero when they overlap.
    pub fn apart(&self, first: DateTime<Utc>, last: DateTime<Utc>) -> TimeDelta {
        let before = first.signed_duration_since(self.last);
        let after = self.first.signed_duration_since(last);
        before.max(after).max(TimeDelta::zero())
    }
}

/// The parts that can only be of one connection when their accounts agree.
type Key = (String, bool, Target);

fn key(part: &Part) -> Key {
    let to = match &part.to {
        Target::Host(name) => Target::Host(name.to_lowercase()),
        Target::ServiceAccount(name) => Target::ServiceAccount(name.to_lowercase()),
        other => other.clone(),
    };
    (part.from.to_lowercase(), part.domain, to)
}

pub(super) fn merge(
    names: &Names,
    on_lead: &OnLead,
    sessions: &[Session],
    mut parts: Vec<Part>,
) -> Vec<Edge> {
    parts.sort_by(|a, b| (a.at, &a.id, a.state).cmp(&(b.at, &b.id, b.state)));
    let mut groups: BTreeMap<Key, Vec<usize>> = BTreeMap::new();
    for (index, part) in parts.iter().enumerate() {
        groups.entry(key(part)).or_default().push(index);
    }
    let mut edges = Vec::new();
    for group in groups.values() {
        let drafts = drafts(on_lead, &parts, group).into_iter();
        let skewed = group.iter().any(|&i| parts[i].skew.is_some());
        for mut draft in drafts.flat_map(|draft| split(on_lead, &parts, draft)) {
            draft.skewed = skewed;
            if !is_at_home(names, &parts, &draft) {
                edges.push(finish(on_lead, &parts, sessions, &draft));
            }
        }
    }
    edges.sort_by(|a, b| (a.first, &a.id).cmp(&(b.first, &b.id)));
    edges
}

/// The edges of one target. `group` is sorted by time.
fn drafts(on_lead: &OnLead, parts: &[Part], group: &[usize]) -> Vec<Draft> {
    let (known, rest): (Vec<usize>, Vec<usize>) =
        group.iter().partition(|&&i| parts[i].who.is_some());
    let (run, bare): (Vec<usize>, Vec<usize>) =
        rest.into_iter().partition(|&i| parts[i].runner.is_some());

    let mut accounts = Accounts::default();
    let who = |i: usize| parts[i].who.as_ref().or(parts[i].runner.as_ref());
    let mut by_account = accounts.split(known.iter().map(|&i| (i, who(i))));
    // Whoever ran the program used the same account, as far as is known. Not
    // where only another account is seconds from it: the program can have been
    // given that one's credentials.
    let all = known.clone();
    let mut of_others = BTreeSet::new();
    let run: Vec<usize> = run
        .into_iter()
        .filter(|&i| {
            let fitting = who(i).map(|who| accounts.fitting(who));
            let Some(&[account]) = fitting.as_deref() else {
                return true;
            };
            let same = by_account.entry(account).or_default();
            let at = parts[i].at;
            let is_with_another = is_near(parts, &all, at, WITH) && !is_near(parts, same, at, WITH);
            if is_with_another {
                of_others.insert(i);
            }
            let near = is_near(parts, same, at, GAP) && !is_with_another;
            if near {
                same.insert(same.partition_point(|&other| other < i), i);
            }
            !near
        })
        .collect();
    let mut drafts = Vec::new();
    for (account, same) in by_account {
        drafts.extend(by_time_and_method(parts, &same, account));
    }

    // First each record by itself, then what is left of them in a row: the
    // first of a row can be far from the logon that the last is near.
    let singles = run.iter().filter_map(|&i| Draft::new(parts, &[i], 0));
    let left = attach(on_lead, parts, &mut drafts, singles.collect(), &of_others);
    let left: Vec<usize> = members(&left);
    let mut rows = Vec::new();
    for (account, same) in accounts.split(left.iter().map(|&i| (i, who(i)))) {
        rows.extend(by_time_and_method(parts, &same, account));
    }
    let left = attach(on_lead, parts, &mut drafts, rows, &of_others);
    drafts.extend(left);

    let singles = bare.iter().filter_map(|&i| Draft::new(parts, &[i], 0));
    let left = attach(on_lead, parts, &mut drafts, singles.collect(), &of_others);
    let rows = by_time_and_method(parts, &members(&left), accounts.nobody());
    let left = attach(on_lead, parts, &mut drafts, rows, &of_others);
    drafts.extend(left);
    drafts
}

/// Whether one of `sorted` is within `limit` of a time.
fn is_near(parts: &[Part], sorted: &[usize], at: DateTime<Utc>, limit: TimeDelta) -> bool {
    let next = sorted.partition_point(|&i| parts[i].at < at);
    let around = [next.checked_sub(1), Some(next)].into_iter().flatten();
    let mut around = around.filter_map(|i| sorted.get(i));
    around.any(|&i| parts[i].at.signed_duration_since(at).abs() <= limit)
}

fn members(drafts: &[Draft]) -> Vec<usize> {
    let all = drafts.iter().flat_map(|draft| &draft.members);
    let mut all: Vec<usize> = all.map(|member| member.part).collect();
    all.sort_unstable();
    all
}

/// Numbers for the accounts used on one target.
#[derive(Default)]
struct Accounts {
    known: Vec<Who>,
    by_user: HashMap<String, Vec<usize>>,
}

impl Accounts {
    /// Those that `who` may be.
    fn fitting(&self, who: &Who) -> Vec<usize> {
        let same = self.by_user.get(&who.user).into_iter().flatten().copied();
        same.filter(|&i| self.known[i].may_be(who)).collect()
    }

    pub fn add(&mut self, who: &Who) -> usize {
        let index = self.known.len();
        self.known.push(who.clone());
        self.by_user
            .entry(who.user.clone())
            .or_default()
            .push(index);
        index
    }

    /// A number that no account has.
    fn nobody(&self) -> usize {
        self.known.len()
    }

    /// The parts of each account. One without a domain is any domain's only
    /// when there is a single one, and is otherwise an account of its own.
    fn split<'a>(
        &mut self,
        parts: impl Iterator<Item = (usize, Option<&'a Who>)>,
    ) -> BTreeMap<usize, Vec<usize>> {
        let mut parts: Vec<_> = parts.filter_map(|(i, who)| Some((i, who?))).collect();
        // The clearest first: a NetBIOS domain, a DNS one, none.
        let clear = |who: &Who| (who.domain.is_empty(), who.domain.contains('.'));
        parts.sort_by_key(|&(i, who)| (clear(who), i));
        let mut found: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (i, who) in parts {
            let account = match self.fitting(who)[..] {
                [one] => one,
                _ => {
                    let same = |&known: &usize| self.known[known].domain == who.domain;
                    let own = self.by_user.get(&who.user);
                    let own = own.and_then(|all| all.iter().copied().find(same));
                    own.unwrap_or_else(|| self.add(who))
                }
            };
            found.entry(account).or_default().push(i);
        }
        found.values_mut().for_each(|same| same.sort_unstable());
        found
    }
}

/// Lists of what is sorted by time, cut where nothing follows for [`GAP`].
fn rows(parts: &[Part], sorted: &[usize]) -> Vec<Vec<usize>> {
    let mut rows: Vec<Vec<usize>> = Vec::new();
    for &i in sorted {
        let last = rows.last_mut().filter(|row| {
            let last = row.last().map(|&last| parts[last].at);
            last.is_some_and(|last| parts[i].at.signed_duration_since(last) <= GAP)
        });
        match last {
            Some(row) => row.push(i),
            None => rows.push(vec![i]),
        }
    }
    rows
}

/// The edges of one account. `same` is sorted by time.
fn by_time_and_method(parts: &[Part], same: &[usize], account: usize) -> Vec<Draft> {
    let mut drafts = Vec::new();
    for row in rows(parts, same) {
        let methods = |i: usize| named(&parts[i].methods);
        // The methods that appear together in one session are one.
        let mut kinds: Vec<BTreeSet<Method>> = Vec::new();
        for &i in &row {
            let mut kind = methods(i);
            if kind.is_empty() {
                continue;
            }
            kinds.retain(|other| {
                let apart = other.is_disjoint(&kind);
                if !apart {
                    kind.extend(other.iter().copied());
                }
                apart
            });
            kinds.push(kind);
        }
        if kinds.len() < 2 {
            drafts.extend(Draft::new(parts, &row, account));
            continue;
        }
        let mut of_row = Vec::new();
        for kind in &kinds {
            let of_kind = |&i: &usize| !kind.is_disjoint(&methods(i));
            let of_kind: Vec<usize> = row.iter().copied().filter(of_kind).collect();
            for row in rows(parts, &of_kind) {
                of_row.extend(Draft::new(parts, &row, account));
            }
        }
        let unnamed = row.iter().copied().filter(|&i| methods(i).is_empty());
        let left = place(parts, &mut of_row, unnamed.collect(), account);
        drafts.extend(of_row);
        drafts.extend(left);
    }
    drafts
}

/// Adds parts that show no method to the edges near them. One that is seconds
/// from a single edge is of that one. Else a logon or failure that fits several
/// is an edge of its own; a ticket or an attempt says the same of each, and is
/// added to all.
fn place(parts: &[Part], near: &mut [Draft], unnamed: Vec<usize>, account: usize) -> Vec<Draft> {
    near.sort_by_key(|draft| draft.first);
    let spans: Vec<_> = near.iter().map(|draft| (draft.first, draft.last)).collect();
    // When their own records are.
    let times = |draft: &Draft| {
        let times = draft.members.iter().map(|m| parts[m.part].at);
        times.collect::<BTreeSet<_>>()
    };
    let times: Vec<_> = near.iter().map(times).collect();
    let mut left = Vec::new();
    for i in unnamed {
        let at = parts[i].at;
        let fits = |&(first, last): &(DateTime<Utc>, DateTime<Utc>)| {
            first.signed_duration_since(at) <= GAP && at.signed_duration_since(last) <= GAP
        };
        let fitting: Vec<usize> = (0..spans.len()).filter(|&d| fits(&spans[d])).collect();
        // One that is with the records of a single edge is of that one.
        let is_with = |&&d: &&usize| {
            let after = at.checked_sub_signed(WITH).unwrap_or(at);
            let next = times[d].range(after..).next();
            next.is_some_and(|&next| within(next, at, WITH))
        };
        let mut with = fitting.iter().filter(is_with);
        let own = match (with.next(), with.next()) {
            _ if fitting.len() == 1 => Some(fitting[0]),
            (Some(&d), None) => Some(d),
            _ => None,
        };
        let counts = matches!(parts[i].state, EdgeState::LoggedOn | EdgeState::Failed);
        if fitting.is_empty() || (counts && own.is_none()) {
            left.push(i);
            continue;
        }
        let Some(new) = Draft::new(parts, &[i], account) else {
            continue;
        };
        let is_one_use = counts || parts[i].state == EdgeState::Attempted;
        for &d in &fitting {
            if own == Some(d) {
                near[d].add(&new, false);
            } else if own.is_none() || !is_one_use {
                near[d].add(&new, true);
            }
        }
    }
    let mut own = Vec::new();
    for row in rows(parts, &left) {
        let mut draft = Draft::new(parts, &row, account);
        if let Some(draft) = &mut draft {
            let note = "the target shows no method, and connections by several were made then";
            draft.notes.push(note.to_owned());
        }
        own.extend(draft);
    }
    own
}

/// Records this close to those of a single edge are taken to be of it. That
/// proves no session.
pub(super) const WITH: TimeDelta = TimeDelta::seconds(5);
const OF_PROGRAM: &str = "session: that of a program on the lead that connected to the target then";

/// Which session a part of an edge is of.
enum Fit<'a> {
    Of(&'a Origin),
    /// It says nothing of that.
    Silent,
    /// None is known, or one of these that fit equally well.
    /// Each with whether it has a record.
    Doubt(Option<Vec<(&'a Origin, bool)>>),
}

/// The sessions that records with their logon ID prove to be in an edge, with
/// their times, and those of the lead's own records alone.
struct Proven<'a>(Times<'a>, Times<'a>);

type Times<'a> = BTreeMap<&'a Origin, Vec<DateTime<Utc>>>;

impl<'a> Proven<'a> {
    fn of(parts: &'a [Part], draft: &Draft) -> Proven<'a> {
        let (mut times, mut by_client) = (Times::new(), Times::new());
        for member in draft.members.iter().filter(|m| !m.unsure) {
            let part = &parts[member.part];
            if let Cause::Exact(origin) = &part.cause {
                times.entry(origin).or_default().push(part.at);
                if !part.by_server {
                    by_client.entry(origin).or_default().push(part.at);
                }
            }
        }
        for times in [&mut times, &mut by_client] {
            times.values_mut().for_each(|of| of.sort_unstable());
        }
        Proven(times, by_client)
    }

    /// Those with a record near a time.
    fn near<'s>(
        times: &'s Times<'a>,
        at: DateTime<Utc>,
        limit: TimeDelta,
    ) -> impl Iterator<Item = &'a Origin> + 's {
        let is_near = move |times: &[DateTime<Utc>]| {
            let next = times.partition_point(|&other| other < at);
            let around = [next.checked_sub(1), Some(next)].into_iter().flatten();
            let mut around = around.filter_map(|i| times.get(i));
            around.any(|&other| within(at, other, limit))
        };
        let near = times.iter().filter(move |(_, times)| is_near(times));
        near.map(|(&origin, _)| origin)
    }

    /// A time proves nothing, so a session with a record near a part is one
    /// candidate beside those that were open.
    fn fit(&self, on_lead: &'a OnLead, part: &'a Part) -> Fit<'a> {
        let open = match &part.cause {
            Cause::Exact(origin) | Cause::ByRecord(origin, _) => return Fit::Of(origin),
            Cause::None(_) if !part.by_server => return Fit::Silent,
            Cause::Unclear(_) => return Fit::Doubt(None),
            Cause::ByTime(origin, _) => Some(origin),
            Cause::None(_) => None,
        };
        if is_computers(on_lead, part) {
            // SYSTEM and every service are this account all day, so only a
            // record seconds away that has no logon of its own tells.
            let near = on_lead.logons(Self::near(&self.1, part.at, WITH));
            let near: Vec<_> = near.into_values().map(|half| (half, true)).collect();
            return match near[..] {
                [] => Fit::Doubt(None),
                [(one, _)] => Fit::Of(one),
                _ => Fit::Doubt(Some(near)),
            };
        }
        let near = || Self::near(&self.0, part.at, GAP);
        let mut all = on_lead.logons(near());
        if let Some(open) = open {
            // The half of an elevated logon that has a record is the one.
            let whole = on_lead.whole(open);
            let known = || self.0.keys().find(|half| on_lead.whole(half) == whole);
            all.entry(whole)
                .or_insert_with(|| known().copied().unwrap_or(open));
        }
        if all.is_empty() && self.0.len() == 1 {
            all.extend(self.0.keys().map(|&one| (one, one)));
        }
        let mut each = all.into_values();
        match (each.next(), each.len()) {
            (Some(one), 0) => Fit::Of(one),
            (None, _) => Fit::Doubt(None),
            (Some(one), _) => {
                let each = std::iter::once(one).chain(each);
                let has_record = |half| near().any(|near| near == half);
                Fit::Doubt(Some(each.map(|half| (half, has_record(half))).collect()))
            }
        }
    }
}

/// Whether a logon or ticket is of the lead's computer account.
fn is_computers(on_lead: &OnLead, part: &Part) -> bool {
    part.by_server && part.who.as_ref().is_some_and(|who| on_lead.is_own(who))
}

/// An edge for each session that the parts of one are of, and one for the
/// logons that could be of several.
fn split(on_lead: &OnLead, parts: &[Part], draft: Draft) -> Vec<Draft> {
    let proven = Proven::of(parts, &draft);
    let mut of: BTreeMap<&Origin, Vec<usize>> = BTreeMap::new();
    let (mut unclear, mut doubts) = (Vec::new(), BTreeSet::new());
    let mut near = Vec::new();
    for member in &draft.members {
        let fit = proven.fit(on_lead, &parts[member.part]);
        match fit {
            Fit::Of(origin) if !member.unsure => of.entry(origin).or_default().push(member.part),
            Fit::Doubt(why) if !member.unsure => {
                unclear.push(member.part);
                let why = why.into_iter().flatten();
                doubts.extend(why.map(|(origin, own)| (origin.clone(), own)));
            }
            _ => near.push(Member {
                unsure: true,
                ..*member
            }),
        }
    }
    let names_none = |i: usize| !parts[i].by_server && matches!(parts[i].cause, Cause::Unclear(_));
    if unclear.iter().any(|&i| names_none(i)) {
        // A program whose session cannot be told takes nothing from a logon
        // whose session is known. It is of the nearest.
        let times = |of: &mut dyn Iterator<Item = usize>| -> BTreeSet<_> {
            of.filter(|&i| parts[i].by_server)
                .map(|i| parts[i].at)
                .collect()
        };
        let known = times(&mut of.values().flatten().copied());
        let unknown = times(&mut unclear.iter().copied());
        let apart = |times: &BTreeSet<DateTime<Utc>>, at: DateTime<Utc>| {
            let around = [times.range(..=at).next_back(), times.range(at..).next()];
            let around = around.into_iter().flatten();
            around
                .map(|&other| other.signed_duration_since(at).abs())
                .min()
        };
        unclear.retain(|&part| {
            let at = parts[part].at;
            let known = apart(&known, at).filter(|&apart| names_none(part) && apart <= GAP);
            let is_beside =
                known.is_some_and(|known| apart(&unknown, at).is_none_or(|x| known < x));
            if is_beside {
                near.push(Member { part, unsure: true });
            }
            !is_beside
        });
    }
    if !unclear.is_empty() {
        // A connection that only the lead's own record shows can be one of
        // these logons. One with its own logon is another.
        let times: BTreeSet<_> = unclear.iter().map(|&i| parts[i].at).collect();
        let is_near = |&i: &usize| {
            let at = parts[i].at;
            let after = at.checked_sub_signed(GAP).unwrap_or(at);
            let next = times.range(after..).next();
            next.is_some_and(|&next| within(next, at, GAP))
        };
        let has_logon = |same: &[usize]| same.iter().any(|&i| parts[i].by_server);
        of.retain(|_, same| {
            let one = !has_logon(same) && same.iter().any(is_near);
            if one {
                unclear.append(same);
            }
            !one
        });
    }
    if of.len() + usize::from(!unclear.is_empty()) < 2 {
        return vec![draft];
    }
    // The edges of each session, one after the other in time.
    let mut by_origin: Vec<Vec<Draft>> = Vec::new();
    let mut origins: Vec<Option<&Origin>> = of.keys().map(|&origin| Some(origin)).collect();
    origins.extend((!unclear.is_empty()).then_some(None));
    let unclear = (!unclear.is_empty()).then_some((unclear, doubts));
    let of = of.into_values().map(|same| (same, BTreeSet::new()));
    for (mut same, doubts) in of.chain(unclear) {
        same.sort_unstable();
        let rows = rows(parts, &same).into_iter();
        let new = rows.filter_map(|row| Draft::new(parts, &row, draft.account));
        let with_notes = |mut new: Draft| {
            new.notes.clone_from(&draft.notes);
            new.doubts.clone_from(&doubts);
            new.can_be_for.clone_from(&draft.can_be_for);
            new
        };
        by_origin.push(new.map(with_notes).collect());
    }
    for member in near {
        let (at, until) = (parts[member.part].at, parts[member.part].until);
        // A record that proves its session is with the rest of that one, else
        // rather with what is of no known session than with another's.
        let own = match &parts[member.part].cause {
            Cause::Exact(origin) => Some(on_lead.whole(origin)),
            _ => None,
        };
        let is_near = |drafts: &Vec<Draft>| drafts.iter().any(|new| new.apart(at, at) <= GAP);
        let rank = |(o, drafts): (usize, &Vec<Draft>)| match origins[o] {
            _ if own.is_none() => 0,
            Some(of) if Some(on_lead.whole(of)) == own => 0,
            None if is_near(drafts) => 1,
            _ => 2,
        };
        let best = by_origin.iter().enumerate().map(rank).min();
        let all = by_origin.iter().enumerate();
        let all = all.filter(|&of| Some(rank(of)) == best);
        let around = all.flat_map(|(o, drafts)| {
            let next = drafts.partition_point(|new| new.first <= at);
            let around = [next.checked_sub(1), Some(next)].into_iter().flatten();
            around.filter_map(move |d| Some((drafts.get(d)?.apart(at, at), o, d)))
        });
        if let Some((_, o, d)) = around.min() {
            let new = &mut by_origin[o][d];
            new.methods.extend(named(&parts[member.part].methods));
            // Its first changes below: until then the edges stay in order.
            new.last = new.last.max(until);
            new.members.push(member);
        }
    }
    let mut split: Vec<Draft> = by_origin.into_iter().flatten().collect();
    for new in &mut split {
        let first = new.members.iter().map(|m| parts[m.part].at).min();
        new.first = first.map_or(new.first, |first| first.min(new.first));
    }
    split
}

/// Where on the lead an edge came from, and how that is known.
struct Source {
    origin: Option<Origin>,
    link: Link,
    /// Where it can have come from when that is not known, in the order they
    /// are listed, and how many more there are.
    may_be: Vec<LogonId>,
    more: u32,
}

impl Source {
    fn named(origin: &Origin, link: Link) -> Source {
        Source {
            origin: Some(origin.clone()),
            link,
            may_be: Vec::new(),
            more: 0,
        }
    }
}

/// What the parts of an edge that are not proven say of its session.
struct Said<'a> {
    on_lead: &'a OnLead<'a>,
    /// By the whole logon of each: the half to name, and the rule.
    timed: BTreeMap<&'a Origin, (&'a Origin, &'a str)>,
    unclear: BTreeSet<&'a str>,
    none: BTreeSet<&'a str>,
    /// Those with a record of the connection.
    own: BTreeSet<&'a Origin>,
    /// Those that were logged on can be it too.
    open: BTreeMap<&'a Whose, BTreeSet<DateTime<Utc>>>,
    /// Whether some of it is unclear for another reason than that several were
    /// open, so that one record more of a session tells nothing.
    unknown: bool,
}

impl<'a> Said<'a> {
    fn new(on_lead: &'a OnLead<'a>) -> Said<'a> {
        Said {
            on_lead,
            timed: BTreeMap::new(),
            unclear: BTreeSet::new(),
            none: BTreeSet::new(),
            own: BTreeSet::new(),
            open: BTreeMap::new(),
            unknown: false,
        }
    }

    fn hear(&mut self, cause: &'a Cause) {
        match cause {
            Cause::Exact(_) => {}
            Cause::ByRecord(origin, basis) => self.fits(origin, basis, true),
            Cause::ByTime(origin, basis) => self.fits(origin, basis, false),
            Cause::Unclear(doubt) => {
                self.unclear.insert(doubt.why.as_str());
                self.own.extend(&doubt.may_be);
                for (whose, at) in &doubt.open {
                    self.open.entry(whose).or_default().insert(*at);
                }
                let of_nobody = doubt.may_be.is_empty() && doubt.open.is_empty();
                self.unknown |= doubt.own || of_nobody;
            }
            Cause::None(why) => {
                self.none.insert(why.as_str());
            }
        }
    }

    fn fits(&mut self, origin: &'a Origin, basis: &'a str, has_record: bool) {
        let whole = self.on_lead.whole(origin);
        let known = self.timed.entry(whole).or_insert((origin, basis));
        // Not all of it was then.
        if known.1.ends_with(DURING_LOGOFF) {
            known.1 = basis;
        }
        if has_record {
            known.0 = origin;
            self.own.insert(origin);
        }
    }

    /// Why no session can be named, of how many that it can be.
    fn why(&self, count: usize) -> Option<String> {
        if self.timed.len() > 1 {
            // Those that were only open then are listed with them.
            let count = count.max(self.timed.len());
            return Some(format!("{count} logons fit equally well"));
        }
        let mut why = self.unclear.iter().chain(&self.none);
        let why = why.find(|why| !why.is_empty())?;
        Some(match *why {
            SEVERAL => format!("{count} {SEVERAL}"),
            why => why.to_owned(),
        })
    }

    /// The logons that it can be, and how many there are.
    fn can_be(&self, draft: &Draft) -> (Vec<&'a Origin>, usize) {
        let timed = self.timed.keys().copied().collect();
        self.on_lead
            .can_be(&self.own, &timed, &self.open, draft.first)
    }

    /// Adds what is not known, and the logons it can be.
    fn nobody(&self, draft: &Draft, link: Link, notes: &mut Vec<String>, own: &str) -> Source {
        let count = self.can_be(draft).1;
        let why = self.why(count).map(|why| format!("{own}{why}"));
        self.unnamed(draft, link, notes, why.as_deref())
    }

    fn unnamed(
        &self,
        draft: &Draft,
        link: Link,
        notes: &mut Vec<String>,
        why: Option<&str>,
    ) -> Source {
        let (all, count) = self.can_be(draft);
        let all: Vec<_> = all
            .into_iter()
            .map(|origin| self.on_lead.describe(origin))
            .collect();
        if let Some(why) = why {
            let written = all.iter().take(WRITTEN);
            let mut written: Vec<String> = written.map(|(_, text)| text.clone()).collect();
            if count > written.len() && !written.is_empty() {
                written.push(format!("and {} more", count - written.len()));
            }
            let written = match written.is_empty() {
                true => String::new(),
                false => format!(": {}", written.join(", ")),
            };
            notes.push(format!("no session: {why}{written}"));
        }
        let may_be: Vec<LogonId> = all.iter().filter_map(|&(id, _)| id).collect();
        let more = count.saturating_sub(may_be.len());
        Source {
            origin: None,
            link,
            may_be,
            more: u32::try_from(more).unwrap_or(u32::MAX),
        }
    }
}

/// The parts of an edge, by whether they also fit another.
fn of<'a>(parts: &'a [Part], draft: &'a Draft, unsure: bool) -> impl Iterator<Item = &'a Part> {
    let members = draft.members.iter().filter(move |m| m.unsure == unsure);
    members.map(|m| &parts[m.part])
}

/// The only session with its own record of the connection, when each logon and
/// ticket is seconds from one, and how many others it could have been.
fn only_own<'a>(
    on_lead: &'a OnLead,
    parts: &'a [Part],
    draft: &'a Draft,
    said: &Said<'a>,
) -> Option<(&'a Origin, usize)> {
    let of_record = |cause: &'a Cause| match cause {
        Cause::Exact(origin) | Cause::ByRecord(origin, _) => Some(origin),
        _ => None,
    };
    let own = || of(parts, draft, false).filter(|part| of_record(&part.cause).is_some());
    let logons = on_lead.logons(own().filter_map(|part| of_record(&part.cause)));
    let (&whole, &origin) = logons.first_key_value()?;
    let times: BTreeSet<DateTime<Utc>> = own().map(|part| part.at).collect();
    let is_with = |at: DateTime<Utc>| {
        let after = at.checked_sub_signed(WITH).unwrap_or(at);
        let next = times.range(after..).next();
        next.is_some_and(|&next| within(next, at, WITH))
    };
    // A logon from the port of another program, or of the kernel, is of that
    // connection and not of this record.
    let is_of_it = |cause| of_record(cause).is_some_and(|by| on_lead.whole(by) == whole);
    // One that names no session says nothing against credentials that were given
    // on the lead: the kernel and the system open connections for those too.
    let by_credentials = own().any(|part| part.sources.iter().any(|s| s.event_id == Some(4648)));
    let names_one = |part: &'a Part| part.dialed.iter().any(|by| of_record(by).is_some());
    let is_anothers = |part: &'a Part| {
        !part.dialed.is_empty()
            && !part.dialed.iter().any(is_of_it)
            && (names_one(part) || !by_credentials)
    };
    let all = || of(parts, draft, false).chain(of(parts, draft, true));
    // Without a logon, each record of a program must be of it.
    let has_logon = all().any(|part| part.by_server);
    let is_only = !said.unknown
        && !draft.skewed
        && logons.len() == 1
        && all()
            .filter(|part| part.by_server || !has_logon)
            .all(|part| is_with(part.at) && !is_anothers(part));
    if !is_only {
        return None;
    }
    let others = said.can_be(draft).1.saturating_sub(1);
    let is_shared = said.unclear.contains(COMPUTERS);
    (others > 0 || is_shared).then_some((origin, others))
}

/// Why the lead's computer account tells no session.
const COMPUTERS: &str = "SYSTEM and every service use the computer's account too";

/// What to add when half of an elevated logon is named, and a time alone ties
/// something to it.
fn other_half(on_lead: &OnLead, origin: &Origin) -> Option<String> {
    let other = on_lead.other_half(origin)?;
    Some(format!(
        "the other half of its elevated logon ({:#x}) fits as well",
        other.0
    ))
}

/// The user of an edge whom services with a record in it can have acted for,
/// and what is known of the logons of these services.
fn acting<'a>(
    on_lead: &'a OnLead,
    parts: &'a [Part],
    draft: &'a Draft,
) -> Option<(&'a str, BTreeSet<&'a Origin>)> {
    let all = || draft.members.iter().map(|m| &parts[m.part]);
    let of_users = all().filter(|part| part.by_server && !is_computers(on_lead, part));
    let user = of_users.filter_map(|part| part.who.as_ref()).next()?;
    let own = all().filter(|part| part.by_service).map(|part| &part.cause);
    let of_ports = all().filter(|part| !part.absorbed.is_empty());
    let of_ports = of_ports.flat_map(|part| &part.dialed);
    let mut causes = own.chain(of_ports).peekable();
    causes.peek()?;
    let services = causes.filter_map(origin_of).map(|by| on_lead.whole(by));
    Some((user.shown.as_str(), services.collect()))
}

/// `sure` is whether the lead certainly made the connection.
fn source<'a>(
    on_lead: &'a OnLead<'a>,
    parts: &'a [Part],
    draft: &'a Draft,
    sure: bool,
    notes: &mut Vec<String>,
) -> Source {
    let of = |unsure: bool| of(parts, draft, unsure);
    let mut said = Said::new(on_lead);
    for (origin, has_record) in &draft.doubts {
        said.fits(origin, "", *has_record);
    }
    of(false).for_each(|part| said.hear(&part.cause));
    let link = if sure { Link::Exact } else { Link::TimeOnly };
    if let Some(users) = &draft.can_be_for {
        // The program is known, and for whom it connected is not.
        for part in of(false) {
            said.own.extend(origin_of(&part.cause));
        }
        let own = format!(
            "the service can have acted for {users}, who reached the target then; its own logon"
        );
        return said.unnamed(draft, link, notes, Some(&own));
    }
    let own_record = |(origin, others): (&Origin, usize), notes: &mut Vec<String>| {
        if others == 0 {
            notes.push(format!(
                "session: the only one with its own record of this connection; {COMPUTERS}"
            ));
            return Source::named(origin, Link::TimeOnly);
        }
        let (sessions, were) = match others {
            1 => ("session", "was"),
            _ => ("sessions", "were"),
        };
        notes.push(format!(
            "session: the only session with its own record of this connection; {others} other \
             {sessions} of that account {were} open"
        ));
        notes.extend(other_half(on_lead, origin));
        Source::named(origin, Link::TimeOnly)
    };

    let proven = Proven::of(parts, draft).0;
    let acting = acting(on_lead, parts, draft);
    let by_target = || of(false).chain(of(true)).filter(|part| part.by_server);
    // Both halves gave the same credentials, which the basis says.
    let by_both = || {
        let mut causes = by_target().map(|part| &part.cause);
        causes.any(|by| matches!(by, Cause::ByRecord(_, rule) if rule == BOTH_HALVES))
    };
    // When every logon and ticket is of one session, the records of programs
    // near it take nothing from it.
    let known = by_target().map(|part| match &part.cause {
        Cause::Exact(origin) | Cause::ByRecord(origin, _) => Some(on_lead.whole(origin)),
        _ => None,
    });
    let known: BTreeSet<Option<&Origin>> = known.collect();
    // What also fits another edge settles nothing by itself.
    let own = of(false).filter_map(|part| match &part.cause {
        Cause::Exact(origin) => Some(origin),
        Cause::ByRecord(origin, _) if part.by_server => Some(origin),
        _ => None,
    });
    let own = on_lead.logons(own);
    let settled = match (known.len(), known.first(), own.first_key_value()) {
        (1, Some(&Some(known)), Some((&whole, &half))) if own.len() == 1 && known == whole => {
            Some(half)
        }
        _ => None,
    };
    if let Some((user, services)) = acting.filter(|_| settled.is_none()) {
        // Credentials that a service gave are its own doing.
        let mut named: Vec<&Origin> = proven.keys().copied().collect();
        if named.is_empty() {
            named.extend(said.timed.keys());
        }
        let is_its_own = |origin: &&Origin| services.contains(on_lead.whole(origin));
        if named.is_empty() || !named.iter().all(is_its_own) {
            proven.keys().for_each(|&half| said.fits(half, "", true));
            said.own.extend(services);
            let why = format!("a service that can have acted for {user} connected there");
            return said.unnamed(draft, link, notes, Some(&why));
        }
    }
    if let Some(origin) = settled.or_else(|| proven.keys().next().copied()) {
        let is_tied = |part: &Part| matches!(&part.cause, Cause::Exact(of) if of == origin);
        let is_proven = settled.is_some() && by_target().all(is_tied);
        // What fits several edges can be of any session too.
        // The session of a service is not that of a user it can act for.
        let heard = of(true).filter(|part| !part.by_service);
        heard.for_each(|part| said.hear(&part.cause));
        if settled.is_none() && by_target().any(|part| is_computers(on_lead, part)) {
            said.unclear.insert(COMPUTERS);
        }
        proven.keys().for_each(|&half| said.fits(half, "", true));
        if settled.is_none() {
            // A ticket or logon of another session that fits here too is a
            // record against the edge's own.
            for part in of(true).filter(|part| part.by_server) {
                if let Cause::Exact(other) = &part.cause {
                    let whole = on_lead.whole(other);
                    said.unknown |= !proven.keys().any(|half| on_lead.whole(half) == whole);
                    if !said.timed.contains_key(whole) {
                        said.fits(other, "", true);
                    }
                }
            }
        }
        if settled.is_none() && (said.timed.len() > 1 || !said.unclear.is_empty()) {
            if let Some(only) = only_own(on_lead, parts, draft, &said) {
                return own_record(only, notes);
            }
            let own = proven.keys().map(|origin| {
                let (id, text) = on_lead.describe(origin);
                id.map_or(text, |id| format!("logon {:#x}", id.0))
            });
            let own: Vec<String> = own.collect();
            let own = format!("the lead's own record is from {}, but ", own.join(" and "));
            return said.nobody(draft, link, notes, &own);
        }
        let kind = |part: &Part| match (part.logon, part.by_server, &part.cause) {
            (Some(_), ..) => Some("logons"),
            (_, true, _) => Some("tickets"),
            (.., Cause::None(_)) if is_proven => None,
            _ if part.by_service && !is_tied(part) => None,
            _ => Some("records of client programs"),
        };
        let mut counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        let mut rules = BTreeSet::new();
        for part in of(false).chain(of(true)) {
            if let Some(kind) = kind(part) {
                let (untied, all) = counts.entry(kind).or_default();
                *untied += usize::from(!is_tied(part));
                *all += 1;
            }
            if let (true, Cause::ByRecord(_, rule)) = (part.by_server, &part.cause) {
                rules.insert(rule);
            }
        }
        counts.retain(|_, (untied, _)| *untied > 0);
        let is_exact = is_proven || counts.is_empty();
        let counts: Vec<String> = counts
            .iter()
            .map(|(kind, (untied, all))| format!("{untied} of {all} {kind}"))
            .collect();
        match (origin, is_exact) {
            (Origin::Session(_), true) => {
                notes.push("session: a record on the lead gives its logon ID".to_owned());
            }
            (Origin::Logon { .. }, true) => notes.push(format!(
                "a record on the lead gives {origin}, whose start is not in the log"
            )),
            (Origin::Session(_), false) => {
                notes.push("the lead's own record is from this session".to_owned());
            }
            (Origin::Logon { .. }, false) => notes.push(format!(
                "the lead's own record is from {origin}, whose start is not in the log"
            )),
        }
        notes.extend(rules.into_iter().cloned());
        if !counts.is_empty() {
            let counts = counts.join(" and ");
            notes.push(format!("{counts} are tied to it only by time"));
        }
        if by_target().any(|part| !is_tied(part)) && !by_both() {
            notes.extend(other_half(on_lead, origin));
        }
        let link = if is_exact {
            Link::Exact
        } else {
            Link::TimeOnly
        };
        return Source::named(origin, link);
    }
    // What is not sure to be of this account speaks only when the rest says
    // nothing.
    if said.timed.is_empty() && said.unclear.is_empty() {
        let near = |program: &&Part| {
            let mut logons = of(false).filter(|part| part.by_server);
            logons.all(|logon| within(logon.at, program.at, WITH))
        };
        for part in of(true).filter(near).filter(|part| !part.by_service) {
            match &part.cause {
                Cause::Exact(origin) => {
                    said.fits(origin, OF_PROGRAM, true);
                }
                Cause::None(_) => {}
                cause => said.hear(cause),
            }
        }
    }
    if let (Some(&(origin, basis)), 1, true) = (
        said.timed.values().next(),
        said.timed.len(),
        said.unclear.is_empty(),
    ) {
        notes.push(basis.to_owned());
        let is_by_time = by_target().next().is_some() || !said.own.contains(origin);
        if is_by_time && !by_both() {
            notes.extend(other_half(on_lead, origin));
        }
        return Source::named(origin, Link::TimeOnly);
    }
    if let Some(only) = only_own(on_lead, parts, draft, &said) {
        return own_record(only, notes);
    }
    said.nobody(draft, link, notes, "")
}

/// The sessions of an edge, without those that are or can be one login with
/// another of them.
fn logins(sessions: &[Session], logons: &BTreeSet<usize>) -> Vec<usize> {
    let ids: HashSet<&str> = logons.iter().map(|&i| sessions[i].id.as_str()).collect();
    let by_key: HashMap<_, usize> = logons
        .iter()
        .filter_map(|&i| Some(((sessions[i].host.as_str(), sessions[i].key?), i)))
        .collect();
    let is_second_half = |i: usize| {
        let s = &sessions[i];
        let other = s.key.zip(s.linked).and_then(|(mut key, linked)| {
            key.logon = linked;
            by_key.get(&(s.host.as_str(), key)).copied()
        });
        other.is_some_and(|other| other < i && is_half_of(s, &sessions[other]))
    };
    let may_be_another = |i: usize| {
        let mut listed = sessions[i].ambiguous_with.iter();
        listed.any(|id| ids.contains(id.as_str()))
    };
    let is_again = |i: usize| is_second_half(i) || may_be_another(i);
    logons.iter().copied().filter(|&i| !is_again(i)).collect()
}

/// How many logins the sessions of an edge are at least.
fn count_logons(sessions: &[Session], logons: &BTreeSet<usize>) -> u32 {
    u32::try_from(logins(sessions, logons).len().max(1)).unwrap_or(u32::MAX)
}

fn count_reconnects(sessions: &[Session], logons: &BTreeSet<usize>) -> u32 {
    let logins = logins(sessions, logons).into_iter();
    let count = logins.filter(|&i| sessions[i].reconnect).count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// How often the lead connected: each start of its Remote Desktop client, or each
/// desktop that was logged on to or taken up again, whichever is more, as either
/// log can have lost some.
fn count_connections(sessions: &[Session], logons: &BTreeSet<usize>, dials: usize) -> u32 {
    let is_desktop = |i: &&usize| {
        let s = &sessions[**i];
        s.methods.contains(&Method::Rdp) && matches!(s.logon_type, None | Some(7 | 10 | 12))
    };
    let desktops: BTreeSet<usize> = logons.iter().filter(is_desktop).copied().collect();
    let desktops = logins(sessions, &desktops).len();
    u32::try_from(desktops.max(dials).max(1)).unwrap_or(u32::MAX)
}

/// Whether an edge is only somebody at work on the lead itself. One that took
/// other credentials there is worth a look.
fn is_at_home(names: &Names, parts: &[Part], draft: &Draft) -> bool {
    let all = || draft.members.iter().map(|m| &parts[m.part]);
    let who = all().find_map(|part| part.who.as_ref());
    let who = who.or_else(|| all().find_map(|part| part.runner.as_ref()));
    who.is_some_and(|who| !names.is_own(who) && !who.is_window_manager())
        && all().all(|part| {
            !part.others
                && !part.by_service
                && !part.domain
                && names.is_lead(&part.from)
                && names.is_lead_target(&part.to)
        })
}

const WHERE_IT_RAN: &str = "a service can act for another user: the session is where its program \
                            ran, and not who was behind it";

/// Whether a record of a service shows that a session is that service's.
fn is_services(on_lead: &OnLead, part: &Part, origin: &Origin) -> bool {
    let is_service = || {
        let runner = part.runner.as_ref();
        part.by_service || runner.is_some_and(|who| on_lead.service(who).is_some())
    };
    let is_same = |by: &Origin| on_lead.whole(by) == on_lead.whole(origin);
    origin_of(&part.cause).is_some_and(is_same) && is_service() || on_lead.is_services(origin)
}

fn finish(on_lead: &OnLead, parts: &[Part], sessions: &[Session], draft: &Draft) -> Edge {
    let mut members: Vec<&Member> = draft.members.iter().collect();
    // The strongest evidence speaks first.
    members.sort_by_key(|m| (parts[m.part].state, m.unsure, m.part));
    let all = || members.iter().map(|m| &parts[m.part]);

    let mut said = HashSet::new();
    let notes = all().flat_map(|part| &part.notes).chain(&draft.notes);
    let mut notes: Vec<String> = notes.filter(|note| said.insert(*note)).cloned().collect();
    let programs = members.iter().filter(|m| m.unsure);
    let runners = programs.filter_map(|m| parts[m.part].runner.as_ref());
    let runners: BTreeSet<&str> = runners.map(|who| who.shown.as_str()).collect();
    let run_by = |who: &str| format!("the program that connected was run by {who}");
    notes.extend(runners.into_iter().map(run_by));
    let more = notes.len().saturating_sub(NOTES);
    notes.truncate(NOTES);
    if more > 0 {
        notes.push(format!("and {more} more"));
    }
    // However much there is to say, who connected is said.
    let makers = all().flat_map(|part| &part.made_by).map(|made| &made.text);
    let mut makers: Vec<&String> = makers.filter(|maker| said.insert(*maker)).collect();
    let more = makers.len().saturating_sub(NOTES);
    makers.truncate(NOTES);
    notes.extend(makers.into_iter().cloned());
    if more > 0 {
        notes.push(format!("and by {more} more"));
    }
    let sure = all().all(|part| part.proven);
    let mut of_session = Vec::new();
    let source = source(on_lead, parts, draft, sure, &mut of_session);
    let (origin, link) = (source.origin, source.link);
    let is_of_service = |origin| all().any(|part| is_services(on_lead, part, origin));
    if origin.as_ref().is_some_and(is_of_service) {
        notes.retain(|note| note != CAN_ACT);
        of_session.push(WHERE_IT_RAN.to_owned());
    } else if members.iter().any(|m| m.unsure && parts[m.part].by_service) {
        let is_said = notes.iter().any(|note| note == CAN_ACT);
        notes.extend((!is_said).then(|| CAN_ACT.to_owned()));
    }
    notes.append(&mut of_session);
    if origin.is_none() {
        let why = on_lead.not_covered(draft.first);
        let why = why.map(|why| format!("no session: {why}"));
        notes.extend(why.filter(|why| !notes.contains(why)));
    }
    if let Some(caveat) = on_lead.caveat() {
        if !notes.iter().any(|note| note.contains(caveat)) {
            notes.push(format!("no session: {caveat}"));
        }
    }
    let (session, logon) = match origin {
        Some(Origin::Session(id)) => (Some(id), None),
        Some(Origin::Logon { logon, .. }) => (None, Some(logon)),
        None => (None, None),
    };

    let logons: BTreeSet<usize> = all()
        .filter(|part| part.state == EdgeState::LoggedOn)
        .filter_map(|part| part.logon)
        .collect();
    // One that fits several edges is counted in none.
    let dials = members
        .iter()
        .filter(|m| !m.unsure && parts[m.part].is_dial);
    let dials = dials.count();
    let failed = |by_client: bool| {
        let of = all().filter(|p| p.state == EdgeState::Failed && p.seen_by_client == by_client);
        u32::try_from(of.count()).unwrap_or(u32::MAX)
    };
    let mut methods = draft.methods.clone();
    if methods.is_empty() {
        // `Other` and a desktop's say nothing about how it connected.
        let network = all().any(|part| part.methods.contains(&Method::Network));
        methods.extend(network.then_some(Method::Network));
    }
    let mut packages: Vec<&str> = Vec::new();
    for package in all().map(|part| part.auth.as_str()) {
        if !package.is_empty() && !packages.contains(&package) {
            packages.push(package);
        }
    }
    let who = all().find_map(|part| part.who.as_ref());
    let who = who.or_else(|| all().find_map(|part| part.runner.as_ref()));
    let mut sources: Vec<SourceRef> = Vec::new();
    let mut seen = HashSet::new();
    for source in all().flat_map(|part| &part.sources) {
        let key = (
            &source.host,
            &source.file,
            source.record_id,
            source.event_id,
        );
        if seen.insert(key) {
            sources.push(source.clone());
        }
    }
    let first = all().next();
    // A shared record would name two edges.
    let own = members.iter().find(|m| !m.unsure).or(members.first());
    let id = own.map_or("", |m| parts[m.part].id.as_str());
    let routine = first.and_then(|part| part.routine);
    // A name is written in several ways: the same one whatever comes first.
    let to = all().map(|part| &part.to).min().cloned();
    Edge {
        id: format!("edge/{id}"),
        from: first.map_or_else(String::new, |part| part.from.clone()),
        to: to.unwrap_or(Target::Unknown),
        managed_account: all().any(|part| part.managed),
        account: who.map_or_else(String::new, |who| who.shown.clone()),
        methods,
        auth: packages.join(", "),
        state: first.map_or(EdgeState::Attempted, |part| part.state),
        first: draft.first,
        last: draft.last,
        connections: count_connections(sessions, &logons, dials),
        logons: if logons.is_empty() {
            0
        } else {
            count_logons(sessions, &logons)
        },
        reconnects: count_reconnects(sessions, &logons),
        made_by: maker::once(all().flat_map(|part| &part.made_by)),
        failures: failed(false).max(failed(true)),
        session,
        logon,
        candidates: source.may_be,
        candidates_more: source.more,
        link,
        basis: notes.join("; "),
        clock_skew_secs: all().filter_map(|part| part.skew).max(),
        routine: routine.filter(|_| all().all(|part| part.routine.is_some())),
        sources,
    }
}
