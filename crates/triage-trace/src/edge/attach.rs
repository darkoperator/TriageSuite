//! Which edge a record belongs to that gives no account for the target.
//!
//! A burst can hold thousands of edges and as many such records, so the edges
//! that are near are kept by what tells them apart.

use super::lead::OnLead;
use super::merge::{agree, Draft, GAP, WITH};
use super::names::Who;
use super::part::{Cause, Origin, Part};
use crate::Method;
use chrono::{DateTime, TimeDelta, Utc};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};

/// What the parts of an edge that are sure say.
#[derive(Default)]
struct Told<'a> {
    /// The account, else who ran the program.
    who: Option<&'a Who>,
    /// Those that ran a program or used the credentials.
    users: Vec<&'a Who>,
    exact: BTreeSet<&'a Origin>,
}

impl<'a> Told<'a> {
    fn hear(&mut self, on_lead: &'a OnLead, parts: &'a [Part], draft: &Draft) {
        for member in &draft.members {
            let part = &parts[member.part];
            let runner = part.runner.as_ref();
            self.who = self.who.or(part.who.as_ref()).or(runner);
            if member.unsure {
                continue;
            }
            self.users
                .extend(runner.filter(|user| !self.users.contains(user)));
            match &part.cause {
                Cause::Exact(origin) => self.exact.insert(on_lead.whole(origin)),
                // The record on the lead is the one that this can hear next.
                Cause::ByRecord(origin, _) if part.by_server => {
                    self.exact.insert(on_lead.whole(origin))
                }
                _ => false,
            };
        }
    }
}

type ByUser<'a> = BTreeMap<&'a str, BTreeSet<usize>>;

struct Near<'a, 'd> {
    on_lead: &'a OnLead<'a>,
    parts: &'a [Part],
    drafts: &'d mut [Draft],
    told: Vec<Told<'a>>,
    /// The edges near now, by their methods and the user of their account.
    by_methods: BTreeMap<BTreeSet<Method>, ByUser<'a>>,
    by_origin: HashMap<&'a Origin, BTreeSet<usize>>,
    ends: BinaryHeap<Reverse<(DateTime<Utc>, usize)>>,
    /// The first that has not begun.
    next: usize,
    free: Free,
    /// Records of programs that are seconds from another account's logon, and
    /// not from one of whoever ran them.
    of_others: &'a BTreeSet<usize>,
}

/// Logons and tickets in time, each with its edge and the next of another edge.
type InTime = Vec<(DateTime<Utc>, usize, usize)>;

/// The logons and tickets that no record of the lead explains.
#[derive(Default)]
struct Free {
    all: InTime,
    /// By the source port they give, and under `None` those that give none.
    by_port: HashMap<Option<u16>, InTime>,
}

impl Free {
    fn new(parts: &[Part], drafts: &[Draft]) -> Free {
        let mut by_port: HashMap<Option<u16>, Vec<_>> = HashMap::new();
        for (d, draft) in drafts.iter().enumerate() {
            for part in unexplained(parts, draft) {
                let same = by_port.entry(part.from_port).or_default();
                same.push((part.at, d));
            }
        }
        let all = by_port.values().flatten().copied().collect();
        Free {
            all: in_time(all),
            by_port: by_port
                .into_iter()
                .map(|(p, of)| (p, in_time(of)))
                .collect(),
        }
    }

    /// Those that a connection from `port` can be of: none from another port.
    fn of_port(&self, port: Option<u16>) -> impl Iterator<Item = &InTime> {
        let some = port.map(|_| [self.by_port.get(&None), self.by_port.get(&port)]);
        let some = some.unwrap_or([Some(&self.all), None]);
        some.into_iter().flatten()
    }
}

fn unexplained<'a>(parts: &'a [Part], draft: &'a Draft) -> impl Iterator<Item = &'a Part> {
    let own = draft.members.iter().map(|member| &parts[member.part]);
    own.filter(|part| {
        let is_known = matches!(part.cause, Cause::Exact(_)) || !part.dialed.is_empty();
        part.by_server && !is_known
    })
}

fn in_time(mut of: Vec<(DateTime<Utc>, usize)>) -> InTime {
    of.sort_unstable();
    let mut free: InTime = of.into_iter().map(|(at, d)| (at, d, 0)).collect();
    for i in (0..free.len()).rev() {
        let next = match free.get(i + 1) {
            Some(&(_, d, next)) if d == free[i].1 => next,
            _ => i + 1,
        };
        free[i].2 = next;
    }
    free
}

/// Adds each of `loose`, which give no account for the target, to the edge
/// near it when only one account fits, and returns the others.
pub(super) fn attach(
    on_lead: &OnLead,
    parts: &[Part],
    drafts: &mut [Draft],
    mut loose: Vec<Draft>,
    of_others: &BTreeSet<usize>,
) -> Vec<Draft> {
    drafts.sort_by_key(|draft| draft.first);
    loose.sort_by_key(|draft| draft.first);
    let told = drafts.iter().map(|draft| {
        let mut told = Told::default();
        told.hear(on_lead, parts, draft);
        told
    });
    // Only a service's connection asks for them.
    let is_service = |draft: &Draft| draft.members.iter().any(|m| parts[m.part].by_service);
    let free = match loose.iter().any(is_service) {
        true => Free::new(parts, drafts),
        false => Free::default(),
    };
    let mut near = Near {
        on_lead,
        parts,
        free,
        told: told.collect(),
        drafts,
        by_methods: BTreeMap::new(),
        by_origin: HashMap::new(),
        ends: BinaryHeap::new(),
        next: 0,
        of_others,
    };
    let mut left = Vec::new();
    for mut new in loose {
        near.advance(new.first);
        let service = is_service(&new).then(|| near.of_service(&new));
        match service.unwrap_or_else(|| Ok(near.of_one_account(&new))) {
            Ok(Some((d, unsure))) => near.add(d, &new, unsure),
            Ok(None) => left.push(new),
            Err(users) => {
                new.can_be_for = Some(users);
                left.push(new);
            }
        }
    }
    left
}

impl<'a> Near<'a, '_> {
    /// Leaves the edges that can be of something at `at` or later.
    fn advance(&mut self, at: DateTime<Utc>) {
        while let Some(draft) = self.drafts.get(self.next) {
            if draft.first.signed_duration_since(at) > GAP {
                break;
            }
            self.ends.push(Reverse((draft.last, self.next)));
            self.open(self.next);
            self.next += 1;
        }
        while let Some(&Reverse((end, d))) = self.ends.peek() {
            if at.signed_duration_since(end) <= GAP {
                break;
            }
            self.ends.pop();
            let last = self.drafts[d].last;
            if last > end {
                self.ends.push(Reverse((last, d)));
            } else {
                self.close(d);
            }
        }
    }

    fn user(&self, d: usize) -> &'a str {
        self.told[d].who.map_or("", |who| who.user.as_str())
    }

    fn open(&mut self, d: usize) {
        let methods = self.drafts[d].methods.clone();
        let user = self.user(d);
        let same = self.by_methods.entry(methods).or_default();
        same.entry(user).or_default().insert(d);
        for origin in &self.told[d].exact {
            self.by_origin.entry(origin).or_default().insert(d);
        }
    }

    fn close(&mut self, d: usize) {
        let user = self.user(d);
        if let Some(same) = self.by_methods.get_mut(&self.drafts[d].methods) {
            if let Some(of) = same.get_mut(user) {
                of.remove(&d);
                if of.is_empty() {
                    same.remove(user);
                }
            }
        }
        for origin in &self.told[d].exact {
            if let Some(of) = self.by_origin.get_mut(origin) {
                of.remove(&d);
            }
        }
    }

    fn add(&mut self, d: usize, new: &Draft, unsure: bool) {
        let is_open = d < self.next;
        if is_open {
            self.close(d);
        }
        self.drafts[d].add(new, unsure);
        if !unsure {
            self.told[d].hear(self.on_lead, self.parts, new);
        }
        if is_open {
            self.open(d);
        }
    }

    fn is_near(&self, d: usize, new: &Draft) -> bool {
        let draft = &self.drafts[d];
        draft.apart(new.first, new.last) <= GAP && agree(&draft.methods, &new.methods)
    }

    /// Whether an edge is of the computer's account, and `new` is not: SYSTEM
    /// and services have that one, and neither a user nor who opens a desktop.
    fn is_no_users(&self, d: usize, new: &Draft) -> bool {
        let is_users = |part: &Part| !part.by_service && part.runner.is_some();
        let mut parts = new.members.iter().map(|member| &self.parts[member.part]);
        let is_desktop =
            new.methods.contains(&Method::Rdp) && !self.drafts[d].methods.contains(&Method::Rdp);
        self.told[d].who.is_some_and(|who| self.on_lead.is_own(who))
            && (is_desktop || parts.any(is_users))
    }

    /// The edges near `new` by a method that does not contradict it: of one
    /// user, or all.
    fn fitting<'s>(
        &'s self,
        new: &'s Draft,
        user: Option<&'s str>,
    ) -> impl Iterator<Item = usize> + 's {
        let of_methods = self.by_methods.iter();
        let of_methods = of_methods.filter(|(methods, _)| agree(methods, &new.methods));
        let open = of_methods.flat_map(move |(_, by_user)| {
            let one = user.and_then(|user| by_user.get(user));
            let all = user.is_none().then(|| by_user.values().flatten());
            one.into_iter().flatten().chain(all.into_iter().flatten())
        });
        // Those that begin while it lasts.
        let later = (self.next..self.drafts.len()).take_while(|&d| {
            let first = self.drafts[d].first;
            first.signed_duration_since(new.last) <= GAP
        });
        let later = later.filter(move |&d| user.is_none_or(|user| user == self.user(d)));
        let all = open.copied().chain(later);
        let all = all.filter(|&d| self.is_near(d, new));
        all.filter(|&d| !self.is_no_users(d, new))
    }

    /// The nearest, when all are of one account.
    fn nearest(&self, new: &Draft, of: impl Iterator<Item = usize>) -> Option<usize> {
        let mut nearest = None;
        let mut account = None;
        for d in of {
            let draft = &self.drafts[d];
            if *account.get_or_insert(draft.account) != draft.account {
                return None;
            }
            // Before all others one by the same method.
            let other_method = draft.methods.is_disjoint(&new.methods);
            let rank = (
                other_method,
                draft.apart(new.first, new.last),
                draft.first,
                d,
            );
            nearest = nearest.min(Some(rank)).or(Some(rank));
        }
        nearest.map(|(_, _, _, d)| d)
    }

    /// The edges with a logon or ticket near `new` that can be of it, but no
    /// more than show that they are of two accounts. One from another source
    /// port than its own cannot.
    fn with(&self, new: &Draft, limit: TimeDelta, skip: impl Fn(usize) -> bool) -> Vec<usize> {
        let before =
            |&(at, ..): &(DateTime<Utc>, usize, usize)| new.first.signed_duration_since(at) > limit;
        let port = self.parts[new.members[0].part].from_port;
        let mut found: Vec<usize> = Vec::new();
        for free in self.free.of_port(port) {
            let mut i = free.partition_point(before);
            while let Some(&(at, d, next)) = free.get(i) {
                if at.signed_duration_since(new.last) > limit {
                    break;
                }
                let draft = &self.drafts[d];
                if !found.contains(&d) && agree(&draft.methods, &new.methods) && !skip(d) {
                    found.push(d);
                    if self.drafts[found[0]].account != draft.account {
                        return found;
                    }
                }
                i = next;
            }
        }
        found
    }

    /// The same for what a service with an account of its own opened: on other
    /// computers it is the lead's computer account, or whoever it acts for.
    /// Those that it can have acted for, when that cannot be told.
    fn of_service(&self, new: &Draft) -> Result<Option<(usize, bool)>, String> {
        let part = &self.parts[new.members[0].part];
        let is_own = |d: usize| {
            let is = |who: &Who| {
                self.on_lead.is_own(who) || part.runner.as_ref().is_some_and(|by| by.may_be(who))
            };
            self.told[d].who.is_some_and(is)
        };
        let one = |of: &[usize]| {
            let d = self.nearest(new, of.iter().copied());
            d.map(|d| (d, !is_own(d)))
        };
        // SYSTEM logs on as the computer all day: only seconds tell.
        let with = self.with(new, WITH, |d| self.is_no_users(d, new));
        if let Some(one) = one(&with) {
            return Ok(Some(one));
        }
        let others = self.with(new, GAP, is_own);
        let shared = match &part.cause {
            Cause::Exact(origin) | Cause::ByRecord(origin, _) => {
                self.by_origin.get(self.on_lead.whole(origin))
            }
            _ => None,
        };
        let shared = shared.into_iter().flatten().copied();
        let shared: Vec<usize> = shared.filter(|&d| self.is_near(d, new)).collect();
        for of in [&shared, &others] {
            if let Some(one) = one(of).filter(|_| with.is_empty()) {
                return Ok(Some(one));
            }
        }
        if others.is_empty() {
            return Ok(None);
        }
        let users = others.iter().filter_map(|&d| self.told[d].who);
        let users: BTreeSet<&str> = users.map(|who| who.shown.as_str()).collect();
        Err(users.into_iter().collect::<Vec<_>>().join(" or "))
    }

    /// The edge nearest to `new` of the only account that it can be of, and
    /// whether that is another than the one whose program connected.
    fn of_one_account(&self, new: &Draft) -> Option<(usize, bool)> {
        let on_lead = self.on_lead;
        let part = &self.parts[new.members.first()?.part];
        let Some(runner) = &part.runner else {
            return self
                .nearest(new, self.fitting(new, None))
                .map(|d| (d, true));
        };
        let is_runner = |&d: &usize| self.told[d].who.is_some_and(|who| who.may_be(runner));
        let is_others = new.members.iter().all(|m| self.of_others.contains(&m.part));
        let own = || {
            let own = self.fitting(new, Some(&runner.user)).filter(is_runner);
            own.filter(|_| !is_others)
        };
        // Then only what is seconds from it, and of somebody else.
        let can_be = |&d: &usize| {
            let is_with = self.drafts[d].apart(new.first, new.last) <= WITH;
            !is_others || (is_with && !is_runner(&d))
        };
        if own().next().is_some() {
            return self.nearest(new, own()).map(|d| (d, false));
        }
        // The program used other credentials.
        let mut told = Told::default();
        told.hear(self.on_lead, self.parts, new);
        let near_in_time = match &part.cause {
            Cause::ByRecord(origin, _) | Cause::ByTime(origin, _) => Some(on_lead.whole(origin)),
            _ => None,
        };
        let shared = || {
            let origins = told.exact.iter().copied().chain(near_in_time);
            let of = origins.filter_map(|origin| self.by_origin.get(origin));
            let of = of.flatten().copied().filter(|&d| self.is_near(d, new));
            of.filter(can_be)
        };
        if shared().next().is_some() {
            return self.nearest(new, shared()).map(|d| (d, true));
        }
        // Not when they were used by somebody else, or in another session, or
        // their owner was there too.
        let may_be = |&d: &usize| {
            let other = &self.told[d];
            let same_user = other.users.is_empty() || other.users.iter().any(|u| u.may_be(runner));
            same_user && (told.exact.is_empty() || other.exact.is_empty())
        };
        let one = self.nearest(new, self.fitting(new, None).filter(can_be).filter(may_be))?;
        let of_owner = |at| match self.told[one].who.map(|who| on_lead.of_account(who, at)) {
            None | Some(Cause::None(_)) => false,
            Some(Cause::ByTime(origin, _)) => !is_from(&part.cause, &origin),
            // Of a time that the log does not cover nothing speaks for them.
            Some(_) => on_lead.not_covered(at).is_none(),
        };
        (!of_owner(new.first) && !of_owner(new.last)).then_some((one, true))
    }
}

fn is_from(cause: &Cause, origin: &Origin) -> bool {
    matches!(cause, Cause::Exact(of) | Cause::ByRecord(of, _) | Cause::ByTime(of, _)
        if of == origin)
}
