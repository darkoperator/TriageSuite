//! What of everything found is in the window, and of one account.

use crate::action::is_sid;
use crate::session::{account, clean, split_account, Return, Tie, BUILT_IN};
use crate::{Action, Directory, Edge, Host, LogonId, Session};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use triage_core::timestamp::TimeRange;

pub(super) struct Found {
    pub sessions: Vec<Session>,
    pub actions: Vec<Action>,
    pub edges: Vec<Edge>,
}

impl Found {
    /// The `id` of each session that an action or an edge belongs to.
    fn used(&self) -> HashSet<String> {
        let actions = self.actions.iter().filter_map(|a| a.session.clone());
        let edges = self.edges.iter().filter_map(|e| e.session.clone());
        actions.chain(edges).collect()
    }

    /// A service can start after the session that installed it has ended, so
    /// what is in the window brings its session with it.
    pub fn within(mut self, window: &TimeRange) -> Found {
        self.actions.retain(|a| window.contains(a.time));
        self.edges.retain(|e| window.overlaps(e.first, e.last));
        let used = self.used();
        self.sessions
            .retain(|s| s.active_in(window) || used.contains(&s.id));
        self
    }

    /// As in [`crate::Trace`], of all that was found.
    pub fn lost_returns(&self) -> BTreeMap<(u32, LogonId), Vec<Return>> {
        let keys = self.sessions.iter().filter_map(|s| s.key);
        let known: HashSet<_> = keys.map(|key| (key.boot, key.logon)).collect();
        let mut lost: BTreeMap<_, Vec<Return>> = BTreeMap::new();
        for s in self.sessions.iter().filter(|s| !s.is_second_half) {
            let logon = s.returned_to.map(|logon| (s.boot, logon));
            if let Some(logon) = logon.filter(|logon| !known.contains(logon)) {
                let all = lost.entry(logon).or_default();
                all.push(Return::of(s, Tie::Logon));
            }
        }
        lost
    }

    /// The logons of `user`. For all that was found: a shell can be from
    /// before the window.
    pub fn logons_of(&self, user: &User, boot: &dyn Fn(DateTime<Utc>) -> u32) -> Logons {
        let is_own = |s: &Session| {
            user.is(&s.account)
                || user.is(&s.sid)
                || s.outbound_account.as_deref().is_some_and(|a| user.is(a))
        };
        let own: HashSet<String> = self
            .sessions
            .iter()
            .filter(|s| is_own(s))
            .map(|s| s.id.clone())
            .collect();
        // A shell that one of its sessions started there can run as another.
        let in_own = |a: &Action| a.session.as_ref().is_some_and(|id| own.contains(id));
        let without_start = self
            .actions
            .iter()
            .filter(|a| user.is(&a.account) || in_own(a))
            .filter_map(|a| Some((boot(a.time), named(a.logon)?)))
            .collect();
        Logons { own, without_start }
    }

    /// What `user` did, and all that was done in a logon of that account:
    /// a service it installed runs under another. `left` counts the rest.
    pub fn of_user(
        mut self,
        (user, logons): (&User, &Logons),
        boot: &dyn Fn(DateTime<Utc>) -> u32,
        left: &mut Others,
    ) -> Found {
        let Logons { own, without_start } = logons;
        let belongs = |session: &Option<String>, logon, time| match session {
            Some(id) => own.contains(id),
            None => named(logon).is_some_and(|id| without_start.contains(&(boot(time), id))),
        };

        let made = |e: &Edge| e.made_by.iter().any(|by| user.is(&by.account));

        let before = [self.sessions.len(), self.actions.len(), self.edges.len()];
        self.actions.retain(|a| {
            let keep = user.is(&a.account) || belongs(&a.session, a.logon, a.time);
            if !keep && a.account.is_empty() {
                left.nameless += 1;
            } else if !keep && is_sid(&a.account) && !user.accounts.knows(&a.account) {
                *left.unknown_sids.entry(a.account.clone()).or_default() += 1;
            }
            keep
        });
        self.edges
            .retain(|e| user.is(&e.account) || made(e) || belongs(&e.session, e.logon, e.first));
        let used = self.used();
        self.sessions
            .retain(|s| own.contains(&s.id) || used.contains(&s.id));
        let after = [self.sessions.len(), self.actions.len(), self.edges.len()];
        left.others = user.others.clone();
        left.sessions = before[0] - after[0];
        left.actions = before[1] - after[1];
        left.edges = before[2] - after[2];
        self
    }
}

/// The logons of one account.
pub(super) struct Logons {
    /// The `id` of each of its sessions.
    own: HashSet<String>,
    /// Those whose start is not in the log, with their boot.
    without_start: HashSet<(u32, LogonId)>,
}

/// A logon that is one of somebody, and not of Windows itself.
fn named(logon: Option<LogonId>) -> Option<LogonId> {
    logon.filter(|id| !BUILT_IN.contains(id))
}

/// How much is left out as that of other accounts.
#[derive(Default)]
pub(super) struct Others {
    pub sessions: usize,
    pub actions: usize,
    pub edges: usize,
    /// The actions among them that no record gives an account for.
    pub nameless: usize,
    /// Those that give a SID, and no record says whose: it can be the one
    /// asked for.
    pub unknown_sids: BTreeMap<String, usize>,
    /// Accounts that can be the one asked for, with the SIDs that records give
    /// for them. Only what names them is reported.
    pub others: Vec<String>,
}

/// Which names go with which SID, from all that was collected: a record that
/// gives both can be on another host, or outside of the window.
#[derive(Default)]
pub(super) struct Accounts {
    /// Both in lower case.
    names: HashMap<String, BTreeSet<String>>,
    /// Each of those names as a record writes it.
    written: HashMap<String, String>,
    /// The names of the collected hosts, whole and short, with the one that
    /// records give for the domain of its accounts. In lower case.
    hosts: HashMap<String, String>,
}

impl Accounts {
    /// `is_lead`: whether its accounts of every Windows, like SYSTEM, are
    /// those of the report.
    pub fn learn(&mut self, host: &Host, is_lead: bool) {
        const PAIRS: [(&str, &str, &str); 3] = [
            ("SubjectUserSid", "SubjectDomainName", "SubjectUserName"),
            ("TargetUserSid", "TargetDomainName", "TargetUserName"),
            ("TargetSid", "TargetDomainName", "TargetUserName"),
        ];
        let own = host.computers.iter().chain(&host.hive_name);
        for name in own.chain([&host.name]) {
            let short = name.split('.').next().unwrap_or(name).to_lowercase();
            // Records give the first 15 characters.
            let domain: String = short.chars().take(15).collect();
            for name in [name.to_lowercase(), short, domain.clone()] {
                self.hosts.insert(name, domain.clone());
            }
        }
        for e in &host.events {
            let get = |name| clean(e.fields.get(name));
            for (sid, domain, user) in PAIRS {
                let (sid, user) = (get(sid), get(user));
                let is_one = is_sid(sid) && (is_lead || is_of_one_domain(sid));
                if is_one && sid != "S-1-0-0" && !user.is_empty() {
                    let written = account(get(domain), user);
                    let name = written.to_lowercase();
                    let names = self.names.entry(sid.to_lowercase()).or_default();
                    if names.insert(name.clone()) {
                        self.written.entry(name).or_insert(written);
                    }
                }
            }
        }
    }

    /// The name of a SID, if records give exactly one, with the domain in its
    /// short or its DNS form.
    pub fn name_of(&self, sid: &str) -> Option<&str> {
        if !is_of_one_domain(sid) {
            return None;
        }
        let names = self.names.get(&sid.to_lowercase())?;
        fn parts(name: &str) -> (&str, &str) {
            let (domain, user) = split_account(name);
            (domain.split('.').next().unwrap_or(domain), user)
        }
        let is_one = |name: &&String| names.iter().all(|other| parts(other) == parts(name));
        let shortest = names.iter().min_by_key(|name| name.len()).filter(is_one)?;
        self.written.get(shortest).map(String::as_str)
    }

    fn knows(&self, sid: &str) -> bool {
        let sid = sid.to_lowercase();
        self.names.contains_key(&sid) || !is_of_one_domain(&sid)
    }
}

/// Whether a SID is one of a domain, a computer or Entra ID, and so means the
/// same account wherever it is recorded.
pub(super) fn is_of_one_domain(sid: &str) -> bool {
    let sid = sid.to_uppercase();
    sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-")
}

/// The account that `--user` names, or gives the SID of.
pub(super) struct User<'a> {
    dir: &'a Directory,
    accounts: &'a Accounts,
    domain: String,
    name: String,
    /// Its SIDs: some records give nothing else.
    sids: HashSet<String>,
    /// The other names of those SIDs.
    names: HashSet<String>,
    /// As in [`Others`].
    others: Vec<String>,
}

impl<'a> User<'a> {
    pub fn new(text: &str, dir: &'a Directory, accounts: &'a Accounts) -> User<'a> {
        let text = text.trim();
        let given = is_sid(text);
        let (domain, name) = if given { ("", "") } else { split_account(text) };
        let mut user = User {
            dir,
            accounts,
            domain: domain.to_lowercase(),
            name: name.to_lowercase(),
            sids: HashSet::new(),
            names: HashSet::new(),
            others: Vec::new(),
        };
        if given {
            user.sids.insert(text.to_lowercase());
        } else {
            let all = accounts.names.iter();
            let own = all.filter(|(_, names)| names.iter().any(|name| user.is_surely(name)));
            user.sids = own.map(|(sid, _)| sid.clone()).collect();
            let mut others: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
            for (sid, names) in &accounts.names {
                let is_own = user.sids.contains(sid);
                for name in names.iter().filter(|name| !is_own && user.is(name)) {
                    others.entry(name).or_default().insert(sid);
                }
            }
            let others = others.into_iter().map(|(name, sids)| {
                let sids: Vec<&str> = sids.into_iter().collect();
                format!("{name} ({})", sids.join(", "))
            });
            user.others = others.collect();
        }
        let names = user.sids.iter().filter_map(|sid| accounts.names.get(sid));
        user.names = names.flatten().cloned().collect();
        user
    }

    fn is(&self, account: &str) -> bool {
        let account = account.trim().to_lowercase();
        let (domain, name) = split_account(&account);
        let is_named = !name.is_empty() && name == self.name && self.may_be_in(domain);
        is_named || self.sids.contains(&account) || self.names.contains(&account)
    }

    /// Whether nothing is open about a name being that of the account.
    fn is_surely(&self, account: &str) -> bool {
        let (domain, name) = split_account(account);
        let is_domain =
            self.domain.is_empty() || self.netbios(&self.domain) == self.netbios(domain);
        !name.is_empty() && name == self.name && is_domain
    }

    fn netbios(&self, domain: &str) -> String {
        let domain = domain.trim_end_matches('.');
        let of_host = self.accounts.hosts.get(domain);
        let known = of_host.or_else(|| self.dir.netbios.get(domain)).cloned();
        known.unwrap_or_else(|| domain.to_owned())
    }

    /// Whether both can be one domain. A DNS name and a NetBIOS one that
    /// nothing connects can: showing too much is the lesser error. The name of
    /// a host stands for its own accounts, and so for no domain.
    fn may_be_in(&self, domain: &str) -> bool {
        let (a, b) = (self.netbios(&self.domain), self.netbios(domain));
        let is_host = self.accounts.hosts.contains_key(&a) || self.accounts.hosts.contains_key(&b);
        let differ = a.contains('.') != b.contains('.');
        a.is_empty() || b.is_empty() || a == b || differ && !is_host
    }
}
