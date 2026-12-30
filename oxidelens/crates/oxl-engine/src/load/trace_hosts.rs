//! Which host of the case a host named in a trace is.

use crate::error::Result;
use crate::record::host_key;
use duckdb::Connection;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// The hosts with active datasets in the case.
pub(super) fn case_hosts(conn: &Connection) -> Result<BTreeSet<String>> {
    Ok(conn
        .prepare(
            "SELECT DISTINCT d.host FROM ox.source_dataset d \
             JOIN ox.source s ON s.id = d.source_id \
             WHERE d.active AND NOT s.removed AND d.host IS NOT NULL",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?)
}

/// The host names of a trace and of the case, by the key two spellings of one
/// host share (`host_key`).
///
/// Two names are also one host when one is the short form of the other
/// (`WS01` of `WS01.corp.local`) and of no other name here. The trace's names
/// are matched among themselves first: it read its hosts together, and the
/// case may know only one of the two names.
pub(crate) struct HostNames<'a> {
    /// The trace's names; the lead as it spells it, else the first spelling.
    trace: BTreeMap<String, String>,
    /// The case's names; the first spelling of each.
    case: BTreeMap<String, String>,
    /// The case's names as they are.
    exact: &'a BTreeSet<String>,
    trace_full: FullNames,
    /// Of the trace and the case together.
    all_full: FullNames,
}

impl HostNames<'_> {
    pub(crate) fn new<'a>(
        names: &BTreeSet<String>,
        lead: &str,
        known: &'a BTreeSet<String>,
    ) -> HostNames<'a> {
        let mut trace = by_key(names);
        if let Some(spelling) = trace.get_mut(&host_key(lead)) {
            *spelling = lead.to_string();
        }
        let case = by_key(known);
        HostNames {
            trace_full: FullNames::of(trace.keys()),
            all_full: FullNames::of(trace.keys().chain(case.keys())),
            trace,
            case,
            exact: known,
        }
    }

    /// The host each of `names` is in the case.
    pub(super) fn join(&self, names: &BTreeSet<String>) -> BTreeMap<String, String> {
        names
            .iter()
            .map(|name| (name.clone(), self.host_of(name)))
            .collect()
    }

    /// The case's spelling of the host `name` of the trace, or the trace's
    /// when the case does not have it.
    fn host_of(&self, name: &str) -> String {
        if let Some(host) = self.known(name) {
            return host.to_string();
        }
        // New: a host the trace has under both names goes by the short one.
        let key = host_key(name);
        let short = short_of(&key);
        let one = match self.other_name(&key) {
            Some(_) => short,
            None => &key,
        };
        self.trace.get(one).map_or(name, String::as_str).to_string()
    }

    /// The case's spelling of the host `name` of the trace; `None` when the
    /// case does not have it, or the names do not tell (`unclear`).
    pub(crate) fn known(&self, name: &str) -> Option<&str> {
        if let Some(host) = self.exact.get(name) {
            return Some(host);
        }
        let key = host_key(name);
        let short = short_of(&key);
        let known = |key: &str| self.case.get(key).map(String::as_str);
        known(&key)
            .or_else(|| self.other_name(&key).and_then(known))
            // The case's short form of it, or the case's full name for a host
            // the trace has only the short name of.
            .or_else(|| match self.all_full.only(short) {
                Some(only) if only == key => known(short),
                Some(only) if key == short => known(only),
                _ => None,
            })
    }

    /// The hosts of the case that `name`, which is not `known`, can be: the
    /// full names of a short one, or the short name of a full one, when it
    /// can be that of another host too.
    pub(crate) fn unclear(&self, name: &str) -> Vec<&str> {
        let key = host_key(name);
        let short = short_of(&key);
        let known = |key: &str| self.case.get(key).map(String::as_str);
        if key != short {
            return known(short).into_iter().collect();
        }
        // The trace says which one it is, and the case does not have that.
        if self.other_name(&key).is_some() {
            return Vec::new();
        }
        self.all_full.all(short).filter_map(|k| known(k)).collect()
    }

    /// The key of the other name the trace has for the host of `key`.
    fn other_name<'k>(&'k self, key: &'k str) -> Option<&'k str> {
        let short = short_of(key);
        let full = self.trace_full.only(short);
        if key == short {
            full
        } else {
            Some(short).filter(|s| full == Some(key) && self.trace.contains_key(*s))
        }
    }
}

/// The first spelling of each of `names`, by its key.
fn by_key(names: &BTreeSet<String>) -> BTreeMap<String, String> {
    let mut first = BTreeMap::new();
    for name in names {
        first.entry(host_key(name)).or_insert_with(|| name.clone());
    }
    first
}

/// Full names by their short form, made once: a trace can name many hosts.
struct FullNames(BTreeMap<String, BTreeSet<String>>);

impl FullNames {
    fn of<'a>(keys: impl Iterator<Item = &'a String>) -> FullNames {
        let mut full: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for key in keys {
            if let Some(short) = short_form(key) {
                full.entry(short.to_string())
                    .or_default()
                    .insert(key.clone());
            }
        }
        FullNames(full)
    }

    /// The one name `short` is the short form of; `None` when there is none
    /// or more than one.
    fn only(&self, short: &str) -> Option<&str> {
        let full = self.0.get(short)?;
        full.first().filter(|_| full.len() == 1).map(String::as_str)
    }

    /// Every name `short` is the short form of.
    fn all(&self, short: &str) -> impl Iterator<Item = &String> {
        self.0.get(short).into_iter().flatten()
    }
}

/// The first label of a full DNS name, `ws01` of `ws01.corp.local`; `None`
/// for a name that has no other form, as an address has none.
fn short_form(name: &str) -> Option<&str> {
    let (short, _) = name.split_once('.')?;
    let is_address = name.parse::<IpAddr>().is_ok();
    (!short.is_empty() && !is_address).then_some(short)
}

/// The short form of the key `key`, or the key when it has none.
fn short_of(key: &str) -> &str {
    short_form(key).unwrap_or(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No name makes the host rules fail, and an odd one stays itself.
    #[test]
    fn odd_host_names_stay_themselves() {
        let odd = [
            "",
            ".",
            "..",
            ".corp",
            "10.0.4.9",
            "fe80::1.2.3.4",
            "é.corp",
            "a'b",
        ];
        let used: BTreeSet<String> = odd.map(String::from).into();
        let known = ["10", "fe80::1"].map(String::from).into();
        let hosts = HostNames::new(&used, "", &known);
        for (name, host) in hosts.join(&used) {
            assert_eq!(name, host);
            assert_eq!((hosts.known(&name), hosts.unclear(&name)), (None, vec![]));
        }
    }

    /// Many hosts are joined as few are: a scan of every name for each one
    /// would be billions of steps here.
    #[test]
    fn many_hosts_join() {
        let many = 0..50_000;
        let known: BTreeSet<String> = many.clone().map(|n| format!("WS{n}")).collect();
        let used: BTreeSet<String> = many.map(|n| format!("ws{n}.corp.local")).collect();
        let hosts = HostNames::new(&used, "ws1.corp.local", &known).join(&used);
        assert_eq!(hosts.len(), used.len());
        for (name, host) in hosts {
            assert_eq!(name, format!("{}.corp.local", host.to_lowercase()));
        }
    }
}
