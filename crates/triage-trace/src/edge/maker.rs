//! Who made a connection: in words for the basis, and as fields.

use super::names::Who;
use super::Maker;
use crate::LogonId;
use chrono::{DateTime, Utc};
use std::collections::HashMap;

/// The process ID of the kernel, always.
pub(super) const KERNEL: u32 = 4;

/// The program behind one record of the lead.
#[derive(Debug, Clone)]
pub(super) struct Made {
    pub at: DateTime<Utc>,
    pub by: Maker,
    /// As the basis says it.
    pub text: String,
}

impl Made {
    /// `image` is "" where the record does not give it. `is_sure` is whether
    /// more than the process ID gives `logon`.
    pub fn new(
        (at, how): (DateTime<Utc>, &str),
        (image, who): (&str, Option<&Who>),
        (logon, is_sure): (Option<LogonId>, bool),
        pid: Option<u32>,
    ) -> Made {
        let program = image.rsplit('\\').next().unwrap_or(image);
        let shown = match program {
            "" => "a program",
            program => program,
        };
        let account = who.map_or("an unknown account", |who| who.shown.as_str());
        let ran_in = match logon {
            Some(id) if is_sure => format!("logon {:#x}", id.0),
            Some(id) => format!("logon {:#x} by its process ID", id.0),
            None => "in a logon that is not known".to_owned(),
        };
        Made {
            at,
            text: format!("{how} by {shown} as {account}, {ran_in}"),
            by: Maker {
                program: program.to_owned(),
                account: who.map_or_else(String::new, |who| who.shown.clone()),
                logon,
                pid: pid.filter(|&pid| pid != 0),
                service: false,
                credentials_only: false,
            },
        }
    }

    pub fn by_kernel(at: DateTime<Utc>) -> Made {
        Made {
            at,
            text: r"made by the kernel as NT AUTHORITY\SYSTEM, logon 0x3e7".to_owned(),
            by: Maker {
                program: "System".to_owned(),
                account: r"NT AUTHORITY\SYSTEM".to_owned(),
                logon: Some(LogonId(0x3e7)),
                pid: Some(KERNEL),
                service: true,
                credentials_only: false,
            },
        }
    }
}

/// Each program once, in the order of time. Records write one account in
/// several ways, so where there is a process ID the account is not compared.
pub(super) fn once<'a>(made: impl Iterator<Item = &'a Made>) -> Vec<Maker> {
    let mut made: Vec<&Made> = made.collect();
    made.sort_by_key(|made| made.at);
    let mut known = HashMap::new();
    let mut makers: Vec<Maker> = Vec::new();
    for Made { by, .. } in made {
        let account = by.pid.is_none().then(|| by.account.to_lowercase());
        let key = (by.program.to_lowercase(), by.pid, by.logon, account);
        let same = *known.entry(key).or_insert(makers.len());
        match makers.get_mut(same) {
            Some(same) => {
                same.service |= by.service;
                same.credentials_only &= by.credentials_only;
            }
            None => makers.push(by.clone()),
        }
    }
    makers
}
