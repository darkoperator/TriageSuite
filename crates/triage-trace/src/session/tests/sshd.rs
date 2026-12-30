//! SSH logins and the logons their sshd processes started.

use super::*;
use crate::{actions, Action};

pub(super) const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
pub(super) const SSHD: &str = r"C:\Windows\System32\OpenSSH\sshd.exe";
pub(super) const CMD: &str = r"C:\Windows\System32\cmd.exe";
const BOB: &str = r"CORP\bob";
const LOGIN: &str = "Accepted publickey for bob from 10.0.0.9 port 7 ssh2: ECDSA SHA256:abc";
const CLOSED: &str = "Disconnected from 10.0.0.9 port 7";
const BY_SSHD: &str = "its first process was started by the sshd.exe that logged the SSH login";

/// The start of a process, as both logs give it.
#[derive(Clone, Copy)]
struct Start<'a> {
    clock: &'a str,
    pid: u32,
    parent: u32,
    image: &'a str,
    parent_image: &'a str,
    logon: &'a str,
    user: &'a str,
    /// The numbers in its GUID and in its parent's; 0 for none.
    guids: (u32, u32),
}

/// A GUID with the second that a process started in, as Sysmon makes it. All
/// zeros for number 0.
pub(super) fn guid_at(number: u32, start: DateTime<Utc>) -> String {
    if number == 0 {
        return "00000000-0000-0000-0000-000000000000".to_owned();
    }
    let hex = format!("{:08x}", start.timestamp());
    format!(
        "b5ad7784-{}-{}-{number:04x}-000000001000",
        &hex[4..],
        &hex[..4]
    )
}

impl Start<'_> {
    fn sysmon_of(&self, parent_start: &str) -> RawEvent {
        let guid = guid_at(self.guids.0, time(self.clock));
        let parent_guid = guid_at(self.guids.1, time(parent_start));
        let fields = [
            ("ProcessId", &*self.pid.to_string()),
            ("ParentProcessId", &*self.parent.to_string()),
            ("Image", self.image),
            ("ParentImage", self.parent_image),
            ("LogonId", self.logon),
            ("User", self.user),
            ("ProcessGuid", &*guid),
            ("ParentProcessGuid", &*parent_guid),
        ];
        event(SYSMON, 1, self.clock, &fields)
    }

    fn kernel(&self) -> RawEvent {
        let (domain, user) = split_account(self.user);
        let hex = |id: u32| format!("{id:#x}");
        let mut fields = vec![
            ("NewProcessName", self.image),
            ("ParentProcessName", self.parent_image),
        ];
        let ids = [hex(self.pid), hex(self.parent)];
        fields.extend([("NewProcessId", &*ids[0]), ("ProcessId", &*ids[1])]);
        // SYSTEM starts it in the user's logon.
        if self.logon == "0x3e7" || self.parent_image != SSHD {
            fields.extend([("SubjectLogonId", self.logon), ("SubjectUserName", user)]);
            fields.extend([("SubjectDomainName", domain), ("TargetLogonId", "0x0")]);
        } else {
            fields.extend([("SubjectLogonId", "0x3e7"), ("SubjectUserName", "WS01$")]);
            fields.extend([("TargetLogonId", self.logon), ("TargetUserName", user)]);
            fields.push(("TargetDomainName", domain));
        }
        event("Security", 4688, self.clock, &fields)
    }
}

/// The sshd.exe of one connection.
const SERVER: Start = Start {
    clock: "10:00:00",
    pid: 4216,
    parent: 3120,
    image: SSHD,
    parent_image: SSHD,
    logon: "0x3e7",
    user: r"NT AUTHORITY\SYSTEM",
    guids: (1, 9),
};
/// The one that it starts as the user.
const CHILD: Start = Start {
    clock: "10:00:02",
    pid: 2064,
    parent: 4216,
    logon: "0xd1965",
    user: BOB,
    guids: (2, 1),
    ..SERVER
};
const SHELL: Start = Start {
    clock: "10:00:03",
    pid: 5728,
    parent: 2064,
    image: CMD,
    guids: (3, 2),
    ..CHILD
};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Logs {
    Sysmon,
    Kernel,
    Both,
}

const EACH: [Logs; 3] = [Logs::Sysmon, Logs::Kernel, Logs::Both];

fn started(logs: Logs, starts: &[Start]) -> Vec<RawEvent> {
    let clock_of = |guid: u32| starts.iter().find(|s| s.guids.0 == guid);
    let mut events = Vec::new();
    for s in starts {
        if logs != Logs::Kernel {
            let parent = clock_of(s.guids.1).map_or("10:00:00", |parent| parent.clock);
            events.push(s.sysmon_of(parent));
        }
        if logs != Logs::Sysmon {
            events.push(s.kernel());
        }
    }
    events
}

fn line(clock: &str, pid: u32, text: &str) -> RawEvent {
    let mut line = ssh(clock, text);
    line.process_id = pid;
    line
}

fn login() -> RawEvent {
    line("10:00:01", 4216, LOGIN)
}

/// The sessions and actions of `events` on a host whose System log covers all.
fn linked(events: Vec<RawEvent>) -> (Vec<Session>, Vec<Action>) {
    let host = host(events);
    let mut all = sessions(&host);
    let done = actions(&host, &mut all);
    (all, done)
}

fn with(logs: Logs, starts: &[Start], more: &[RawEvent]) -> (Vec<Session>, Vec<Action>) {
    let mut events = started(logs, starts);
    events.extend_from_slice(more);
    linked(events)
}

/// The only session that SSH made.
fn by_ssh(all: &[Session]) -> &Session {
    let mut found = all.iter().filter(|s| s.methods.contains(&Method::Ssh));
    let s = found.next().expect("one is by SSH");
    assert!(found.next().is_none(), "{all:#?}");
    s
}

fn key(s: &Session) -> Option<LogonId> {
    s.key.map(|key| key.logon)
}

fn of(done: &[Action], pid: u32) -> &Action {
    let mut found = done.iter().filter(|a| a.pid == Some(pid));
    let a = found.next().expect("it is recorded");
    assert!(found.next().is_none());
    a
}

const JOINED: Option<LogonId> = Some(LogonId(0xd1965));

#[test]
fn a_login_has_the_logon_that_its_sshd_started() {
    for logs in EACH {
        let more = [login(), line("10:00:09", 4216, CLOSED)];
        let (all, done) = with(logs, &[SERVER, CHILD, SHELL], &more);
        let s = by_ssh(&all);
        assert_eq!(key(s), JOINED, "{logs:?}");
        let by = s.key_by.as_ref().unwrap();
        assert_eq!((by.link, &*by.basis), (Link::Exact, BY_SSHD));
        assert!(s.by_time.is_empty() && !s.address_by_time);
        assert_eq!(s.from_ip, Some(ip("10.0.0.9")));
        assert_eq!((s.end, s.end_certain), (Some(time("10:00:09")), true));
        // The line, the end, and the start of each process, the server's only
        // when its GUID shows that it is the one.
        let count = [(Logs::Sysmon, 4), (Logs::Kernel, 3), (Logs::Both, 6)];
        assert!(count.contains(&(logs, s.sources.len())), "{logs:?}");
        assert_eq!(s.sources[0].channel.as_deref(), Some(SSH));
        for pid in [2064, 5728] {
            let a = of(&done, pid);
            assert_eq!((a.session.as_ref(), a.link), (Some(&s.id), Link::Exact));
            assert_eq!(a.basis, format!("same logon ID; {BY_SSHD}"));
        }
        assert_ne!(of(&done, 4216).session.as_ref(), Some(&s.id));
    }
}

#[test]
fn a_login_without_a_shell_has_its_logon_too() {
    for logs in EACH {
        let (all, _) = with(logs, &[SERVER, CHILD], &[login()]);
        assert_eq!(key(by_ssh(&all)), JOINED);
    }
}

#[test]
fn an_older_server_starts_the_shell_itself() {
    let shell = Start {
        image: CMD,
        ..CHILD
    };
    for logs in EACH {
        let (all, _) = with(logs, &[SERVER, shell], &[login()]);
        assert_eq!(key(by_ssh(&all)), JOINED);
    }
}

#[test]
fn what_runs_before_the_login_is_not_the_users() {
    // sshd's own helper before the login, in an account made for it.
    let helper = Start {
        clock: "10:00:00",
        pid: 3360,
        logon: "0xd0ead",
        user: r"VIRTUAL USERS\sshd_4216",
        guids: (4, 1),
        ..CHILD
    };
    let same_name = Start {
        user: BOB,
        ..helper
    };
    for logs in EACH {
        for before in [helper, same_name] {
            let (all, done) = with(logs, &[SERVER, before, CHILD], &[login()]);
            assert_eq!(key(by_ssh(&all)), JOINED);
            assert_eq!(of(&done, 3360).session, None);
        }
    }
}

#[test]
fn without_process_records_a_login_has_no_logon() {
    let (all, _) = linked(vec![login()]);
    assert_eq!((key(by_ssh(&all)), &by_ssh(&all).key_by), (None, &None));
    // The logs of processes begin later, and IDs come back.
    for logs in EACH {
        let late = |s: Start<'static>, clock| Start { clock, ..s };
        let starts = [late(SERVER, "12:00:00"), late(CHILD, "12:00:02")];
        let (all, done) = with(logs, &starts, &[login()]);
        assert_eq!(key(by_ssh(&all)), None);
        assert_eq!(of(&done, 2064).session, None);
    }
}

/// Checks that the logon is joined, but not for sure, and that all say why.
fn is_weak((all, done): (Vec<Session>, Vec<Action>), why: &str) {
    let s = by_ssh(&all);
    assert_eq!(key(s), JOINED, "{why}");
    let by = s.key_by.as_ref().unwrap();
    let basis = format!("{BY_SSHD}, {why}");
    assert_eq!((by.link, &by.basis), (Link::TimeOnly, &basis));
    assert!(s.by_time.contains(&Method::Ssh));
    let a = of(&done, 2064);
    assert_eq!((a.session.as_ref(), a.link), (Some(&s.id), Link::TimeOnly));
    assert!(a.basis.contains(&basis), "{}", a.basis);
}

#[test]
fn a_server_process_with_no_record_proves_nothing() {
    for logs in EACH {
        is_weak(
            with(logs, &[CHILD], &[login()]),
            "whose own start is not known for certain",
        );
        // Its ID was another's before.
        let other = Start {
            clock: "09:00:00",
            image: CMD,
            guids: (7, 8),
            ..SERVER
        };
        is_weak(
            with(logs, &[other, CHILD], &[login()]),
            "whose own start is not known for certain",
        );
    }
    // By its GUID, the parent is not the one on record.
    let child = Start {
        guids: (2, 6),
        ..CHILD
    };
    is_weak(
        with(Logs::Sysmon, &[SERVER, child], &[login()]),
        "whose own start is not known for certain",
    );
}

#[test]
fn a_parent_known_only_by_its_id_proves_nothing() {
    let nameless = Start {
        parent_image: "-",
        ..CHILD
    };
    let mut kernel = nameless.kernel();
    // SYSTEM starts it, whatever is known of the parent.
    kernel.fields = CHILD.kernel().fields;
    let pairs: Vec<(&str, String)> = [
        "NewProcessName",
        "NewProcessId",
        "ProcessId",
        "SubjectLogonId",
        "TargetLogonId",
        "TargetUserName",
        "TargetDomainName",
    ]
    .map(|name| (name, kernel.fields.get(name).to_owned()))
    .to_vec();
    let pairs: Vec<(&str, &str)> = pairs.iter().map(|(name, v)| (*name, &**v)).collect();
    let kernel = event("Security", 4688, CHILD.clock, &pairs);
    is_weak(
        with(Logs::Kernel, &[SERVER], &[kernel.clone(), login()]),
        "known only by its process ID",
    );
    // Without a record of the parent there is no name at all.
    let (all, _) = linked(vec![kernel, login()]);
    assert_eq!(key(by_ssh(&all)), None);

    // Sysmon says that it does not know the parent.
    let orphan = Start {
        guids: (2, 0),
        ..nameless
    };
    let (all, _) = with(Logs::Sysmon, &[SERVER, orphan], &[login()]);
    assert_eq!(key(by_ssh(&all)), None);
}

#[test]
fn a_restart_that_may_lie_between_leaves_a_doubt() {
    let events = |logs| {
        let mut events = started(logs, &[SERVER, CHILD]);
        events.push(login());
        host_covering(events, "11:00:00")
    };
    let of = |logs| by_ssh(&sessions(&events(logs))).key_by.clone().unwrap();
    let by = of(Logs::Kernel);
    let why = "and a restart in between cannot be ruled out";
    assert_eq!(
        (by.link, by.basis),
        (Link::TimeOnly, format!("{BY_SSHD}, {why}"))
    );
    // A GUID is of one process in one boot.
    assert_eq!(of(Logs::Sysmon).link, Link::Exact);
    // A restart that is known.
    let mut events = started(Logs::Kernel, &[SERVER, CHILD]);
    events.extend([login(), event_at(&boot("10:00:01"), 500)]);
    let (all, _) = linked(events);
    assert_eq!(key(by_ssh(&all)), None);
}

#[test]
fn a_recovered_record_proves_nothing() {
    for which in 0..3 {
        let mut events = started(Logs::Sysmon, &[SERVER, CHILD]);
        events.push(login());
        events[which].recovered = true;
        is_weak(linked(events), "by a recovered record");
    }
}

#[test]
fn a_process_id_used_again_is_another_process() {
    let again = Start {
        clock: "10:00:01",
        image: CMD,
        guids: (5, 6),
        ..SERVER
    };
    // Between the line and the child: that one is of the new process.
    let after = event_at(&line("10:00:01", 4216, LOGIN), -500);
    for logs in EACH {
        let (all, _) = with(logs, &[SERVER, again, CHILD], std::slice::from_ref(&after));
        assert_eq!(key(by_ssh(&all)), None, "{logs:?}");
    }
}

/// `e`, so many milliseconds later.
fn event_at(e: &RawEvent, later: i64) -> RawEvent {
    let mut e = e.clone();
    e.time += TimeDelta::milliseconds(later);
    e
}

#[test]
fn each_login_of_one_process_id_has_its_own_logon() {
    // The second server's own start is lost.
    let second = Start {
        clock: "10:01:02",
        pid: 2070,
        logon: "0xeeeee",
        guids: (12, 11),
        ..CHILD
    };
    let again = line("10:01:01", 4216, &LOGIN.replace("port 7", "port 8"));
    for logs in EACH {
        let (all, _) = with(logs, &[SERVER, CHILD, second], &[login(), again.clone()]);
        let found: Vec<_> = all
            .iter()
            .filter(|s| s.methods.contains(&Method::Ssh))
            .map(|s| (key(s), s.key_by.as_ref().map(|by| by.link)))
            .collect();
        let expected = [
            (JOINED, Some(Link::Exact)),
            (Some(LogonId(0xeeeee)), Some(Link::TimeOnly)),
        ];
        assert_eq!(found, expected, "{logs:?}");
    }
    // The first login's child is lost, and its connection had ended.
    let closed = line("10:00:02", 4216, CLOSED);
    let soon = Start {
        clock: "10:00:03",
        ..second
    };
    for logs in EACH {
        let (all, _) = with(logs, &[SERVER, soon], &[login(), closed.clone()]);
        assert_eq!(key(by_ssh(&all)), None, "{logs:?}");
    }
    // Nothing says that it had ended, but it is long ago.
    let (all, _) = with(Logs::Kernel, &[SERVER, second], &[login()]);
    assert_eq!(key(by_ssh(&all)), None);
}

#[test]
fn a_process_that_cannot_be_the_server_is_not_taken_for_it() {
    // Another that had the ID: long before, or as a user.
    let old = Start {
        clock: "09:30:00",
        ..SERVER
    };
    let of_user = Start {
        logon: "0xaaaaa",
        user: BOB,
        ..SERVER
    };
    for other in [old, of_user] {
        is_weak(
            with(Logs::Kernel, &[other, CHILD], &[login()]),
            "whose own start is not known for certain",
        );
    }
    // The child's GUID for its parent has the second that one started in.
    let mut both = started(Logs::Kernel, &[SERVER]);
    both.extend([CHILD.sysmon_of("09:59:55"), login()]);
    is_weak(linked(both), "whose own start is not known for certain");
    let mut both = started(Logs::Kernel, &[SERVER]);
    both.extend([CHILD.sysmon_of("10:00:00"), login()]);
    let by = by_ssh(&linked(both).0).key_by.clone();
    assert_eq!(by.unwrap().link, Link::Exact);
    // A program that only has its name.
    let elsewhere = Start {
        image: r"C:\t\sshd.exe",
        ..SERVER
    };
    let (all, _) = with(Logs::Kernel, &[elsewhere, CHILD], &[login()]);
    assert_eq!(key(by_ssh(&all)), None);
    // Its GUID says that the parent started after the line.
    let mut later = started(Logs::Sysmon, &[CHILD]);
    let after = CHILD.sysmon_of("10:00:02").fields;
    later[0].fields = after;
    later.push(login());
    let (all, _) = linked(later);
    assert_eq!(key(by_ssh(&all)), None);
}

#[test]
fn a_shell_can_be_that_of_a_user_process_with_the_same_id() {
    let shell = Start {
        image: CMD,
        ..CHILD
    };
    is_weak(
        with(Logs::Kernel, &[SERVER, shell], &[login()]),
        "known only by its process ID",
    );
}

#[test]
fn one_logon_is_not_of_two_logins() {
    let second = Start {
        pid: 5000,
        guids: (21, 9),
        ..SERVER
    };
    let child = Start {
        pid: 5004,
        parent: 5000,
        guids: (22, 21),
        ..CHILD
    };
    let lines = [login(), line("10:00:01", 5000, LOGIN)];
    for logs in EACH {
        let (all, done) = with(logs, &[SERVER, CHILD, second, child], &lines);
        assert!(all.iter().all(|s| key(s) != JOINED));
        let basis = &of(&done, 5004).basis;
        assert!(basis.ends_with("another login, too"), "{basis}");
    }
}

/// Another process had the same ID shortly before, and the start of the one that
/// wrote the line is lost.
#[test]
fn a_server_known_by_its_id_alone_is_not_cited() {
    for (logs, cited) in [
        (Logs::Kernel, vec![4, 4688]),
        (Logs::Sysmon, vec![1, 1, 4]),
        (Logs::Both, vec![1, 1, 4, 4688, 4688]),
    ] {
        let (all, _) = with(logs, &[SERVER, CHILD], &[login()]);
        let s = by_ssh(&all);
        assert_eq!(s.key_by.as_ref().unwrap().link, Link::Exact);
        let mut ids: Vec<_> = s.sources.iter().filter_map(|s| s.event_id).collect();
        ids.sort_unstable();
        assert_eq!(ids, cited, "{logs:?}");
    }
}

/// Checks that a logon stays without the login, and that what ran says why.
fn is_contested((all, done): (Vec<Session>, Vec<Action>), pid: u32, why: &str) {
    assert_ne!(key(by_ssh(&all)), JOINED);
    let a = of(&done, pid);
    assert_eq!(a.session, None);
    let basis =
        format!("by its process ID, the sshd.exe that logged an SSH login started it, but {why}");
    assert!(a.basis.ends_with(&basis), "{}", a.basis);
}

#[test]
fn of_two_logons_that_fit_neither_is_the_logins() {
    let other = Start {
        pid: 2070,
        logon: "0xeeeee",
        guids: (4, 1),
        ..CHILD
    };
    for logs in EACH {
        for pid in [2064, 2070] {
            let found = with(logs, &[SERVER, CHILD, other], &[login()]);
            assert_eq!(key(by_ssh(&found.0)), None);
            is_contested(found, pid, "another logon, too");
        }
    }
}

/// Nor is it that of whoever starts something under one of the two later.
#[test]
fn a_logon_that_can_be_an_ssh_logins_is_of_nobody_else() {
    let other = Start {
        pid: 2070,
        logon: "0xeeeee",
        guids: (4, 1),
        ..CHILD
    };
    let tool = Start {
        clock: "10:05:00",
        pid: 3000,
        parent: 2999,
        image: r"C:\t\tool.exe",
        parent_image: CMD,
        logon: "0xfffff",
        guids: (7, 6),
        ..CHILD
    };
    let below = Start {
        clock: "10:06:00",
        pid: 3004,
        parent: 3000,
        image: CMD,
        parent_image: tool.image,
        guids: (8, 7),
        ..CHILD
    };
    let desktop = logon("10:04:00", "0xfffff", "2", "-");
    let starts = [SERVER, CHILD, other, tool, below];
    let (_, done) = with(Logs::Sysmon, &starts, &[login(), desktop]);
    assert!(of(&done, 3000).session.is_some());
    assert_eq!(of(&done, 3004).session, None);
}

#[test]
fn a_logon_of_another_user_is_not_the_logins() {
    for user in [r"CORP\eve", r"OTHER\bob"] {
        let child = Start { user, ..CHILD };
        let line = line("10:00:01", 4216, &LOGIN.replace("bob", r"corp\bob"));
        for logs in EACH {
            let found = with(logs, &[SERVER, child], std::slice::from_ref(&line));
            is_contested(found, 2064, "for another user");
        }
    }
    // Sysmon can give a SID.
    let child = Start {
        user: "S-1-5-21-1-2-3-1104",
        ..CHILD
    };
    is_weak(
        with(Logs::Sysmon, &[SERVER, child], &[login()]),
        "and the users could not be compared",
    );
}

#[test]
fn a_refused_login_has_no_logon() {
    let refused = LOGIN.replace("Accepted", "Failed");
    for logs in EACH {
        let refused = [line("10:00:01", 4216, &refused)];
        let (all, _) = with(logs, &[SERVER, CHILD], &refused);
        let s = by_ssh(&all);
        assert!(s.failed && s.key.is_none());
    }
}

#[test]
fn a_logon_record_with_the_same_id_is_the_logins() {
    for logs in EACH {
        for pid in ["0x1078", "-"] {
            let logon = sshd("10:00:01", "0xd1965", pid);
            // Nearer in time, and as good a fit but for its ID.
            let near = sshd("10:00:01", "0xaaaaa", pid);
            let (all, done) = with(logs, &[SERVER, CHILD, SHELL], &[near, logon, login()]);
            let s = by_ssh(&all);
            assert_eq!((key(s), &s.key_by), (JOINED, &None));
            assert_eq!((s.logon_type, s.from_ip), (Some(3), Some(ip("10.0.0.9"))));
            assert!(s.by_time.is_empty() && !s.address_by_time, "{s:#?}");
            let with_id = all.iter().filter(|s| key(s) == JOINED);
            assert_eq!(with_id.count(), 1);
            let a = of(&done, 5728);
            assert_eq!((&*a.basis, a.link), ("same logon ID", Link::Exact));
            assert_eq!(a.session.as_ref(), Some(&s.id));
        }
    }
}

fn sshd(clock: &str, id: &str, pid: &str) -> RawEvent {
    super::sshd(4624, clock, id, "3", pid)
}

#[test]
fn a_logon_record_by_process_id_stays_first_and_a_difference_is_said() {
    let logon = sshd("10:00:01", "0xaaaaa", "0x1078");
    for logs in EACH {
        let found = with(logs, &[SERVER, CHILD], &[logon.clone(), login()]);
        let s = by_ssh(&found.0);
        assert_eq!(key(s), Some(LogonId(0xaaaaa)));
        assert!(s.by_time.contains(&Method::Ssh));
        is_contested(found, 2064, "that login has another logon by its 4624");
    }
}

#[test]
fn a_logon_that_is_only_near_in_time_is_not_preferred() {
    let near = logon("10:00:01", "0xaaaaa", "3", "-");
    for logs in EACH {
        let (all, _) = with(logs, &[SERVER, CHILD], &[near.clone(), login()]);
        assert_eq!(key(by_ssh(&all)), JOINED);
        // Unless the other is no more than likely.
        let found = with(logs, &[CHILD], &[near.clone(), login()]);
        assert_eq!(key(by_ssh(&found.0)), Some(LogonId(0xaaaaa)));
        is_contested(found, 2064, "that login has another logon by its 4624");
    }
}

#[test]
fn a_likely_logon_with_a_record_is_the_logins_before_what_is_near() {
    let logon = logon("10:00:01", "0xd1965", "3", "-");
    let earlier = event_at(&line("10:00:00", 0, LOGIN), 500);
    for logs in EACH {
        let more = [logon.clone(), login(), earlier.clone()];
        let (all, _) = with(logs, &[CHILD], &more);
        let s = all.iter().find(|s| key(s) == JOINED).unwrap();
        let line = s.sources.iter().find(|s| s.event_id == Some(4)).unwrap();
        let other = all.iter().find(|s| s.key.is_none()).unwrap();
        assert!(other.sources[0].record_id < line.record_id);
        assert!(s.by_time.contains(&Method::Ssh) && s.key_by.is_none());
    }
}

#[test]
fn a_logon_that_is_taken_by_its_record_is_not_taken_again() {
    // The record names the process of the other line.
    let logon = sshd("10:00:01", "0xd1965", "0x1388");
    let other = line("10:00:01", 5000, &LOGIN.replace("10.0.0.9", "10.0.0.8"));
    for logs in EACH {
        let (all, done) = with(logs, &[CHILD], &[logon.clone(), login(), other.clone()]);
        let s = all.iter().find(|s| key(s) == JOINED).unwrap();
        assert_eq!(s.from_ip, Some(ip("10.0.0.8")));
        let basis = &of(&done, 2064).basis;
        assert!(basis.ends_with("another login, too"), "{basis}");
    }
}

#[test]
fn a_likely_logon_says_which_others_it_may_be() {
    // Another client is near, so time alone does not tell them apart.
    let other = line("10:00:01", 0, &LOGIN.replace("10.0.0.9", "10.0.0.8"));
    let near = ["0xaaaaa", "0xbbbbb"].map(|id| logon("10:00:01", id, "3", "-"));
    for logs in EACH {
        let more = [login(), other.clone(), near[0].clone(), near[1].clone()];
        let (all, _) = with(logs, &[CHILD], &more);
        let s = all.iter().find(|s| key(s) == JOINED).unwrap();
        assert_eq!(s.key_by.as_ref().unwrap().link, Link::TimeOnly);
        assert_eq!(s.ambiguous_with.len(), 2);
    }
}

#[test]
fn a_login_whose_logon_is_known_is_no_rival() {
    let other = line("10:00:01", 0, &LOGIN.replace("10.0.0.9", "10.0.0.8"));
    let near = ["0xaaaaa", "0xbbbbb"].map(|id| logon("10:00:01", id, "3", "-"));
    for logs in EACH {
        let more = [login(), other.clone(), near[0].clone(), near[1].clone()];
        let (all, _) = with(logs, &[SERVER, CHILD], &more);
        let of = |from: &str| all.iter().find(|s| s.from_ip == Some(ip(from))).unwrap();
        assert_eq!(key(of("10.0.0.9")), JOINED);
        assert_eq!(key(of("10.0.0.8")), Some(LogonId(0xaaaaa)));
    }
}

#[test]
fn a_logon_record_that_denies_the_login_keeps_its_logon() {
    let eves = [("LogonType", "3"), ("TargetUserName", "eve")];
    let of_eve = bob(4624, "10:00:01", "0xd1965", &eves);
    let from_elsewhere = logon("10:00:01", "0xd1965", "3", "10.0.0.8");
    for logs in EACH {
        for other in [&of_eve, &from_elsewhere] {
            let (all, done) = with(logs, &[SERVER, CHILD], &[other.clone(), login()]);
            assert_eq!(key(by_ssh(&all)), None);
            let a = of(&done, 2064);
            assert_eq!(a.link, Link::Exact);
            let s = all.iter().find(|s| key(s) == JOINED).unwrap();
            assert_eq!(a.session.as_ref(), Some(&s.id));
            assert_ne!(s.from_ip, Some(ip("10.0.0.9")));
            let basis = "its 4624 gives another user or address";
            assert!(a.basis.ends_with(basis), "{}", a.basis);
        }
    }
}

#[test]
fn what_stays_after_the_connection_is_still_of_its_logon() {
    let late = Start {
        clock: "10:30:00",
        pid: 6000,
        guids: (8, 3),
        parent: 5728,
        parent_image: CMD,
        ..SHELL
    };
    for logs in EACH {
        let more = [login(), line("10:00:09", 4216, CLOSED)];
        let (all, done) = with(logs, &[SERVER, CHILD, SHELL, late], &more);
        let a = of(&done, 6000);
        assert_eq!(a.session.as_ref(), Some(&by_ssh(&all).id));
        assert_eq!(a.link, Link::Exact);
    }
}

#[test]
fn clients_at_once_keep_their_own_logons() {
    let shift = |s: Start<'static>, by: u32| Start {
        pid: s.pid + by,
        parent: if s.parent == 3120 {
            3120
        } else {
            s.parent + by
        },
        guids: (s.guids.0 + 20, s.guids.1 + 20),
        ..s
    };
    let child = Start {
        logon: "0xeeeee",
        ..shift(CHILD, 1)
    };
    let other = LOGIN.replace("10.0.0.9", "10.0.0.8");
    let more = [login(), line("10:00:01", 4217, &other)];
    for logs in EACH {
        let (all, _) = with(logs, &[SERVER, shift(SERVER, 1), CHILD, child], &more);
        let of = |from: &str| all.iter().find(|s| s.from_ip == Some(ip(from))).unwrap();
        assert_eq!(key(of("10.0.0.9")), JOINED);
        assert_eq!(key(of("10.0.0.8")), Some(LogonId(0xeeeee)));
    }
}

const GAVE_UP: &str = "Connection reset by authenticating user bob 10.0.0.9 port 50076 [preauth]";

#[test]
fn a_user_that_the_server_only_looked_up_did_not_log_in() {
    // The server asks for this logon before it checks a password.
    let asked = || sshd("10:00:01", "0xaaaaa", "0x1078");
    let (all, _) = linked(vec![asked(), line("10:00:02", 4216, GAVE_UP)]);
    let s = by_ssh(&all);
    assert_eq!(all.len(), 1, "{all:#?}");
    assert!(
        s.failed && s.asked_by_sshd == Some(Asked::NotLetIn),
        "{s:#?}"
    );
    assert_eq!((s.key, s.from_ip), (None, Some(ip("10.0.0.9"))));
    assert!(s.by_time.is_empty() && !s.address_by_time);
    assert_eq!(s.sources.len(), 2);

    // Two look-ups of one connection are one refusal.
    let twice = vec![
        asked(),
        sshd("10:00:01", "0xaaaab", "0x1078"),
        line("10:00:02", 4216, GAVE_UP),
    ];
    let (all, _) = linked(twice);
    assert_eq!((all.len(), by_ssh(&all).sources.len()), (1, 3), "{all:#?}");
    assert_eq!(by_ssh(&all).looked_up.len(), 2);
}

#[test]
fn a_look_up_with_nothing_after_it_is_no_proof_of_a_login() {
    let asked = sshd("10:00:01", "0xaaaaa", "0x1078");
    let others = [
        // Another process, another user, and much later.
        line("10:00:02", 9999, GAVE_UP),
        line("10:00:02", 4216, &GAVE_UP.replace("user bob", "user eve")),
        line("10:30:00", 4216, GAVE_UP),
    ];
    for other in others {
        let (all, _) = linked(vec![asked.clone(), other]);
        assert_eq!(all.len(), 1);
        assert!(!all[0].failed, "{all:#?}");
        assert_eq!(all[0].asked_by_sshd, Some(Asked::Unknown));
    }
    // A login that was accepted is one.
    let (all, _) = linked(vec![asked, login()]);
    assert_eq!(
        (by_ssh(&all).failed, by_ssh(&all).asked_by_sshd),
        (false, None)
    );
}

/// A failed logon that sshd makes by itself, as Windows Server 2022 has it.
fn own(clock: &str, (domain, user): (&str, &str), kind: &str, sub: &str) -> RawEvent {
    let by = if kind == "3" { "sshd" } else { "Advapi  " };
    let fields = [
        ("TargetDomainName", domain),
        ("TargetUserName", user),
        ("LogonProcessName", by),
        ("SubStatus", sub),
        ("LogonType", kind),
        ("ProcessName", SSHD),
        ("ProcessId", "0x1078"),
        ("SubjectLogonId", "0x3e7"),
    ];
    event("Security", 4625, clock, &fields)
}

/// What sshd leaves of a user that Windows could not look up.
fn not_found() -> Vec<RawEvent> {
    vec![
        own("10:00:01", ("-", "-"), "3", "0x0"),
        own("10:00:03", ("FakeDomain", "FakeUser"), "8", "0xc0000064"),
        own("10:00:03", ("-", "-"), "3", "0x0"),
    ]
}

#[test]
fn a_user_that_windows_could_not_look_up_is_one_failed_logon() {
    let (all, _) = linked(not_found());
    assert_eq!(all.len(), 1, "{all:#?}");
    let s = &all[0];
    assert!(s.failed && s.account.is_empty(), "{s:#?}");
    assert_eq!(s.asked_by_sshd, Some(Asked::NotFound));
    assert_eq!(s.sources.len(), 3, "no record is lost");

    // The made-up name is of nobody, also where the other records are gone.
    let (all, _) = linked(vec![not_found().remove(1)]);
    assert!(all.len() == 1 && all[0].account.is_empty(), "{all:#?}");

    // Another process is another connection.
    let mut two = not_found();
    let mut next = not_found();
    for e in &mut next {
        *e = own_of("0x2222", e);
    }
    two.extend(next);
    assert_eq!(linked(two).0.len(), 2);
}

/// The same record of another process.
fn own_of(pid: &str, e: &RawEvent) -> RawEvent {
    let names = [
        "TargetDomainName",
        "TargetUserName",
        "LogonProcessName",
        "SubStatus",
        "LogonType",
        "ProcessName",
        "SubjectLogonId",
    ];
    let mut fields: Vec<_> = names.iter().map(|&n| (n, e.fields.get(n))).collect();
    fields.push(("ProcessId", pid));
    let clock = e.time.format("%H:%M:%S").to_string();
    event("Security", 4625, &clock, &fields)
}

#[test]
fn a_look_up_that_works_the_second_time_leaves_no_failed_logon() {
    let mut events = not_found();
    events.pop();
    events.push(sshd("10:00:03", "0xaaaaa", "0x1078"));
    let (all, _) = linked(events.clone());
    assert!(all.len() == 1 && !all[0].failed, "{all:#?}");
    assert_eq!(all[0].sources.len(), 3);

    events.push(line("10:00:04", 4216, LOGIN));
    let (all, _) = linked(events);
    assert!(all.iter().all(|s| !s.failed), "{all:#?}");
}

const NO_BOB: &str = "Failed password for invalid user bob from 10.0.0.9 port 7 ssh2";

#[test]
fn a_password_for_a_user_that_is_not_there_is_one_failed_logon() {
    let nobody = |clock| own(clock, ("WS01", "NOUSER"), "8", "0xc0000064");
    let (all, _) = linked(vec![nobody("10:00:01"), line("10:00:01", 4216, NO_BOB)]);
    assert_eq!(all.len(), 1, "{all:#?}");
    assert_eq!((&*all[0].account, all[0].sources.len()), ("bob", 2));
    assert_eq!(all[0].from_ip, Some(ip("10.0.0.9")));

    // Each password is a try of its own.
    let twice = vec![
        nobody("10:00:01"),
        line("10:00:01", 4216, NO_BOB),
        nobody("10:00:09"),
        line("10:00:09", 4216, NO_BOB),
    ];
    let (all, _) = linked(twice);
    let sources: Vec<usize> = all.iter().map(|s| s.sources.len()).collect();
    assert_eq!(sources, [2, 2], "{all:#?}");

    // Without the server's line it stays, and says what the name is.
    let (all, _) = linked(vec![nobody("10:00:01"), line("10:00:01", 9999, NO_BOB)]);
    assert_eq!(all.len(), 2);
    let said: Vec<_> = all.iter().filter_map(|s| s.asked_by_sshd).collect();
    assert_eq!(said, [Asked::NoUser]);
}

#[test]
fn a_real_failed_logon_is_not_taken_for_one_of_the_servers_own() {
    let real = [
        // An account of the host with that name, and a wrong password.
        own("10:00:01", ("WS01", "NOUSER"), "8", "0xc000006a"),
        own("10:00:01", ("CORP", "FakeUser"), "8", "0xc0000064"),
        own("10:00:01", ("CORP", "bob"), "8", "0xc000006a"),
    ];
    for e in real {
        let account = account(
            e.fields.get("TargetDomainName"),
            e.fields.get("TargetUserName"),
        );
        let (all, _) = linked(vec![e]);
        assert_eq!((&all[0].account, all[0].asked_by_sshd), (&account, None));
    }
    // A program that is not the SSH server.
    let fields = [
        ("TargetDomainName", "FakeDomain"),
        ("TargetUserName", "FakeUser"),
        ("SubStatus", "0xc0000064"),
        ("LogonType", "8"),
        ("ProcessName", r"C:\Temp\x.exe"),
    ];
    let (all, _) = linked(vec![event("Security", 4625, "10:00:01", &fields)]);
    assert_eq!(all[0].account, r"FakeDomain\FakeUser");
}

#[test]
fn the_look_up_of_a_login_is_no_second_logon() {
    let look_up = || sshd("10:00:01", "0xaaaaa", "0x1078");
    let password = || super::sshd(4624, "10:00:02", "0xd1965", "8", "0x1078");
    let accepted = || line("10:00:02", 4216, LOGIN);
    let (all, _) = linked(vec![look_up(), password(), accepted()]);
    assert_eq!(all.len(), 1, "{all:#?}");
    assert_eq!((key(&all[0]), all[0].failed), (JOINED, false));
    assert_eq!(all[0].looked_up, [LogonId(0xaaaaa)]);
    assert_eq!(all[0].sources.len(), 3, "no record is lost");

    // By the processes alone, with no 4624 of the login's own logon.
    for logs in EACH {
        let server = Start {
            clock: "09:59:00",
            ..SERVER
        };
        let early = sshd("09:59:10", "0xaaaaa", "0x1078");
        let (all, _) = with(logs, &[server, CHILD, SHELL], &[early, login()]);
        assert_eq!(all.len(), 1, "{logs:?} {all:#?}");
        assert_eq!(key(&all[0]), JOINED);
    }
}

#[test]
fn a_logon_that_can_be_more_than_a_look_up_stays() {
    let password = super::sshd(4624, "10:00:02", "0xd1965", "8", "0x1078");
    let accepted = line("10:00:02", 4216, LOGIN);
    let look_up = sshd("10:00:01", "0xaaaaa", "0x1078");
    // Something ran in it.
    let ran = Start {
        logon: "0xaaaaa",
        parent: 77,
        parent_image: CMD,
        guids: (8, 7),
        ..SHELL
    };
    for logs in EACH {
        let more = [look_up.clone(), password.clone(), accepted.clone()];
        let (all, _) = with(logs, &[ran], &more);
        assert_eq!(all.len(), 2, "{logs:?} {all:#?}");
    }
    // Another process, long before, and after the login.
    for other in [
        sshd("10:00:04", "0xaaaaa", "0x1078"),
        sshd("10:00:01", "0xaaaaa", "0x2222"),
        sshd("09:50:01", "0xaaaaa", "0x1078"),
    ] {
        let (all, _) = linked(vec![other, password.clone(), accepted.clone()]);
        assert_eq!(all.len(), 2, "{all:#?}");
    }
    // The process that let the user in started after it: its ID was used again.
    for logs in EACH {
        let other = sshd("09:59:50", "0xaaaaa", "0x1078");
        let (all, _) = with(logs, &[SERVER, CHILD, SHELL], &[other, login()]);
        assert_eq!(all.len(), 2, "{logs:?} {all:#?}");
    }
    // Of two alike, which one was the login is not known.
    let second = sshd("10:00:02", "0xaaaab", "0x1078");
    let (all, _) = linked(vec![look_up, second, accepted]);
    assert_eq!(all.len(), 2, "{all:#?}");
}

/// The logon of the helper that sshd starts for each connection.
fn helper(clock: &str, pid: &str) -> RawEvent {
    let fields = [
        ("TargetDomainName", "VIRTUAL USERS"),
        ("TargetUserName", "sshd_4216"),
        ("TargetLogonId", "0x73353a"),
        ("LogonType", "5"),
        ("ProcessName", SSHD),
        ("ProcessId", pid),
        ("SubjectLogonId", "0x3e7"),
    ];
    event("Security", 4624, clock, &fields)
}

/// The logons of `bob` alone, without that of the helper.
fn of_bob(events: Vec<RawEvent>) -> Vec<Session> {
    let (mut all, _) = linked(events);
    all.retain(|s| s.user() == "bob");
    all
}

#[test]
fn a_login_by_key_has_the_logon_after_its_line_without_process_records() {
    let off = |clock, id| bob(4634, clock, id, &[("LogonType", "3")]);
    // In the order that Windows Server 2022 writes them.
    let records = || {
        vec![
            helper("10:00:00.763", "0x1078"),
            sshd("10:00:00.821", "0x733710", "0x1078"),
            off("10:00:00.822", "0x733710"),
            line("10:00:00.835", 4216, LOGIN),
            sshd("10:00:00.852", "0x7337ff", "0x1078"),
            off("10:00:00.949", "0x7337ff"),
        ]
    };
    let all = of_bob(records());
    assert_eq!(all.len(), 1, "{all:#?}");
    let s = by_ssh(&all);
    assert_eq!(key(s), Some(LogonId(0x7337ff)));
    assert_eq!(
        (&*s.looked_up, s.asked_by_sshd),
        (&[LogonId(0x733710)][..], None)
    );
    assert_eq!(s.from_ip, Some(ip("10.0.0.9")));

    // The login's own 4624 is lost: the look-up does not take its place.
    let mut lost = records();
    lost.remove(4);
    let all = of_bob(lost);
    assert_eq!(key(by_ssh(&all)), None, "{all:#?}");

    // A key that is unlocked slowly: the helper shows that it is one connection.
    let slow = |with_helper: bool| {
        let mut slow = records();
        slow[1].time = time("09:59:21");
        slow[2].time = time("09:59:22");
        slow[0].time = time("09:59:20");
        if !with_helper {
            slow.remove(0);
        }
        of_bob(slow)
    };
    assert_eq!((slow(true).len(), slow(false).len()), (1, 2));
    assert_eq!(key(by_ssh(&slow(false))), Some(LogonId(0x7337ff)));

    // A helper after the look-up is that of another connection.
    let mut other = records();
    other[1].time = time("09:59:58");
    other[2].time = time("09:59:59");
    assert_eq!(of_bob(other).len(), 2);
}
