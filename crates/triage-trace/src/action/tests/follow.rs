//! What a process starts under another logon whose start is not in the logs:
//! `runas /netonly`, pass-the-hash, and programs that start others for users.

use super::*;

const TOOL: &str = r"C:\t\tool.exe";
const CMD: &str = r"C:\Windows\System32\cmd.exe";
const WHOAMI: &str = r"C:\Windows\System32\whoami.exe";
const LOST: &str = "0x1d8e1e";

/// The start of a process. `ids` are its own and its parent's, and serve as
/// their GUIDs too.
#[derive(Clone, Copy)]
struct Start<'a> {
    clock: &'a str,
    image: &'a str,
    parent_image: &'a str,
    ids: (u32, u32),
    logon: &'a str,
    /// The logon of the process that made it, in a 4688.
    creator: &'a str,
    user: &'a str,
}

const PARENT: Start = Start {
    clock: "10:01:00",
    image: TOOL,
    parent_image: r"C:\Windows\System32\userinit.exe",
    ids: (16, 4),
    logon: "0x5a1f2",
    creator: "0x5a1f2",
    user: "bob",
};
const CHILD: Start = Start {
    clock: "10:02:00",
    image: CMD,
    parent_image: TOOL,
    ids: (32, 16),
    logon: LOST,
    ..PARENT
};
const GRANDCHILD: Start = Start {
    clock: "10:03:00",
    image: WHOAMI,
    parent_image: CMD,
    ids: (48, 32),
    creator: LOST,
    ..CHILD
};

fn guid(id: u32) -> String {
    format!("{id:08x}-0000-0000-0000-000000000001")
}

impl Start<'_> {
    fn kernel(&self) -> RawEvent {
        let e = created_by(
            self.clock,
            self.image,
            self.creator,
            self.ids,
            self.parent_image,
        );
        let mut fields = vec![("SubjectUserName", self.user)];
        if self.creator != self.logon {
            fields.push(("TargetLogonId", self.logon));
            fields.push(("TargetUserName", self.user));
            fields.push(("TargetDomainName", "CORP"));
        }
        with(e, &fields)
    }

    fn sysmon(&self) -> RawEvent {
        let guids = [self.ids.0, self.ids.1].map(guid);
        let user = format!(r"CORP\{}", self.user);
        let fields = [
            ("User", &*user),
            ("ParentImage", self.parent_image),
            ("ProcessGuid", &guids[0]),
            ("ParentProcessGuid", &guids[1]),
        ];
        with(
            sysmon(self.clock, self.image, self.logon, self.ids),
            &fields,
        )
    }
}

type Log = fn(&Start) -> RawEvent;
const SYSMON_1: Log = |s| s.sysmon();
const KERNEL: Log = |s| s.kernel();

fn after(first: RawEvent, starts: &[Start], log: Log) -> Ran {
    let mut events = vec![first];
    events.extend(starts.iter().map(log));
    run(events)
}

fn bobs(starts: &[Start], log: Log) -> Ran {
    after(remote("10:00:00", "0x5a1f2"), starts, log)
}

fn by(parent: &str) -> String {
    format!(
        "started by \"{parent}\" of that session, under another logon ({LOST}) whose start is \
         not in the logs"
    )
}

#[track_caller]
fn stays(ran: &Ran, text: &str) {
    let a = ran.action(text);
    assert_eq!((&a.session, a.link), (&None, Link::Exact), "{a:#?}");
    assert!(
        a.basis.contains("the start of that logon is not in"),
        "{a:#?}"
    );
}

#[test]
fn a_child_under_a_logon_without_a_start_is_of_its_parents_session() {
    for log in [SYSMON_1, KERNEL] {
        let ran = bobs(&[PARENT, CHILD], log);
        ran.is("cmd.exe", 0x5a1f2, Link::Exact, &by("tool.exe"));
        // It still says which logon it ran in, and which process started it.
        let a = ran.action("cmd.exe");
        assert_eq!(a.logon, Some(LogonId(0x1d8e1e)));
        assert_eq!(a.parent.as_ref(), Some(&ran.action("tool.exe").id));
    }
    // SYSTEM's service for `runas` makes the process for the one that asked.
    let child = Start {
        creator: "0x3e7",
        ..CHILD
    };
    let mut events = vec![remote("10:00:00", "0x5a1f2")];
    for s in [PARENT, child] {
        events.extend([s.sysmon(), s.kernel()]);
    }
    run(events).is("cmd.exe", 0x5a1f2, Link::Exact, &by("tool.exe"));
}

#[test]
fn what_that_child_starts_follows_it() {
    let ran = bobs(&[PARENT, CHILD, GRANDCHILD], SYSMON_1);
    ran.is("whoami.exe", 0x5a1f2, Link::Exact, &by("cmd.exe"));
    // Another in that logon that did not come from there does not.
    let other = Start {
        image: r"C:\t\other.exe",
        parent_image: r"C:\t\gone.exe",
        ids: (64, 60),
        ..GRANDCHILD
    };
    stays(&bobs(&[PARENT, CHILD, other], SYSMON_1), "other.exe");
    // By the ID alone, its parent can be another process of that logon.
    let ran = bobs(&[PARENT, CHILD, GRANDCHILD], KERNEL);
    let basis = by("cmd.exe") + "; that session: its parent is known only by its process ID";
    ran.is("whoami.exe", 0x5a1f2, Link::TimeOnly, &basis);
}

#[test]
fn a_logon_with_a_start_keeps_its_own_session() {
    for log in [SYSMON_1, KERNEL] {
        // `runas`, and with `/netonly`.
        for kind in ["2", "9"] {
            let own = logon_as("bob", "10:01:59", LOST, kind, "-");
            let mut events = vec![remote("10:00:00", "0x5a1f2"), own];
            events.extend([PARENT, CHILD].iter().map(log));
            run(events).is("cmd.exe", 0x1d8e1e, Link::Exact, "same logon ID");
        }
        // One that had logged off by then, or that is seen only later.
        for more in [
            vec![
                logon_as("bob", "09:00:00", LOST, "2", "-"),
                logoff("09:30:00", LOST),
            ],
            vec![logon_as("bob", "10:05:00", LOST, "2", "-")],
        ] {
            let mut events = more;
            events.push(remote("10:00:00", "0x5a1f2"));
            events.extend([PARENT, CHILD].iter().map(log));
            assert_eq!(run(events).action("cmd.exe").session, None);
        }
    }
}

/// The half of a logon that runs elevated, when only the other is logged.
#[test]
fn what_an_elevated_half_starts_is_of_the_session_that_names_it() {
    let fields = [
        ("TargetUserName", "bob"),
        ("TargetDomainName", "CORP"),
        ("TargetUserSid", BOB),
        ("TargetLogonId", "0x5a1f2"),
        ("TargetLinkedLogonId", LOST),
        ("LogonType", "2"),
    ];
    let first = event("Security", 4624, "10:00:00", &fields);
    let ran = after(first, &[PARENT, CHILD, GRANDCHILD], SYSMON_1);
    ran.is("cmd.exe", 0x5a1f2, Link::Exact, &by("tool.exe"));
    ran.is("whoami.exe", 0x5a1f2, Link::Exact, &by("cmd.exe"));
}

#[test]
fn a_parent_that_acts_for_others_gives_nothing() {
    for log in [SYSMON_1, KERNEL] {
        // In a user's logon, as some services are.
        for name in [
            "services.exe",
            "svchost.exe",
            "taskeng.exe",
            "taskhostw.exe",
            "WmiPrvSE.exe",
            "dllhost.exe",
            "sshd.exe",
            "w3wp.exe",
        ] {
            let image = format!(r"C:\Windows\System32\{name}");
            let parent = Start {
                image: &image,
                ..PARENT
            };
            let child = Start {
                parent_image: &image,
                ..CHILD
            };
            stays(&bobs(&[parent, child], log), "cmd.exe");
        }
        // Whatever runs as SYSTEM, also when its session is no routine.
        let parent = Start {
            logon: "0x3e7",
            creator: "0x3e7",
            user: "WS01$",
            ..PARENT
        };
        let child = Start {
            creator: "0x3e7",
            ..CHILD
        };
        for kind in ["5", "0", "2", "3"] {
            let first = logon_as("SYSTEM", "09:00:00", "0x3e7", kind, "10.0.0.9");
            stays(&after(first, &[parent, child], log), "cmd.exe");
        }
        // A service with an account of its own.
        let service = logon_as("bob", "10:00:00", "0x5a1f2", "5", "-");
        stays(&after(service, &[PARENT, CHILD], log), "cmd.exe");
    }
}

#[test]
fn explorer_gives_its_session_only_to_what_its_own_user_runs() {
    const EXPLORER: &str = r"C:\Windows\explorer.exe";
    let shell = Start {
        image: EXPLORER,
        ..PARENT
    };
    let child = Start {
        parent_image: EXPLORER,
        ..CHILD
    };
    let ran = bobs(&[shell, child], SYSMON_1);
    ran.is("cmd.exe", 0x5a1f2, Link::Exact, &by("explorer.exe"));
    let eves = Start {
        user: "eve",
        ..child
    };
    stays(&bobs(&[shell, eves], SYSMON_1), "cmd.exe");
    // An explorer.exe that was itself started under another logon.
    let other = Start {
        image: EXPLORER,
        ..CHILD
    };
    let below = Start {
        parent_image: EXPLORER,
        ..GRANDCHILD
    };
    stays(&bobs(&[PARENT, other, below], SYSMON_1), "whoami.exe");
}

#[test]
fn a_parent_known_by_its_id_needs_the_logon_that_the_record_gives() {
    // The record says that a process of another logon made it.
    for creator in ["0x777", LOST, "0x3e7"] {
        let child = Start { creator, ..CHILD };
        stays(&bobs(&[PARENT, child], KERNEL), "cmd.exe");
    }
    // Nor is a parent believed that Sysmon names, when the 4688 denies it.
    let child = Start {
        creator: "0x777",
        ..CHILD
    };
    let mut events = vec![remote("10:00:00", "0x5a1f2")];
    for s in [PARENT, child] {
        events.extend([s.sysmon(), s.kernel()]);
    }
    stays(&run(events), "cmd.exe");
    // Sysmon alone, with no GUID.
    let no_guid = |s: &Start| with(s.sysmon(), &[("ParentProcessGuid", "-")]);
    stays(&bobs(&[PARENT, CHILD], no_guid), "cmd.exe");
    // A record that does not name the parent.
    let nameless = |s: &Start| with(s.kernel(), &[("ParentProcessName", "-")]);
    let ran = bobs(&[PARENT, CHILD], nameless);
    assert_eq!(ran.action("cmd.exe").session, None);
}

#[test]
fn a_process_id_used_again_gives_nothing() {
    let again = Start {
        clock: "10:01:30",
        logon: "0x777",
        creator: "0x777",
        ..PARENT
    };
    let child = Start {
        creator: "0x777",
        ..CHILD
    };
    for log in [SYSMON_1, KERNEL] {
        let events = vec![
            remote("10:00:00", "0x5a1f2"),
            log(&PARENT),
            with(log(&again), &[("ProcessGuid", &guid(99))]),
            with(log(&child), &[("ParentProcessGuid", &guid(99))]),
        ];
        assert_eq!(run(events).action("cmd.exe").session, None);
    }
}

/// A 4688 has no GUID, but that of its child in Sysmon's log holds the second
/// that it started in.
#[test]
fn a_parent_in_the_other_log_is_known_by_the_second_it_started_in() {
    for (apart, follows) in [(0, true), (1, true), (5, false)] {
        let second = time(PARENT.clock).timestamp() + apart;
        let (low, high) = (second & 0xffff, second >> 16);
        let guid = format!("00000001-{low:04x}-{high:04x}-0000-000000000001");
        let child = with(CHILD.sysmon(), &[("ParentProcessGuid", &guid)]);
        let ran = run(vec![remote("10:00:00", "0x5a1f2"), PARENT.kernel(), child]);
        if follows {
            ran.is("cmd.exe", 0x5a1f2, Link::Exact, &by("tool.exe"));
        } else {
            stays(&ran, "cmd.exe");
        }
    }
}

#[test]
fn a_link_is_no_stronger_than_the_parents() {
    let mut first = remote("10:00:00", "0x5a1f2");
    first.recovered = true;
    let ran = after(first, &[PARENT, CHILD, GRANDCHILD], SYSMON_1);
    let why = "; that session: same logon ID, from a recovered record";
    let weak = Link::TimeOnly;
    ran.is("cmd.exe", 0x5a1f2, weak, &(by("tool.exe") + why));
    // The reason is said once, however deep.
    ran.is("whoami.exe", 0x5a1f2, weak, &(by("cmd.exe") + why));

    let recovered = |s: &Start| {
        let mut e = s.sysmon();
        e.recovered = s.image == CMD;
        e
    };
    let ran = bobs(&[PARENT, CHILD, GRANDCHILD], recovered);
    let of_child = by("tool.exe") + ", from a recovered record";
    ran.is("cmd.exe", 0x5a1f2, weak, &of_child);
    let why = "; that session: its parent is known only from a recovered record";
    ran.is("whoami.exe", 0x5a1f2, weak, &(by("cmd.exe") + why));
}

#[test]
fn every_weakness_above_is_said_and_once() {
    let below = Start {
        clock: "10:04:00",
        image: r"C:\t\last.exe",
        parent_image: WHOAMI,
        ids: (64, 48),
        ..GRANDCHILD
    };
    let mut first = remote("10:00:00", "0x5a1f2");
    first.recovered = true;
    let recovered = |s: &Start| {
        let mut e = s.kernel();
        e.recovered = s.image != TOOL;
        e
    };
    let ran = after(first, &[PARENT, CHILD, GRANDCHILD, below], recovered);
    let basis = by("whoami.exe")
        + "; that session: same logon ID, from a recovered record, and its parent is known only \
           from a recovered record, and its parent is known only by its process ID";
    ran.is("last.exe", 0x5a1f2, Link::TimeOnly, &basis);
}

#[test]
fn a_logon_that_can_be_another_sessions_is_not_followed() {
    // The 4624 of Eve's session says that the lost one is its other half.
    let eve = [
        ("TargetUserName", "eve"),
        ("TargetDomainName", "CORP"),
        ("TargetLogonId", "0x777"),
        ("TargetLinkedLogonId", LOST),
        ("LogonType", "2"),
    ];
    let eve = event("Security", 4624, "09:00:00", &eve);
    let mut events = vec![eve, remote("10:00:00", "0x5a1f2")];
    events.extend([PARENT, CHILD].iter().map(Start::sysmon));
    stays(&run(events), "cmd.exe");
    // Two sessions can be the parent's: a restart may lie between them.
    let mut events = vec![remote("09:00:00", "0x5a1f2"), remote("10:00:00", "0x5a1f2")];
    events.extend([PARENT, CHILD].iter().map(Start::sysmon));
    let ran = run_host(&host_covering(events, "12:00:00"));
    assert_eq!(ran.sessions.len(), 2);
    assert_eq!(ran.action("cmd.exe").session, None);
}

#[test]
fn what_follows_is_never_routine_and_teaches_its_session_no_method() {
    let shell = Start {
        image: r"C:\Windows\System32\winrshost.exe",
        ..CHILD
    };
    let ran = bobs(&[PARENT, shell], SYSMON_1);
    assert!(ran.action("winrshost.exe").session.is_some());
    assert!(!ran.session(0x5a1f2).methods.contains(&Method::WinRm));
    let built_in = Start {
        logon: "0x3e7",
        ..CHILD
    };
    let a = bobs(&[PARENT, built_in], SYSMON_1);
    assert_eq!(a.action("cmd.exe").session, None);
    let ran = bobs(&[PARENT, CHILD], SYSMON_1);
    assert_eq!(ran.action("cmd.exe").routine, None);
}

#[test]
fn a_script_of_such_a_process_says_how_it_came_there() {
    let mut script = event(
        "Microsoft-Windows-PowerShell/Operational",
        4104,
        "10:02:30",
        &[
            ("ScriptBlockText", "whoami"),
            ("ScriptBlockId", "a"),
            ("MessageNumber", "1"),
            ("MessageTotal", "1"),
        ],
    );
    script.process_id = 32;
    let mut events = vec![remote("10:00:00", "0x5a1f2"), script];
    events.extend([PARENT, CHILD].iter().map(Start::sysmon));
    let ran = run(events);
    let of = |a: &&Action| a.kind == ActionKind::Script;
    let a = ran.actions.iter().find(of).unwrap();
    assert_eq!(a.session, ran.action("cmd.exe").session);
    assert!(a.basis.contains(&by("tool.exe")), "{}", a.basis);
}
