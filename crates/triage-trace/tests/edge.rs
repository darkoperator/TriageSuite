//! Where a real client went next, from its own logs and its controller's.

use triage_testkit::captures;
use triage_trace::{
    link_actions, outbound, read_hosts, sessions, CaptureRoot, Directory, EdgeState, Link, LogonId,
    Target,
};

/// Needs both hosts, whatever the sweep: only they reached one another.
#[test]
fn the_controller_shows_where_a_real_client_went() {
    if triage_testkit::skip_if_missing(&captures::root(), "captures") {
        return;
    }
    let roots = ["STCL1", "STDC1"].map(|host| CaptureRoot {
        label: host.into(),
        root: captures::find(host)
            .expect("both captures are present")
            .path
            .join("uploads"),
    });
    let hosts = read_hosts(&roots, 4);
    let dir = Directory::build(&hosts);
    let (mut all, mut actions) = (Vec::new(), Vec::new());
    for host in &hosts {
        let mut of_host = sessions(host);
        actions.extend(link_actions(host, &mut of_host).actions);
        all.append(&mut of_host);
    }
    let found = outbound("STCL1", &hosts, &dir, &all, &actions);

    let to_dc = Target::Host("STDC1".into());
    let day = |e: &&triage_trace::Edge| e.first.date_naive().to_string() == "2026-02-22";
    let shown = found
        .edges
        .iter()
        .filter(|e| e.routine.is_none())
        .filter(day);
    let shown: Vec<_> = shown.collect();
    for e in &shown {
        assert_eq!((e.state, &e.to), (EdgeState::LoggedOn, &to_dc), "{e:#?}");
        assert!(e.account.ends_with(r"\Administrator"), "{e:#?}");
        // A logon that began before the client's Security log does, and whose
        // logoff is that evening.
        assert_eq!(
            (&e.session, e.logon),
            (&None, Some(LogonId(0x35_4660))),
            "{e:#?}"
        );
        assert_eq!(e.link, Link::TimeOnly, "{e:#?}");
        let basis = "logon 0x354660 of that account was active; its start is not in the log";
        assert!(e.basis.contains(basis), "{e:#?}");
    }
    assert_eq!(shown.iter().map(|e| e.logons).sum::<u32>(), 32);
    // The last came a third of a second after the 4647.
    let last = shown.last().expect("there are some");
    assert!(last.basis.ends_with("during its logoff"), "{last:#?}");
    // Three of its four logon GUIDs have a ticket.
    let cited = shown.iter().flat_map(|e| &e.sources);
    let mut tickets: Vec<_> = cited.filter(|s| s.event_id == Some(4769)).collect();
    tickets.sort_by_key(|s| s.record_id);
    tickets.dedup_by_key(|s| s.record_id);
    assert_eq!(tickets.len(), 3);

    let machine = found.edges.iter().filter(|e| e.account.ends_with("STCL1$"));
    assert!(machine.clone().count() > 0);
    assert!(machine.clone().all(|e| e.routine.is_some()));

    // Windows' own credentials prove its session and stay hidden.
    let windows = |e: &&triage_trace::Edge| e.routine == Some("window manager");
    let windows: Vec<_> = found.edges.iter().filter(windows).collect();
    assert_eq!(windows.len(), 5);
    for e in windows {
        assert!(e.session.is_some() && e.link == Link::Exact, "{e:#?}");
        let by = r"credentials given by winlogon.exe as UMBRALABS\STCL1$, logon 0x3e7";
        let by_wininit = by.replace("winlogon", "wininit");
        let is_said = e.basis.contains(by) || e.basis.contains(&by_wininit);
        assert!(is_said, "{e:#?}");
        // The same as fields.
        for by in &e.made_by {
            assert!(by.service && by.credentials_only, "{e:#?}");
            assert_eq!((by.logon, by.pid.is_some()), (Some(LogonId(0x3e7)), true));
            assert!(["winlogon.exe", "wininit.exe"].contains(&by.program.as_str()));
        }
        assert!(!e.made_by.is_empty(), "{e:#?}");
    }

    // An address that nothing names has the logons that were nobody's.
    let gateway = "10.200.200.1";
    let of_nobody = |lead: &str| {
        let found = outbound(lead, &hosts, &dir, &all, &actions);
        let of = |(ip, _): &&(std::net::IpAddr, u32)| ip.to_string() == gateway;
        found.unattributed.iter().find(of).map_or(0, |of| of.1)
    };
    let behind = outbound(gateway, &hosts, &dir, &all, &actions).edges;
    let shown: u32 = behind.iter().map(|e| e.logons + e.failures).sum();
    assert!(shown > 0);
    // One connection by Remote Desktop has no desktop after it: it is on the edge
    // of the logons beside it, and is none.
    let cited = behind.iter().flat_map(|e| &e.sources);
    let asked = cited.filter(|s| s.event_id == Some(1149)).count();
    let asked = u32::try_from(asked).unwrap();
    assert_eq!(asked, 1);
    assert_eq!(shown + asked, of_nobody("STCL1") + of_nobody("STDC1"));
    assert_eq!(of_nobody(gateway), 0);
    for e in &behind {
        assert_eq!((e.from.as_str(), e.routine), (gateway, None), "{e:#?}");
        assert_eq!((&e.session, e.logon), (&None, None), "{e:#?}");
        assert!(e.candidates.is_empty(), "{e:#?}");
        assert_eq!(e.basis.matches("several computers can share").count(), 1);
    }
}
