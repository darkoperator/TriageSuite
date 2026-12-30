//! To which logon a return is. No capture holds a
//! 4778 or a 4779, so their fields are those of Microsoft's documentation.

use super::super::joins::NEAR_RDP;
use super::*;

struct Switch<'a> {
    user: &'a str,
    logon: &'a str,
    session: &'a str,
    client: (&'a str, &'a str),
}

const BOB: Switch = Switch {
    user: "bob",
    logon: "0x1",
    session: "RDP-Tcp#6",
    client: ("KALI", "10.0.0.66"),
};

fn switch(id: u32, clock: &str, of: &Switch) -> RawEvent {
    let fields = [
        ("AccountName", of.user),
        ("AccountDomain", "CORP"),
        ("LogonID", of.logon),
        ("SessionName", of.session),
        ("ClientName", of.client.0),
        ("ClientAddress", of.client.1),
    ];
    event("Security", id, clock, &fields)
}

fn far() -> RawEvent {
    logon("10:00:00", "0x1", "10", "10.0.0.7")
}

/// The logon 0x1, and the others.
fn split(events: Vec<RawEvent>) -> (Session, Vec<Session>) {
    let mut all = run(events);
    let is_first = |s: &Session| s.key.is_some_and(|key| key.logon == LogonId(1));
    let at = all.iter().position(is_first).unwrap();
    (all.remove(at), all)
}

fn ties(s: &Session) -> Vec<(Tie, String)> {
    let returns = s.returns().into_iter();
    returns.map(|back| (back.tie, back.client(None))).collect()
}

const FROM: &str = "10.0.0.66 (calls itself KALI)";

#[test]
fn a_4778_and_its_25_are_one_return_to_the_logon_it_names() {
    let back = |clock: &str| numbered(25, clock, "10.0.0.66", "2");
    for events in [
        vec![switch(4778, "11:00:00", &BOB)],
        vec![switch(4778, "11:00:00", &BOB), back("11:00:02")],
        vec![back("11:00:00"), switch(4778, "11:00:02", &BOB)],
        // It is right about the logon where the number would be wrong.
        vec![
            numbered(21, "10:30:00", "10.0.0.8", "2"),
            back("11:00:00"),
            switch(4778, "11:00:00", &BOB),
        ],
    ] {
        let (s, others) = split([vec![far()], events].concat());
        assert_eq!(ties(&s), [(Tie::Logon, FROM.to_owned())]);
        let returns: Vec<&Session> = others.iter().filter(|s| s.reconnect).collect();
        let [one] = returns[..] else {
            panic!("{others:#?}")
        };
        assert_eq!((one.returned_to, one.key), (Some(LogonId(1)), None));
        assert!(one.is_remote() && one.is_double && one.client_name == "KALI");
        for other in others.iter().filter(|s| !s.reconnect) {
            assert!(ties(other).is_empty(), "{other:#?}");
        }
    }
}

#[test]
fn a_4778_that_is_of_another_return_is_not_joined() {
    let back = || numbered(25, "11:00:00", "10.0.0.66", "2");
    let of = |address, user, clock: &str| {
        let client = ("KALI", address);
        switch(
            4778,
            clock,
            &Switch {
                client,
                user,
                ..BOB
            },
        )
    };
    for other in [
        of("10.0.0.67", "bob", "11:00:00"),
        of("10.0.0.66", "eve", "11:00:00"),
        of("10.0.0.66", "bob", "11:00:06"),
        of("LOCAL", "bob", "11:00:00"),
    ] {
        let (_, others) = split(vec![far(), back(), other]);
        assert_eq!(others.len(), 2, "{others:#?}");
    }
    // Of two desktops at once nobody can tell which is which.
    let two = vec![
        far(),
        logon("10:10:00", "0x2", "10", "10.0.0.7"),
        back(),
        numbered(25, "11:00:01", "10.0.0.66", "3"),
        switch(4778, "11:00:01", &BOB),
        switch(
            4778,
            "11:00:02",
            &Switch {
                logon: "0x2",
                ..BOB
            },
        ),
    ];
    for s in run(two).iter().filter(|s| s.key.is_some()) {
        let returns = ties(s);
        let sure = returns.iter().filter(|(tie, _)| *tie == Tie::Logon);
        assert_eq!(sure.count(), 1, "{returns:?}");
    }
}

/// The logon ID can be one of another user or boot, or of one that ended.
#[test]
fn a_4778_ties_nothing_to_a_logon_that_it_cannot_be_of() {
    for more in [
        vec![switch(4778, "11:00:00", &Switch { user: "eve", ..BOB })],
        vec![boot("10:30:00"), switch(4778, "11:00:00", &BOB)],
        vec![
            bob(4634, "10:30:00", "0x1", &[]),
            switch(4778, "11:00:00", &BOB),
        ],
        vec![switch(4778, "09:00:00", &BOB)],
    ] {
        let (s, others) = split([vec![far()], more].concat());
        assert!(ties(&s).is_empty(), "{s:#?}");
        assert_eq!(others.len(), 1);
    }
    // One whose start is not in the logs is no other of the user.
    let lost = Switch {
        logon: "0x9",
        ..BOB
    };
    let (s, others) = split(vec![far(), switch(4778, "11:00:00", &lost)]);
    assert!(ties(&s).is_empty());
    assert_eq!(others[0].returned_to, Some(LogonId(9)));
}

/// The two halves of an elevated logon have one desktop.
#[test]
fn a_4778_is_of_both_halves_of_a_logon() {
    let half = |id, linked| {
        let fields = [("LogonType", "10"), ("TargetLinkedLogonId", linked)];
        bob(4624, "10:00:00", id, &fields)
    };
    let all = run(vec![
        half("0x1", "0x2"),
        half("0x2", "0x1"),
        switch(4778, "11:00:00", &BOB),
    ]);
    let of: Vec<_> = all.iter().map(|s| ties(s).len()).collect();
    assert_eq!(of, [1, 1, 0]);
}

/// A switch between users at the console names no client.
#[test]
fn a_switch_of_users_at_the_console_is_from_no_other_computer() {
    let sign_in = || logon("10:00:00", "0x1", "2", "127.0.0.1");
    for (session, client) in [
        ("Console", ("Unknown", "LOCAL")),
        ("Console", ("Unknown", "-")),
        ("Console", ("", "")),
        ("console", ("Unknown", "local")),
    ] {
        let of = Switch {
            session,
            client,
            ..BOB
        };
        let (s, others) = split(vec![sign_in(), switch(4778, "11:00:00", &of)]);
        let back = &others[0];
        assert!(!back.is_remote() && back.at_screen && back.reconnect);
        assert_eq!((back.from_ip, &*back.client_name), (None, ""));
        assert_eq!(ties(&s), [(Tie::Logon, String::new())]);
        assert!(s.returns()[0].is_here);
    }
    // A client that no record gives the address of is one all the same.
    let blank = Switch {
        client: ("KALI", "-"),
        ..BOB
    };
    let (s, others) = split(vec![sign_in(), switch(4778, "11:00:00", &blank)]);
    assert!(others[0].is_remote() && !s.returns()[0].is_here);
    let named = "a client that calls itself KALI".to_owned();
    assert_eq!(ties(&s), [(Tie::Logon, named)]);
}

#[test]
fn a_4779_ends_a_return_of_a_4778() {
    let events = |more: Vec<RawEvent>| {
        let events = vec![far(), switch(4778, "11:00:00", &BOB)];
        let (first, mut others) = split([events, more].concat());
        assert_eq!(first.end, None);
        let back = others.remove(0);
        (back.end, back.end_certain)
    };
    let gone = || switch(4779, "11:30:00", &BOB);
    assert_eq!(events(vec![]), (None, false));
    assert_eq!(events(vec![gone()]), (Some(time("11:30:00")), true));
    // The next return ended it, and one record of its end is lost.
    let again = switch(4778, "11:40:00", &BOB);
    assert_eq!(events(vec![again]), (Some(time("11:40:00")), false));
    // One of another logon does not.
    let other = switch(
        4779,
        "11:30:00",
        &Switch {
            logon: "0x2",
            ..BOB
        },
    );
    assert_eq!(events(vec![other]), (None, false));
}

// Desktops that several users have in turn

const CLIENTS: [&str; 5] = ["10.0.0.7", "10.0.0.8", "10.0.0.66", "", "LOCAL"];

/// What happened to one record's return.
struct Came {
    logon: u64,
    from: &'static str,
}

/// Records with the truth of each.
type Told = Vec<(RawEvent, Came)>;

/// Three users on two numbers of desktops, with what the logs lost of it. Gives
/// the records, and the truth of the returns, of the new desktops, of the ends,
/// and of the connections.
fn desktops(dice: &mut Dice) -> (Vec<RawEvent>, [Told; 4]) {
    let users = ["bob", "eve", "amy"];
    // Who is on each number, and whether the end of the last was lost.
    let mut on: [Option<(usize, u64, Option<&str>)>; 2] = [None, None];
    let mut unended = [false, false];
    let (mut events, mut returns, mut begun) = (Vec::new(), Vec::new(), Vec::new());
    let (mut ends, mut asked) = (Vec::new(), Vec::new());
    let has_asked = dice.roll(2) == 0;
    let mut clock = time("00:10:00");
    let has_rolled = dice.roll(3) == 0;
    let has_switches = dice.roll(3) > 0;
    let loses = dice.pick(&[0, 1, 3]);
    let (mut next, has_two) = (0x100, dice.roll(4) == 0);
    for _ in 0..12 + dice.roll(20) {
        clock += TimeDelta::seconds(dice.pick(&[2, 20, 90, 600, 1800]));
        let number = dice.roll(2) as usize;
        let lost = |dice: &mut Dice| dice.roll(10) < loses;
        let lsm = |id, at, user: usize, address: &str| {
            let name = format!(r"CORP\{}", users[user]);
            let desktop = (number + 2).to_string();
            let fields = [
                ("User", &*name),
                ("Address", address),
                ("SessionID", &desktop),
            ];
            let mut e = event(LSM, id, "00:00:00", &fields);
            e.time = at;
            e
        };
        let switched = |id, at, (user, logon): (usize, u64), from: &str| {
            let is_console = from == "LOCAL";
            let of = Switch {
                user: users[user],
                logon: &format!("{logon:#x}"),
                session: if is_console { "Console" } else { "RDP-Tcp#1" },
                client: (if is_console { "Unknown" } else { "PC" }, from),
            };
            let mut e = switch(id, "00:00:00", &of);
            e.time = at;
            e
        };
        let logged = |id, at, user: usize, logon: u64, more: &[(&str, &str)]| {
            let logon = format!("{logon:#x}");
            let fields = [more, &[("TargetUserName", users[user])]].concat();
            let mut e = bob(id, "00:00:00", &logon, &fields);
            e.time = at;
            e
        };
        let connected = |at, user: usize, from: &str| {
            let fields = [
                ("Param1", users[user]),
                ("Param2", "CORP"),
                ("Param3", from),
            ];
            let mut e = event(RCM, 1149, "00:00:00", &fields);
            e.time = at;
            e
        };
        match on[number] {
            None => {
                let user = dice.roll(3) as usize;
                // Mostly one user has one desktop, as Windows has it by default.
                if !has_two && on.iter().flatten().any(|&(other, ..)| other == user) {
                    continue;
                }
                next += 1;
                let from = dice.pick(&CLIENTS);
                let kind = if from == "LOCAL" { "2" } else { "10" };
                if has_asked && address(from).is_some() && !lost(dice) {
                    let e = connected(clock - TimeDelta::seconds(1), user, from);
                    events.push(e.clone());
                    asked.push((e, Came { logon: next, from }));
                }
                // Some logons give the address of a tunnel, or of none.
                let is_loopback = from == "LOCAL" || dice.roll(8) == 0;
                let ip = if is_loopback { "127.0.0.1" } else { from };
                if !lost(dice) {
                    let fields = [("LogonType", kind), ("IpAddress", ip)];
                    events.push(logged(4624, clock, user, next, &fields));
                }
                // One of the two that part two desktops of a number is there.
                if unended[number] || !lost(dice) {
                    let e = lsm(21, clock + TimeDelta::seconds(1), user, from);
                    events.push(e.clone());
                    begun.push((e, Came { logon: next, from }));
                    unended[number] = false;
                }
                on[number] = Some((user, next, Some(from)));
            }
            Some((user, logon, was)) if dice.roll(4) == 0 => {
                if !lost(dice) {
                    events.push(logged(4634, clock, user, logon, &[]));
                }
                unended[number] = lost(dice);
                if !unended[number] {
                    events.push(lsm(23, clock, user, ""));
                }
                on[number] = None;
                // Windows can log the disconnection after it.
                let from = was.filter(|_| dice.roll(3) == 0);
                let at = clock + TimeDelta::milliseconds(i64::from(dice.roll(1_900)));
                if let Some(from) = from {
                    let told = [
                        lsm(24, at, user, from),
                        switched(4779, at, (user, logon), from),
                    ];
                    let is_kept = [true, has_switches];
                    for (e, _) in told
                        .into_iter()
                        .zip(is_kept)
                        .filter(|(_, is_kept)| *is_kept)
                    {
                        if !lost(dice) {
                            events.push(e.clone());
                            ends.push((e, Came { logon, from }));
                        }
                    }
                }
            }
            Some((user, logon, was)) => {
                let mut told = Vec::new();
                if let Some(from) = was {
                    if !lost(dice) {
                        told.push(lsm(24, clock, user, from));
                    }
                    if has_switches && !lost(dice) {
                        told.push(switched(4779, clock, (user, logon), from));
                    }
                    for e in told {
                        events.push(e.clone());
                        ends.push((e, Came { logon, from }));
                    }
                    if dice.roll(3) == 0 {
                        on[number] = Some((user, logon, None));
                        continue;
                    }
                }
                let (at, from) = (clock + TimeDelta::seconds(1), dice.pick(&CLIENTS));
                on[number] = Some((user, logon, Some(from)));
                if has_asked && address(from).is_some() && !lost(dice) {
                    let e = connected(clock, user, from);
                    events.push(e.clone());
                    asked.push((e, Came { logon, from }));
                }
                // Windows can log an unlock on for it.
                if dice.roll(3) == 0 && !from.is_empty() && !lost(dice) {
                    next += 1;
                    let ip = if from == "LOCAL" { "127.0.0.1" } else { from };
                    let fields = [("LogonType", "7"), ("IpAddress", ip)];
                    let e = logged(4624, at, user, next, &fields);
                    events.push(e.clone());
                    returns.push((e, Came { logon, from }));
                }
                let later = at + TimeDelta::milliseconds(i64::from(dice.roll(900)));
                let mut told = Vec::new();
                if !lost(dice) {
                    told.push(lsm(25, at, user, from));
                }
                if has_switches && !lost(dice) {
                    told.push(switched(4778, later, (user, logon), from));
                }
                for e in told {
                    events.push(e.clone());
                    returns.push((e, Came { logon, from }));
                }
            }
        }
    }
    // Each log goes back as far as it has room.
    let from = clock - TimeDelta::hours(12);
    let mut start = || from.max(time("00:00:00")) + TimeDelta::minutes(dice.roll(300).into());
    let (security, lsm) = (start(), start());
    let is_there = |e: &RawEvent| match &*e.channel {
        LSM => e.time >= lsm,
        RCM => true,
        _ => e.time >= security,
    };
    if has_rolled {
        events.retain(is_there);
        returns.retain(|(e, _)| is_there(e));
        ends.retain(|(e, _)| is_there(e));
    }
    (events, [returns, begun, ends, asked])
}

/// What is stated as a fact of a desktop is so, and no return that a record
/// shows is left out of what is said of its logon.
#[test]
fn no_return_is_stated_of_a_logon_that_it_was_not_to() {
    let mut dice = Dice(3);
    let (mut sure, mut perhaps, mut exact, mut merged) = (0, 0, 0, 0);
    let (mut alike, mut unsaid, mut left, mut soon) = (0, 0, 0, 0);
    for _ in 0..6_000 {
        let (events, [returns, begun, ends, asked]) = desktops(&mut dice);
        let host = host(events);
        let all = sessions(&host);
        let story = || {
            let line = |e: &RawEvent| format!("{} {} {:?}\n", e.time, e.event_id, e.fields);
            host.events.iter().map(line).collect::<String>()
        };
        let is_same = |a: &RawEvent, b: &RawEvent| (a.time, a.event_id) == (b.time, b.event_id);
        let came = |e: &RawEvent| {
            let known = returns.iter().chain(&ends);
            let known = known.filter(|(known, _)| is_same(e, known));
            let known = known.max_by_key(|(known, _)| known.fields == e.fields);
            known.map(|(_, came)| came)
        };
        // The records of returns that a session cites, with the truth of each.
        let cited = |s: &Session| -> Vec<(&RawEvent, &Came)> {
            let cited = records(s).into_iter();
            let cited = cited.map(|n| &host.events[usize::try_from(n).unwrap() - 1]);
            cited.filter_map(|e| Some((e, came(e)?))).collect()
        };
        // Two at once from one client, each with one record left, are told as one.
        let is_two = |s: &Session| {
            let logons = cited(s).into_iter().map(|(_, came)| came.logon);
            s.reconnect && BTreeSet::from_iter(logons).len() > 1
        };
        // Who connected is told, and near the time of it.
        for (e, came) in &asked {
            let is_told = |s: &Session| {
                let apart = s.start.signed_duration_since(e.time).abs();
                s.from_ip == address(came.from) && apart <= TimeDelta::seconds(60)
            };
            assert!(all.iter().any(is_told), "{e:?}\n{}", story());
        }
        // Who was there until a disconnection is told.
        for (e, came) in &ends {
            let Some(ip) = address(came.from) else {
                continue;
            };
            let is_told = |s: &Session| {
                let mut from = s.returns().into_iter().map(|back| back.from_ip);
                // One can have the time of an unlock that it was joined to.
                let is_then = s.start.signed_duration_since(e.time) <= NEAR_RDP;
                is_then && (s.from_ip == Some(ip) || from.any(|from| from == Some(ip)))
            };
            assert!(all.iter().any(is_told), "{e:?}\n{}", story());
        }
        for s in all
            .iter()
            .filter(|s| s.key.is_some() && s.logon_type != Some(7))
        {
            let own = s.key.unwrap().logon.0;
            let given = s.returns();
            // A logon and a record from the same address are of one,
            // also where both lost their other record.
            let is_alike = begun.iter().any(|(e, came)| {
                let is_cited = records(s)
                    .into_iter()
                    .any(|n| is_same(&host.events[usize::try_from(n).unwrap() - 1], e));
                is_cited
                    && came.logon != own
                    && address(came.from).is_some()
                    && address(came.from) == s.from_ip
                    && !s.address_by_time
            });
            // Then that desktop, and what it had, is told of the other logon.
            let is_taken = begun
                .iter()
                .filter(|(_, came)| came.logon == own)
                .any(|(e, came)| {
                    let cites = |s: &Session| {
                        let mut own = records(s).into_iter();
                        own.any(|n| is_same(&host.events[usize::try_from(n).unwrap() - 1], e))
                    };
                    let ip = address(came.from);
                    all.iter().any(|other| {
                        let is_other = other.key.is_some_and(|key| key.logon.0 != own);
                        let is_named =
                            ip.is_some() && other.from_ip == ip && !other.address_by_time;
                        is_other && is_named && cites(other)
                    })
                });
            for back in &given {
                let by = all.iter().find(|s| s.id == back.id).unwrap();
                let of_then = cited(by).into_iter().filter(|(e, _)| e.time == back.at);
                let known: Vec<&Came> = of_then.map(|(_, came)| came).collect();
                assert!(!known.is_empty());
                // Of two at once the 4778 is right about the logon.
                let mut named = cited(by).into_iter();
                let is_named = back.tie == Tie::Logon
                    && named
                        .any(|(e, came)| matches!(e.event_id, 4778 | 4779) && came.logon == own);
                // A disconnection soon after a logoff is of that desktop. Another
                // one of the same user and number, that began and ended within the
                // same seconds, and whose beginning is lost, looks the same.
                let is_soon = |off: &RawEvent| {
                    let after = back.at.signed_duration_since(off.time);
                    let is_near = after >= TimeDelta::zero() && after <= NEAR;
                    off.event_id == 23 && is_near && Some(off.time) == s.desktop_until
                };
                let is_other = known.iter().any(|one| one.logon != own);
                if back.is_end && is_other && host.events.iter().any(is_soon) {
                    soon += 1;
                    continue;
                }
                if back.tie == Tie::Desktop && is_other {
                    assert!(is_alike, "{s:#?}\n{}", story());
                    alike += 1;
                    continue;
                }
                for one in known.iter().filter(|_| back.is_sure() && !is_named) {
                    assert_eq!(one.logon, own, "{:?} {s:#?}\n{}", back.tie, story());
                }
                // An unlock can be joined to the record of another return.
                let is_so = |one: &&Came| {
                    let ip = address(one.from);
                    back.from_ip.filter(|ip| !ip.is_loopback()) == ip
                        && back.is_here == (one.from == "LOCAL")
                };
                let is_right = back.address_by_time || known.iter().any(is_so);
                assert!(is_right, "{by:#?}\n{}", story());
                left += u32::from(back.is_end && back.is_sure());
                sure += u32::from(back.tie == Tie::Desktop);
                exact += u32::from(back.tie == Tie::Logon);
                perhaps += u32::from(!back.is_sure());
            }
            // A 4779 that names the logon has the address of who was there.
            for (e, came) in ends
                .iter()
                .filter(|(e, came)| e.event_id == 4779 && came.logon == own && e.time >= s.start)
            {
                let ip = address(came.from);
                let is_known = given.iter().any(|back| back.from_ip == ip) || s.from_ip == ip;
                assert!(ip.is_none() || is_known, "{e:?}\n{s:#?}\n{}", story());
            }
            for (e, came) in returns.iter().filter(|(_, came)| came.logon == own) {
                let is_so = |ip: Option<IpAddr>, is_here| {
                    (ip, is_here) == (address(came.from), came.from == "LOCAL")
                };
                // Two at once from one client can be told as one, and one at the
                // start of the logon as a part of it.
                let is_it = |back: &&Return| {
                    // One with no address can have got that of a connection.
                    let is_named = came.from.is_empty() && back.address_by_time;
                    let is_so = is_named || is_so(back.from_ip, back.is_here);
                    (back.at - e.time).abs() <= NEAR && is_so
                };
                let is_start = e.time - s.start <= TimeDelta::seconds(30);
                let named = s.from_ip.filter(|ip| !ip.is_loopback());
                let is_part = is_start && is_so(named, false);
                let mut by = all
                    .iter()
                    .filter(|s| cited(s).iter().any(|(x, _)| is_same(x, e)));
                let is_said = e.event_id == 4624 || is_part || given.iter().any(is_it);
                if !is_said && (is_alike || is_taken) {
                    unsaid += 1;
                    continue;
                }
                if by.any(is_two) {
                    merged += 1;
                    continue;
                }
                assert!(is_said, "{e:?}\n{s:#?}\n{}", story());
            }
        }
    }
    println!("{exact} by logon ID, {sure} by desktop, {perhaps} perhaps, {merged} merged");
    println!("one address: {alike} by logon of another, {unsaid} not said");
    assert!(exact > 1_000 && sure > 1_000 && perhaps > 100 && merged < 60);
    println!("{left} known by their end, {soon} of the next desktop");
    assert!(soon < 5);
    assert!(left > 100 && alike + unsaid < 5);
}

/// A logon and the record of a desktop, joined by their time alone.
#[test]
fn a_desktop_that_is_a_logons_by_time_alone_is_perhaps_taken_up() {
    let first = |events: Vec<RawEvent>| split(events).0;
    let back = || numbered(25, "11:00:00", "10.0.0.66", "2");
    let at_console = || logon("10:00:00", "0x1", "2", "127.0.0.1");
    let blank = || logon("10:00:00", "0x1", "10", "-");
    for (logon, address) in [
        (at_console(), "LOCAL"),
        (blank(), ""),
        (blank(), "10.0.0.7"),
    ] {
        let events = || vec![logon.clone(), numbered(21, "10:00:01", address, "2")];
        let s = first([events(), vec![back()]].concat());
        assert_eq!(ties(&s), [(Tie::Time, "10.0.0.66".to_owned())], "{address}");
        assert!(s.desktop_by_time);
        // A 4778 is proof of the return, and then of the desktop.
        let named = switch(4778, "11:00:00", &BOB);
        let later = numbered(25, "12:00:00", "10.0.0.67", "2");
        let s = first([events(), vec![back(), named, later]].concat());
        assert_eq!(
            ties(&s),
            [
                (Tie::Logon, FROM.to_owned()),
                (Tie::Desktop, "10.0.0.67".to_owned())
            ]
        );
        assert!(!s.desktop_by_time);
        // Also of another desktop than the one that is near in time.
        let far = |clock, ip| numbered(25, clock, ip, "3");
        let named = switch(4778, "11:00:00", &BOB);
        let more = vec![
            far("11:00:00", "10.0.0.66"),
            named,
            far("12:00:00", "10.0.0.67"),
        ];
        let s = first([events(), more].concat());
        assert_eq!(
            ties(&s),
            [
                (Tie::Logon, FROM.to_owned()),
                (Tie::Desktop, "10.0.0.67".to_owned())
            ]
        );
        // It can be on any other desktop.
        let other = numbered(25, "11:00:00", "10.0.0.66", "3");
        let s = first([events(), vec![other]].concat());
        assert_eq!(ties(&s), [(Tie::Account, "10.0.0.66".to_owned())]);
    }
    // Windows logs the logon before its desktop.
    let before = numbered(21, "09:59:59", "10.0.0.7", "2");
    let s = first(vec![before, far(), back()]);
    assert_eq!(ties(&s), [(Tie::Time, "10.0.0.66".to_owned())]);
    // The address agrees.
    let s = first(vec![
        far(),
        numbered(21, "10:00:01", "10.0.0.7", "2"),
        back(),
    ]);
    assert_eq!(ties(&s), [(Tie::Desktop, "10.0.0.66".to_owned())]);
    assert!(!s.desktop_by_time);
}

/// Each half of the return is a session, and it is one return.
#[test]
fn a_return_of_two_halves_is_one() {
    let half = |clock, id, linked, kind, address| {
        let fields = [
            ("LogonType", kind),
            ("IpAddress", address),
            ("TargetLinkedLogonId", linked),
        ];
        bob(4624, clock, id, &fields)
    };
    let all = run(vec![
        half("10:00:00", "0x1", "0x2", "2", "127.0.0.1"),
        half("10:00:00", "0x2", "0x1", "2", "127.0.0.1"),
        numbered(21, "10:00:01", "LOCAL", "2"),
        half("11:00:00", "0x8", "0x9", "10", "-"),
        half("11:00:00", "0x9", "0x8", "10", "-"),
        numbered(25, "11:00:01", "", "2"),
    ]);
    let of = |id| {
        all.iter()
            .find(|s| s.key.is_some_and(|key| key.logon.0 == id))
    };
    let ties = |id| {
        of(id)
            .unwrap()
            .returns()
            .iter()
            .map(|b| b.tie)
            .collect::<Vec<_>>()
    };
    assert_eq!(ties(1), [Tie::Time]);
    assert_eq!(ties(2), [Tie::Time]);
    assert_eq!(ties(8), []);
    assert_eq!(ties(9), []);
}

/// A 4778 that gives the logon its desktop ends the claim by time on another one.
#[test]
fn a_4778_ends_the_claim_on_a_desktop_by_time() {
    let (s, _) = split(vec![
        logon("10:00:00", "0x1", "10", "-"),
        numbered(21, "10:00:01", "10.0.0.7", "2"),
        numbered(25, "11:00:00", "10.0.0.66", "3"),
        switch(4778, "11:00:00", &BOB),
        numbered(25, "12:00:00", "10.0.0.67", "2"),
    ]);
    let sure: Vec<_> = s.returns().into_iter().filter(|b| b.is_sure()).collect();
    assert_eq!(sure.len(), 1, "{sure:#?}");
}

/// Windows can log a disconnection after the logoff, but not that of the next one.
#[test]
fn a_disconnection_soon_after_a_logoff_can_be_of_the_next_desktop() {
    let next = |more: Vec<RawEvent>| {
        let first = vec![
            numbered(21, "10:00:00", "10.0.0.7", "2"),
            numbered(23, "10:30:00", "", "2"),
        ];
        let all = run([first, more].concat());
        let ends = all.iter().filter(|s| s.partial.is_some()).count();
        (all.len(), ends)
    };
    let left = |ip| numbered(24, "10:30:04", ip, "2");
    assert_eq!(next(vec![left("10.0.0.7")]), (1, 0));
    // The next one has a record of its beginning.
    let begun = numbered(21, "10:30:02", "10.0.0.8", "2");
    assert_eq!(next(vec![begun.clone(), left("10.0.0.8")]), (2, 0));
    assert_eq!(next(vec![begun, left("10.0.0.66")]), (3, 1));
    // Or only its logon has, and the 4779 names it.
    let logon = logon("10:30:02", "0x1", "10", "127.0.0.1");
    let named = switch(4779, "10:30:04", &BOB);
    assert_eq!(next(vec![logon, left(FROM), named]), (3, 1));
}

/// A loopback address is no other one than that of the desktop that follows.
#[test]
fn a_return_before_a_logon_with_a_loopback_address_is_not_that_one() {
    let (s, others) = split(vec![
        numbered(25, "09:59:40", "10.0.0.7", "2"),
        numbered(23, "09:59:43", "", "2"),
        logon("10:00:00", "0x1", "10", "127.0.0.1"),
        numbered(21, "10:00:01", "10.0.0.7", "2"),
    ]);
    assert_eq!((s.from_ip, s.reconnect), (Some(ip("10.0.0.7")), false));
    assert_eq!(others.len(), 1);
}

/// Two logons of one user, a return to one and the end of the other.
#[test]
fn a_4779_is_not_of_the_return_to_another_logon() {
    let of = |id, clock, logon| {
        let of = Switch { logon, ..BOB };
        switch(id, clock, &of)
    };
    let next = Switch {
        client: ("KALI", "10.0.0.8"),
        ..BOB
    };
    let (s, _) = split(vec![
        numbered(25, "09:59:59", "10.0.0.66", "2"),
        of(4778, "09:59:59", "0x9"),
        logon("10:00:00", "0x1", "10", "127.0.0.1"),
        numbered(21, "10:00:01", "10.0.0.66", "3"),
        of(4779, "10:00:02", "0x1"),
        switch(4778, "10:00:03", &next),
        // The end of the other one, which looks like that of the 4779.
        numbered(24, "10:00:04", "10.0.0.66", "2"),
    ]);
    let all = ties(&s);
    assert!(all.contains(&(Tie::Logon, FROM.to_owned())), "{all:?}");
}

/// The 24 of one desktop and the 4779 of another, of one user and client: each
/// has lost its other record.
#[test]
fn a_4779_of_another_desktop_ends_no_claim() {
    let of = |id, clock, logon| {
        let client = ("KALI", "10.0.0.8");
        let of = Switch {
            logon,
            client,
            ..BOB
        };
        switch(id, clock, &of)
    };
    let (s, _) = split(vec![
        logon("10:00:00", "0x1", "10", "10.0.0.8"),
        numbered(21, "10:00:01", "10.0.0.8", "2"),
        // The logon of this one is lost, too.
        of(4779, "10:30:00", "0x9"),
        numbered(24, "10:30:04", "10.0.0.8", "2"),
        numbered(25, "11:00:00", "10.0.0.66", "2"),
    ]);
    assert_eq!(ties(&s), [(Tie::Desktop, "10.0.0.66".to_owned())]);
}

/// Taken apart, the record that names no client has not the one of the other.
#[test]
fn a_record_has_no_address_of_another_desktop() {
    let other = Switch {
        logon: "0x9",
        ..BOB
    };
    let blank = Switch {
        logon: "0x9",
        client: ("KALI", ""),
        ..BOB
    };
    let then = |id, ip| numbered(id, "11:00:00", ip, "2");
    let far = "10.0.0.66";
    for (one, id, of, at) in [
        (then(25, ""), 4778, &other, "11:00:00.500"),
        (then(24, ""), 4779, &other, "11:00:00.500"),
        (then(25, far), 4778, &blank, "11:00:00"),
        (then(24, far), 4779, &blank, "11:00:00"),
    ] {
        let (_, others) = split(vec![
            logon("10:00:00", "0x1", "10", "10.0.0.7"),
            numbered(21, "10:00:01", "10.0.0.7", "2"),
            one,
            switch(id, "11:00:00.500", of),
        ]);
        let far: Vec<_> = others.iter().filter(|s| s.from_ip.is_some()).collect();
        assert_eq!(far.len(), 1, "{others:#?}");
        assert_eq!(far[0].start, time(at));
    }
}
