//! Connections as the lead's own logs show them.

use super::lead::{OnLead, Running, Service};
use super::maker::{Made, KERNEL};
use super::names::{share_host, spn_host, url_host, Client, Names, Who};
use super::part::{origin_of, Cause, Origin, Part};
use super::server::{is_desktop, is_no_desktop, within};
use super::{EdgeState, Target};
use crate::session::{address, clean, desktop_client, guid, is_sshd, logon_id, record_id};
use crate::{Host, LogonId, Method, RawEvent, Session, SourceRef};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::HashMap;
use std::net::IpAddr;

const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
const RDP: &str = "Microsoft-Windows-TerminalServices-RDPClient/Operational";
const WINRM: &str = "Microsoft-Windows-WinRM/Operational";
const RDP_SERVER: &str = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational";
const OPENSSH: &str = "OpenSSH/Operational";
const SMB: [&str; 2] = [
    "Microsoft-Windows-SmbClient/Connectivity",
    "Microsoft-Windows-SmbClient/Security",
];

/// The Remote Desktop client gives the address it reached this soon after the
/// name it was asked for.
const DIALING: TimeDelta = TimeDelta::seconds(30);

/// The 4648 records of the lead, and the logon GUID each gives.
pub(super) fn explicit(
    names: &Names,
    on_lead: &OnLead,
    hosts: &[Host],
) -> Vec<(Option<String>, Part)> {
    let mut found = Vec::new();
    for host in hosts.iter().filter(|h| names.is_lead(&h.name)) {
        let events = host.events.iter();
        for e in events.filter(|e| e.event_id == 4648 && is_on(e, "Security")) {
            let guid = guid(clean(e.fields.get("TargetLogonGuid")));
            found.push((guid, explicit_part(names, on_lead, host, e)));
        }
    }
    found
}

fn explicit_part(names: &Names, on_lead: &OnLead, host: &Host, e: &RawEvent) -> Part {
    let get = |name| clean(e.fields.get(name));
    let server = match get("TargetServerName") {
        "" => get("TargetInfo"),
        server => server,
    };
    let (to, note) = names.target(spn_host(server), e.time);
    let mut part = Part::new(names, host, e, to);
    part.who = names
        .who_in(get("TargetDomainName"), get("TargetUserName"))
        .map(|who| who.at(e.time));
    part.note("explicit credentials used on the lead (4648)");
    part.note(note.unwrap_or_default());
    let service = get("TargetInfo")
        .split_once('/')
        .map(|(service, _)| service);
    let service = service.unwrap_or("").to_ascii_lowercase();
    part.methods.extend(match service.as_str() {
        "termsrv" => Some(Method::Rdp),
        "wsman" => Some(Method::WinRm),
        "cifs" => Some(Method::Smb),
        _ => None,
    });

    let subject = names
        .who_in(get("SubjectDomainName"), get("SubjectUserName"))
        .map(|who| who.at(e.time));
    let cause = match logon_id(e, "SubjectLogonId") {
        Some(id) => on_lead.by_subject(id, subject.as_ref(), e.time),
        None => Cause::None("the record gives no logon ID".to_owned()),
    };
    let pid = logon_id(e, "ProcessId").and_then(|id| id.0.try_into().ok());
    let mut made = Made::new(
        (e.time, "credentials given"),
        (get("ProcessName"), subject.as_ref()),
        (logon_id(e, "SubjectLogonId"), true),
        pid,
    );
    part.cause = less_sure(cause, e.recovered);

    let own_subject = matches!(get("SubjectUserSid"), "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
        || subject
            .as_ref()
            .is_some_and(|subject| names.is_own(subject));
    let others = subject.as_ref().zip(part.who.as_ref());
    made.by.credentials_only = true;
    made.by.service = own_subject
        || subject
            .as_ref()
            .and_then(|by| on_lead.service(by))
            .is_some()
        || origin_of(&part.cause).is_some_and(|by| on_lead.is_services(by));
    part.made_by.push(made);
    part.others = !own_subject && others.is_some_and(|(by, of)| !by.may_be(of));
    part.runner = subject.filter(|_| !own_subject);
    let windows = part.who.as_ref().is_some_and(Who::is_window_manager);
    let own = part.who.as_ref().is_some_and(|who| names.is_own(who));
    let machine = part.check_machine(names);
    part.routine = match (names.is_lead_target(&part.to), own_subject) {
        (_, false) => None,
        (true, _) if windows => Some("window manager"),
        (true, _) if own => Some("own machine"),
        (false, _) if machine => Some("machine account"),
        _ => None,
    };
    part
}

fn is_on(e: &RawEvent, channel: &str) -> bool {
    e.channel.eq_ignore_ascii_case(channel)
}

/// What a recovered record says of a session is not proof.
fn less_sure(cause: Cause, recovered: bool) -> Cause {
    match cause {
        Cause::Exact(session) if recovered => Cause::ByTime(
            session,
            "session: same logon ID, from a recovered record".to_owned(),
        ),
        Cause::ByRecord(session, basis) if recovered => Cause::ByTime(session, basis),
        cause => cause,
    }
}

/// Adds who made a connection, and the session of that process. `image` is ""
/// where the record does not give it, and `pid` is of the program.
fn made_by(
    on_lead: &OnLead,
    part: &mut Part,
    (image, user, pid): (&str, Option<Who>, Option<u32>),
    (service, of): (Option<Service>, Running),
) {
    let (ran, sure) = match of {
        Running::Is(action, sure) => (Some(action), sure),
        Running::NotLogged => (None, false),
    };
    let known = ran.and_then(|action| action.logon);
    let built_in = user.as_ref().and_then(Who::built_in_logon);
    let logon = (built_in.or(known), sure || built_in.is_some());
    let image = match ran {
        Some(action) if image.is_empty() => action.image.as_str(),
        _ => image,
    };
    let mut made = Made::new((part.at, "made"), (image, user.as_ref()), logon, pid);
    made.by.service = service.is_some();
    if service == Some(Service::Windows) {
        part.note(FOR_ANYONE);
        part.cause = Cause::None(
            "the lead's own record is of a system process, which does not show for whom it \
             connected"
                .to_owned(),
        );
        part.made_by.push(made);
        return;
    }
    part.cause = match (ran, &user) {
        (Some(action), _) if service.is_some() => on_lead.of_service(action, sure),
        (Some(action), _) => on_lead.of_process(action, sure),
        (_, Some(user)) => on_lead.by_account(user, part.at),
        _ => Cause::None("the records do not show who connected".to_owned()),
    };
    let of = origin_of(&part.cause).filter(|_| ran.is_some());
    made.by.service |= of.is_some_and(|by| on_lead.is_services(by));
    part.made_by.push(made);
    part.runner = user;
    // A program is somebody else on other computers when its session is.
    let new = on_lead.new_credentials(&part.cause);
    part.by_service = service.is_some() && new.is_none();
    if new.is_some() {
        part.runner = new;
        part.note("the program ran with new credentials for this account (logon type 9)");
    }
}

/// Of a service of Windows, whatever it is asked for.
const FOR_ANYONE: &str = "a system process can act for any user";

/// The connections that the logs of client programs show.
pub(super) fn connections(names: &Names, on_lead: &OnLead, hosts: &[Host]) -> Vec<Part> {
    let mut parts = Vec::new();
    for host in hosts.iter().filter(|h| names.is_lead(&h.name)) {
        let sysmon = Sysmon::of(host);
        let mut dialed = HashMap::new();
        for e in &host.events {
            let part = match e.event_id {
                // 135 is the endpoint mapper, which WMI and much else asks
                // first. Other ports tell nothing by themselves.
                3 if is_on(e, SYSMON) => match clean(e.fields.get("DestinationPort")) {
                    "22" | "135" | "445" | "3389" | "5985" | "5986" => {
                        sysmon.part(names, on_lead, e)
                    }
                    _ => None,
                },
                1024 | 1102 if is_on(e, RDP) => {
                    rdp(names, on_lead, (host, e), &mut parts, &mut dialed)
                }
                6 if is_on(e, WINRM) => {
                    let (to, note) = names.target(url_host(e.fields.get("connection")), e.time);
                    let mut part = Part::new(names, host, e, to);
                    part.note("the lead opened a WinRM session (WinRM 6)");
                    part.note(note.unwrap_or_default());
                    part.methods.insert(Method::WinRm);
                    run_by_writer(names, on_lead, e, &mut part);
                    Some(part)
                }
                30805..=30807 | 31001 | 31010 if SMB.iter().any(|on| is_on(e, on)) => {
                    Some(smb(names, on_lead, host, e))
                }
                _ => None,
            };
            parts.extend(part);
        }
    }
    parts
}

/// The processes Sysmon saw start, by their GUIDs.
struct Sysmon<'a> {
    host: &'a Host,
    started: HashMap<String, &'a RawEvent>,
}

impl<'a> Sysmon<'a> {
    fn of(host: &'a Host) -> Sysmon<'a> {
        let started = host
            .events
            .iter()
            .filter(|e| e.event_id == 1 && is_on(e, SYSMON));
        let started = started.filter_map(|e| Some((guid(e.fields.get("ProcessGuid"))?, e)));
        Sysmon {
            host,
            started: started.collect(),
        }
    }

    /// A connection by the lead, to any port.
    fn part(&self, names: &Names, on_lead: &OnLead, e: &RawEvent) -> Option<Part> {
        let get = |name| clean(e.fields.get(name));
        if !get("Initiated").eq_ignore_ascii_case("true") {
            return None;
        }
        let port = get("DestinationPort");
        let method = match port {
            "22" => Some(Method::Ssh),
            "445" => Some(Method::Smb),
            "3389" => Some(Method::Rdp),
            "5985" | "5986" => Some(Method::WinRm),
            _ => None,
        };
        let ip = address(get("DestinationIp"));
        let to = match ip {
            Some(ip) if address(get("SourceIp")) == Some(ip) => Target::Host(names.lead.clone()),
            Some(ip) => names.target_at(ip, e.time),
            None => names.target(get("DestinationHostname"), e.time).0,
        };
        let mut part = Part::new(names, self.host, e, to);
        part.from_port = from_port(e, "SourcePort");
        part.methods.extend(method);
        part.note(format!("the lead connected to port {port} (Sysmon 3)"));
        if matches!(part.to, Target::Address(_)) && !get("DestinationHostname").is_empty() {
            let name = get("DestinationHostname");
            part.note(format!("Sysmon gives the address the name {name}"));
        }

        let user = names.who(get("User")).map(|who| who.at(e.time));
        let pid = get("ProcessId").parse().ok();
        // The kernel opens SMB connections, for whichever user.
        if pid == Some(KERNEL) {
            part.made_by.push(Made::by_kernel(e.time));
            part.note(FOR_ANYONE);
            part.cause = Cause::None(
                "the kernel opened the connection, which does not show for whom".to_owned(),
            );
            return Some(part);
        }
        let image = get("Image");
        let own = guid(get("ProcessGuid"));
        let start = own.as_ref().and_then(|own| self.started.get(own));
        let start = start
            .and_then(|start| on_lead.started(&start.file.display().to_string(), start.record_id));
        let by_pid = || {
            let of = pid.map(|pid| on_lead.running(pid, (image, user.as_ref()), e.time));
            // Sysmon saw it start, so it is another with the same ID.
            of.filter(|of| !matches!(of, Running::Is(a, _) if own.is_some() && self.saw(a)))
        };
        let of = start
            .map(|action| Running::Is(action, true))
            .or_else(by_pid);
        let of = of.unwrap_or(Running::NotLogged);
        let service = user.as_ref().and_then(|user| on_lead.service(user));
        made_by(on_lead, &mut part, (image, user, pid), (service, of));
        part.cause = less_sure(part.cause, e.recovered);
        if service.is_some() && names.is_lead_target(&part.to) {
            part.routine = Some("own machine");
        }
        Some(part)
    }

    fn saw(&self, action: &crate::Action) -> bool {
        let mut channels = action.sources.iter().filter_map(|s| s.channel.as_ref());
        channels.any(|channel| channel.eq_ignore_ascii_case(SYSMON))
    }
}

/// A port that another session used this near can be the one a record means:
/// the clocks can differ by more than is known.
const PORT_USED: TimeDelta = TimeDelta::minutes(10);

/// A port used more often than this in that time ties nothing.
const USES: usize = 64;

/// The port a connection was made from, when a record gives it.
fn from_port(e: &RawEvent, field: &str) -> Option<u16> {
    let port = clean(e.fields.get(field)).parse().ok();
    port.filter(|&port| port != 0)
}

/// How far the records of one connection on two hosts can be apart.
const ONE_CONNECTION: TimeDelta = TimeDelta::seconds(60);

/// Remote Desktop's logons come this soon after its connection.
pub(super) const DESKTOP: TimeDelta = TimeDelta::seconds(30);

/// A record on another host of a connection from the lead.
struct Arrival {
    port: u16,
    ip: IpAddr,
    at: DateTime<Utc>,
    source: SourceRef,
    /// The process that wrote it.
    process: u32,
}

/// The client in OpenSSH's line `Accepted <method> for <user> from <ip> port
/// <n> ssh2`. The user's name and the text of a key can look the same, so one
/// that could be read in two ways gives nothing.
fn accepted(line: &str) -> Option<(IpAddr, u16)> {
    let line = line.trim().strip_prefix("Accepted ")?;
    let mut found = line.match_indices(" from ").filter_map(|(at, from)| {
        let mut words = line[at + from.len()..].split(' ');
        let ip = address(words.next()?)?;
        let port = words.next().filter(|&word| word == "port");
        let port = port.and(words.next())?.parse().ok()?;
        matches!(words.next()?, "ssh2" | "ssh2:").then_some((ip, port))
    });
    let one = found.next()?;
    found.next().is_none().then_some(one)
}

/// The connections of the lead by the port they were made from, and the port
/// that each logon on another host came from.
pub(super) struct Ports<'a> {
    sysmon: Vec<Sysmon<'a>>,
    /// The place in `sysmon`, and the record. In time.
    dialed: HashMap<u16, Vec<(usize, &'a RawEvent)>>,
    /// By the ID of the session that the logon starts.
    logons: HashMap<String, (u16, IpAddr)>,
    /// The logons that OpenSSH asked for, by the same ID, and its process.
    by_sshd: HashMap<String, u32>,
    /// The logons with a port that no connection of the lead has.
    elsewhere: HashMap<String, u16>,
    /// The ports of failed logons.
    failed: HashMap<String, u16>,
    /// The lines of OpenSSH, by host, file and record.
    lines: HashMap<(String, String, Option<u64>), Arrival>,
    /// The Remote Desktop connections to each host, in time.
    desktops: HashMap<&'a str, Vec<Arrival>>,
}

impl<'a> Ports<'a> {
    pub fn of(names: &Names, hosts: &'a [Host]) -> Ports<'a> {
        let leads = hosts.iter().filter(|h| names.is_lead(&h.name));
        let sysmon: Vec<Sysmon> = leads.map(Sysmon::of).collect();
        let mut dialed: HashMap<u16, Vec<(usize, &RawEvent)>> = HashMap::new();
        for (i, of) in sysmon.iter().enumerate() {
            let events = of.host.events.iter();
            for e in events.filter(|e| e.event_id == 3 && is_on(e, SYSMON)) {
                if let Some(port) = from_port(e, "SourcePort") {
                    dialed.entry(port).or_default().push((i, e));
                }
            }
        }
        for same in dialed.values_mut() {
            same.sort_by_key(|(_, e)| e.time);
        }
        let mut ports = Ports {
            sysmon,
            dialed,
            logons: HashMap::new(),
            by_sshd: HashMap::new(),
            elsewhere: HashMap::new(),
            failed: HashMap::new(),
            lines: HashMap::new(),
            desktops: HashMap::new(),
        };
        if !ports.dialed.is_empty() {
            let others = hosts.iter().filter(|h| !names.is_lead(&h.name));
            others.for_each(|host| ports.read(host));
        }
        ports
    }

    /// Reads the ports that a host that was reached logged.
    fn read(&mut self, host: &'a Host) {
        let arrival = |e: &RawEvent, (ip, port): (IpAddr, u16)| Arrival {
            port,
            ip,
            at: e.time,
            source: SourceRef::of(host, e),
            process: e.process_id,
        };
        let mut desktops = Vec::new();
        for e in host.events.iter().filter(|e| !e.recovered) {
            match e.event_id {
                131 if is_on(e, RDP_SERVER) => {
                    let client = desktop_client(e.fields.get("ClientIP"));
                    desktops.extend(client.map(|client| arrival(e, client)));
                }
                4 if is_on(e, OPENSSH) => {
                    if let Some(client) = accepted(e.fields.get("payload")) {
                        let new = arrival(e, client);
                        let SourceRef { host, file, .. } = new.source.clone();
                        self.lines.insert((host, file, Some(e.record_id)), new);
                    }
                }
                4625 if is_on(e, "Security") => {
                    let port = from_port(e, "IpPort");
                    self.failed.extend(port.map(|port| (record_id(e), port)));
                }
                4624 if is_on(e, "Security") => {
                    let process = logon_id(e, "ProcessId").and_then(|id| id.0.try_into().ok());
                    if let Some(process) = process.filter(|_| is_sshd(e.fields.get("ProcessName")))
                    {
                        self.by_sshd.insert(record_id(e), process);
                    }
                    let Some(port) = from_port(e, "IpPort") else {
                        continue;
                    };
                    let known = self.dialed.contains_key(&port);
                    let ip = address(e.fields.get("IpAddress")).filter(|_| known);
                    if let Some(ip) = ip {
                        self.logons.insert(record_id(e), (port, ip));
                    } else {
                        self.elsewhere.insert(record_id(e), port);
                    }
                }
                _ => {}
            }
        }
        if !desktops.is_empty() {
            desktops.sort_by_key(|arrival| arrival.at);
            self.desktops.insert(&host.name, desktops);
        }
    }

    /// The port that a logon or a failure came from.
    pub fn of_logon(&self, id: &str) -> Option<u16> {
        let known = self.logons.get(id).map(|&(port, _)| port);
        let other = || self.elsewhere.get(id).or_else(|| self.failed.get(id));
        known.or_else(|| other().copied())
    }

    /// Ties a logon to the session whose process made the connection.
    pub fn tie(&self, names: &Names, on_lead: &OnLead, logon: &mut Part, s: &Session) {
        let on_lead = (names, on_lead);
        if let Some(&(port, ip)) = self.logons.get(&logon.id) {
            let from = (logon.at, port, ip);
            let near = self.near(on_lead, logon, from, ONE_CONNECTION);
            let is_desktop = |part: &Part| part.methods.contains(&Method::Rdp);
            logon.other_port = !near.is_empty() && !near.iter().any(is_desktop);
            if let Some((origin, made)) = self.dialed_from(on_lead, logon, from) {
                logon.cause = Cause::Exact(origin);
                logon.note(SAME_PORT);
                add(logon, made);
            } else {
                self.add_service(on_lead, logon, from, &near);
                logon.dialed = near.into_iter().map(|part| part.cause).collect();
            }
            return;
        }
        let of_file =
            |source: &SourceRef| (source.host.clone(), source.file.clone(), source.record_id);
        let is_ssh = |source: &&SourceRef| source.event_id == Some(4);
        let lines = s.sources.iter().filter(is_ssh);
        let mut lines = lines.filter_map(|source| self.lines.get(&of_file(source)));
        if let (Some(line), None) = (lines.next(), lines.next()) {
            let from = (line.at, line.port, line.ip);
            logon.from_port = Some(line.port);
            if let Some((origin, made)) = self.dialed_from(on_lead, logon, from) {
                // Without a 4624 the line is the logon, whatever gave its ID.
                // With one, the processes can prove that it is the line's.
                let is_line = s.key.is_none() || s.key_by.is_some();
                let is_proven = !s.by_time.contains(&Method::Ssh);
                let process = self.by_sshd.get(&logon.id);
                let is_one = is_line || is_proven || process == Some(&line.process);
                logon.cause = if is_one {
                    Cause::Exact(origin)
                } else {
                    Cause::ByRecord(origin, NEAR_LINE.to_owned())
                };
                logon.note(SAME_PORT);
                add(logon, made);
            }
            return;
        }
        self.tie_desktop(on_lead, logon, s);
    }

    /// Ties a logon to the Remote Desktop connection seconds before it. When
    /// there are several, all must be of one session.
    fn tie_desktop(&self, on_lead: (&Names, &OnLead), logon: &mut Part, s: &Session) {
        let is_either = s.logon_type == Some(3) || is_desktop(s);
        // A desktop is a user's. SYSTEM logs on as the computer all day.
        let who = logon.who.as_ref();
        let is_computers = who.is_some_and(|who| on_lead.1.is_own(who));
        let is_other = is_no_desktop(logon) || is_computers;
        if !is_either || is_other || self.elsewhere.contains_key(&logon.id) {
            return;
        }
        let all = self.desktops.get(s.host.as_str());
        let all = all.map_or(&[][..], Vec::as_slice);
        let since = |arrival: &Arrival| logon.at.signed_duration_since(arrival.at);
        let first = all.partition_point(|arrival| since(arrival) > DESKTOP);
        let last = all.partition_point(|arrival| since(arrival) >= TimeDelta::zero());
        let is_leads = |arrival: &&Arrival| match s.from_ip {
            Some(ip) => ip == arrival.ip,
            None => on_lead.0.client(Some(arrival.ip), &s.host, arrival.at) == Client::Lead,
        };
        let near = all.get(first..last).unwrap_or_default();
        let mut ports: Vec<u16> = near.iter().filter(is_leads).map(|a| a.port).collect();
        ports.dedup();
        if let [port] = ports[..] {
            logon.from_port = Some(port);
        }
        let mut found: Option<(Origin, Vec<Part>)> = None;
        let mut sources = Vec::new();
        for arrival in near.iter().filter(is_leads) {
            let from = (arrival.at, arrival.port, arrival.ip);
            let Some((origin, made)) = self.dialed_from(on_lead, logon, from) else {
                return;
            };
            match &mut found {
                Some((known, _)) if *known != origin => return,
                Some((_, all)) => all.extend(made),
                None => found = Some((origin, made)),
            }
            sources.push(arrival.source.clone());
        }
        if let Some((origin, made)) = found {
            logon.cause = Cause::ByRecord(origin, NEAR_DESKTOP.to_owned());
            logon.sources.append(&mut sources);
            add(logon, made);
        }
    }

    /// The connections of the lead from a port to where `logon` is, near a
    /// time.
    fn near(
        &self,
        (names, on_lead): (&Names, &OnLead),
        logon: &Part,
        (at, port, ip): (DateTime<Utc>, u16, IpAddr),
        limit: TimeDelta,
    ) -> Vec<Part> {
        let corrected = corrected(logon, at);
        let same = self.dialed.get(&port).map_or(&[][..], Vec::as_slice);
        let (first, last) = (at.min(corrected), at.max(corrected));
        let from = same.partition_point(|(_, e)| first.signed_duration_since(e.time) > limit);
        let near = same[from..]
            .iter()
            .take_while(|(_, e)| e.time.signed_duration_since(last) <= limit);
        let near = near.filter(|(_, e)| {
            let is_near = within(e.time, at, limit) || within(e.time, corrected, limit);
            is_near && address(e.fields.get("SourceIp")) == Some(ip)
        });
        if near.clone().nth(USES).is_some() {
            return Vec::new();
        }
        let made = near.filter_map(|&(i, e)| {
            let part = self.sysmon[i].part(names, on_lead, e)?;
            (part.to == logon.to).then_some(part)
        });
        made.collect()
    }

    /// Names the service that a logon of another user came from by its port. Its
    /// session proves nothing of that user's.
    fn add_service(
        &self,
        on_lead: (&Names, &OnLead),
        logon: &mut Part,
        from: (DateTime<Utc>, u16, IpAddr),
        near: &[Part],
    ) {
        let all = self.near(on_lead, logon, from, PORT_USED);
        let is_windows = |part: &Part| part.notes.iter().any(|note| note == FOR_ANYONE);
        let is_service = |part: &Part| part.by_service || is_windows(part);
        let texts = |part: &Part| -> Vec<String> {
            part.made_by.iter().map(|made| made.text.clone()).collect()
        };
        let is_one = |part: &Part| is_service(part) && texts(part) == texts(&all[0]);
        // None of `all` when the port was used too often to tell.
        if near.is_empty() || all.is_empty() || !all.iter().all(is_one) {
            return;
        }
        for part in near {
            logon.made_by.extend(part.made_by.iter().cloned());
            logon.sources.extend(part.sources.iter().cloned());
            absorb(logon, part);
        }
        logon.note(SAME_PORT);
        logon.note(if near[0].by_service {
            CAN_ACT
        } else {
            FOR_ANYONE
        });
    }

    /// The same, and the session that made them all.
    fn dialed_from(
        &self,
        on_lead: (&Names, &OnLead),
        logon: &Part,
        from: (DateTime<Utc>, u16, IpAddr),
    ) -> Option<(Origin, Vec<Part>)> {
        let mut made = self.near(on_lead, logon, from, PORT_USED);
        // Of a port that two used, which was this one is not known.
        let first = made.first()?.cause.clone();
        if made.iter().any(|part| part.cause != first) {
            return None;
        }
        let is_its_own = |part: &Part| {
            let who = logon.who.as_ref();
            let is_same = |who: &Who| part.runner.as_ref().is_some_and(|by| by.may_be(who));
            !part.by_service || who.is_some_and(|who| on_lead.1.is_own(who) || is_same(who))
        };
        if !made.iter().all(is_its_own) {
            return None;
        }
        let at = [from.0, corrected(logon, from.0)];
        made.retain(|part| at.iter().any(|&at| within(part.at, at, ONE_CONNECTION)));
        match first {
            Cause::Exact(origin) if !made.is_empty() => Some((origin, made)),
            _ => None,
        }
    }
}

/// A time on the host of a logon by the clock of the domain controller.
fn corrected(logon: &Part, at: DateTime<Utc>) -> DateTime<Utc> {
    let known = TimeDelta::seconds(logon.skew.unwrap_or(0));
    at.checked_add_signed(known).unwrap_or(at)
}

const SAME_PORT: &str = "same source port as a connection by a process on the lead (Sysmon 3)";
const NEAR_LINE: &str = "session: that of the program with the source port in OpenSSH's record, \
                         which is near the logon in time";
const NEAR_DESKTOP: &str = "session: that of the program whose Remote Desktop connection came \
                            seconds before the logon, by its source port (RdpCoreTS 131)";

/// Adds the lead's own records of a connection to its logon.
fn add(logon: &mut Part, made: Vec<Part>) {
    for mut part in made {
        absorb(logon, &part);
        // What a service opened is not hidden among the computer's own logons.
        if part.by_service {
            logon.routine = None;
        }
        logon.runner = logon.runner.take().or(part.runner);
        logon.made_by.append(&mut part.made_by);
        logon.sources.append(&mut part.sources);
    }
}

/// The record of a service is no connection beside the logon it is of.
fn absorb(logon: &mut Part, part: &Part) {
    if part.by_service {
        logon.absorbed.push(part.id.clone());
        logon.methods.extend(part.methods.iter().copied());
    }
}

pub(super) const CAN_ACT: &str =
    "a service can act for any user, so the logon it runs in does not tell the session";

/// Adds what is known of the process and the user that wrote a record. It gives
/// no logon ID, and the process ID is the writer's.
fn run_by_writer(names: &Names, on_lead: &OnLead, e: &RawEvent, part: &mut Part) {
    let user = names.who_is_sid(&e.user_sid);
    let service = Service::of_sid(&e.user_sid);
    let service = service.or_else(|| on_lead.service(user.as_ref()?));
    // Without a logon in the log its SID has no name to compare.
    let is_named = user.as_ref().is_some_and(|user| user.shown != e.user_sid);
    let is_compared = service.is_none() || (service == Some(Service::Virtual) && is_named);
    let compared = user.as_ref().filter(|_| is_compared);
    let ran_by = |action: &crate::Action| on_lead.service(&names.who(&action.account)?);
    let of = match on_lead.running(e.process_id, ("", compared), e.time) {
        Running::Is(action, _) if is_compared || ran_by(action) == service => {
            Running::Is(action, false)
        }
        _ => Running::NotLogged,
    };
    let pid = Some(e.process_id);
    made_by(on_lead, part, ("", user, pid), (service, of));
}

/// A 1024 gives what the user asked for, and the 1102 after it the address:
/// both are one connection. `dialed` holds the last 1024 of each process.
fn rdp(
    names: &Names,
    on_lead: &OnLead,
    (host, e): (&Host, &RawEvent),
    parts: &mut [Part],
    dialed: &mut HashMap<u32, usize>,
) -> Option<Part> {
    let (to, note) = names.target(e.fields.get("Value"), e.time);
    let mut part = Part::new(names, host, e, to);
    if e.event_id == 1102 {
        let asked = dialed.remove(&e.process_id).and_then(|i| parts.get_mut(i));
        let soon = |asked: &&mut Part| e.time.signed_duration_since(asked.at) <= DIALING;
        if let Some(asked) = asked.filter(soon) {
            if asked.to == part.to || matches!(part.to, Target::Address(_)) {
                if let Target::Address(ip) = part.to {
                    asked.note(format!("the address was {ip}"));
                }
                asked.sources.append(&mut part.sources);
                asked.recovered(e.recovered);
                return None;
            }
        }
    } else {
        dialed.insert(e.process_id, parts.len());
    }
    let id = e.event_id;
    part.is_dial = true;
    part.note(format!(
        "the lead's Remote Desktop client connected (RDPClient {id})"
    ));
    part.note(note.unwrap_or_default());
    part.methods.insert(Method::Rdp);
    run_by_writer(names, on_lead, e, &mut part);
    Some(part)
}

fn smb(names: &Names, on_lead: &OnLead, host: &Host, e: &RawEvent) -> Part {
    let get = |name| clean(e.fields.get(name));
    let server = match e.event_id {
        31010 => get("ShareName"),
        _ => get("ServerName"),
    };
    let (to, note) = names.target(share_host(server), e.time);
    let mut part = Part::new(names, host, e, to);
    part.methods.insert(Method::Smb);
    part.note(match e.event_id {
        30805 => "the lead's SMB client lost its session (SmbClient 30805)",
        30806 => "the lead's SMB client got its session back (SmbClient 30806)",
        30807 => "the lead's SMB client lost a share (SmbClient 30807)",
        31001 => "the lead's SMB client could not log on (SmbClient 31001)",
        _ => "the lead's SMB client could not open a share (SmbClient 31010)",
    });
    part.note(note.unwrap_or_default());
    part.cause = Cause::None("the SMB client's record names no session".to_owned());
    if matches!(e.event_id, 31001 | 31010) {
        part.state = EdgeState::Failed;
        part.seen_by_client = true;
        part.who = names.who(get("UserName")).map(|who| who.at(e.time));
        // Written in decimal, unlike everywhere else.
        let id = get("LogonId").parse().ok().filter(|&id| id != 0);
        if let Some(id) = id.map(LogonId).or_else(|| logon_id(e, "LogonId")) {
            part.cause = less_sure(on_lead.by_logon(id, None, e.time), e.recovered);
        }
    }
    part
}
