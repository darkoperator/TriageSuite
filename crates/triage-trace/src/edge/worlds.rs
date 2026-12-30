//! Random days whose truth is known: people on a lead, WS01, who reach other
//! hosts while other computers do the same, and the records that each host
//! would log. The edges must agree with what happened.

use super::tests::{host, time, trace};
use super::*;
use crate::testing::ev;
use crate::{Address, BootMap, Coverage, RawEvent};
use chrono::TimeDelta;
use triage_core::timestamp::dt_to_iso8601;
use triage_evtx::ReadReport;

const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
const RDP_CLIENT: &str = "Microsoft-Windows-TerminalServices-RDPClient/Operational";
const LSM: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
const RDP_SERVER: &str = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational";
const WINRM: &str = "Microsoft-Windows-WinRM/Operational";
const SSH: &str = "OpenSSH/Operational";
/// People, then what services run as, and last the lead's computer account,
/// which is not looked up here by its name.
const USERS: [&str; 8] = [
    "bob",
    "eve",
    "adm",
    "svc",
    "shop",
    "mssqlserver",
    "system",
    "WS01$",
];
/// The accounts of [`SERVERS`] by index, and the computer's.
const SHOP: usize = 4;
const COMPUTER: usize = 7;
/// The address of the lead in the morning.
const ADDRESS: &str = "10.0.0.50";
const TARGETS: usize = 6;
/// The hosts by index: the lead, the controller, two more clients, targets.
const LEAD: usize = 0;
const DC: usize = 1;
const OTHERS: [usize; 2] = [2, 3];
const HOSTS: usize = 4 + TARGETS;
const TICKET: i64 = 10 * 3600;

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
    }

    fn percent(&mut self, chance: usize) -> bool {
        self.below(100) < chance
    }

    fn within(&mut self, seconds: i64) -> i64 {
        i64::try_from(self.below(usize::try_from(seconds).unwrap())).unwrap()
    }
}

/// What a kind of day is like; chances are in percent.
#[derive(Clone, Copy)]
struct Kind {
    connections: usize,
    /// The least time between two connections of the lead, in seconds.
    apart: i64,
    /// Connections of the other clients.
    others: usize,
    sessions: usize,
    collected: usize,
    lead_collected: bool,
    skew: i64,
    lost: usize,
    failures: usize,
    explicit: usize,
    /// WS01's address goes to another client at noon.
    dhcp: bool,
    /// How many people also work with new credentials (logon type 9).
    tokens: usize,
    /// Network logons at the lead by its own users, from elsewhere.
    inbound: usize,
    /// The lead's Security log starts in the middle of the day.
    late: bool,
    /// The lead logs nothing of its client programs.
    quiet: bool,
    /// Whether some connect by remote procedure calls: the program opens the
    /// connection itself, so its port ties the logon to it.
    calls: bool,
    /// Whether services of the lead open connections for its users too, as the
    /// one that starts remote objects does. Needs `calls`.
    services: bool,
    /// Connections by a web shell, by SQL Server and by a program of SYSTEM.
    servers: usize,
    /// Nothing names the lead's address.
    unnamed: bool,
    /// The other clients have the lead's address too.
    shared: bool,
    /// For some hours the controller has the address that is the lead.
    held: bool,
}

const ORDINARY: Kind = Kind {
    connections: 10,
    apart: 900,
    others: 6,
    sessions: 3,
    collected: 50,
    lead_collected: true,
    skew: 1,
    lost: 0,
    failures: 0,
    explicit: 20,
    dhcp: false,
    tokens: 0,
    inbound: 0,
    late: false,
    quiet: false,
    calls: false,
    services: false,
    servers: 0,
    unnamed: false,
    shared: false,
    held: false,
};

const CROWDED: Kind = Kind {
    connections: 60,
    apart: 0,
    others: 60,
    sessions: 7,
    skew: 120,
    failures: 15,
    ..ORDINARY
};

fn name(host: usize) -> String {
    match host {
        LEAD => "WS01".into(),
        DC => "DC01".into(),
        2 | 3 => format!("PC0{host}"),
        _ => format!("FS{host:02}"),
    }
}

/// A person at a client.
#[derive(Debug, Clone, Copy)]
struct Seat {
    client: usize,
    user: usize,
    /// The account it is on other computers.
    outside: usize,
    logon: usize,
}

/// One connection that a person really made.
#[derive(Debug, Clone)]
struct Real {
    at: i64,
    client: usize,
    /// The place of the seat it came from.
    seat: usize,
    /// That of the program that connected: a service can act for somebody.
    ran_by: usize,
    /// The account used there.
    user: usize,
    to: usize,
    method: Method,
    kerberos: bool,
    failed: bool,
    from_port: usize,
    /// The service that opened it, and another port of that service.
    service: Option<(Service, usize)>,
    /// How many of its records are left that show the client and the target.
    records: usize,
}

/// Its process ID, its account and its logon ID.
type Service = (usize, &'static str, &'static str);

const SERVICES: [Service; 2] = [(768, "NETWORK SERVICE", "0x3e4"), (772, "SYSTEM", "0x3e7")];
const SVCHOST: &str = r"C:\Windows\System32\svchost.exe";

struct World {
    random: Random,
    kind: Kind,
    collected: Vec<bool>,
    skew: Vec<i64>,
    seats: Vec<Seat>,
    real: Vec<Real>,
    logs: Vec<Vec<RawEvent>>,
    ids: usize,
    /// When the lead's Security log starts.
    start: i64,
    /// The seat whose connection is being logged. Its records carry it.
    truth: Option<usize>,
    /// When each seat got a ticket for a user at a host, and its GUID.
    tickets: Vec<(usize, usize, usize, i64, String)>,
}

fn clock(second: i64) -> DateTime<Utc> {
    time("00:00:00") + TimeDelta::seconds(second)
}

/// The domain and the SID of an account.
fn account(user: usize) -> (&'static str, String) {
    let (domain, sid) = match USERS[user] {
        "shop" => ("IIS APPPOOL", "S-1-5-82-1-2-3-4-5"),
        "mssqlserver" => ("NT SERVICE", "S-1-5-80-1-2-3-4-5"),
        "system" => ("NT AUTHORITY", "S-1-5-18"),
        _ => return ("CORP", format!("S-1-5-21-1-2-3-{}", 1100 + user)),
    };
    (domain, sid.to_owned())
}

fn sid(user: usize) -> String {
    account(user).1
}

fn port(method: Method) -> &'static str {
    match method {
        Method::WinRm => "5985",
        Method::Rdp => "3389",
        Method::Ssh => "22",
        Method::Wmi => "49670",
        _ => "445",
    }
}

type Fields<'a> = &'a [(&'a str, &'a str)];

impl World {
    /// The address of a host at a time.
    fn ip(&self, host: usize, at: i64) -> String {
        let moved = self.kind.dhcp && at >= 12 * 3600;
        let last = match (host, moved) {
            (2 | 3, _) if self.kind.shared => 50,
            (LEAD, true) => 200,
            (2, true) => 50,
            _ => 50 + host,
        };
        format!("10.0.0.{last}")
    }

    /// Adds a record to a host's log, unless it is lost or the host was not
    /// collected, and returns whether it is there.
    fn log(&mut self, on: usize, (channel, id): (&str, u32), at: i64, fields: Fields) -> bool {
        let lost = self.kind.lost;
        if !self.collected[on] || self.random.percent(lost) {
            return false;
        }
        let of_client = [SYSMON, RDP_CLIENT, WINRM].contains(&channel);
        let before = channel == "Security" && at < self.start;
        if on == LEAD && (before || (of_client && self.kind.quiet)) {
            return false;
        }
        let truth = self.truth.map(|seat| seat.to_string()).unwrap_or_default();
        let fields = &[fields, &[("Truth", truth.as_str())]].concat();
        let at = dt_to_iso8601(clock(at + self.skew[on]));
        self.logs[on].push(ev(channel, id, &at, fields));
        true
    }

    /// The last record gets the user and the process that wrote it.
    fn written_by(&mut self, on: usize, user: usize, process: usize) {
        if let Some(e) = self.logs[on].last_mut() {
            e.user_sid = sid(user);
            e.process_id = u32::try_from(process).unwrap();
        }
    }

    fn id(&mut self) -> usize {
        self.ids += 1;
        self.ids
    }

    fn new(seed: u64, kind: Kind) -> World {
        let mut random = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let collected = (0..HOSTS).map(|host| match host {
            LEAD => kind.lead_collected,
            DC => true,
            2 | 3 => false,
            _ => random.percent(kind.collected),
        });
        let collected: Vec<bool> = collected.collect();
        let skew = (0..HOSTS).map(|host| match host {
            DC => 0,
            _ => random.within(2 * kind.skew + 1) - kind.skew,
        });
        let skew = skew.collect();
        let mut world = World {
            random,
            kind,
            collected,
            skew,
            seats: Vec::new(),
            real: Vec::new(),
            logs: vec![Vec::new(); HOSTS],
            ids: 0x10,
            start: 0,
            truth: None,
            tickets: Vec::new(),
        };
        if kind.late {
            world.start = 6000 + world.random.within(40_000);
        }
        world.computers();
        if kind.services {
            world.serve();
        }
        world.sit();
        world.come_in();
        world.connect();
        world.reach_as_servers();
        world
    }

    /// Every hour each client's own account asks for tickets, which shows
    /// whose the addresses are, and the lead's logs on to some targets.
    fn computers(&mut self) {
        for hour in 0..24 {
            for host in [LEAD, OTHERS[0], OTHERS[1], 4, 5, 6, 7, 8, 9] {
                // SYSTEM is the last seat.
                let seats = self.kind.sessions + 4 + self.kind.tokens + 2;
                self.truth = (self.kind.servers > 0 && host == LEAD).then_some(seats);
                if self.kind.unnamed && (host == LEAD || host < 4 && self.kind.shared) {
                    continue;
                }
                let at = hour * 3600 + 30 + self.random.within(60);
                let ip = self.ip(host, at);
                self.machine_ticket(host, host, at, &ip);
                if host == LEAD {
                    let to = 4 + self.random.below(TARGETS);
                    self.machine_ticket(host, to, at + 1, &ip);
                    let id = format!("0x{:x}", self.id());
                    let account = format!("{}$", name(host));
                    let fields = [
                        ("TargetUserName", account.as_str()),
                        ("TargetDomainName", "CORP.TEST"),
                        ("TargetLogonId", id.as_str()),
                        ("LogonType", "3"),
                        ("IpAddress", ip.as_str()),
                        ("AuthenticationPackageName", "Kerberos"),
                    ];
                    self.log(to, ("Security", 4624), at + 2, &fields);
                }
            }
        }
        self.truth = None;
    }

    fn machine_ticket(&mut self, host: usize, to: usize, at: i64, ip: &str) {
        let user = format!("{}$@CORP.TEST", name(host));
        let service = format!("{}$", name(to));
        let fields = [
            ("TargetUserName", user.as_str()),
            ("TargetDomainName", "CORP.TEST"),
            ("ServiceName", service.as_str()),
            ("IpAddress", ip),
            ("Status", "0x0"),
        ];
        self.log(DC, ("Security", 4769), at, &fields);
    }

    /// The services of the lead start.
    fn serve(&mut self) {
        for (pid, user, id) in SERVICES {
            let pid = format!("0x{pid:x}");
            let sid = if id == "0x3e7" {
                "S-1-5-18"
            } else {
                "S-1-5-20"
            };
            let fields = [
                ("TargetUserName", user),
                ("TargetDomainName", "NT AUTHORITY"),
                ("TargetUserSid", sid),
                ("TargetLogonId", id),
                ("LogonType", "5"),
                ("IpAddress", "-"),
            ];
            self.log(LEAD, ("Security", 4624), 10, &fields);
            let fields = [
                ("SubjectUserSid", sid),
                ("SubjectUserName", user),
                ("SubjectDomainName", "NT AUTHORITY"),
                ("SubjectLogonId", id),
                ("NewProcessId", pid.as_str()),
                ("NewProcessName", SVCHOST),
            ];
            self.log(LEAD, ("Security", 4688), 12, &fields);
        }
    }

    fn sit(&mut self) {
        let people = self.kind.sessions + 4;
        for index in 0..people + self.kind.tokens {
            let client = match index.checked_sub(self.kind.sessions) {
                Some(other) if index < people => OTHERS[other % 2],
                _ => LEAD,
            };
            let token = index >= people;
            let user = if index < 3 {
                index
            } else {
                self.random.below(3)
            };
            let start = 1800 + self.random.within(3600);
            let end = 60_000 + self.random.within(20_000);
            let logon = self.id();
            let outside = match token {
                true => 2 + self.random.below(2),
                false => user,
            };
            self.seats.push(Seat {
                client,
                user,
                outside,
                logon,
            });
            let (id, sid) = (format!("0x{logon:x}"), sid(user));
            let fields = [
                ("TargetUserName", USERS[user]),
                ("TargetDomainName", "CORP"),
                ("TargetUserSid", sid.as_str()),
                ("TargetLogonId", id.as_str()),
                ("LogonType", if token { "9" } else { "2" }),
                ("IpAddress", if token { "::1" } else { "127.0.0.1" }),
                ("TargetOutboundDomainName", if token { "CORP" } else { "-" }),
                (
                    "TargetOutboundUserName",
                    if token { USERS[outside] } else { "-" },
                ),
            ];
            self.log(client, ("Security", 4624), start, &fields);
            let process = format!("0x{:x}", 0x1000 + index * 4);
            let fields = [
                ("SubjectUserSid", sid.as_str()),
                ("SubjectUserName", USERS[user]),
                ("SubjectDomainName", "CORP"),
                ("SubjectLogonId", id.as_str()),
                ("NewProcessId", process.as_str()),
                ("NewProcessName", r"C:\Windows\System32\tool.exe"),
            ];
            self.log(client, ("Security", 4688), start + 5, &fields);
            let fields = [
                ("TargetUserName", USERS[user]),
                ("TargetDomainName", "CORP"),
                ("TargetLogonId", id.as_str()),
                ("LogonType", if token { "9" } else { "2" }),
            ];
            self.log(client, ("Security", 4634), end, &fields);
        }
        for user in SHOP..COMPUTER {
            if self.kind.servers > 0 {
                self.start_server(user);
            }
        }
    }

    /// A service starts with the computer.
    fn start_server(&mut self, user: usize) {
        let logon = match USERS[user] {
            "system" => 0x3e7,
            _ => self.id(),
        };
        let process = format!("0x{:x}", 0x1000 + self.seats.len() * 4);
        self.seats.push(Seat {
            client: LEAD,
            user,
            outside: COMPUTER,
            logon,
        });
        let (id, (domain, sid)) = (format!("0x{logon:x}"), account(user));
        let of_target = [
            ("TargetUserName", USERS[user]),
            ("TargetDomainName", domain),
            ("TargetUserSid", sid.as_str()),
            ("TargetLogonId", id.as_str()),
        ];
        let more = [("LogonType", "5"), ("IpAddress", "-")];
        let fields = [&of_target[..], &more].concat();
        self.log(LEAD, ("Security", 4624), 20, &fields);
        let more = [
            ("SubjectUserSid", "S-1-5-18"),
            ("SubjectUserName", "WS01$"),
            ("SubjectDomainName", "CORP"),
            ("SubjectLogonId", "0x3e7"),
            ("NewProcessId", process.as_str()),
            ("NewProcessName", r"C:\Windows\System32\tool.exe"),
        ];
        let fields = [&of_target[..], &more].concat();
        self.log(LEAD, ("Security", 4688), 21, &fields);
    }

    /// People reach the lead itself, which gives it no credentials of theirs.
    fn come_in(&mut self) {
        for _ in 0..self.kind.inbound {
            let user = self.random.below(4);
            let (start, id) = (self.random.within(70_000), format!("0x{:x}", self.id()));
            let end = start + 600 + self.random.within(9000);
            let sid = sid(user);
            let fields = [
                ("TargetUserName", USERS[user]),
                ("TargetDomainName", "CORP"),
                ("TargetUserSid", sid.as_str()),
                ("TargetLogonId", id.as_str()),
                ("LogonType", "3"),
                ("IpAddress", "10.0.0.52"),
            ];
            self.log(LEAD, ("Security", 4624), start, &fields);
            self.log(LEAD, ("Security", 4634), end, &fields);
        }
    }

    /// A seat of the lead.
    fn seat(&mut self) -> usize {
        let seat = self.random.below(self.kind.sessions + self.kind.tokens);
        match seat < self.kind.sessions {
            true => seat,
            false => seat + 4,
        }
    }

    fn connect(&mut self) {
        let mut at = 6000;
        for _ in 0..self.kind.connections {
            at += self.kind.apart;
            let spread = if self.kind.apart > 0 { 1500 } else { 700 };
            at += self.random.within(spread);
            if at < 58_000 {
                let seat = self.seat();
                self.reach(seat, at);
            }
        }
        for _ in 0..self.kind.others {
            let seat = self.kind.sessions + self.random.below(4);
            let at = 6000 + self.random.within(50_000);
            self.reach(seat, at);
        }
    }

    /// One connection, with the records of every host it touches.
    fn reach(&mut self, seat_index: usize, at: i64) {
        let seat = self.seats[seat_index];
        let to = 4 + self.random.below(TARGETS);
        let methods = [
            Method::Smb,
            Method::WinRm,
            Method::Rdp,
            Method::Ssh,
            Method::Wmi,
        ];
        let method = methods[self.random.below(4 + usize::from(self.kind.calls))];
        let explicit = self.random.percent(self.kind.explicit);
        let user = if explicit { 3 } else { seat.outside };
        let kerberos = method != Method::Ssh && self.random.percent(70);
        let port = self.real.len() % 40;
        let served = self.kind.services && seat.client == LEAD && method == Method::Wmi;
        let service = served.then(|| (SERVICES[self.random.below(2)], 51_000 + port));
        let failed = !kerberos && method != Method::Ssh && self.random.percent(self.kind.failures);
        let real = Real {
            at,
            client: seat.client,
            seat: seat_index,
            ran_by: seat_index,
            user,
            to,
            method,
            kerberos,
            failed,
            // They are used again before long.
            from_port: 50_000 + port,
            service,
            records: 0,
        };
        self.log_all(real, explicit);
    }

    fn log_all(&mut self, mut real: Real, explicit: bool) {
        // What a service did for a user came from the service's logon.
        self.truth = Some(real.ran_by);
        let guid = self.at_controller(&mut real);
        let before = std::mem::take(&mut real.records);
        self.at_client(&mut real, explicit, &guid);
        let by_client = real.records;
        self.at_target(&mut real, &guid);
        self.truth = None;
        // The logons of the lead's computer account are hidden, and rightly
        // when no record of the lead shows what else made one.
        real.records = match real.user {
            COMPUTER => by_client,
            _ => real.records + before,
        };
        self.real.push(real);
    }

    /// A web shell and SQL Server connect as themselves, with credentials that
    /// somebody typed, and for the user whose request they serve. A program of
    /// SYSTEM has credentials too.
    fn reach_as_servers(&mut self) {
        let first = self.seats.len() - if self.kind.servers > 0 { 3 } else { 0 };
        for _ in 0..self.kind.servers {
            let (ran_by, way) = (first + self.random.below(3), self.random.below(3));
            let is_system = ran_by == first + 2;
            let (seat, user, explicit) = match way {
                0 if !is_system => (ran_by, COMPUTER, false),
                1 if !is_system => {
                    let seat = self.seat();
                    (seat, self.seats[seat].outside, false)
                }
                _ => (ran_by, 2 + self.random.below(2), true),
            };
            let methods = [Method::WinRm, Method::Wmi, Method::Rdp, Method::Ssh];
            let with_password = if explicit { 4 } else { 2 };
            let method = methods[self.random.below(with_password)];
            let real = Real {
                at: 6000 + self.random.within(50_000),
                client: LEAD,
                seat,
                ran_by,
                user,
                to: 4 + self.random.below(TARGETS),
                method,
                kerberos: method != Method::Ssh && self.random.percent(70),
                failed: false,
                from_port: 52_000 + self.real.len() % 40,
                service: None,
                records: 0,
            };
            self.log_all(real, explicit);
        }
    }

    /// The ticket, or the check of an NTLM password. Returns the logon GUID.
    fn at_controller(&mut self, real: &mut Real) -> String {
        let none = "00000000-0000-0000-0000-000000000000".to_owned();
        if real.method == Method::Ssh {
            return none;
        }
        if !real.kerberos {
            let status = if real.failed { "0xc000006a" } else { "0x0" };
            let client = name(real.client);
            let fields = [
                ("TargetUserName", USERS[real.user]),
                ("Workstation", client.as_str()),
                ("Status", status),
            ];
            // It names no target, but it shows that there was a connection.
            self.log(DC, ("Security", 4776), real.at, &fields);
            return none;
        }
        // Who acts for somebody asks for tickets of its own.
        let asked_by = match real.ran_by == real.seat {
            true => real.seat,
            false => 1000 * real.ran_by + real.seat,
        };
        let same = |t: &&(usize, usize, usize, i64, String)| {
            (t.0, t.1, t.2) == (asked_by, real.user, real.to) && real.at - t.3 < TICKET
        };
        if let Some(cached) = self.tickets.iter().find(same) {
            return cached.4.clone();
        }
        let guid = format!("{:08x}-1111-2222-3333-444444444444", self.id());
        let user = format!("{}@CORP.TEST", USERS[real.user]);
        let (service, ip) = (format!("{}$", name(real.to)), self.ip(real.client, real.at));
        let fields = [
            ("TargetUserName", user.as_str()),
            ("TargetDomainName", "CORP.TEST"),
            ("ServiceName", service.as_str()),
            ("IpAddress", ip.as_str()),
            ("Status", "0x0"),
            ("LogonGuid", guid.as_str()),
        ];
        real.records += usize::from(self.log(DC, ("Security", 4769), real.at, &fields));
        let ticket = (asked_by, real.user, real.to, real.at, guid.clone());
        self.tickets.push(ticket);
        guid
    }

    fn at_client(&mut self, real: &mut Real, explicit: bool, guid: &str) {
        let seat = self.seats[real.ran_by];
        let (on, pid) = (real.client, 0x1000 + real.ran_by * 4);
        let (ip, own) = (self.ip(real.to, real.at), self.ip(on, real.at));
        let (target, logon) = (name(real.to), format!("0x{:x}", seat.logon));
        let (domain, subject) = account(seat.user);
        // Records of the system call it by the computer's name.
        let of_subject = match USERS[seat.user] {
            "system" => ("CORP", USERS[COMPUTER]),
            user => (domain, user),
        };
        if explicit {
            let fields = [
                ("SubjectUserSid", subject.as_str()),
                ("SubjectUserName", of_subject.1),
                ("SubjectDomainName", of_subject.0),
                ("SubjectLogonId", logon.as_str()),
                ("TargetUserName", USERS[real.user]),
                ("TargetDomainName", "CORP"),
                ("TargetServerName", target.as_str()),
                ("TargetLogonGuid", guid),
            ];
            real.records += usize::from(self.log(on, ("Security", 4648), real.at, &fields));
        }
        // The kernel makes SMB connections.
        let kernel = real.method == Method::Smb;
        let (process, runner) = if kernel {
            ("4".to_owned(), r"NT AUTHORITY\SYSTEM".to_owned())
        } else {
            (pid.to_string(), format!(r"{domain}\{}", USERS[seat.user]))
        };
        let from_port = real.from_port.to_string();
        let fields = [
            ("Initiated", "true"),
            ("SourcePort", from_port.as_str()),
            ("SourceIp", own.as_str()),
            ("DestinationIp", ip.as_str()),
            ("DestinationPort", port(real.method)),
            ("ProcessId", process.as_str()),
            ("User", runner.as_str()),
            (
                "Image",
                if kernel {
                    "System"
                } else {
                    r"C:\Windows\System32\tool.exe"
                },
            ),
        ];
        let logged = self.log(on, (SYSMON, 3), real.at, &fields);
        // Its port tells no method, so alone it is no edge.
        real.records += usize::from(logged && real.method != Method::Wmi);
        if let Some(((pid, user, _), from_port)) = real.service {
            // Where the object is, for whichever user asks.
            let (pid, from_port) = (pid.to_string(), from_port.to_string());
            let user = format!(r"NT AUTHORITY\{user}");
            let fields = [
                ("Initiated", "true"),
                ("SourcePort", from_port.as_str()),
                ("SourceIp", own.as_str()),
                ("DestinationIp", ip.as_str()),
                ("DestinationPort", "135"),
                ("ProcessId", pid.as_str()),
                ("User", user.as_str()),
                ("Image", SVCHOST),
            ];
            real.records += usize::from(self.log(on, (SYSMON, 3), real.at, &fields));
        }
        match real.method {
            Method::Rdp => {
                for (id, value) in [(1024, &target), (1102, &ip)] {
                    if self.log(on, (RDP_CLIENT, id), real.at, &[("Value", value)]) {
                        self.written_by(on, seat.user, pid);
                        real.records += 1;
                    }
                }
            }
            Method::WinRm => {
                let to = format!("{target}/wsman?PSVersion=5.1");
                if self.log(on, (WINRM, 6), real.at, &[("connection", &to)]) {
                    self.written_by(on, seat.user, pid);
                    real.records += 1;
                }
            }
            _ => {}
        }
    }

    fn at_target(&mut self, real: &mut Real, guid: &str) {
        let (on, at) = (real.to, real.at + 1);
        let (ip, client) = (self.ip(real.client, at), name(real.client));
        let (account, sid) = (format!(r"CORP\{}", USERS[real.user]), sid(real.user));
        let shell = real.method == Method::WinRm;
        // As real logs have it: RDP gives zero.
        let from_port = match real.method {
            Method::Smb | Method::Wmi => real.from_port.to_string(),
            Method::Rdp => "0".to_owned(),
            _ => "-".to_owned(),
        };
        // The process of OpenSSH that serves this client.
        let sshd = 0x4000 + self.real.len() * 4;
        let sshd_id = format!("0x{sshd:x}");
        let mut logon = |world: &mut World, kind, ip, auth, process, from_port: &str| {
            let id = format!("0x{:x}", world.id());
            let kerberos = auth == "Kerberos";
            let fields = [
                ("TargetUserName", USERS[real.user]),
                (
                    "TargetDomainName",
                    if kerberos { "CORP.TEST" } else { "CORP" },
                ),
                ("TargetUserSid", sid.as_str()),
                ("TargetLogonId", id.as_str()),
                ("LogonType", kind),
                ("IpAddress", ip),
                ("IpPort", from_port),
                ("AuthenticationPackageName", auth),
                (
                    "WorkstationName",
                    if auth == "NTLM" { &client } else { "-" },
                ),
                ("LogonGuid", if kerberos { guid } else { "-" }),
                ("ProcessName", process),
                ("ProcessId", if process == "-" { "-" } else { &sshd_id }),
            ];
            let id = if real.failed { 4625 } else { 4624 };
            let logged = world.log(on, ("Security", id), at, &fields);
            // One without an address or a name does not show the client.
            let shows = ip != "-" || (auth == "NTLM" && !world.kind.unnamed);
            real.records += usize::from(logged && shows);
        };
        let auth = if real.kerberos { "Kerberos" } else { "NTLM" };
        match real.method {
            Method::Ssh => {
                logon(self, "8", "-", "Negotiate", r"C:\OpenSSH\sshd.exe", "-");
                let port = real.from_port;
                let line = format!("Accepted password for {account} from {ip} port {port} ssh2");
                let logged = self.log(on, (SSH, 4), at, &[("payload", &line)]);
                if logged {
                    self.written_by(on, real.user, sshd);
                }
                real.records += usize::from(logged);
            }
            _ => {
                let ip = if shell { "-" } else { &ip };
                logon(self, "3", ip, auth, "-", &from_port);
                if let Some((_, from_port)) = real.service {
                    logon(self, "3", ip, auth, "-", &from_port.to_string());
                }
            }
        }
        if real.failed {
            return;
        }
        if shell {
            let text = format!("x ({account} clientIP: {ip})");
            if self.log(on, (WINRM, 91), at, &[("resourceUri", &text)]) {
                self.written_by(on, real.user, 0);
                real.records += 1;
            }
        } else if real.method == Method::Rdp {
            let client = format!("{ip}:{}", real.from_port);
            let fields = [("ConnType", "TCP"), ("ClientIP", client.as_str())];
            self.log(on, (RDP_SERVER, 131), real.at, &fields);
            // The desktop takes its time.
            let at = at + self.random.within(12);
            let id = format!("0x{:x}", self.id());
            let fields = [
                ("TargetUserName", USERS[real.user]),
                ("TargetDomainName", "CORP"),
                ("TargetUserSid", sid.as_str()),
                ("TargetLogonId", id.as_str()),
                // Every second one takes up an old session again.
                (
                    "LogonType",
                    if self.real.len().is_multiple_of(2) {
                        "7"
                    } else {
                        "10"
                    },
                ),
                ("IpAddress", ip.as_str()),
                ("AuthenticationPackageName", "Negotiate"),
            ];
            let logged = self.log(on, ("Security", 4624), at + 1, &fields);
            real.records += usize::from(logged);
            let fields = [("User", account.as_str()), ("Address", ip.as_str())];
            let logged = self.log(on, (LSM, 21), at + 2, &fields);
            real.records += usize::from(logged);
        }
    }

    fn hosts(&mut self) -> Vec<Host> {
        let mut hosts = Vec::new();
        for index in 0..HOSTS {
            if !self.collected[index] {
                continue;
            }
            let events = std::mem::take(&mut self.logs[index]);
            let moves = self.kind.dhcp && index == LEAD;
            let ip = self.ip(index, 0);
            let mut new = host(&name(index), &ip, events);
            if moves {
                let noon = clock(12 * 3600);
                new.addresses = vec![
                    Address {
                        ip: ip.parse().unwrap(),
                        first: None,
                        last: Some(noon - TimeDelta::seconds(1)),
                    },
                    Address {
                        ip: self.ip(LEAD, 13 * 3600).parse().unwrap(),
                        first: Some(noon),
                        last: None,
                    },
                ];
            }
            new.boots = BootMap::with_system_spans(&new.events, &[(clock(-3600), clock(90_000))]);
            if index == LEAD {
                new.coverage = vec![Coverage {
                    channel: "Security".into(),
                    file: "Security.evtx".into(),
                    first: Some(clock(self.start + self.skew[LEAD])),
                    last: Some(clock(90_000)),
                    skipped: ReadReport::default(),
                    error: None,
                    foreign: None,
                }];
            }
            hosts.push(new);
        }
        hosts
    }
}

/// What was found over many days.
#[derive(Debug, Default)]
struct Tally {
    /// The lead's connections to collected hosts, and those that are one
    /// `LoggedOn` edge and nothing else.
    collected: usize,
    once: usize,
    /// Those to other hosts by Kerberos, and those with one edge.
    others: usize,
    shown: usize,
    /// Edges whose every logon is of the session named, by how it is known,
    /// and the others that name one.
    exact: usize,
    exact_wrong: usize,
    by_time: usize,
    by_time_wrong: usize,
    none: usize,
    /// Edges that say, falsely, that nobody was there.
    denied: usize,
    /// Edges that list the logons they can be of, and those of them whose list
    /// lacks the one.
    listed: usize,
    listed_wrong: usize,
    /// The connections of services as themselves or with credentials, those
    /// with a record of the lead, and of these those with an edge that names
    /// the service's session.
    served: usize,
    served_named: usize,
    /// Of what services did for a user: how often an edge without a logon or
    /// ticket names the service's session.
    acted: usize,
    acted_named: usize,
}

impl Tally {
    /// Checks one day. `slack` is how far a record can be from the truth.
    fn check(&mut self, seed: u64, kind: Kind) {
        let mut world = World::new(seed, kind);
        let slack = TimeDelta::seconds(2 * kind.skew + 20);
        let hosts = world.hosts();
        let found = trace("WS01", &hosts);
        let edges: Vec<&Edge> = found.edges.iter().filter(|e| e.routine.is_none()).collect();
        let user = |e: &Edge| {
            let user = e.account.rsplit('\\').next().unwrap().to_lowercase();
            USERS.iter().position(|name| *name == user)
        };
        let covers = |e: &Edge, r: &Real| {
            let near = e.first - slack <= clock(r.at) && clock(r.at) <= e.last + slack;
            let Seat {
                user: ran, outside, ..
            } = world.seats[r.seat];
            let run_by = |domain| {
                e.basis
                    .contains(&format!(r"run by {domain}\{}", USERS[ran]))
            };
            let server = world.seats[r.ran_by].user;
            let account = user(e)
                .is_none_or(|user| [r.user, ran, outside, server].contains(&user))
                || run_by("CORP")
                || run_by("CORP.TEST")
                || (server >= SHOP
                    && e.basis
                        .contains(&format!(r"as {}\{}", self::account(server).0, USERS[server])))
                // Those of the kernel and of services do not show whose they are.
                || ((r.method == Method::Smb || r.service.is_some())
                    && e.basis.contains("can act for any user"));
            near && account && e.to == Target::Host(name(r.to))
        };
        let lead: Vec<&Real> = world.real.iter().filter(|r| r.client == LEAD).collect();

        let mut ids: Vec<&str> = found.edges.iter().map(|e| e.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(
            ids.len(),
            found.edges.len(),
            "seed {seed}: an ID is used twice"
        );

        for e in &edges {
            let of: Vec<&&Real> = lead.iter().filter(|r| covers(e, r)).collect();
            if e.to == Target::Unknown {
                let near = |r: &&&Real| {
                    (clock(r.at) - e.first).abs() <= slack || {
                        e.first - slack <= clock(r.at) && clock(r.at) <= e.last + slack
                    }
                };
                assert!(
                    lead.iter()
                        .filter(near)
                        .any(|r| !r.kerberos && r.user == user(e).unwrap_or(COMPUTER)),
                    "seed {seed}: {e:#?}"
                );
                continue;
            }
            assert!(!of.is_empty(), "seed {seed}: no such connection: {e:#?}");
            // One Remote Desktop connection logs on twice.
            let logons = |r: &&&Real| match (r.failed, r.method) {
                (true, _) => 0,
                (_, Method::Rdp | Method::WinRm | Method::Ssh) => 2,
                _ if r.service.is_some() => 2,
                _ => 1,
            };
            let most: u32 = of.iter().map(logons).sum();
            // Those of the lead's computer account are not of people.
            let is_person = user(e).is_some() || e.account.is_empty();
            assert!(
                e.logons <= most || !is_person,
                "seed {seed}: too many logons: {e:#?}"
            );
            // The seats of all its logons, else of its tickets, else of what
            // the lead logged.
            let events = e.sources.iter().map(|s| {
                let host = hosts.iter().find(|h| h.name == s.host).unwrap();
                let same = |l: &&RawEvent| Some(l.record_id) == s.record_id;
                host.events.iter().find(same).unwrap()
            });
            let events: Vec<&RawEvent> = events.collect();
            let by_program = events.iter().any(|l| [3, 4648].contains(&l.event_id));
            let is_said = ["made by", "given by"]
                .iter()
                .any(|by| e.basis.contains(by));
            assert!(is_said || !by_program, "seed {seed}: who made it? {e:#?}");
            let seats = |ids: &[u32]| -> Vec<Seat> {
                let of = events
                    .iter()
                    .filter(|l| ids.is_empty() || ids.contains(&l.event_id));
                let of = of.filter_map(|l| l.fields.get("Truth").parse::<usize>().ok());
                of.map(|seat| world.seats[seat]).collect()
            };
            let seats = [&[4624, 4625, 91, 21, 4][..], &[4769, 4776], &[]]
                .into_iter()
                .map(seats)
                .find(|seats| !seats.is_empty())
                .unwrap();
            let named = e.session.as_ref().map(|session| {
                let mut logged = hosts.iter().flat_map(|h| &h.events);
                let start = logged.find(|l| *session == crate::session::record_id(l));
                crate::session::logon_id(start.unwrap(), "TargetLogonId").unwrap()
            });
            let Some(named) = named.or(e.logon) else {
                self.none += 1;
                let was_there = seats.iter().any(|seat| Some(seat.outside) == user(e));
                let denied = was_there && e.basis.contains("was open on the lead");
                self.denied += usize::from(denied);
                let is_listed = |seat: &Seat| e.candidates.iter().any(|c| c.0 == seat.logon as u64);
                let lacks = e.candidates_more == 0 && !seats.iter().all(is_listed);
                self.listed += usize::from(!e.candidates.is_empty());
                self.listed_wrong += usize::from(!e.candidates.is_empty() && lacks);
                continue;
            };
            assert!(e.candidates.is_empty(), "seed {seed}: {e:#?}");
            let right = seats.iter().all(|seat| named.0 == seat.logon as u64);
            match (e.link, right) {
                (Link::Exact, true) => self.exact += 1,
                (Link::Exact, false) => {
                    self.exact_wrong += 1;
                    if self.exact_wrong == 1 {
                        eprintln!("seed {seed}: {named:?} is wrong: {seats:?} {e:#?}");
                    }
                }
                (Link::TimeOnly, true) => self.by_time += 1,
                (Link::TimeOnly, false) => {
                    self.by_time_wrong += 1;
                    if self.by_time_wrong == 1 && kind.lost == 0 {
                        eprintln!("seed {seed}: {named:?} is not it: {seats:?} {e:#?}");
                    }
                }
            }
        }

        for r in &lead {
            let of: Vec<&&Edge> = edges.iter().filter(|e| covers(e, r)).collect();
            if world.seats[r.ran_by].user >= SHOP {
                let start = |id: &str| {
                    let mut logged = hosts.iter().flat_map(|h| &h.events);
                    let start = logged.find(|l| id == crate::session::record_id(l));
                    crate::session::logon_id(start.unwrap(), "TargetLogonId")
                };
                let own = LogonId(world.seats[r.ran_by].logon as u64);
                let names = |e: &&&&Edge| {
                    e.logon == Some(own) || e.session.as_deref().and_then(start) == Some(own)
                };
                let is_named = of.iter().any(|e| names(&e));
                if r.ran_by != r.seat {
                    self.acted += 1;
                    self.acted_named += usize::from(is_named);
                    // Unless it can be of what the service did as itself.
                    let own = |e: &Edge| {
                        let mut own = lead.iter().filter(|o| o.seat == r.ran_by);
                        own.any(|o| covers(e, o))
                    };
                    let for_user = of.iter().any(|e| e.logons > 0 && names(&e) && !own(e));
                    assert!(!for_user, "seed {seed}: of the user's: {of:#?}");
                } else if r.records > 0 {
                    self.served += 1;
                    self.served_named += usize::from(is_named);
                }
            }
            // What names the target is never lost or hidden.
            // The logon can be lost and its ticket used again much later.
            let given = format!("the ticket was given at {}", dt_to_iso8601(clock(r.at)));
            let cited = |e: &&&Edge| e.to == Target::Host(name(r.to)) && e.basis.contains(&given);
            assert!(
                r.records == 0 || !of.is_empty() || edges.iter().any(|e| cited(&e)),
                "seed {seed}: missing: {r:#?}"
            );
            if world.collected[r.to] && !r.failed {
                self.collected += 1;
                self.once += usize::from(of.len() == 1 && of[0].state == EdgeState::LoggedOn);
            } else if r.kerberos {
                self.others += 1;
                self.shown += usize::from(of.len() == 1);
            }
        }
    }
}

/// One day of an address that nothing names. Returns how many connections from
/// it a record shows, and how many of those are in one edge.
fn check_address(seed: u64, kind: Kind) -> (usize, usize) {
    let mut world = World::new(seed, kind);
    let slack = TimeDelta::seconds(2 * kind.skew + 20);
    let mut hosts = world.hosts();
    let (from, until) = (clock(20_000), clock(35_000));
    if kind.held {
        let dc = hosts.iter_mut().find(|h| h.name == name(DC)).unwrap();
        dc.addresses.push(Address {
            ip: ADDRESS.parse().unwrap(),
            first: Some(from),
            last: Some(until),
        });
    }
    let found = trace(ADDRESS, &hosts);
    let is_held = |at: DateTime<Utc>| kind.held && from <= at && at <= until;
    let held: Vec<_> = kind
        .held
        .then(|| (name(DC), from, until))
        .into_iter()
        .collect();
    assert_eq!(found.held_by, held, "seed {seed}");
    // What gives the address then is the controller's. One without an address
    // can have the ticket that the lead asked for before.
    for source in found.edges.iter().flat_map(|e| &e.sources) {
        let host = hosts.iter().find(|h| h.name == source.host).unwrap();
        let mut events = host.events.iter();
        let e = events.find(|e| Some(e.record_id) == source.record_id);
        let e = e.unwrap();
        let is_theirs = is_held(e.time) && e.fields.get("IpAddress") == ADDRESS;
        assert!(!is_theirs, "seed {seed}: {e:#?}");
    }
    let is_behind = |r: &&Real| r.client == LEAD || kind.shared;
    let real: Vec<&Real> = world.real.iter().filter(is_behind).collect();
    let covers = |e: &Edge, r: &Real| {
        let user = e.account.rsplit('\\').next().unwrap().to_lowercase();
        e.first - slack <= clock(r.at)
            && clock(r.at) <= e.last + slack
            && user == USERS[r.user]
            && e.to == Target::Host(name(r.to))
    };
    for e in &found.edges {
        assert_eq!(e.from, ADDRESS, "seed {seed}: {e:#?}");
        assert_eq!((&e.session, e.logon, e.candidates.len()), (&None, None, 0));
        assert!(e.basis.contains("several computers can share"), "{e:#?}");
        let most = real.iter().filter(|r| covers(e, r)).count() * 2;
        let is_enough = (1..=most).contains(&usize::try_from(e.logons).unwrap().max(1));
        assert!(is_enough, "seed {seed}: no such connection: {e:#?}");
    }
    let is_ours = |(ip, _): &(IpAddr, u32)| ip.to_string() == ADDRESS;
    assert!(!found.unattributed.iter().any(is_ours), "seed {seed}");
    // By the clock of whoever logged it.
    let is_free = |r: &Real| !is_held(clock(r.at) - slack) && !is_held(clock(r.at) + slack);
    let shown = real.iter().filter(|r| r.records > 0 && is_free(r));
    let edges = |r: &&&Real| found.edges.iter().filter(|e| covers(e, r)).count();
    let counts: Vec<usize> = shown.map(|r| edges(&r)).collect();
    // The logon can be lost and its ticket used again much later.
    let lost = counts.iter().filter(|&&count| count == 0).count();
    assert!(
        lost == 0 || kind.lost > 0,
        "seed {seed}: {lost} are missing"
    );
    (
        counts.len(),
        counts.iter().filter(|&&count| count == 1).count(),
    )
}

fn days(usual: u64, kind: Kind) -> Tally {
    let mut tally = Tally::default();
    for seed in 1..=count(usual) {
        tally.check(seed, kind);
    }
    let test = std::thread::current().name().unwrap_or("").to_owned();
    eprintln!("{test}: {tally:?}");
    tally
}

fn most(part: usize, all: usize, percent: usize) -> bool {
    all > 0 && part * 100 >= all * percent
}

impl Tally {
    /// The most wrong names by time, and false denials, that are allowed. An
    /// exact one is never wrong.
    fn has_wrong(&self, by_time: usize, denied: usize) {
        assert_eq!(self.exact_wrong, 0, "{self:?}");
        assert!(self.by_time_wrong <= by_time, "{self:?}");
        assert!(self.denied <= denied, "{self:?}");
    }

    /// Of the edges that list where they can have come from, this many at most
    /// lack the logon that was it.
    fn lists(&self, least: usize, lacking: usize) {
        assert!(self.listed >= least, "{self:?}");
        assert!(self.listed_wrong <= lacking, "{self:?}");
    }

    /// At least this share of the edges names the right session, in percent,
    /// and this share for certain. Every kind of day has such a floor: rules
    /// that name nothing are never wrong.
    fn names(&self, named: usize, exact: usize) {
        let right = self.exact + self.by_time;
        let all = right + self.by_time_wrong + self.none;
        assert!(most(right, all, named), "{self:?}");
        assert!(most(self.exact, all, exact), "{self:?}");
    }
}

/// How many days of each kind: set it to look further.
fn count(usual: u64) -> u64 {
    let days = std::env::var("TRACE_WORLD_DAYS").ok();
    days.and_then(|days| days.parse().ok()).unwrap_or(usual)
}

const EXACT_CLOCKS: Kind = Kind { skew: 1, ..CROWDED };

#[test]
fn on_ordinary_days_each_connection_is_one_edge() {
    let t = days(150, ORDINARY);
    assert!(most(t.once, t.collected, 98), "{t:?}");
    assert!(most(t.shown, t.others, 98), "{t:?}");
    t.has_wrong(0, 0);
    t.names(94, 30);
}

#[test]
fn a_lead_that_was_not_collected_is_seen_from_the_others() {
    let kind = Kind {
        lead_collected: false,
        ..ORDINARY
    };
    let t = days(150, kind);
    assert!(most(t.shown, t.others, 88), "{t:?}");
    assert!(most(t.once, t.collected, 99), "{t:?}");
    assert_eq!((t.exact, t.by_time, t.listed), (0, 0, 0));
}

// The limits below on wrong names by time hold for the days that are run here.
// Over 1000 of each kind about one such name in 1000 is wrong, and none that is
// exact.

#[test]
fn crowded_days_name_no_wrong_host_or_session() {
    let t = days(60, EXACT_CLOCKS);
    t.has_wrong(0, 0);
    t.names(75, 29);
    t.lists(400, 0);
    assert!(most(t.once, t.collected, 95), "{t:?}");
}

#[test]
fn crowded_days_with_wrong_clocks_name_no_wrong_host_or_exact_session() {
    let t = days(100, CROWDED);
    t.has_wrong(0, 0);
    t.names(48, 23);
    t.lists(2000, 0);
}

#[test]
fn an_address_that_changes_hands_names_no_wrong_host() {
    let kind = |skew| Kind {
        dhcp: true,
        calls: true,
        skew,
        ..CROWDED
    };
    for (skew, named, exact) in [(1, 73, 36), (120, 49, 28)] {
        let t = days(60, kind(skew));
        t.has_wrong(3, 0);
        t.names(named, exact);
        t.lists(400, 0);
    }
}

#[test]
fn few_lost_records_make_nothing_up() {
    let t = days(
        60,
        Kind {
            lost: 10,
            ..CROWDED
        },
    );
    t.has_wrong(2, 0);
    t.names(46, 22);
    t.lists(1200, 0);
}

#[test]
fn many_lost_records_make_nothing_up() {
    let t = days(
        60,
        Kind {
            lost: 50,
            ..CROWDED
        },
    );
    // Of some sessions no record is left, which nothing shows.
    t.has_wrong(75, 20);
    t.names(32, 14);
    t.lists(1200, 130);
}

#[test]
fn a_log_that_starts_late_names_no_wrong_session() {
    let kind = |quiet| Kind {
        late: true,
        quiet,
        ..EXACT_CLOCKS
    };
    for (quiet, named, exact) in [(false, 6, 2), (true, 8, 5)] {
        let t = days(60, kind(quiet));
        t.has_wrong(0, 0);
        t.names(named, exact);
        t.lists(450, 0);
    }
}

#[test]
fn without_the_records_of_client_programs_no_session_is_wrong() {
    let kind = |explicit| Kind {
        quiet: true,
        explicit,
        ..EXACT_CLOCKS
    };
    for (explicit, named, exact) in [(20, 32, 18), (50, 58, 36)] {
        let t = days(60, kind(explicit));
        t.has_wrong(0, 0);
        t.names(named, exact);
        t.lists(1000, 0);
    }
}

#[test]
fn new_credentials_and_network_logons_name_no_wrong_session() {
    let kind = |quiet| Kind {
        tokens: 2,
        inbound: 12,
        quiet,
        ..EXACT_CLOCKS
    };
    for (quiet, named, exact) in [(false, 75, 30), (true, 33, 18)] {
        let t = days(60, kind(quiet));
        t.has_wrong(1, 0);
        t.names(named, exact);
        // The credentials used in a third session are another edge's.
        t.lists(450, 4);
    }
}

#[test]
fn ports_tie_logons_to_the_right_session() {
    let kind = |skew| Kind {
        calls: true,
        skew,
        ..CROWDED
    };
    for (skew, named, exact) in [(1, 73, 36), (120, 49, 28)] {
        let t = days(60, kind(skew));
        // Credentials of one session, and a connection of the kernel for
        // another minutes later.
        t.has_wrong(3, 0);
        t.names(named, exact);
        t.lists(500, 0);
    }
}

#[test]
fn services_that_connect_for_users_name_no_session() {
    let kind = |skew| Kind {
        calls: true,
        services: true,
        skew,
        ..CROWDED
    };
    for (skew, named, exact) in [(1, 65, 31), (120, 46, 25)] {
        let t = days(60, kind(skew));
        // As above, of a service.
        t.has_wrong(10, 0);
        t.names(named, exact);
        t.lists(800, 0);
    }
}

#[test]
fn everything_at_once_names_no_wrong_session() {
    let kind = Kind {
        tokens: 2,
        inbound: 12,
        late: true,
        quiet: true,
        lost: 10,
        ..EXACT_CLOCKS
    };
    let t = days(60, kind);
    t.has_wrong(0, 0);
    t.names(7, 5);
    // The use of credentials by another session can be lost.
    t.lists(450, 50);
}

#[test]
fn services_with_accounts_of_their_own_are_named_for_what_is_theirs() {
    for skew in [1, 120] {
        for quiet in [false, true] {
            let kind = Kind {
                servers: 30,
                calls: true,
                quiet,
                skew,
                ..CROWDED
            };
            let t = days(60, kind);
            // For what no record shows a service: all that it does for users
            // on quiet days, and else a remote call to a host that was not
            // collected.
            match quiet {
                false => {
                    t.has_wrong(18, 0);
                    t.lists(900, 113);
                    t.names(55, 34);
                }
                true => {
                    t.has_wrong(30, 0);
                    t.lists(2000, 312);
                    t.names(30, 20);
                }
            }
            assert!(most(t.served_named, t.served, 85), "{t:?}");
            assert!(!most(t.acted_named, t.acted, 10), "{t:?}");
        }
    }
}

#[test]
fn an_address_without_a_name_has_the_connections_from_it_and_no_session() {
    let unnamed = Kind {
        lead_collected: false,
        unnamed: true,
        ..EXACT_CLOCKS
    };
    let shared = Kind {
        shared: true,
        ..unnamed
    };
    for (what, kind) in [
        (
            "ordinary",
            Kind {
                connections: 10,
                apart: 900,
                others: 6,
                ..unnamed
            },
        ),
        ("crowded", unnamed),
        ("shared", shared),
        (
            "shared, clocks off",
            Kind {
                skew: 120,
                ..shared
            },
        ),
        ("shared, lost", Kind { lost: 10, ..shared }),
        (
            "held for some hours",
            Kind {
                held: true,
                ..shared
            },
        ),
    ] {
        let of_days = (1..=count(60)).map(|seed| check_address(seed, kind));
        let (all, once) = of_days.fold((0, 0), |(a, b), (c, d)| (a + c, b + d));
        eprintln!("{what}: {once} of {all} are one edge");
        assert!(most(once, all, 95), "{what}: {once} of {all}");
    }
}
