//! Programs that say something by their name or their folder.
//!
//! Names are without `.exe`; one that ends in `*` stands for all that begin
//! so.

use super::text::{file_name, is_named, quoted, Drive};
use std::collections::HashSet;

/// Shells, script interpreters, and programs for downloads and remote access,
/// which are worth a look wherever they run.
const TOOLS: [&str; 57] = [
    // Shells and script interpreters.
    "cmd",
    "powershell",
    "powershell_ise",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "wmic",
    "bash",
    "sh",
    "wsl",
    "python*",
    "perl",
    "ruby",
    "php",
    "msbuild",
    "installutil",
    // Administration, mostly of other computers.
    "net",
    "net1",
    "nltest",
    "runas",
    "sc",
    "schtasks",
    "at",
    "psexec",
    "psexec64",
    "winrs",
    // Downloads and copies.
    "bitsadmin",
    "certutil",
    "curl",
    "wget",
    "ftp",
    "tftp",
    "finger",
    "rclone",
    "winscp",
    // Remote access and tunnels.
    "mstsc",
    "ssh",
    "scp",
    "sftp",
    "putty",
    "plink",
    "pscp",
    "nc",
    "nc64",
    "ncat",
    "ngrok",
    "chisel",
    "cloudflared",
    "anydesk*",
    "teamviewer*",
    "screenconnect*",
    "atera*",
    "splashtop*",
    "rustdesk*",
];

/// Programs that change the system, say what there is to change, or copy and
/// pack files, by what their command gives. They are not worth a look for their
/// name alone, as the above are: Windows runs them, too.
const CHANGERS: [&str; 17] = [
    "reg", "netsh", "wevtutil", "auditpol", "vssadmin", "wbadmin", "bcdedit", "fsutil", "icacls",
    "takeown", "dism", "dsquery", "ntdsutil", "setspn", "klist", "esentutl", "tar",
];

/// Servers that take requests from others, so that what they start can be
/// someone else's command.
const SERVERS: [&str; 27] = [
    // Web servers and what runs in them.
    "w3wp",
    "iisexpress",
    "httpd",
    "nginx",
    "caddy",
    "lighttpd",
    "tomcat*",
    "java",
    "javaw",
    "php-cgi",
    "node",
    "coldfusion*",
    // Databases.
    "sqlservr",
    "sqlagent",
    "mysqld",
    "mariadbd",
    "postgres",
    "oracle",
    // Mail, and remote management.
    "msexchange*",
    "microsoft.exchange*",
    "edgetransport",
    "umworkerprocess",
    "umservice",
    "screenconnect*",
    "connectwisecontrol*",
    "moveitisapi*",
    "wsusservice",
];

/// Windows' programs that start others for whoever asks, some of them in a
/// user's logon.
const BROKERS: [&str; 20] = [
    "services",
    "svchost",
    "taskeng",
    "taskhost",
    "taskhostw",
    "taskhostex",
    "wmiprvse",
    "scrcons",
    "psexesvc",
    "dllhost",
    "runtimebroker",
    "sihost",
    "winlogon",
    "wininit",
    "lsass",
    "consent",
    "searchindexer",
    "sshd",
    "sshd-session",
    "sshd-auth",
];

/// Whether what a program starts under another logon can be for anyone.
pub(super) fn acts_for_others(image: &str) -> bool {
    is_one_of(&BROKERS, image) || is_one_of(&SERVERS, image)
}

fn is_one_of(names: &[&str], image: &str) -> bool {
    // One that hides behind a blank is still that tool.
    let name = file_name(image).trim_end_matches(|c: char| c.is_whitespace() || c == '.');
    let name = name.to_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    names.iter().any(|known| match known.strip_suffix('*') {
        Some(start) => name.starts_with(start),
        None => name == *known,
    })
}

/// Whether an image is one of a list of shells, script interpreters, and
/// programs for downloads and remote access.
pub fn is_tool(image: &str) -> bool {
    is_one_of(&TOOLS, image)
}

/// Whether a number in the command of this program can be what matters: `/d 0`
/// for `/d 1`, or another port.
pub(crate) fn is_exact(image: &str) -> bool {
    is_tool(image) || is_one_of(&CHANGERS, image)
}

/// A program that others can use to run theirs.
#[derive(Clone)]
pub(super) struct Usable {
    /// As the basis of what it starts says it.
    pub why: String,
    /// Whether it is only known to take requests, and starts programs of its
    /// own for them.
    is_server: bool,
}

/// The programs that a remote command comes through: the services, WMI and its
/// consumers, and PsExec. None of them starts a tool by itself.
const RUNNERS: [&str; 4] = ["services", "wmiprvse", "scrcons", PSEXEC_SERVICE];
const PSEXEC_SERVICE: &str = "psexesvc";

/// How the names of the services begin that remote execution tools install, and
/// of their programs: PsExec and its likes PAExec, CSExec, RemCom, winexe, xCmd
/// and smbexec.
const REMOTE_SERVICES: [&str; 8] = [
    PSEXEC_SERVICE,
    "psexec",
    "paexec",
    "csexec",
    "remcom",
    "winexesvc",
    "xcmdsvc",
    "smbexec",
];

/// Whether a service is one that runs commands for another computer.
pub(crate) fn is_remote_service(name: &str, program: &str) -> bool {
    let is_known = |text: &str| {
        let text = text.to_lowercase();
        REMOTE_SERVICES.iter().any(|known| text.starts_with(known))
    };
    is_known(name) || is_known(file_name(program))
}

/// Whether this program is a tool, directly below one that remote commands
/// come through.
pub(super) fn is_run_tool(image: &str, parent_image: &str) -> bool {
    is_tool(image) && is_one_of(&RUNNERS, parent_image)
}

/// Those of the tools that take any command.
pub(super) fn is_shell(image: &str) -> bool {
    let shells = [
        "cmd",
        "powershell",
        "powershell_ise",
        "pwsh",
        "bash",
        "sh",
        "wsl",
    ];
    is_one_of(&shells, image)
}

/// Whether a shell, or one of WinRM, started a program: it can have been typed.
/// Not the window that Windows gives each of them.
pub(crate) fn is_of_shell(image: &str, parent_image: &str) -> bool {
    let is_window = is_one_of(&["conhost"], image) && !is_outside(Drive::ANY, image);
    (is_shell(parent_image) || is_remote_shell(parent_image)) && !is_window
}

/// The programs that WinRM runs a remote shell in.
pub(super) fn is_remote_shell(image: &str) -> bool {
    is_one_of(&["wsmprovhost", "winrshost"], image)
}

/// Whether it takes requests from others, so that what it starts can be theirs.
pub fn is_server(image: &str) -> bool {
    is_one_of(&SERVERS, image)
}

/// Why what this program starts can be someone else's: it takes requests, or
/// it is neither Windows' nor installed as programs are.
pub(super) fn can_be_used(drive: Drive, image: &str) -> Option<Usable> {
    let name = || quoted(file_name(image));
    if is_outside(drive, image) {
        let why = format!("started from {}, outside the Windows folders", name());
        let is_server = false;
        return Some(Usable { why, is_server });
    }
    let is_server = is_server(image);
    is_server.then(|| Usable {
        why: format!("started from {}, a server program", name()),
        is_server,
    })
}

impl Usable {
    /// Whether what it started is a program that a server starts by itself.
    pub fn works_with(&self, drive: Drive, image: &str) -> bool {
        self.is_server && is_worker(drive, image)
    }
}

/// The programs that servers start by themselves, all of Windows: `conhost.exe`
/// and `WerFault.exe` for any program, `w3wp.exe` for the sites of IIS, and the
/// compilers of .NET, which ASP.NET runs for its pages.
fn is_worker(drive: Drive, image: &str) -> bool {
    const WORKERS: [&str; 5] = [
        r"system32\conhost.exe",
        r"system32\werfault.exe",
        r"syswow64\werfault.exe",
        r"system32\inetsrv\w3wp.exe",
        r"syswow64\inetsrv\w3wp.exe",
    ];
    let path = drive.program(image).path;
    let Some(path) = path.strip_prefix(r"%windir%\") else {
        return false;
    };
    if WORKERS.contains(&path) {
        return true;
    }
    // The third folder is the version.
    let parts: Vec<_> = path.split('\\').collect();
    matches!(
        parts[..],
        [
            "microsoft.net",
            "framework" | "framework64",
            version,
            "csc.exe" | "vbc.exe" | "cvtres.exe"
        ] if version.starts_with('v')
    )
}

/// Whether a program is in none of the folders that only Windows and the
/// installers of programs write to. What the kernel itself runs has a name and
/// no folder.
pub(crate) fn is_outside(drive: Drive, image: &str) -> bool {
    let path = drive.program(image).path;
    let (letter, rest) = path.split_once(r":\").unwrap_or(("", ""));
    let is_own = letter.parse().is_ok_and(|letter| drive.is(letter));
    let installed = is_own.then_some(rest).is_some_and(|path| {
        let folder = path.split('\\').next();
        ["program files", "program files (x86)"].contains(&folder.unwrap_or(""))
            || is_defender(path)
    });
    path.contains('\\') && !installed && !in_windows(&path)
}

/// Whether a path without its drive is that of a program of Microsoft
/// Defender, which updates
/// itself in a folder for each version.
fn is_defender(path: &str) -> bool {
    let rest = path.strip_prefix(r"programdata\microsoft\windows defender\platform\");
    let version = rest.and_then(|rest| rest.split_once('\\'));
    version.is_some_and(|(version, program)| {
        version.starts_with(|c: char| c.is_ascii_digit()) && !program.contains('\\')
    })
}

/// The folders of Windows that every user can write to, from the "Generic
/// AppLocker bypasses" of the UltimateAppLockerByPassList project, which lists
/// them for Windows 10 1803. Of the tasks' folders it has only some of those
/// inside; here none of it counts.
const WRITABLE: [&str; 15] = [
    "temp",
    "tasks",
    "tracing",
    r"registration\crmlog",
    r"system32\com\dmp",
    r"system32\fxstmp",
    r"system32\microsoft\crypto\rsa\machinekeys",
    r"system32\spool\drivers\color",
    r"system32\spool\printers",
    r"system32\spool\servers",
    r"system32\tasks",
    r"system32\tasks_migrated",
    r"syswow64\com\dmp",
    r"syswow64\fxstmp",
    r"syswow64\tasks",
];

/// Whether a path as [`Drive`] gives it is in the Windows folder, but not
/// where anyone can write.
fn in_windows(path: &str) -> bool {
    let within = |path: &str, folder: &str| {
        let rest = path.strip_prefix(folder);
        rest.is_some_and(|rest| rest.starts_with('\\'))
    };
    let path = path.strip_prefix(r"%windir%\");
    path.is_some_and(|path| !WRITABLE.iter().any(|folder| within(path, folder)))
}

/// The programs of Windows that install services and create tasks on their
/// own, as [`Drive`] writes their paths. One that runs what others give it,
/// as taskhostw.exe does, is not among them.
const INSTALLERS: [&str; 13] = [
    r"%windir%\servicing\trustedinstaller.exe",
    r"%windir%\system32\compattelrunner.exe",
    r"%windir%\system32\deviceenroller.exe",
    r"%windir%\system32\lsass.exe",
    r"%windir%\system32\mousocoreworker.exe",
    r"%windir%\system32\omadmclient.exe",
    r"%windir%\system32\services.exe",
    r"%windir%\system32\sihclient.exe",
    r"%windir%\system32\sppsvc.exe",
    r"%windir%\system32\usoclient.exe",
    r"%windir%\system32\waasmedicagent.exe",
    r"%windir%\system32\wuauclt.exe",
    r"%windir%\uus\amd64\mousocoreworker.exe",
];

/// The services in svchost.exe that install services or create tasks for
/// Windows itself, all of the group `netsvcs`, as a capture shows.
/// `UserManager` installs the services that each user gets, by the 4697
/// records of a capture. The others install updates or keep the tasks, says
/// "Guidance on disabling system services on Windows Server 2016 with Desktop
/// Experience" (Microsoft Learn). `gpsvc` is left out, as it creates the tasks
/// that a policy holds, which is a way in; so are those that install apps and
/// drivers, which come from others.
const INSTALLING: [&str; 4] = ["schedule", "usermanager", "usosvc", "wuauserv"];

/// Whether a process, by its records, can only be a part of Windows that
/// installs services and tasks. `installed` holds the names of all services
/// that the logs saw installed, in lower case.
pub(super) fn is_windows_own(
    drive: Drive,
    image: &str,
    parent_image: &str,
    command_line: &str,
    installed: &HashSet<String>,
) -> bool {
    let path = drive.program(image).path;
    if path == r"%windir%\system32\svchost.exe" {
        // One that hosts others says nothing without the service's name.
        let mut command = drive.command(command_line);
        let mut only = |flag| command.take(flag).filter(|_| command.take(flag).is_none());
        let known = |name: String| INSTALLING.contains(&&*name) && !installed.contains(&name);
        return is_system(drive, parent_image, "services.exe")
            && only("-s").is_some_and(known)
            && only("-k").is_some_and(|group| group == "netsvcs");
    }
    // The folder has the version in its name.
    let servicing = path.starts_with(r"%windir%\winsxs\") && path.ends_with(r"\tiworker.exe");
    servicing || INSTALLERS.contains(&&*path)
}

/// Whether `image` is the program `name` of the system folder, and not one
/// that only has its name. A name without a folder can be.
pub(super) fn is_system(drive: Drive, image: &str, name: &str) -> bool {
    if !is_named(image, name) {
        return false;
    }
    let path = drive.program(image).path;
    let folder = path.rsplit_once('\\').map_or("", |(folder, _)| folder);
    ["", r"%windir%\system32", r"%windir%\syswow64"].contains(&folder)
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: Drive = Drive::ANY;

    #[test]
    fn a_program_is_known_by_its_whole_name() {
        for tool in ["cmd.exe", r"C:\x\CMD", "python3.11.exe", "AnyDesk-1a.exe"] {
            assert!(is_tool(tool), "{tool}");
        }
        for other in ["cmd2.exe", "xcmd.exe", "cmd.exe.dll", "", "*"] {
            assert!(!is_tool(other), "{other}");
        }
    }

    #[test]
    fn a_folder_says_whether_others_can_use_a_program() {
        for own in [
            r"C:\Windows\System32\svchost.exe",
            r"C:\WINDOWS\uus\a.exe",
            r"C:\Program Files (x86)\a\a.exe",
            r"system32\drivers\a.sys",
            r"\SystemRoot\System32\drivers\a.sys",
            r"\??\C:\Windows\System32\a.exe",
            "Registry",
            "",
        ] {
            assert!(can_be_used(C, own).is_none(), "{own}");
            assert!(!is_outside(C, own), "{own}");
        }
        for other in [
            r"C:\Windows\Temp\a.exe",
            r"\SystemRoot\Temp\a.exe",
            r"C:\Windows\..\Users\a.exe",
            r"C:\Windows2\a.exe",
            r"C:\Program Files2\a.exe",
            r"\\Program Files\Program Files\a.exe",
            r"C:\Users\a.exe",
        ] {
            assert!(is_outside(C, other), "{other}");
            assert!(can_be_used(C, other).is_some(), "{other}");
        }
    }

    #[test]
    fn windows_installs_with_its_own_programs_only() {
        let none = HashSet::new();
        for own in [
            r"C:\WINDOWS\servicing\TrustedInstaller.exe",
            r"C:\Windows\WinSxS\amd64_x_10.0.1\TiWorker.exe",
        ] {
            assert!(is_windows_own(C, own, "", "", &none), "{own}");
        }
        for other in [
            r"C:\Windows\svchost.exe",
            r"C:\Windows\System32\sc.exe",
            r"C:\Windows\WinSxS\..\Temp\TiWorker.exe",
            "svchost.exe",
            "",
        ] {
            assert!(!is_windows_own(C, other, "", "", &none), "{other}");
        }
    }

    #[test]
    fn svchost_is_windows_own_only_for_a_service_that_is_known_and_its_own() {
        const HOST: &str = r"C:\Windows\System32\svchost.exe";
        const SERVICES: &str = r"C:\Windows\System32\services.exe";
        let none = HashSet::new();
        let line = |rest: &str| format!("{HOST} -k netsvcs -p{rest}");
        let own = |image, parent, rest: &str| is_windows_own(C, image, parent, &line(rest), &none);
        for service in INSTALLING {
            assert!(own(HOST, SERVICES, &format!(" -s {service}")), "{service}");
        }
        assert!(own(HOST, SERVICES, " -s UserManager"));
        for rest in ["", " -s", " -s evil", " -s gpsvc", " -s Schedule -s evil"] {
            assert!(!own(HOST, SERVICES, rest), "{rest}");
        }
        assert!(!is_windows_own(C, HOST, SERVICES, "", &none));
        assert!(!own(HOST, r"C:\Windows\System32\cmd.exe", " -s Schedule"));
        assert!(!own(HOST, "", " -s Schedule"));
        assert!(!own(
            r"C:\Windows\SysWOW64\svchost.exe",
            SERVICES,
            " -s Schedule"
        ));
        let installed = HashSet::from(["schedule".to_owned()]);
        assert!(!is_windows_own(
            C,
            HOST,
            SERVICES,
            &line(" -s Schedule"),
            &installed
        ));
    }

    #[test]
    fn a_worker_is_one_of_windows_by_its_whole_path() {
        for worker in [
            r"C:\Windows\System32\conhost.exe",
            r"C:\Windows\SysWOW64\WerFault.exe",
            r"C:\Windows\System32\inetsrv\w3wp.exe",
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
            r"C:\Windows\Microsoft.NET\Framework\v2.0.50727\cvtres.exe",
        ] {
            assert!(is_worker(C, worker), "{worker}");
        }
        for other in [
            r"C:\Windows\Temp\conhost.exe",
            r"C:\Windows\System32\w3wp.exe",
            r"C:\Windows\Microsoft.NET\csc.exe",
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\msbuild.exe",
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\x\csc.exe",
            r"C:\inetpub\wwwroot\bin\csc.exe",
            "csc.exe",
        ] {
            assert!(!is_worker(C, other), "{other}");
        }
    }

    #[test]
    fn defenders_folder_is_known_by_its_whole_path() {
        let platform = r"C:\ProgramData\Microsoft\Windows Defender\Platform";
        assert!(!is_outside(
            C,
            &format!(r"{platform}\4.18.26010.5-0\MsMpEng.exe")
        ));
        for other in [
            format!(r"{platform}\MsMpEng.exe"),
            format!(r"{platform}\x\MsMpEng.exe"),
            format!(r"{platform}\4.18\x\MsMpEng.exe"),
            format!(r"{platform}\4.18\..\..\a\MsMpEng.exe"),
            r"C:\ProgramData\Windows Defender\Platform\4.18\MsMpEng.exe".to_owned(),
            r"C:\Users\ProgramData\Microsoft\Windows Defender\Platform\4.18\a.exe".to_owned(),
        ] {
            assert!(is_outside(C, &other), "{other}");
        }
    }
}
