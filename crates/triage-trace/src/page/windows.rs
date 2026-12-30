//! Which programs are Windows' own, by their folder and their name.

use crate::action::text::{without_options, Drive};
use crate::report::fold::path;
use std::collections::HashMap;
use std::sync::LazyLock;

/// A line of `windows.txt`.
struct Known {
    /// Whether programs of others have this name, too.
    is_common: bool,
    folders: Vec<&'static str>,
}

static WINDOWS: LazyLock<HashMap<&str, Known>> = LazyLock::new(|| {
    let lines = include_str!("windows.txt").lines();
    let known = lines.filter(|line| !line.starts_with('#')).map(|line| {
        let is_common = line.starts_with('?');
        let mut parts = line.trim_start_matches('?').split('|');
        let name = parts.next().unwrap_or("");
        let folders = parts.collect();
        (name, Known { is_common, folders })
    });
    known.collect()
});

/// Where any of these names is Windows' own: the component store.
const STORE: [&str; 4] = [
    r"%windir%\winsxs\amd64_*",
    r"%windir%\winsxs\wow64_*",
    r"%windir%\winsxs\x86_*",
    r"%windir%\winsxs\msil_*",
];

const DEFENDER: &str = r"\programdata\microsoft\windows defender\platform\~";

/// Folders that the component store has no link to, by the process records and
/// the file systems of the same three installations: a part that an update has
/// taken away since, and those that update themselves.
const MORE: [(&str, &str); 14] = [
    ("sgrmbroker.exe", r"%windir%\system32"),
    (
        "securityhealthhost.exe",
        r"%windir%\system32\securityhealth\~",
    ),
    ("configsecuritypolicy.exe", DEFENDER),
    ("dlpuseragent.exe", DEFENDER),
    ("mipdlp.exe", DEFENDER),
    ("mpcmdrun.exe", DEFENDER),
    (
        "mpcmdrun.exe",
        r"\programdata\microsoft\windows defender\platform\~\x86",
    ),
    ("mpcopyaccelerator.exe", DEFENDER),
    ("mpdefendercoreservice.exe", DEFENDER),
    ("mpdlpcmd.exe", DEFENDER),
    ("mpdlpservice.exe", DEFENDER),
    ("mpextms.exe", DEFENDER),
    ("msmpeng.exe", DEFENDER),
    ("nissrv.exe", DEFENDER),
];

/// Names that others install outside of `\Windows` as well, so that they are
/// no imitation there: Edge and its WebView, Office, and the tools of Unix that
/// come with Git and OpenSSH. The first five lines are from the file systems of
/// the same three installations.
const SHARED: [&str; 27] = [
    "appvdllsurrogate.exe",
    "appvshnotify.exe",
    "dw20.exe",
    "restartagent.exe",
    "copilot_setup.exe",
    "elevated_tracing_service.exe",
    "mscopilot.exe",
    "msedgewebview2.exe",
    "notification_helper.exe",
    "deploymentagent.exe",
    "onedrivesetup.exe",
    "expand.exe",
    "find.exe",
    "hostname.exe",
    "replace.exe",
    "sort.exe",
    "tar.exe",
    "timeout.exe",
    "whoami.exe",
    "wsl.exe",
    "ssh.exe",
    "ssh-add.exe",
    "ssh-agent.exe",
    "ssh-keygen.exe",
    "ssh-keyscan.exe",
    "scp.exe",
    "sftp.exe",
];

/// Where Windows and its store put whole copies of programs, under names that
/// change: the apps, which only it writes to, and its own installation.
const COPIES: [&str; 2] = [r"\program files\windowsapps\", r"\$windows.~bt\"];

/// The characters that Prefetch keeps of a name.
pub(super) const KEPT: usize = 29;

/// Whether Windows has a program of this name. It proves nothing.
pub(super) fn is_name(name: &str) -> bool {
    let name = name.to_lowercase();
    let known = |known: &Known| !known.is_common;
    WINDOWS.get(&*name).is_some_and(known)
        || name.len() == KEPT
            && WINDOWS
                .iter()
                .any(|(own, line)| own.starts_with(&name) && known(line))
}

/// What the folder and the name of a program say together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// Windows has this program there.
    Own,
    /// Windows has one of that name, and elsewhere.
    Wrong,
    /// Nothing: the name is not known, or not where it belongs.
    Unknown,
}

pub(super) fn place(image: &str) -> Place {
    let (_, path) = normal(image);
    let Some((folder, name)) = path.rsplit_once('\\') else {
        return Place::Unknown;
    };
    let Some(known) = WINDOWS.get(name) else {
        return Place::Unknown;
    };
    let more = MORE.iter().filter(|(own, _)| *own == name);
    let more = more.map(|(_, folder)| folder);
    let mut folders = known.folders.iter().chain(more).chain(&STORE);
    if folders.any(|own| is_like(own, folder)) {
        return Place::Own;
    }
    let is_apart = !path.starts_with(r"%windir%\")
        && (SHARED.contains(&name) || COPIES.iter().any(|copies| path.starts_with(copies)));
    if known.is_common || known.folders.is_empty() || is_apart {
        Place::Unknown
    } else {
        Place::Wrong
    }
}

/// Whether Windows has a program of this name, in lower case, in this folder of
/// its own: `` or `\system32`. The same as [`place`], only faster.
pub(super) fn has_in(folder: &str, name: &str) -> bool {
    let is_it = |own: &&str| own.strip_prefix("%windir%") == Some(folder);
    let more = MORE.iter().filter(|(own, _)| *own == name);
    let mut more = more.map(|(_, folder)| folder);
    let known = WINDOWS.get(name);
    known.is_some_and(|known| known.folders.iter().any(is_it) || more.any(is_it))
}

/// What is said of a program that is not where it looks to be.
const MISPLACED: &str = "(a Windows name in the wrong folder)";
const BLANK: &str =
    "(a folder or name that ends in a blank or a dot, so not the one it looks like)";
const ENDING: &str = "(ends in a blank or dot; Windows may run the one without it)";
const STREAM: &str = "(a stream of a file, and not that file)";
const DRIVE: &str = "(not on the drive that Windows runs from)";

/// The path without the prefixes that change nothing of it.
pub(super) fn bare(image: &str) -> &str {
    let image = image.trim_start().trim_matches('"');
    [r"\??\", r"\\?\", r"\\.\"]
        .iter()
        .find_map(|prefix| image.strip_prefix(prefix))
        .unwrap_or(image)
}

/// The drive of a path in its folder `\Windows`, in lower case.
pub(super) fn drive_of(image: &str) -> Option<char> {
    let mut chars = bare(image).chars();
    let drive = chars.next().filter(char::is_ascii_alphabetic)?;
    let folder = chars.as_str().get(..10)?;
    let is_it = folder.eq_ignore_ascii_case(r":\windows\");
    is_it.then(|| drive.to_ascii_lowercase())
}

/// [`disguise`] of what a service or a task is to run. Its text is no name of a
/// file as a record of a process has it: Windows drops a blank or a dot at the
/// end, though none of Unicode.
pub(super) fn disguise_of_text(path: &str, drive: Option<char>) -> Option<&'static str> {
    let said = disguise(path, drive)?;
    let program = without_options(bare(path)).trim_end_matches('"');
    let without = program.trim_end_matches([' ', '.']);
    let is_name = !without.is_empty() && !without.ends_with(['\\', '/']);
    let is_ending = said == BLANK && is_name && disguise(without, None) != Some(BLANK);
    Some(if is_ending { ENDING } else { said })
}

/// What a path pretends to be, whatever Windows has there. `drive` is the one
/// that Windows runs from, when that is known.
pub(super) fn disguise(image: &str, drive: Option<char>) -> Option<&'static str> {
    let program = without_options(bare(image));
    let mut parts = program.split(['\\', '/']);
    let odd = |c: char| c.is_whitespace() || c == '.';
    if parts
        .clone()
        .any(|part| part.ends_with(odd) && ![".", ".."].contains(&part))
    {
        return Some(BLANK);
    }
    parts.next();
    if parts.any(|part| part.contains(':')) {
        return Some(STREAM);
    }
    let own = drive_of(image).zip(drive);
    own.is_some_and(|(own, drive)| own != drive)
        .then_some(DRIVE)
}

/// What is said of a program at this place.
pub(super) fn is_wrong(place: Place) -> Option<&'static str> {
    (place == Place::Wrong).then_some(MISPLACED)
}

/// The drive of a path, "" for none, and the rest of it: in lower case, with
/// `%windir%` for the folder of Windows.
pub(super) fn normal(image: &str) -> (String, String) {
    let path = path(image).to_lowercase();
    let drive = path.split_once(':').map_or("", |(drive, _)| drive);
    let program = Drive::ANY.program(&path).path;
    let rest = match program.split_once(':') {
        Some((_, rest)) => rest.to_owned(),
        None => program,
    };
    (drive.trim_start_matches(['\\', '?']).to_owned(), rest)
}

/// Compares a path, or a name, with one that has signs in it, each for one
/// part or less: `*` for anything, `~` for what is in a version or a random
/// name (digits, `a` to `f`, and `. _ -`), `#` for a GUID, and `@` for the
/// folder of one user.
pub(super) fn is_like(known: &str, text: &str) -> bool {
    let Some(at) = known.find(['*', '~', '#', '@']) else {
        return known == text;
    };
    let (before, rest) = known.split_at(at);
    let Some(text) = text.strip_prefix(before) else {
        return false;
    };
    let sign = rest.chars().next();
    let rest = &rest[1..];
    let part = text.split('\\').next().unwrap_or("");
    let is_of = |start: &str| match sign {
        Some('~') => start
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | '_' | '-')),
        Some('#') => is_guid(start.trim_start_matches('{').trim_end_matches('}')),
        Some('@') => {
            start == part && !["public", "default", "all users", ".", ".."].contains(&start)
        }
        _ => true,
    };
    let ends = part.char_indices().map(|(at, c)| at + c.len_utf8());
    let mut ends = ends.filter(|&end| is_of(&part[..end]));
    ends.any(|end| is_like(rest, &text[end..]))
}

/// Whether this is a GUID, without its braces.
pub(super) fn is_guid(text: &str) -> bool {
    let sizes = text.split('-').map(str::len);
    let is_of = |c: char| c.is_ascii_hexdigit() || c == '-';
    text.chars().all(is_of) && sizes.eq([8, 4, 4, 4, 12])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_of_windows_only_when_the_list_has_it() {
        for own in [
            "SVCHOST.EXE",
            "MORE.COM",
            "SYSTEMSETTINGSADMINFLOWS.EXE",
            // As Prefetch cuts it.
            "MICROSOFT.ACTIVEDIRECTORY.WEB",
        ] {
            assert!(is_name(own), "{own}");
        }
        for other in ["MIMIKATZ.EXE", "SETUP.EXE", "SVCHOST", "", "# source"] {
            assert!(!is_name(other), "{other}");
        }
        assert!(WINDOWS.len() > 1000);
        for (name, known) in WINDOWS.iter() {
            let is_program = [".exe", ".com", ".scr"]
                .iter()
                .any(|end| name.ends_with(end));
            assert!(is_program && name.to_lowercase() == **name, "{name}");
            let is_folder = |f: &&str| f.starts_with(r"%windir%") || f.starts_with('\\');
            assert!(known.folders.iter().all(is_folder), "{name}");
        }
        assert!(MORE.iter().all(|(name, _)| WINDOWS.contains_key(name)));
        assert!(SHARED.iter().all(|name| WINDOWS.contains_key(name)));
    }

    #[test]
    fn a_program_belongs_to_its_folder() {
        for (image, expected) in [
            (r"C:\Windows\System32\svchost.exe", Place::Own),
            (r"%SystemRoot%\system32\svchost.exe", Place::Own),
            (r"\SystemRoot\System32\smss.exe", Place::Own),
            (r"C:\Windows\explorer.exe", Place::Own),
            (r"C:\Windows\System32\oobe\Setup.exe", Place::Own),
            (r"C:\Windows\svchost.exe", Place::Wrong),
            (r"C:\Windows\System32\..\Temp\svchost.exe", Place::Wrong),
            (r"C:\Windows\WinSxS\x\svchost.exe", Place::Wrong),
            (r"D:\svchost.exe", Place::Wrong),
            (r"C:\Windows\sort.exe", Place::Wrong),
            (r"C:\Program Files\Git\usr\bin\sort.exe", Place::Unknown),
            (r"C:\Windows\setup.exe", Place::Unknown),
            (r"C:\Windows\evil.exe", Place::Unknown),
            ("svchost.exe", Place::Unknown),
            ("", Place::Unknown),
        ] {
            assert_eq!(place(image), expected, "{image}");
        }
    }

    /// Finding N2.
    #[test]
    fn a_path_that_only_looks_like_one_is_told() {
        for (image, said) in [
            (r"C:\Windows \System32\svchost.exe", Some(BLANK)),
            ("C:\\Windows\u{a0}\\System32\\svchost.exe", Some(BLANK)),
            (r"\??\C:\Windows\ \svchost.exe", Some(BLANK)),
            (r"C:/Windows./System32/svchost.exe", Some(BLANK)),
            (r"C:\Windows\System32\svchost.exe ", Some(BLANK)),
            (r"C:\Windows\System32\svchost.exe:q.exe", Some(STREAM)),
            (r"\\?\C:\Windows\a.exe::$DATA", Some(STREAM)),
            (r"\??\D:\WINDOWS\a.exe", Some(DRIVE)),
            (r"D:\Windows\System32\svchost.exe", Some(DRIVE)),
            (r"D:\tools\a.exe", None),
            (r"\??\C:\Windows\.\x\..\System32\svchost.exe", None),
            (r#""C:\Windows\System32\svchost.exe""#, None),
            (r"\SystemRoot\System32\a.sys", None),
            (r"\\FS02\share\a.exe", None),
            (r"C:\Windows\a.exe /x -o c:\b", None),
            ("svchost.exe", None),
            ("", None),
        ] {
            assert_eq!(disguise(image, Some('c')), said, "{image}");
        }
        assert_eq!(disguise(r"D:\Windows\a.exe", None), None);
    }

    #[test]
    fn signs_stand_for_one_part_at_most() {
        for (known, text) in [
            ("a~.exe", "a1.2.exe"),
            ("~_x~.exe", "1.2_3_x4.exe"),
            (r"\users\@\a", r"\users\é b\a"),
            (r"x\*", r"x\y z"),
        ] {
            assert!(is_like(known, text), "{known} {text}");
        }
        for (known, text) in [
            ("a~.exe", "a.exe"),
            ("a~.exe", r"a1\2.exe"),
            (r"\users\@\a", r"\users\b\c\a"),
            (r"\users\@\a", r"\users\public\a"),
            (r"x\#\a", r"x\#\a"),
            ("", "x"),
            ("x", ""),
            ("*", ""),
        ] {
            assert!(!is_like(known, text), "{known} {text}");
        }
    }
}
