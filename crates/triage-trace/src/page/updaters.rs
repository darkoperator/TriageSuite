//! Programs that install or update others. They run often and say little, so
//! their versions are one, and come last. Whoever wants to be overlooked uses
//! such a name: it counts only in the folder that this updater is in.

use super::windows::{is_like, normal, KEPT};
use crate::action::text::file_name;

/// Each program by its whole path, as [`is_like`] compares it: Windows and its
/// Defender, Edge, OneDrive, Teams, Chrome, Visual Studio Code, PowerShell 7
/// and the runtimes of Visual C++ and .NET. Installers keep a copy of
/// themselves, and unpack to a new folder. Most are by the process records of
/// captures; the folders of OneDrive and Google in that of a user, of Visual
/// Studio Code and of the .NET runtime are not, as those had only Prefetch.
const UPDATERS: [&str; 64] = [
    r"%windir%\temp\#\dismhost.exe",
    r"\users\@\appdata\local\temp\#\dismhost.exe",
    r"%windir%\temp\#\mpsigstub.exe",
    r"\users\@\appdata\local\temp\#\mpsigstub.exe",
    r"%windir%\system32\mpsigstub.exe",
    r"%windir%\temp\#\mprecovery.exe",
    r"%windir%\system32\mrt.exe",
    r"%windir%\softwaredistribution\download\install\am_base.exe",
    r"%windir%\softwaredistribution\download\install\am_base_patch~.exe",
    r"%windir%\softwaredistribution\download\install\am_delta.exe",
    r"%windir%\softwaredistribution\download\install\am_delta_patch_~.exe",
    r"%windir%\softwaredistribution\download\install\am_engine.exe",
    r"%windir%\softwaredistribution\download\install\am_engine_patch~.exe",
    r"%windir%\softwaredistribution\download\install\mpam-~.exe",
    r"%windir%\softwaredistribution\download\install\updateplatform.exe",
    r"%windir%\softwaredistribution\download\install\updateplatform.amd64fre.exe",
    r"%windir%\softwaredistribution\download\install\updateplatform.arm64fre.exe",
    r"%windir%\softwaredistribution\download\install\updateplatform.x86fre.exe",
    r"%windir%\softwaredistribution\download\install\securityhealthsetup.exe",
    r"%windir%\softwaredistribution\download\install\windows-kb~-x64-v~.exe",
    r"%windir%\softwaredistribution\download\install\powershell-7~-win-x64.exe",
    r"\program files (x86)\microsoft\edgeupdate\microsoftedgeupdate.exe",
    r"\program files (x86)\microsoft\edgeupdate\~\microsoftedgeupdatebroker.exe",
    r"\program files (x86)\microsoft\edgeupdate\~\microsoftedgeupdatecomregistershell64.exe",
    r"\program files (x86)\microsoft\edgeupdate\~\microsoftedgeupdatecore.exe",
    r"\program files (x86)\microsoft\edgeupdate\~\microsoftedgeupdateondemand.exe",
    r"\program files (x86)\microsoft\edgeupdate\install\#\microsoftedge_x64_~.exe",
    r"\program files (x86)\microsoft\edgeupdate\install\#\microsoftedgeupdatesetup_x86_~.exe",
    r"\program files (x86)\microsoft\edgeupdate\install\#\edgemitmp_~.tmp\setup.exe",
    r"\program files (x86)\microsoft\temp\eu~.tmp\microsoftedgeupdate.exe",
    r"%windir%\system32\onedrivesetup.exe",
    r"%windir%\syswow64\onedrivesetup.exe",
    r"\program files\microsoft onedrive\onedrivestandaloneupdater.exe",
    r"\program files\microsoft onedrive\standaloneupdater\onedrivesetup.exe",
    r"\program files\microsoft onedrive\update\onedrivesetup.exe",
    r"\program files\microsoft onedrive\~\filesyncconfig.exe",
    r"\users\@\appdata\local\microsoft\onedrive\onedrivestandaloneupdater.exe",
    r"\users\@\appdata\local\microsoft\onedrive\standaloneupdater\onedrivesetup.exe",
    r"\users\@\appdata\local\microsoft\onedrive\update\onedrivesetup.exe",
    r"\users\@\appdata\local\microsoft\onedrive\~\filesyncconfig.exe",
    r"\program files (x86)\google\update\googleupdate.exe",
    r"\users\@\appdata\local\google\update\googleupdate.exe",
    r"\program files (x86)\google\googleupdater\~\updater.exe",
    r"%windir%\systemtemp\google~\bin\updater.exe",
    r"%windir%\systemtemp\chrome_unpacker_beginunzipping~\updatersetup.exe",
    r"%windir%\systemtemp\chrome_unpacker_beginunzipping~\qualification_app.exe",
    r"%windir%\systemtemp\chrome_unpacker_beginunzipping~\~_chrome_updater.exe",
    r"%windir%\systemtemp\chrome_unpacker_beginunzipping~\~_chrome_installer_uncompressed.exe",
    r"%windir%\systemtemp\chrome_unpacker_beginunzipping~\cr_~.tmp\setup.exe",
    r"%windir%\systemtemp\updater_chrome_unpacker_beginunzipping~\qualification_app.exe",
    r"%windir%\systemtemp\updater_chrome_unpacker_beginunzipping~\~_chrome_installer_uncompressed.exe",
    r"%windir%\systemtemp\updater_chrome_unpacker_beginunzipping~\cr_~.tmp\setup.exe",
    r"\users\@\appdata\local\microsoft\teams\update.exe",
    r"\users\@\appdata\local\microsoft\teams\stage\squirrel.exe",
    r"\users\@\appdata\local\temp\vscode-stable-user-x64\codesetup-stable-~.exe",
    r"\programdata\package cache\#\vc_redist.x~.exe",
    r"%windir%\temp\#\.be\vc_redist.x~.exe",
    r"%windir%\temp\#\.cr\vc_redist.x~.exe",
    r"\programdata\package cache\#\windowsdesktop-runtime-~-win-x64.exe",
    r"%windir%\temp\#\.be\windowsdesktop-runtime-~-win-x64.exe",
    r"%windir%\temp\#\.cr\windowsdesktop-runtime-~-win-x64.exe",
    r"\programdata\package cache\#\powershell-7~-win-x64.exe",
    r"%windir%\temp\#\.be\powershell-7~-win-x64.exe",
    r"%windir%\temp\#\.cr\powershell-7~-win-x64.exe",
];

/// Names that any program can have. Alone they say nothing.
const COMMON: [&str; 4] = ["updater.exe", "update.exe", "squirrel.exe", "setup.exe"];

/// Which of the updaters a program is: its name, the root it is under, and the
/// drive and the user that its path names. Those of two are two. Prefetch has
/// names without a folder, which are all there is to go by.
pub(super) fn updater(image: &str) -> Option<String> {
    let name = file_name(image).to_lowercase();
    // Most programs are none, and there can be a million of them.
    let mut near = UPDATERS.iter().filter(|known| {
        let known = file_name(known);
        known.starts_with('~') || known.get(..2) == name.get(..2)
    });
    if !image.contains(['\\', '/']) {
        let mut names = near.map(|known| file_name(known));
        // Prefetch cuts a long name, and its `.exe` first.
        let is_it = |known: &&str| {
            !COMMON.contains(known) && (is_like(known, &name) || is_cut(known, &name))
        };
        return names.find(is_it).map(str::to_owned);
    }
    near.clone().next()?;
    let (drive, path) = normal(image);
    let known = near.find(|known| is_like(known, &path))?;
    let root = known.match_indices('\\').nth(1);
    let root = root.map_or("", |(end, _)| &known[..end]);
    let user = path.strip_prefix(r"\users\");
    let user = user.and_then(|rest| rest.split('\\').next()).unwrap_or("");
    Some(format!("{drive}:{root} {user} {}", file_name(known)))
}

/// Whether a name can be the start of one that is longer than Prefetch keeps.
fn is_cut(known: &str, name: &str) -> bool {
    let dot = name.rfind('.').unwrap_or(name.len());
    let (start, end) = name.split_at(dot);
    let is_start = end.is_empty() || ".exe".starts_with(end) && end.len() < 4;
    name.len() > 20 && is_start && is_like(known, &format!("{start}.exe"))
        || name.len() == KEPT
            && known.split_once('~').is_some_and(|(before, _)| {
                let version = name.strip_prefix(before);
                before.starts_with(name) || version.is_some_and(|version| is_like("~", version))
            })
}

/// The services of updaters: their program, and their name.
const SERVICES: [(&str, &str); 16] = [
    ("updater.exe", "googleupdaterservice~"),
    ("updater.exe", "googleupdaterinternalservice~"),
    ("updater.exe", "googleupdater service ~"),
    ("updater.exe", "googleupdater internalservice ~"),
    (
        "updater.exe",
        "googleupdater service ~ (googleupdaterservice~)",
    ),
    (
        "updater.exe",
        "googleupdater internalservice ~ (googleupdaterinternalservice~)",
    ),
    (
        "updater.exe",
        "google updater service (googleupdaterservice~)",
    ),
    (
        "updater.exe",
        "google updater internal service (googleupdaterinternalservice~)",
    ),
    ("microsoftedgeupdate.exe", "edgeupdate"),
    ("microsoftedgeupdate.exe", "edgeupdatem"),
    (
        "microsoftedgeupdate.exe",
        "microsoft edge update service (edgeupdate)",
    ),
    (
        "microsoftedgeupdate.exe",
        "microsoft edge update service (edgeupdatem)",
    ),
    ("googleupdate.exe", "gupdate"),
    ("googleupdate.exe", "gupdatem"),
    ("googleupdate.exe", "google update service (gupdate)"),
    ("googleupdate.exe", "google update service (gupdatem)"),
];

/// [`updater`] for a service, which needs the name of its service, too.
pub(super) fn updater_of(service: &str, image: &str) -> Option<String> {
    let service = service.to_lowercase();
    let program = file_name(image).to_lowercase();
    let is_named = |(known, name): &(&str, &str)| *known == program && is_like(name, &service);
    if SERVICES.iter().any(is_named) {
        updater(image)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_updater_is_known_by_its_whole_path() {
        let guid = "0e8fb44c-6aab-4c11-b676-5e35e7c6dbc5";
        for known in [
            format!(r"C:\Windows\Temp\{guid}\DismHost.exe"),
            format!(r"C:\Windows\Temp\{{{guid}}}\.cr\VC_redist.x64.exe"),
            format!(r"C:\Users\ADMINI~1\AppData\Local\Temp\{guid}\dismhost.exe"),
            r"C:\Program Files (x86)\Google\GoogleUpdater\126.0.6441.0\updater.exe".into(),
            r"C:\Windows\SoftwareDistribution\Download\Install\AM_Delta_Patch_1.423.265.0.exe"
                .into(),
            r"%SystemRoot%\System32\MRT.exe".into(),
            "DISMHOST.EXE".into(),
            "AM_DELTA_PATCH_1.415.17.0.EX".into(),
            "MICROSOFTEDGEUPDATESETUP_X86_".into(),
        ] {
            assert!(updater(&known).is_some(), "{known}");
        }
        for other in [
            r"C:\Users\Public\DismHost.exe".into(),
            format!(r"C:\Users\Public\AppData\Local\Temp\{guid}\dismhost.exe"),
            format!(r"C:\Users\..\AppData\Local\Temp\{guid}\dismhost.exe"),
            r"C:\Windows\Temp\#\dismhost.exe".into(),
            format!(r"C:\Windows\Temp\{guid}\x\dismhost.exe"),
            format!(r"C:\x\Windows\Temp\{guid}\dismhost.exe"),
            r"C:\Program Files (x86)\Google\GoogleUpdater\evil\updater.exe".into(),
            r"C:\Windows\SoftwareDistribution\Download\Install\AM_Delta_Patch_.exe".into(),
            r"C:\Windows\SoftwareDistribution\Download\Install\AM_Delta_Patch_kit.exe".into(),
            "UPDATER.EXE".into(),
            "SETUP.EXE".into(),
            "AM_DELTA_EVIL.EXE".into(),
            "MICROSOFTEDGEUPDATEEVIL.EXE".into(),
            "evil.exe".into(),
            String::new(),
        ] {
            assert_eq!(updater(&other), None, "{other}");
        }
    }
}
