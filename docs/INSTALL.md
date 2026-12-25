# Installing TriageSuite

- [Windows](#windows)
- [macOS](#macos)
- [Hayabusa and Takajo](#hayabusa-and-takajo)
- [Machines without a network](#machines-without-a-network)
- [Older copies on `PATH`](#older-copies-on-path)
- [Building the installers](#building-the-installers)

The installers are on the [releases page](https://github.com/darkoperator/TriageSuite/releases), each
with a `.sha256` file beside it. They are for Windows x64 and for Macs with Apple silicon. For other
systems use the release archives, which hold the command-line tools without OxideLens.

Both installers put 20 programs on `PATH`: `TriageSuite`, the 18 parsers and `oxidelens`, the command
line of OxideLens. OxideLens itself finds the installed `TriageSuite` without being told where it is.
A path chosen in its Settings before is kept; Settings then offers **Use installed**.

## Windows

Run `TriageSuite-<version>-windows-x64-setup.exe`. It needs administrator rights and installs for all
users.

The installer is not signed, so SmartScreen may stop it with "Windows protected your PC": choose
**More info**, then **Run anyway**. To check the file first, compare its SHA-256 with the `.sha256` file:

```powershell
Get-FileHash .\TriageSuite-0.4.0-windows-x64-setup.exe
```

`setup.exe /S` installs without showing anything.

### What goes where

| What | Where |
|---|---|
| OxideLens | `C:\Program Files\TriageSuite\OxideLens.exe`, and **OxideLens** in the Start menu |
| The command-line programs | `C:\Program Files\TriageSuite\bin`, which is added to the end of the system `PATH` |
| Documentation, `triage.example.toml`, licences | `C:\Program Files\TriageSuite` |
| Hayabusa and Takajo | `%LOCALAPPDATA%\TriageSuite\tools`, for the user who installs |

- The programs have a folder of their own because Windows takes `OxideLens.exe`, the app, and
  `oxidelens.exe`, the command line, for the same name.
- Terminals that were open during the install do not see the new `PATH`. Open a new one.
- The last page offers a desktop shortcut. A silent install always makes one.
- If the Start menu already has an **OxideLens** that starts something else, it is left alone and the
  new entry is called **TriageSuite**.

### WebView2

OxideLens needs Microsoft's WebView2 runtime, which Windows 11 has. If it is missing, the installer
downloads and installs it from Microsoft. If that fails, **the installer stops and installs nothing**, the
command-line programs included; see [Machines without a network](#machines-without-a-network).

### Upgrading

Close OxideLens and run the newer installer. It asks whether to uninstall the old version first; if you
keep the folder, either answer works. Your OxideLens settings stay, `PATH` does not get a second entry, and
Hayabusa and Takajo are updated if there are newer releases.

**To change the folder, uninstall the old version first.** Without that, the new folder takes the place of
the old one on `PATH`, and the shortcuts start the new OxideLens, but the old files stay. The installer says
which folder that is. Delete those files by hand, and do not run the `uninstall.exe` among them: it would
take the new install out of **Installed apps**.

### Uninstalling

Use **Settings > Apps > Installed apps > TriageSuite**, or run `C:\Program Files\TriageSuite\uninstall.exe`
(`/S` for no questions). If OxideLens is running, it asks before closing it, and cancelling there changes
nothing. With `/S` it closes OxideLens without asking.

It removes the program files, the shortcuts and its own `PATH` entry. It keeps:

- Hayabusa and Takajo, in `%LOCALAPPDATA%\TriageSuite\tools`;
- OxideLens settings, in `%APPDATA%\dev.triagesuite.oxidelens`, unless you tick **Delete the application
  data**;
- cases and outputs, wherever you put them.

## macOS

Open `TriageSuite-<version>-macos-arm64.pkg`. It needs macOS 11 or later and an administrator's password.
The package is signed and notarized.

To install from a terminal: `sudo installer -pkg TriageSuite-<version>-macos-arm64.pkg -target /`

### What goes where

| What | Where |
|---|---|
| OxideLens | `/Applications/OxideLens.app` |
| The command-line programs | `/usr/local/triagesuite/bin`, put on `PATH` by `/etc/paths.d/triagesuite` |
| Documentation, `triage.example.toml`, licences, `uninstall.sh` | `/usr/local/triagesuite` |
| Hayabusa and Takajo | `~/Library/Application Support/TriageSuite/tools`, for the user signed in at the screen |

Open a new terminal window to get the new `PATH`.

### Upgrading

Quit OxideLens and open the newer package. OxideLens settings stay, and Hayabusa and Takajo are updated
if there are newer releases.

### Uninstalling

Quit OxideLens, then:

```bash
sudo /usr/local/triagesuite/uninstall.sh
```

It removes the app, `/usr/local/triagesuite`, the `PATH` file and the package's receipts, and lists what it
keeps: Hayabusa and Takajo, OxideLens settings, cases and outputs.

## Hayabusa and Takajo

The installers do not contain these two. As the last step they run `TriageSuite tools install`, which
downloads both from Yamato Security's GitHub releases. This may take a few minutes and is stopped after
10. If it fails or is stopped, everything else is still installed.

They go into the folder of one user, so the step is skipped when that would not be you:

- **Windows:** the installer runs as another user than the one signed in, for example because you gave an
  administrator's password for another account, or because a management tool runs it.
- **macOS:** nobody is signed in at the screen, as in a remote install.

**Takajo on Windows needs the Microsoft Visual C++ runtime**, which a new Windows does not have. Without it
Takajo is not installed, although Hayabusa is. The installer's details, and `TriageSuite tools install`, then
say `takajo-<version>-win-x64.exe does not start (0xc0000135): the Microsoft Visual C++ runtime is missing`.
Install the runtime from <https://aka.ms/vs/17/release/vc_redist.x64.exe>, and then run
`TriageSuite tools install` again.

To see whether they are there:

```bash
TriageSuite tools status
```

`(managed install)` after a version means that TriageSuite installed it. If they are missing, do one of these
as the user who will use them:

- run `TriageSuite tools install`;
- in OxideLens, open a case, then **Settings** (the gear), and choose **Install** under *Processing*. The button
  reads **Update** if one of the two is there already.

What the installer said is in its details window on Windows and in
`/var/log/install.log` on macOS. A silent install on Windows keeps no log, so use `tools status` there.

The folder is per user: anyone else who uses the machine runs `tools install` once for themselves.
[`TriageSuite tools`](tools/TriageSuite.md#triagesuite-tools) has the details: updating, detection rules,
proxies and other folders.

## Machines without a network

The installer works without a network, except on a Windows machine without WebView2. There, first
install the *Evergreen Standalone Installer* (x64) from
<https://developer.microsoft.com/microsoft-edge/webview2/>, then TriageSuite.

On Windows, take the Visual C++ Redistributable along too if the machine does not have it: Takajo
[needs it](#hayabusa-and-takajo).

Hayabusa and Takajo cannot be downloaded, so the installer says they were not installed. Download their
release zips elsewhere, and then:

```bash
TriageSuite tools install --from hayabusa-4.5.2-win-x64.zip --from takajo-2.17.0-win-x64.zip
```

[Installing without a network](tools/TriageSuite.md#installing-without-a-network) says which zips to
take for each system. OxideLens does the same with **Import zips…** in Settings.

## Older copies on `PATH`

The installers do not remove a TriageSuite that you put on `PATH` yourself. If it comes before the
installed one, a new terminal starts the old one. The installer warns about this in its details window or
log: `Another TriageSuite comes first on PATH: <path>`.

To see which copies there are, the first one being the one that runs:

| System | Command |
|---|---|
| Windows | `where.exe TriageSuite` |
| macOS | `which -a TriageSuite` |

Remove the old copy, or take its folder off `PATH`. On Windows the system `PATH` comes before the
user's.

## Building the installers

Each script builds everything, reads the version from `Cargo.toml`, and writes the installer and its
`.sha256` into `dist/`. Both need Rust, node with npm, and `cargo about`:

```bash
cargo install cargo-about --locked --features cli
```

`cargo about` collects the licences of the dependencies. A dependency under a licence that `about.toml` does
not accept stops the build.

### Windows

In Git Bash, with Rust's MSVC toolchain:

```bash
scripts/build-installer-windows.sh
```

The first build downloads NSIS, through Tauri.

### macOS

On a Mac with Apple silicon, with Xcode's command line tools and rustup. To try it out:

```bash
scripts/build-installer-macos.sh --unsigned
```

This writes `TriageSuite-<version>-macos-arm64-unsigned.pkg`, for your own Mac only. A build to give to
others is signed and notarized. It reads three variables, and stops if one is missing:

| Variable | What it holds |
|---|---|
| `TRIAGE_SIGN_APP_IDENTITY` | the name of the *Developer ID Application* certificate in the keychain |
| `TRIAGE_SIGN_INSTALLER_IDENTITY` | the name of the *Developer ID Installer* certificate |
| `TRIAGE_NOTARY_PROFILE` | the profile that `xcrun notarytool store-credentials` saved in the keychain |

Set them in the shell only, never in a file of the repository. Then:

```bash
scripts/build-installer-macos.sh
```

Work through [installer/macos/CHECKLIST.md](https://github.com/darkoperator/TriageSuite/blob/main/installer/macos/CHECKLIST.md) before giving a package to
anyone.
