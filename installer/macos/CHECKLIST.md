# macOS package checklist

Run on an Apple silicon Mac, from the root of the repository, before the package is given to
anyone. Under each command is what to expect; `...` stands for text that varies. If something
differs, stop there: later steps build on earlier ones.

Installing replaces `/Applications/OxideLens.app` and everything in `/usr/local/triagesuite`. If you
have your own things there, move them first.

- [Once per Mac](#once-per-mac)
- [1. The unsigned build](#1-the-unsigned-build)
- [2. The signed build](#2-the-signed-build)
- [3. Install it](#3-install-it)
- [4. What was installed](#4-what-was-installed)
- [5. Hayabusa and Takajo](#5-hayabusa-and-takajo)
- [6. OxideLens](#6-oxidelens)
- [7. Install over an existing install](#7-install-over-an-existing-install)
- [8. Without a network, and with nobody signed in](#8-without-a-network-and-with-nobody-signed-in)
- [9. Uninstall](#9-uninstall)

## Once per Mac

```bash
xcode-select -p
rustup --version
npm --version
cargo about --version
```

Each prints a path or a version. For a missing `cargo about`:
`cargo install cargo-about --locked --features cli`.

The signed build needs two certificates in the keychain:

```bash
security find-identity -v
```

> The list has a `Developer ID Application: ...` and a `Developer ID Installer: ...`.

It also needs a notary profile. This asks for the Apple ID, the team ID and an app-specific
password, and saves them in the keychain under a name you pick:

```bash
xcrun notarytool store-credentials
```

> `Credentials saved to Keychain.`

## 1. The unsigned build

```bash
bash installer/macos/test-postinstall.sh
```

> `postinstall: all passed`

```bash
scripts/build-installer-macos.sh --unsigned
```

> The last line is `==> done: dist/TriageSuite-0.5.0-macos-arm64-unsigned.pkg (...) and its .sha256`.

```bash
(cd dist && shasum -a 256 -c TriageSuite-0.5.0-macos-arm64-unsigned.pkg.sha256)
```

> `TriageSuite-0.5.0-macos-arm64-unsigned.pkg: OK`

```bash
rm -rf /tmp/triage-pkg
pkgutil --expand-full dist/TriageSuite-0.5.0-macos-arm64-unsigned.pkg /tmp/triage-pkg
ls /tmp/triage-pkg
```

> `Distribution`, `Resources`, `cli.pkg` and `oxidelens.pkg`.

```bash
ls /tmp/triage-pkg/cli.pkg/Payload/usr/local/triagesuite/bin | wc -l
cat /tmp/triage-pkg/cli.pkg/Payload/private/etc/paths.d/triagesuite
grep -c '<relocate>' /tmp/triage-pkg/oxidelens.pkg/PackageInfo
```

> `22`, then `/usr/local/triagesuite/bin`, then `0`. Anything but 0 means the Installer may put the
> app somewhere else than `/Applications`.

## 2. The signed build

Put your own names in. Set them in the shell only: they do not belong in a file of this repository.

```bash
export TRIAGE_SIGN_APP_IDENTITY="Developer ID Application: ..."
export TRIAGE_SIGN_INSTALLER_IDENTITY="Developer ID Installer: ..."
export TRIAGE_NOTARY_PROFILE="..."
scripts/build-installer-macos.sh
```

> macOS may ask to let `codesign` and `productbuild` use the keys. Notarizing prints
> `status: Accepted`, stapling prints `The staple and validate action worked!`, and the last line is
> `==> done: dist/TriageSuite-0.5.0-macos-arm64.pkg (...) and its .sha256`.

If the status is `Invalid`, Apple's reasons are in the log, under the `id` it printed:

```bash
xcrun notarytool log <id> --keychain-profile "$TRIAGE_NOTARY_PROFILE"
```

Check the package:

```bash
PKG=dist/TriageSuite-0.5.0-macos-arm64.pkg
pkgutil --check-signature "$PKG"
xcrun stapler validate "$PKG"
spctl --assess --type install -vv "$PKG"
```

> - `Status: signed by a developer certificate issued by Apple for distribution`, and
>   `Notarization: trusted by the Apple notary service`
> - `The validate action worked!`
> - `...: accepted` and `source=Notarized Developer ID`

## 3. Install it

Note the permissions of the shared folders, to compare afterwards:

```bash
stat -f '%Sp %Su:%Sg %N' /Applications /usr/local /private/etc /private/etc/paths.d | tee /tmp/triage-before
```

> One line for each folder. `/usr/local` may not exist yet, which is fine.

To test as a downloader would, mark the package as downloaded, then open it:

```bash
xattr -w com.apple.quarantine "0081;00000000;Safari;" dist/TriageSuite-0.5.0-macos-arm64.pkg
open dist/TriageSuite-0.5.0-macos-arm64.pkg
```

Look at:

- [ ] The Installer opens with no warning about an unknown developer.
- [ ] The title is **Install TriageSuite 0.5.0**.
- [ ] The welcome page can be read in light and in dark mode.
- [ ] The licence page starts with `MIT License` and scrolls to the end of the third-party notices.
      Names with accents and the © sign are not garbled.
- [ ] There is no page to choose components or a disk.
- [ ] It ends with **The installation was successful**. The last step downloads Hayabusa and Takajo,
      and may take up to 10 minutes.

## 4. What was installed

```bash
stat -f '%Sp %Su:%Sg %N' /Applications /usr/local /private/etc /private/etc/paths.d | diff /tmp/triage-before -
```

> Nothing, or only a line for a `/usr/local` that was not there before.

```bash
codesign --verify --deep --strict --verbose=2 /Applications/OxideLens.app
codesign -dvv /Applications/OxideLens.app 2>&1 | grep -E 'Authority=Developer|Timestamp|flags'
spctl --assess --type execute -vv /Applications/OxideLens.app
```

> - `valid on disk` and `satisfies its Designated Requirement`
> - `flags=0x10000(runtime)`, `Authority=Developer ID Application: ...` and a `Timestamp=...`.
>   A `Signed Time=` in its place means there is no secure timestamp.
> - `accepted` and `source=Notarized Developer ID`

```bash
ls /usr/local/triagesuite /usr/local/triagesuite/docs /usr/local/triagesuite/docs/tools
ls -l /usr/local/triagesuite/bin /usr/local/triagesuite/uninstall.sh
```

> - `LICENSE`, `LICENSES`, `NOTICE`, `README.md`, `THIRD-PARTY-NOTICES.txt`, `THIRD_PARTY_NOTICES.md`,
>   `bin`, `docs`, `skills`, `triage.example.toml` and `uninstall.sh`; `DuckDB.md`, `INSTALL.md`,
>   `WALKTHROUGH.md`, `media` and `tools` in `docs`; one
>   `.md` page for each tool in `docs/tools`
> - 22 programs, and all of them and `uninstall.sh` are `-rwxr-xr-x ... root wheel`

```bash
for f in /usr/local/triagesuite/bin/*; do codesign --verify --strict "$f" || echo "BAD $f"; done
```

> Nothing.

In a **new** Terminal window:

```bash
which -a TriageSuite
TriageSuite --version
which oxidelens
```

> `/usr/local/triagesuite/bin/TriageSuite`, `TriageSuite 0.5.0` and
> `/usr/local/triagesuite/bin/oxidelens`. If `which -a` lists another copy first, that is one you
> installed earlier; the package leaves it alone.

## 5. Hayabusa and Takajo

```bash
grep -E 'TriageSuite|Hayabusa|Takajo' /var/log/install.log | tail -20
```

> `TriageSuite: installing Hayabusa and Takajo for <you>.` and later
> `Hayabusa and Takajo installed.` If another copy of TriageSuite comes first on `PATH`, there is
> also `Another TriageSuite comes first on PATH: ...`.

```bash
TriageSuite tools status
ls -ld "$HOME/Library/Application Support/TriageSuite/tools"
sudo ls -d "/var/root/Library/Application Support/TriageSuite"
```

> - `hayabusa <version> (managed install): ...` and `takajo <version> (managed install): ...`
> - the folder belongs to you, not to `root`
> - `No such file or directory`: nothing went to root's folder

## 6. OxideLens

```bash
open -a /Applications/OxideLens.app
```

- [ ] It opens with no Gatekeeper prompt, and has its icon in the Dock.
- [ ] If no TriageSuite was ever chosen in Settings, Settings shows
      `found: /usr/local/triagesuite/bin/TriageSuite (installed), TriageSuite 0.5.0`.
- [ ] If one was chosen before, Settings still shows that one, and offers **Use installed**.
- [ ] Settings shows Hayabusa and Takajo as installed.

## 7. Install over an existing install

Leave everything installed, and quit OxideLens.

```bash
sudo installer -pkg dist/TriageSuite-0.5.0-macos-arm64.pkg -target /
```

> `installer: The upgrade was successful.` (or `The install was successful.`)

```bash
cat /etc/paths.d/triagesuite
ls -d /Applications/OxideLens*
find target/installer/macos/tauri-target -name OxideLens.app -newer dist/TriageSuite-0.5.0-macos-arm64.pkg
```

> One line, `/usr/local/triagesuite/bin`; only `/Applications/OxideLens.app`; and nothing: the copy in
> the build folder was not touched.

In a new Terminal window, `which -a TriageSuite` lists `/usr/local/triagesuite/bin/TriageSuite` once.
OxideLens keeps its settings.

## 8. Without a network, and with nobody signed in

Turn Wi-Fi off and unplug any network cable. Then:

```bash
sudo installer -pkg dist/TriageSuite-0.5.0-macos-arm64.pkg -target /
grep -E 'Hayabusa and Takajo|Update them later' /var/log/install.log | tail -2
```

> The installation is successful all the same. Both tools are there from step 5, so the log has
> `Hayabusa and Takajo are installed, but may not be up to date` with the reason, and
> `Update them later from OxideLens Settings, ...`.

To see what it says when they are not there, move the tools folder aside and install again:

```bash
mv ~/Library/Application\ Support/TriageSuite/tools ~/Library/Application\ Support/TriageSuite/tools.aside
sudo installer -pkg dist/TriageSuite-0.5.0-macos-arm64.pkg -target /
grep -E 'Hayabusa and Takajo|Install them later' /var/log/install.log | tail -2
```

> Successful again. The log has `Hayabusa and Takajo were not installed` with the reason, and
> `Install them later from OxideLens Settings, ...`.

Put the folder back. The failed install may have made a new one, which has no tools in it:

```bash
ls -R ~/Library/Application\ Support/TriageSuite/tools
rm -r ~/Library/Application\ Support/TriageSuite/tools
mv ~/Library/Application\ Support/TriageSuite/tools.aside ~/Library/Application\ Support/TriageSuite/tools
TriageSuite tools status
```

> No Hayabusa or Takajo in the first listing (or `No such file or directory`, and then again from `rm`);
> `(managed install)` after both versions in the last.

Turn the network on again. What a remote install does, without needing one:

```bash
sudo TS_CONSOLE_OWNER=root bash installer/macos/postinstall; echo "exit $?"
```

> `TriageSuite: Hayabusa and Takajo skipped: nobody is signed in at the screen (/dev/console belongs to root).`,
> how to install them later, and `exit 0`.

## 9. Uninstall

Quit OxideLens. First without `sudo`, which must change nothing:

```bash
/usr/local/triagesuite/uninstall.sh; echo "exit $?"
ls -d /Applications/OxideLens.app
```

> `error: run this as root: sudo /usr/local/triagesuite/uninstall.sh`, `exit 1`, and the app is still
> there.

```bash
sudo /usr/local/triagesuite/uninstall.sh; echo "exit $?"
```

> ```
> removed: /Applications/OxideLens.app
> removed: /etc/paths.d/triagesuite
> removed: /usr/local/triagesuite
> removed the receipt: dev.triagesuite.oxidelens
> removed the receipt: dev.triagesuite.cli
>
> Kept, for each user:
> ...
> exit 0
> ```

```bash
ls -d /Applications/OxideLens.app /usr/local/triagesuite /etc/paths.d/triagesuite
pkgutil --pkgs | grep triagesuite
ls /etc/paths.d /usr/local
ls "$HOME/Library/Application Support/TriageSuite/tools"
```

> - `No such file or directory`, three times
> - nothing
> - whatever else was in those two folders is still there
> - Hayabusa and Takajo are still there

In a new Terminal window, `which TriageSuite` finds nothing, or only the copy of your own from step 4.

To leave the package installed, install it again as in step 3.
