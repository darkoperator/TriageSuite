# Third-party notices

TriageSuite is released under the MIT License (see [LICENSE](LICENSE)). It includes
material from the projects below, each used under its own license. All of them are
compatible with MIT; the notices here are the ones those licenses ask to be kept with
copies of the software.

## Eric Zimmerman's tools — MIT

TriageSuite's parsers aim for output compatible with Eric Zimmerman's forensic tools,
and parts of their parsing logic, output formats and reference data are derived from
the source of the projects below (<https://github.com/EricZimmerman>). Each project
is released under the MIT License, whose full text follows the table; the copyright
lines are reproduced exactly as each project's license file gives them.

| Project | Used for | Copyright line |
|---|---|---|
| AmcacheParser | AmcacheTriage | Copyright (c) 2015 Eric Zimmerman |
| AppCompatCacheParser | AppCompatTriage | Copyright (c) 2015 Eric Zimmerman |
| evtx (EvtxECmd) | EvtxTriage, `resources/evtx-maps/` | Copyright (c) Eric R. Zimmerman 2027 |
| ExtensionBlocks | shell-item extension blocks (LETriage, RETriage) | Copyright (c) Eric R. Zimmerman 2027 |
| GuidMapping | `triage-guidmap`, `triage-shellitems/resources/guid_to_name.txt` | Copyright (c) 2026 Eric Zimmerman |
| JLECmd | JLETriage | Copyright (c) 2016 Eric |
| JumpList | `triage-jumplist`, `resources/jumplist/AppIDs.txt` | Copyright (c) Eric R. Zimmerman 2027 |
| LECmd | LETriage, `resources/lnk/MACs.txt` | Copyright (c) Eric R. Zimmerman 2027 |
| Lnk | `triage-lnk` | Copyright (c) Eric R. Zimmerman 2027 |
| MFT | `triage-mft` | Copyright (c) 2018 Eric Zimmerman |
| MFTECmd | MFTriage | Copyright (c) 2018 Eric Zimmerman |
| PECmd | PETriage | Copyright (c) 2018 Eric |
| Prefetch | `triage-prefetch` | Copyright (c) 2016 Eric |
| RBCmd | RBTriage | Copyright (c) 2021 Eric |
| RecentFileCacheParser | RecentFileCacheTriage | Copyright (c) 2018 Eric |
| RECmd | RETriage, `resources/registry/DFIRBatch.reb` | Copyright (c) Eric R. Zimmerman 2027 |
| Registry | `triage-registry` | Copyright (c) 2015 Eric Zimmerman |
| RegistryPlugins | RETriage plugins | Copyright (c) Eric R. Zimmerman 2027 |
| SQLECmd | SQLETriage, `resources/sqlite-maps/` | Copyright (c) 2021 Eric Zimmerman |
| Srum (SrumECmd) | SrumETriage | Copyright (c) 2021 Eric Zimmerman |
| Sum (SumECmd) | SumETriage | Copyright (c) 2021 Eric Zimmerman |
| WxTCmd | WxTTriage | Copyright (c) Eric R. Zimmerman 2027 |

The event-log maps (`resources/evtx-maps/`), SQLite maps (`resources/sqlite-maps/`) and
the `DFIRBatch.reb` RECmd batch file are community contributions to those
repositories. Each file keeps its own `Author:` line, and is distributed here under the
license of the repository it came from.

Two test-fixture sets are copied unchanged from those projects' own test data. Each
directory's README names its source:
`crates/triage-appcompat/tests/fixtures/samples/*.bin` (AppCompatCacheParser's
`AppCompatCacheParserTest/TestFiles`) and
`crates/triage-registry/tests/fixtures/UnicodeValueNames` (Registry's
`Registry.Test/Hives`).

```
The MIT License (MIT)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## LOLDrivers and LOLRMM — Apache-2.0

`crates/lol-triage/refdata/loldrivers_refs.json` and `lolrmm_refs.json` are snapshots
of the [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) and
[LOLRMM](https://github.com/magicsword-io/LOLRMM) projects (MagicSword). They are
modified: each entry is reduced to the fields LolTriage matches on. Both projects are
licensed under the Apache License, Version 2.0; its full text is in
[LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt).

## ese_parser — Apache-2.0

`triage-ese` depends on `ese_parser_lib`, from a fork
(<https://github.com/darkoperator/ese_parser>) of Stroz Friedberg's
[ese_parser](https://github.com/strozfriedberg/ese_parser), licensed under the Apache
License, Version 2.0 ([LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt)).

## Rust and npm dependencies

The installers carry the license text of every Rust crate, npm package, vendored crate and
bundled Sigma rule set they ship, written by `scripts/third-party-notices.sh`.
