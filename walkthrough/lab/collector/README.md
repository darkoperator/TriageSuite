# Collector configuration

The capture is made with a Velociraptor 0.74.5 offline collector.

- `collector.json` is the configuration embedded in the collector.
- `artifacts.txt` lists the artifacts it collects, one per line.

The collector itself is not in the repository. To make an equal one, build an offline collector for Windows in
Velociraptor with these artifacts and the parameters in `collector.json`, CSV output and no encryption.
`Custom.Triage.SystemOverview` is defined in `collector.json`.

## What it collects from WEB01

| Evidence | Collected by | What it shows |
|---|---|---|
| IIS logs | `Windows.KapeFiles.Targets`, `ServerTriage` | recon, directory brute force and webshell requests |
| Security event log | `Windows.KapeFiles.Targets`, `KapeTriage` | failed and successful logons, processes with command lines, the new scheduled task |
| System event log | the same | service activity |
| `Microsoft-Windows-TaskScheduler/Operational` event log | the same | the tasks that ran the tool and the persistence task |
| Prefetch | the same | `svch0st.exe` ran |
| Amcache and its logs | the same | the tool's path and hash |

## What it must not collect

No ARP cache and no memory image. The host reaches WEB01 over SSH, so both hold the MAC address of the host's
adapter, which must not be in the capture (see `../README.md`).

`../collector.test.mjs` checks all of this. This repository is public: the configuration must never hold an upload
target, credentials, a server address, a certificate or an organization name.
