# The demo capture

`WEB01-collection.zip` is the evidence the walkthrough uses. It was made in the lab this folder builds, on
2026-12-27 (UTC). It is not in the repository.

| | |
|---|---|
| SHA-256 | `877bfb5766b3119569e9b81708b8b79ed98fa31985b7947f58f788b35300cf6a` |
| Size | 525,255,089 bytes, 1,040 files |
| Collected with | Velociraptor 0.74.5, the configuration in `collector/` |
| Attack | 01:22:48 to 01:24:59 UTC |
| Persistence task ran | 01:40:43 UTC, when `webadmin` signed in |

## Collection metadata

The seven files at the top level:

| File | Bytes | Host and client fields |
|---|---:|---|
| `client_info.json` | 711 | `"Hostname": "WEB01"`, `"Fqdn": "WEB01.acme.local"`, `"HostID": "2d6d8bd0-a81f-4039-b340-f7e263c514ad"` |
| `collection_context.json` | 4,733 | no hostname or client id; `"session_id": "F.DCO6PNVA5MAMQ"` |
| `requests.json` | 396,075 | no hostname or client id; the same session id |
| `log.json` | 739,885 | none |
| `log.json.index` | 28,408 | none |
| `uploads.json` | 354,563 | none |
| `uploads.json.index` | 7,784 | none |

No file has a client id, because the collector is an offline one. `client_info.json` also gives the platform,
Microsoft Windows Server 2025 Datacenter Evaluation.

## Contents

| Folder | Files | MB | What it is |
|---|---:|---:|---|
| (top level) | 7 | 1.5 | Velociraptor's metadata and log |
| `results` | 60 | 8.2 | processes, services, connections, drivers and DLLs, as CSV and JSON |
| `uploads/ntfs` | 7 | 197.7 | `$MFT`, `$LogFile`, `$UsnJrnl` and other NTFS files |
| `C:/Windows/System32/winevt` | 371 | 38.2 | event logs |
| `C:/Windows/System32/config` | 27 | 118.4 | registry hives, including SAM and SECURITY |
| `C:/Windows/System32/wbem` | 5 | 30.4 | WMI repository |
| `C:/Windows/System32/LogFiles` | 10 | 22.4 | User Access Logging database |
| `C:/Windows/System32/Tasks` | 194 | 0.6 | scheduled tasks |
| `C:/Windows/System32/sru` | 9 | 1.1 | SRUM |
| `C:/Windows/Prefetch` | 94 | 1.0 | Prefetch, `SVCH0ST.EXE` included |
| `C:/Windows/AppCompat` | 3 | 0.2 | Amcache, `svch0st.exe` included |
| `C:/Windows/ServiceProfiles` | 7 | 0.8 | service account registry hives |
| `C:/inetpub/logs` | 1 | 0.0 | the IIS log, 216 lines |
| `C:/ProgramData/Microsoft` | 15 | 3.9 | Windows application data |
| `C:/ProgramData/ssh` | 4 | 0.0 | WEB01's SSH settings and private host keys |
| `C:/Users` | 226 | 100.5 | registry hives and browser data of the lab's accounts |

The SAM hive holds the password hashes of WEB01's accounts, and the `ssh` folder its private host keys. Both belong
to this disposable VM alone and open nothing else.

## Checks

- `scan-identifiers.mjs` finds none of the host's names, SID or MAC addresses, nor the network's public address, with
  the lists made before and after staging. It cannot read inside the 94 compressed Prefetch files.
- It finds none of the lab's generated passwords either.
- `TriageSuite validate` accepts it, as host `WEB01`.
