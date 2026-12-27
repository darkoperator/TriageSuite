# AppCompatCache sample blobs and their oracle

The `.bin` files are the raw `AppCompatCache` values that upstream ships as
`AppCompatCacheParserTest/TestFiles` in AppCompatCacheParser
(https://github.com/EricZimmerman/AppCompatCacheParser), copyright Eric
Zimmerman, MIT licence. They are copied unchanged.

Each `.jsonl` is what the AppCompatCache library, built from source ref
**AppCompatCacheParser 2026.10.3** (EZ Tools 2026.10), reads from the blob of the same name:
`new AppCompatCache(bytes, 1, is32)` with the hint below. The first line is
`{"os", "entries", "errors"}`; every later line is one entry
`{"position", "path", "modified", "executed", "path_size"}`, with `modified`
formatted `yyyy-MM-dd HH:mm:ss.fffffff` (UTC) or `""`.

| Blob | is32 hint |
|---|---|
| WinXPx86 | true |
| Win2k8Standard | false |
| win7x86 | true |
| win7x64 | false |
| Win80 | false |
| Win81 | false |
| Win10 | false |
| Win10Creators | false |

Generated 2026-10-25 with a small harness over the library. Do not hand-edit these files.
