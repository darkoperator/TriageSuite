# triage-registry test fixtures

## UnicodeValueNames

- Source: Eric Zimmerman's Registry library, `Registry.Test/Hives/UnicodeValueNames`,
  tag 2026.10.1 (commit de0bdbbea699637fe0e7b519c9f7fc07aafb173a). MIT licence,
  Copyright (c) 2015 Eric Zimmerman.
- Copied verbatim on 2026-10-24; never hand-edit it.
- SHA-256: `f6329fcd53d89e52835fa4ee825f7b3aba2cf861bb876b7a51965cf076dcb5d6`
- An 8 KiB hive saved with reg.exe. Root key `ApUnicodeValueNames`, subkey
  `日本語キー`, whose values `値の名前`, `中文名称`, `Полиморфизм` and `Abc値` are
  stored in UTF-16LE without the compressed-name flag. The first three have no
  0x00 byte in that form. `値の名前` holds the REG_SZ `データ`.
- Used by `allocated_vk_non_ascii_flag_is_authoritative` in
  `tests/notatin_semantics.rs`, matching the upstream test
  `ShouldReadUnicodeValueNamesWithoutLatinCharacters`.
