# DuckDB 1.5 case fixture

`ws01.case.duckdb` and its data folder `ws01.case.data/` are a small
synthetic case (hosts `WS01` and `SRV01`, domain `acme.local`) written by
the engine on DuckDB 1.5.5 (`duckdb = "=1.10505.0"`, the pin before the
move to DuckDB 2.0). It holds one run (the `oxl_fixtures::two_hosts` run, its
Parquet-backed sources in the data folder), one loose CSV (`fw.csv`, a
table-backed source), and one mark, one tag and one note on a WS01 logon row.

Its database header's storage version number is **64**
(`common::storage_header`, pinned as `DUCKDB15_STORAGE`).

It exists so that a later build can prove it opens, and changes, a case an
older build wrote, without converting it. Do not regenerate it on a newer
DuckDB: that would make the fixture a case that build wrote.

To regenerate it, on a checkout that bundles DuckDB 1.5.5, from `oxidelens/`,
remove the fixture's case file and data folder and run (paths are examples):

    OXL_FIXTURE_WORK='C:\w\fx' OXL_FIXTURE_OUT=<absolute fixture folder> \
    TMP='C:\w\tmp' TEMP='C:\w\tmp' \
      cargo test -p oxl-engine --test duckdb15_case make_duckdb15_fixture -- --ignored

The case records the paths of what it loaded and of its data folder, and
this folder is checked in to a public repository. So the generator copies
every input under `OXL_FIXTURE_WORK` (an empty, neutral path with no user
name in it), builds the case there and copies only the case and its data
folder to `OXL_FIXTURE_OUT`; set `TMP` and `TEMP` neutral as well. The
test `fixture_holds_no_local_paths` fails if any file holds a user or
temp path. `OXL_FIXTURE_OUT` is resolved from the crate directory, so give
an absolute path.

The case records the absolute path of its
data folder, so a copy elsewhere is a moved case and needs one read-write
open before a read-only one (`common::duckdb15_copy` does that).
