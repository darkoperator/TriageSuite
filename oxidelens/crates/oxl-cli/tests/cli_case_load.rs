mod common;

use common::{boundary_of, inner, ox, ox_raw};
use serde_json::json;

fn setup() -> (oxl_fixtures::TempDir, String, String) {
    let d = oxl_fixtures::tempdir().unwrap();
    let p = d
        .path()
        .join("t.case.duckdb")
        .to_string_lossy()
        .into_owned();
    let run = oxl_fixtures::two_hosts(&d.path().join("run"))
        .to_string_lossy()
        .into_owned();
    (d, p, run)
}

/// `needle` occurs in `raw`, and only between the wrapper lines.
fn assert_only_inside(raw: &str, needle: &str) {
    let start = raw.find("<untrusted_data").unwrap();
    let end = raw.rfind("</untrusted_data").unwrap();
    assert!(raw.contains(needle), "{needle} absent from {raw}");
    for (at, _) in raw.match_indices(needle) {
        assert!(at > start && at < end, "{needle} outside the wrapper");
    }
}

#[test]
fn case_new_info_and_load_run() {
    let (_d, p, run) = setup();
    let p = p.as_str();
    assert_eq!(ox(&["case", "new", p, "--name", "IR-1"]).0, 0);
    let (code, v) = ox(&["--case", p, "case", "info"]);
    assert_eq!(
        (code, v["ok"].as_bool(), v["data"]["format"].as_u64()),
        (0, Some(true), Some(7))
    );
    assert_eq!(inner(&v["data"]["untrusted"])["name"], "IR-1");
    let (code, v) = ox(&["--case", p, "load", "run", &run]);
    assert_eq!(
        (
            code,
            v["data"]["source_id"].as_i64().is_some(),
            v["data"]["relations"].as_u64()
        ),
        (0, true, Some(3))
    );
    assert_eq!(
        inner(&v["data"]["untrusted"])["hosts"],
        json!(["SRV01", "WS01"])
    );
}

/// Found on the second real run: removing a source left its space in the
/// file. `case info` says how much is free, and `case compact` writes a
/// copy without it, refusing a path that exists.
#[test]
fn case_info_reports_free_space_and_compact_writes_a_copy() {
    let (d, p, run) = setup();
    let p = p.as_str();
    assert_eq!(ox(&["case", "new", p, "--name", "IR-1"]).0, 0);
    let (_, v) = ox(&["--case", p, "load", "run", &run]);
    let source = v["data"]["source_id"].as_i64().unwrap().to_string();
    assert_eq!(ox(&["--case", p, "source", "remove", &source]).0, 0);
    let (code, v) = ox(&["--case", p, "case", "info"]);
    let (bytes, free) = (
        v["data"]["bytes"].as_u64().unwrap(),
        v["data"]["free_bytes"].as_u64().unwrap(),
    );
    assert!(code == 0 && bytes > 0 && free <= bytes, "{v}");

    let out = d.path().join("copy.case.duckdb");
    let out = out.to_string_lossy();
    let (raw_code, raw) = ox_raw(&["--case", p, "case", "compact", &out]);
    assert_eq!(raw_code, 0, "{raw}");
    assert_only_inside(&raw, "copy.case.duckdb");
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["command"], "case compact");
    assert_eq!(
        v["data"]["bytes_after"].as_u64(),
        Some(std::fs::metadata(out.as_ref()).unwrap().len())
    );
    let (code, v) = ox(&["--case", &out, "sources"]);
    assert_eq!((code, v["data"]["sources"].clone()), (0, json!(1)), "{v}");
    // Never over a file that exists.
    let (code, v) = ox(&["--case", p, "case", "compact", &out]);
    assert_eq!(
        (code, v["error"]["code"].clone()),
        (2, json!("invalid")),
        "{v}"
    );
}

/// Found on the second real run: `--case <path> case new --name <name>`
/// was refused for want of a path, though every other command takes the
/// case from `--case`. `case new` now takes it from there too; a path
/// given to `case new` itself still comes first.
#[test]
fn case_new_takes_its_path_from_the_case_option() {
    let d = oxl_fixtures::tempdir().unwrap();
    let from_option = d.path().join("option.case.duckdb");
    let from_option = from_option.to_string_lossy();
    let (code, v) = ox(&["--case", &from_option, "case", "new", "--name", "IR-1"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(inner(&v["data"]["untrusted"])["path"], from_option.as_ref());
    assert_eq!(ox(&["--case", &from_option, "case", "info"]).0, 0);

    let given = d.path().join("given.case.duckdb");
    let given = given.to_string_lossy();
    let other = d.path().join("other.case.duckdb");
    let other = other.to_string_lossy();
    let (code, v) = ox(&["--case", &other, "case", "new", &given, "--name", "IR-2"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(inner(&v["data"]["untrusted"])["path"], given.as_ref());
    assert!(!std::path::Path::new(other.as_ref()).exists());

    let (code, v) = ox(&["case", "new", "--name", "IR-3"]);
    assert_eq!(
        (code, v["error"]["code"].clone()),
        (2, json!("invalid")),
        "{v}"
    );
}

#[test]
fn load_run_leaves_out_per_channel_copies_unless_asked() {
    let d = oxl_fixtures::tempdir().unwrap();
    for (flag, relations, skipped) in [(None, 1, 2), (Some("--per-channel"), 3, 0)] {
        let p = d
            .path()
            .join(format!("{relations}.case.duckdb"))
            .to_string_lossy()
            .into_owned();
        let run = oxl_fixtures::with_channels(&d.path().join(format!("run{relations}")), true)
            .to_string_lossy()
            .into_owned();
        assert_eq!(ox(&["case", "new", &p, "--name", "C"]).0, 0);
        let mut args = vec!["--case", p.as_str(), "load", "run", run.as_str()];
        args.extend(flag);
        let (raw_code, raw) = ox_raw(&args);
        assert_eq!(raw_code, 0, "{raw}");
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            (
                v["data"]["relations"].as_u64(),
                v["data"]["skipped"].as_u64()
            ),
            (Some(relations), Some(skipped)),
            "{flag:?}: {v}"
        );
        if skipped > 0 {
            // The left-out names carry channel names from the evidence.
            assert_only_inside(&raw, "Individual/Security");
            let list = inner(&v["data"]["untrusted"])["skipped"].clone();
            assert_eq!(list[0]["relation"], "evtxtriage_individual_security");
        }
    }
}

#[test]
fn load_file_and_sources() {
    let (d, p, run) = setup();
    let p = p.as_str();
    ox(&["case", "new", p, "--name", "IR-1"]);
    ox(&["--case", p, "load", "run", &run]);
    let fw = oxl_fixtures::loose_fw_csv(d.path());
    let (code, raw) = ox_raw(&["--case", p, "load", "file", &fw.to_string_lossy()]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["data"]["relations"], 1);
    assert_eq!(
        inner(&v["data"]["untrusted"])["relations"][0]["name"],
        "fw_csv"
    );
    // The relation name is evidence-adjacent: only inside the wrapper.
    let outside = raw.split("<untrusted_data").next().unwrap();
    assert!(!outside.contains("fw_csv"));

    let (code, v) = ox(&["--case", p, "sources"]);
    assert_eq!(code, 0);
    assert_eq!(v["data"]["sources"], 2);
    let list = inner(&v["data"]["untrusted"]);
    let kinds: Vec<_> = list["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["kind"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(kinds, ["run", "file"]);
}

const TRACE_1: &str = "WS01-2026-03-14T101500Z";
const TRACE_2: &str = "WS01-2026-03-15T080000Z";

fn ws01_trace(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    let spec = oxl_fixtures::TraceSpec {
        name,
        lead: "WS01",
        source_times: true,
    };
    oxl_fixtures::trace_folder(dir, spec)
}

/// A list over many relations says, beside each row's id, whether the row is
/// from a trace.
#[test]
fn merged_rows_say_which_are_from_a_trace() {
    let (d, p, run) = setup();
    let p = p.as_str();
    ox(&["case", "new", p, "--name", "IR-1"]);
    let (_, v) = ox(&["--case", p, "load", "run", &run]);
    assert_eq!(v["ok"], json!(true), "{v}");
    let trace = ws01_trace(d.path(), TRACE_1);
    ox(&["--case", p, "load", "trace", &trace.to_string_lossy()]);
    let find = ["--case", p, "find", "svch0st.exe", "--mode", "contains"];
    let (_, v) = ox(&[&find[..], &["--rows"]].concat());
    let list = inner(&v["data"]["untrusted"]);
    let from_trace: Vec<bool> = list["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["relation"].as_str().unwrap().starts_with("trace_"))
        .collect();
    assert!(from_trace.contains(&true) && from_trace.contains(&false));
    assert_eq!(v["data"]["derived"], json!(from_trace));
}

/// `load trace` takes a folder of traces, says by name what it did with
/// each, and leaves one that is in the case alone.
#[test]
fn load_trace_names_what_it_loaded_and_what_was_there() {
    let (d, p, _) = setup();
    let p = p.as_str();
    ox(&["case", "new", p, "--name", "IR-1"]);
    let first = ws01_trace(d.path(), TRACE_1);
    let out = d.path().to_string_lossy().into_owned();
    let (code, raw) = ox_raw(&["--case", p, "load", "trace", &first.to_string_lossy()]);
    assert_eq!(code, 0, "{raw}");
    for name in [TRACE_1, "FS02", "trace_edges"] {
        assert_only_inside(&raw, name);
    }
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        (&v["ok"], &v["command"]),
        (&json!(true), &json!("load trace"))
    );
    let counts = |v: &serde_json::Value| {
        ["loaded", "already", "failed"].map(|k| v["data"][k].as_u64().unwrap())
    };
    assert_eq!(counts(&v), [1, 0, 0]);
    let list = inner(&v["data"]["untrusted"]);
    let loaded = &list["loaded"][0];
    assert_eq!(
        (&loaded["trace"], &loaded["folder"]),
        (&json!(TRACE_1), &json!(TRACE_1))
    );
    assert_eq!(loaded["hosts"], json!(["FS02", "WS01"]));
    assert_eq!(loaded["warnings"], json!(["new to this case: FS02, WS01"]));
    assert_eq!(loaded["relations"].as_array().unwrap().len(), 5);

    // The folder that holds both: one is there, the other loads.
    ws01_trace(d.path(), TRACE_2);
    let (code, v) = ox(&["--case", p, "load", "trace", &out]);
    assert_eq!((code, counts(&v)), (0, [1, 1, 0]), "{v}");
    let list = inner(&v["data"]["untrusted"]);
    assert_eq!(list["already"], json!([TRACE_1]));
    assert_eq!(list["loaded"][0]["trace"], TRACE_2);

    // All there: nothing to do, and no failure.
    let (code, v) = ox(&["--case", p, "load", "trace", &out]);
    assert_eq!((code, counts(&v)), (0, [0, 2, 0]), "{v}");
    assert_eq!(v["ok"], true);
}

/// A trace that cannot be loaded makes the command fail, with the reply that
/// says what did load.
#[test]
fn load_trace_with_one_bad_trace_loads_the_other_and_fails() {
    let (d, p, _) = setup();
    let p = p.as_str();
    ox(&["case", "new", p, "--name", "IR-1"]);
    ws01_trace(d.path(), TRACE_1);
    let bad = ws01_trace(d.path(), TRACE_2);
    std::fs::write(bad.join("trace.json"), "{").unwrap();
    let (code, raw) = ox_raw(&["--case", p, "load", "trace", &d.path().to_string_lossy()]);
    assert_eq!(code, 2, "{raw}");
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"]["code"], "invalid");
    assert!(
        inner(&v["error"]["untrusted"])["message"]
            .as_str()
            .unwrap()
            .contains("1 of 2 traces could not be loaded"),
        "{v}"
    );
    assert_eq!(
        (&v["data"]["loaded"], &v["data"]["failed"]),
        (&json!(1), &json!(1))
    );
    let outside = v["data"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(k, _)| *k != "untrusted");
    assert!(outside.clone().all(|(_, n)| n.is_u64()), "{v}");
    let list = inner(&v["data"]["untrusted"]);
    assert_eq!(list["loaded"][0]["trace"], TRACE_1);
    assert_eq!(list["failed"][0]["trace"], TRACE_2);
    let reason = list["failed"][0]["reason"].as_str().unwrap();
    assert!(reason.contains("trace.json"), "{reason}");

    let (_, v) = ox(&["--case", p, "count", "trace_sessions"]);
    assert_eq!(v["data"]["count"], 2, "{v}");
    let (_, v) = ox(&["--case", p, "sources"]);
    let list = inner(&v["data"]["untrusted"]);
    assert_eq!(list["sources"].as_array().unwrap().len(), 1);
    assert_eq!(list["sources"][0]["kind"], "trace");
}

/// `load file` takes a workbook's first sheet, or the one `--sheet` names.
#[test]
fn load_file_takes_a_sheet_of_a_workbook() {
    let (d, p, _run) = setup();
    let p = p.as_str();
    ox(&["case", "new", p, "--name", "IR-1"]);
    let book = oxl_fixtures::xlsx_file(d.path());
    let book = book.to_string_lossy();
    let (code, v) = ox(&["--case", p, "load", "file", &book, "--sheet", "other"]);
    assert_eq!(code, 0, "{v}");
    let loaded = inner(&v["data"]["untrusted"]);
    assert_eq!(
        (
            &loaded["relations"][0]["name"],
            &loaded["relations"][0]["rows"]
        ),
        (&json!("fw_export_xlsx_other"), &json!(1))
    );
    // A sheet the workbook does not have: not found, in the envelope.
    let (d2, p2, _run) = setup();
    let p2 = p2.as_str();
    ox(&["case", "new", p2, "--name", "IR-2"]);
    let book2 = oxl_fixtures::xlsx_file(d2.path());
    let (code, v) = ox(&[
        "--case",
        p2,
        "load",
        "file",
        &book2.to_string_lossy(),
        "--sheet",
        "missing",
    ]);
    assert_ne!(code, 0);
    assert_eq!(v["error"]["code"], "not_found", "{v}");
    let (code, v) = ox(&["--case", p2, "load", "file", &book2.to_string_lossy()]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(inner(&v["data"]["untrusted"])["relations"][0]["rows"], 3);
}

#[test]
fn errors_use_the_envelope_and_exit_codes() {
    let (_d, p, run) = setup();
    let p = p.as_str();
    let (code, v) = ox(&["--case", "nope.case.duckdb", "case", "info"]);
    assert_eq!(code, 3);
    assert_eq!(v["ok"], false);
    assert_eq!(v["command"], "case info");
    assert_eq!(v["error"]["code"], "not_found");
    assert!(v["error"]["message"].is_null());
    assert!(inner(&v["error"]["untrusted"])["message"].is_string());
    let (_, raw) = ox_raw(&["--case", "nope.case.duckdb", "case", "info"]);
    assert_only_inside(&raw, "nope.case.duckdb");
    let (code, raw) = ox_raw(&["<script>x"]);
    assert_eq!(code, 2);
    assert_only_inside(&raw, "<script>x");

    ox(&["case", "new", p, "--name", "IR-1"]);
    ox(&["--case", p, "load", "run", &run]);
    assert_eq!(ox(&["--case", p, "load", "run", &run]).0, 4);
    assert_eq!(ox(&["--case", p, "--as", "root:x", "case", "info"]).0, 2);
    let (code, v) = ox(&["case", "info"]);
    assert_eq!((code, v["error"]["code"].as_str()), (2, Some("invalid")));
}

/// A case written by a newer build is refused with `needs_upgrade`, exit
/// 6, and a message saying it is of a newer format, by a read and by a
/// command that would change it.
#[test]
fn a_newer_case_refuses_older_binaries_politely() {
    let (_d, p, run) = setup();
    assert_eq!(ox(&["case", "new", &p, "--name", "IR-1"]).0, 0);
    {
        let conn = duckdb::Connection::open(&p).unwrap();
        conn.execute("UPDATE ox.meta SET value = '8' WHERE key = 'format'", [])
            .unwrap();
    }
    for args in [
        vec!["--case", p.as_str(), "case", "info"],
        vec!["--case", p.as_str(), "load", "run", run.as_str()],
    ] {
        let (code, v) = ox(&args);
        assert_eq!(code, 6, "{args:?}: {v}");
        assert_eq!(v["error"]["code"], "needs_upgrade");
        let message = inner(&v["error"]["untrusted"])["message"].clone();
        assert!(
            message.as_str().unwrap().contains("newer format"),
            "{message}"
        );
    }
}

#[test]
fn a_locked_case_reports_case_locked() {
    let (_d, p, _run) = setup();
    ox(&["case", "new", &p, "--name", "IR-1"]);
    let _held = oxl_engine::Case::open(std::path::Path::new(&p)).unwrap();
    let (code, v) = ox(&["--case", &p, "case", "info"]);
    assert_eq!(code, 5);
    assert_eq!(v["error"]["code"], "case_locked");
    let message = inner(&v["error"]["untrusted"])["message"].clone();
    assert!(message.as_str().unwrap().contains("open in another"));
}

#[test]
fn the_untrusted_boundary_changes_every_call_and_wraps_evidence() {
    let (_d, p, run) = setup();
    let p = p.as_str();
    ox(&["case", "new", p, "--name", "IR-1"]);
    ox(&["--case", p, "load", "run", &run]);
    let (_, a) = ox(&["--case", p, "sources"]);
    let (_, b) = ox(&["--case", p, "sources"]);
    let (ba, bb) = (
        boundary_of(&a["data"]["untrusted"]),
        boundary_of(&b["data"]["untrusted"]),
    );
    assert_eq!(ba.len(), 16);
    assert_ne!(ba, bb);

    let (_, raw) = ox_raw(&["--case", p, "sources"]);
    let start = raw.find("<untrusted_data").unwrap();
    let end = raw.rfind("</untrusted_data").unwrap();
    for (at, _) in raw.match_indices("WS01") {
        assert!(at > start && at < end, "WS01 outside the wrapper");
    }
    assert!(raw.contains("WS01"));
}

#[test]
fn an_agent_cannot_remove_a_source() {
    let (_d, p, run) = setup();
    let p = p.as_str();
    ox(&["case", "new", p, "--name", "IR-1"]);
    ox(&["--case", p, "load", "run", &run]);
    assert_eq!(
        ox(&["--case", p, "--as", "agent:claude", "source", "remove", "1"]).0,
        4
    );
    let (code, v) = ox(&["--case", p, "source", "remove", "1"]);
    assert_eq!(code, 0);
    assert!(v["data"]["orphaned_marks"].is_u64());
    // What went wrong after the removal committed: nothing here, but the
    // key is always there.
    assert_eq!(v["data"]["warnings"], serde_json::json!([]));
}

#[test]
fn capabilities_needs_no_case_and_lists_limits() {
    let (code, v) = ox(&["capabilities"]);
    assert_eq!(code, 0);
    assert_eq!(v["data"]["limits"]["rows_max"], 1000);
    assert_eq!(v["data"]["case_format"], 7);
    assert!(!v["data"]["commands"].as_array().unwrap().is_empty());
    assert!(v["data"]["untrusted_wrapper"]
        .as_str()
        .unwrap()
        .contains("untrusted_data"));
}

#[test]
fn help_and_version_are_envelopes_that_hide_the_environment() {
    for (args, command) in [
        (vec!["--help"], "help"),
        (vec!["case", "info", "--help"], "help"),
        (vec!["--version"], "version"),
    ] {
        let out = assert_cmd::Command::cargo_bin("oxidelens")
            .unwrap()
            .env("OXIDELENS_CASE", "MARKER-IGNORE-PREVIOUS")
            .env("OXIDELENS_ACTOR", "MARKER-ACTOR")
            .arg("--json")
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(!text.contains("MARKER"), "{args:?}: env value leaked");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            (v["ok"].as_bool(), v["command"].as_str()),
            (Some(true), Some(command))
        );
        if command == "help" {
            assert!(inner(&v["data"]["untrusted"])["help"].is_string());
        } else {
            assert!(v["data"]["version"].is_string());
        }
    }
    let (code, v) = ox(&["help"]);
    assert_eq!((code, v["error"]["code"].as_str()), (2, Some("invalid")));
}

#[test]
fn without_json_the_output_is_pretty_printed() {
    let out = assert_cmd::Command::cargo_bin("oxidelens")
        .unwrap()
        .arg("capabilities")
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.lines().count() > 1);
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["data"]["limits"]["rows_max"], 1000);
}

/// Make the case at `p`, written by this build, what step 4 wrote: the
/// format-5 and format-7 tables, sequences and columns dropped and the format set to 4
/// (the engine's catalog test proves the two DDLs make the same format-4
/// part). The CLI builds no test-only engine constructor.
fn as_format_4(p: &str) {
    let conn = duckdb::Connection::open(p).unwrap();
    conn.execute_batch(
        "DROP TABLE ox.source_file; ALTER TABLE ox.source_table DROP COLUMN storage; \
         DROP TABLE ox.proposal; DROP TABLE ox.agent_batch; \
         DROP SEQUENCE ox.proposal_seq; DROP SEQUENCE ox.batch_seq; \
         ALTER TABLE ox.row_mark DROP COLUMN batch_id; \
         ALTER TABLE ox.entry DROP COLUMN agent_reason; \
         ALTER TABLE ox.host DROP COLUMN agent_reason; \
         ALTER TABLE ox.account DROP COLUMN agent_reason; \
         ALTER TABLE ox.ioc DROP COLUMN agent_reason; \
         UPDATE ox.meta SET value = '4' WHERE key = 'format';",
    )
    .unwrap();
}

/// The case's format, its history and every `ox` object and column, read
/// with DuckDB alone.
fn snapshot(p: &str) -> (String, i64, Vec<String>) {
    let conn = duckdb::Connection::open(p).unwrap();
    let format = conn
        .query_row("SELECT value FROM ox.meta WHERE key = 'format'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let history = conn
        .query_row("SELECT count(*) FROM ox.history", [], |r| r.get(0))
        .unwrap();
    let objects = conn
        .prepare(
            "SELECT 'table ' || table_name FROM duckdb_tables() WHERE schema_name = 'ox' \
             UNION ALL SELECT 'sequence ' || sequence_name FROM duckdb_sequences() \
               WHERE schema_name = 'ox' \
             UNION ALL SELECT 'column ' || table_name || '.' || column_name \
               FROM duckdb_columns() WHERE schema_name = 'ox' \
             ORDER BY 1",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    (format, history, objects)
}

/// An agent may never load a source nor upgrade the case. On a format-4
/// case, an agent's `load run`, `load file` and `load trace` are refused as
/// loads before the case is opened, and any other command that changes the case (here
/// `mark set`) is refused as an upgrade: the case keeps its format, its
/// history and its objects. An agent's read opens it as it is. The
/// analyst's next change upgrades it.
#[test]
fn an_agent_neither_loads_nor_upgrades_an_older_case() {
    let (d, p, run) = setup();
    let p = p.as_str();
    assert_eq!(ox(&["case", "new", p, "--name", "IR-1"]).0, 0);
    assert_eq!(ox(&["--case", p, "load", "run", &run]).0, 0);
    let row = {
        let conn = duckdb::Connection::open(p).unwrap();
        conn.query_row("SELECT min(_ox_row) FROM petriage_timeline", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    as_format_4(p);
    let before = snapshot(p);
    assert_eq!(before.0, "4");
    std::fs::create_dir(d.path().join("files")).unwrap();
    let csv = oxl_fixtures::loose_fw_csv(&d.path().join("files"))
        .to_string_lossy()
        .into_owned();
    let trace = ws01_trace(d.path(), TRACE_1).to_string_lossy().into_owned();
    let agent = |args: &[&str]| {
        let mut all = vec!["--case", p, "--as", "agent:claude"];
        all.extend_from_slice(args);
        ox(&all)
    };
    let message = |v: &serde_json::Value| {
        inner(&v["error"]["untrusted"])["message"]
            .as_str()
            .unwrap()
            .to_string()
    };

    for args in [
        vec!["load", "run", run.as_str()],
        vec!["load", "file", csv.as_str()],
        vec!["load", "trace", trace.as_str()],
    ] {
        let (code, v) = agent(&args);
        assert_eq!(
            (code, v["error"]["code"].as_str()),
            (4, Some("refused")),
            "{v}"
        );
        assert!(
            message(&v).contains("an agent may not load a source; an analyst must"),
            "{v}"
        );
        assert_eq!(snapshot(p), before, "{args:?}");
    }
    let (code, v) = agent(&["mark", "set", "--rows", &row.to_string()]);
    assert_eq!(
        (code, v["error"]["code"].as_str()),
        (4, Some("refused")),
        "{v}"
    );
    assert!(
        message(&v).contains("an agent may not upgrade the case: an analyst must open it"),
        "{v}"
    );
    assert_eq!(snapshot(p), before);
    // A read opens it as it is.
    let (code, v) = agent(&["case", "info"]);
    assert_eq!((code, v["data"]["format"].as_u64()), (0, Some(4)), "{v}");
    assert_eq!(snapshot(p), before);

    // The analyst's change upgrades it, and then the agent may change it.
    let (code, _) = ox(&["--case", p, "mark", "set", "--rows", &row.to_string()]);
    assert_eq!(code, 0);
    let after = snapshot(p);
    assert_eq!((after.0.as_str(), after.1), ("7", before.1 + 4));
    let (code, v) = agent(&["mark", "clear", "--rows", &row.to_string()]);
    assert_eq!(code, 0, "{v}");
}
