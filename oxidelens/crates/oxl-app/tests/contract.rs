//! The TypeScript contract: the files in `app/src/contract/generated/` are
//! what the Rust types and the command table generate today, byte for byte,
//! and every command takes, through Tauri's own IPC, exactly the arguments
//! the contract names.
//!
//! `OXL_WRITE_CONTRACT=1 cargo test -p oxl-app --test contract` rewrites
//! the generated files instead of comparing them.

use oxl_app::contract::{self, COMMANDS};
use oxl_app::events::NoSink;
use oxl_app::settings::SettingsStore;
use oxl_app::state::AppState;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tauri::Manager;

/// Where the generated files are checked in.
fn generated_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../app/src/contract/generated")
}

/// Every file under `dir`, by its path below `dir` with `/` separators.
fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let name = path
                    .strip_prefix(root)
                    .unwrap()
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.insert(name, std::fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

#[test]
fn generated_types_are_current() {
    let fresh = oxl_fixtures::tempdir().unwrap();
    contract::generate(fresh.path()).unwrap();
    let want = files(fresh.path());
    assert!(want.contains_key("commands.ts"), "{:?}", want.keys());

    let dir = generated_dir();
    if std::env::var("OXL_WRITE_CONTRACT").as_deref() == Ok("1") {
        if dir.exists() {
            std::fs::remove_dir_all(&dir).unwrap();
        }
        for (name, bytes) in &want {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        return;
    }

    let have = files(&dir);
    let missing: Vec<&String> = want.keys().filter(|k| !have.contains_key(*k)).collect();
    let stale: Vec<&String> = have.keys().filter(|k| !want.contains_key(*k)).collect();
    let changed: Vec<&String> = want
        .iter()
        .filter(|(k, v)| have.get(*k).is_some_and(|h| h != *v))
        .map(|(k, _)| k)
        .collect();
    assert!(
        missing.is_empty() && stale.is_empty() && changed.is_empty(),
        "the TypeScript contract in {} has drifted from the Rust types: \
         missing {missing:?}, stale {stale:?}, changed {changed:?}. \
         Run `OXL_WRITE_CONTRACT=1 cargo test -p oxl-app --test contract` and commit the result.",
        dir.display()
    );
}

#[test]
fn the_signatures_are_the_commands() {
    let cfg = contract::config();
    let names: Vec<&str> = contract::signatures(&cfg).iter().map(|s| s.name).collect();
    assert_eq!(names, COMMANDS);
    // The Overview, Find, Stack, SQL and notebook commands among them, each
    // a read (`queryId` and `slot` first) or a write as its kind is.
    let sigs = contract::signatures(&cfg);
    let args = |name: &str| -> Vec<&str> {
        let sig = sigs.iter().find(|s| s.name == name);
        let sig = sig.unwrap_or_else(|| panic!("no command {name}"));
        sig.args.iter().map(|a| a.name).collect()
    };
    for (name, own) in [
        ("host_cards", &["zone"][..]),
        ("coverage", &["zone"]),
        ("attention", &["zone"]),
        ("find_run", &["request", "zone"]),
        ("find_row_ids", &["request", "cap"]),
        (
            "stack",
            &["state", "by", "order", "limit", "offset", "zone"],
        ),
        ("stack_sql", &["state", "by", "order"]),
        ("stack_open_chips", &["state", "by", "key"]),
        ("stack_export", &["state", "by", "order", "path"]),
        (
            "sql_run",
            &["sql", "params", "limit", "offset", "timeLimitSeconds"],
        ),
        ("sql_check", &["sql"]),
        ("sql_export", &["sql", "params", "path"]),
        ("schema_describe", &[]),
        ("notebook_list", &[]),
        ("notebook_export", &["path"]),
        ("review_queue", &["kind", "agent", "limit", "offset"]),
        ("review_counts", &[]),
        ("proposal_show", &["id"]),
        ("batch_rows", &["id", "limit", "offset"]),
    ] {
        let mut want = vec!["queryId", "slot"];
        want.extend_from_slice(own);
        assert_eq!(args(name), want, "{name}");
    }
    for (name, own) in [
        ("notebook_add", &["title", "sql", "description"][..]),
        ("notebook_edit", &["id", "title", "sql", "description"]),
        ("notebook_move", &["id", "position"]),
        ("notebook_remove", &["id"]),
        ("notebook_import", &["path"]),
        ("review_accept", &["item", "editedAfter"]),
        ("review_reject", &["item"]),
        ("activity_list", &["limit"]),
        ("bridge_status", &[]),
    ] {
        assert_eq!(args(name), own, "{name}");
    }
    // A review item's kind and its agent filter may be left out, as may an
    // accept's edited values.
    let optional = |name: &str, arg: &str| {
        sigs.iter()
            .find(|s| s.name == name)
            .and_then(|s| s.args.iter().find(|a| a.name == arg))
            .unwrap_or_else(|| panic!("no argument {arg} of {name}"))
            .optional
    };
    assert!(optional("review_queue", "kind") && optional("review_queue", "agent"));
    assert!(optional("review_accept", "editedAfter"));
    assert!(contract::EVENTS.contains(&"find-progress"));
}

/// The row-by-row `candidates` command is gone (step 5): the entry editor
/// reads an entry's candidates in pages (`entry_candidates`), so the
/// contract does not name it and no front-end file calls it.
#[test]
fn the_old_candidates_command_is_gone() {
    assert!(!COMMANDS.contains(&"candidates"), "{COMMANDS:?}");
    assert!(COMMANDS.contains(&"entry_candidates"));
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if matches!(
                path.extension().and_then(|x| x.to_str()),
                Some("ts" | "tsx")
            ) {
                out.push(path);
            }
        }
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../app/src");
    let mut sources = Vec::new();
    walk(&src, &mut sources);
    assert!(sources.len() > 50, "found {} sources", sources.len());
    // A call names the command as a string (`call("candidates", …)`, an
    // override or a call-log lookup in a test) or as a key (the mock's
    // answer, the generated argument and result maps).
    let calls: Vec<String> = sources
        .iter()
        .filter(|p| {
            let text = std::fs::read_to_string(p).unwrap();
            ["\"candidates\"", "'candidates'", "`candidates`"]
                .iter()
                .any(|q| text.contains(q))
                || text
                    .lines()
                    .any(|l| l.trim_start().starts_with("candidates:"))
        })
        .map(|p| p.display().to_string())
        .collect();
    assert!(calls.is_empty(), "these still call `candidates`: {calls:?}");
}

/// A value each argument of command `cmd` takes, of the shape its type
/// asks for: by the argument's name, and for a name two commands type
/// differently, by the command.
fn sample(cmd: &str, arg: &str, dir: &Path) -> Value {
    let record = cmd.starts_with("record") || cmd == "records_list";
    match arg {
        "kind" if cmd == "review_queue" => json!("proposal"),
        "kind" if cmd == "mark_set" => json!("suspicious"),
        "kind" if cmd == "processing_open" => json!("config"),
        "agent" => json!("claude"),
        "item" => json!({ "kind": "entry", "id": "E-1" }),
        "editedAfter" => json!(r#"{"title":"sample"}"#),
        "kind" if record => json!("host"),
        "query" if record => json!({ "kind": "ioc", "ioc_type": null, "tool": null, "text": null }),
        "query" => {
            json!({ "status": [], "host": null, "tactic": null, "text": null, "row": null, "order": null })
        }
        "status" => json!("reviewed"),
        "rows" => json!([1]),
        "tag" | "text" => json!("sample"),
        "value" => json!("203.0.113.7"),
        "entryId" | "recordId" | "fromId" => json!(1),
        "intoId" => json!(2),
        "edit" => {
            json!({ "title": "sample", "description": null, "time": { "set": "2026-01-05T03:00:00Z" },
                          "tactic": "clear", "technique_ids": null })
        }
        "spec" => json!({ "kind": "host", "id": null, "name": "WS01", "role": "", "note": "" }),
        "targetKind" | "targetId" => Value::Null,
        "queryId" => json!("contract-q"),
        "slot" => json!("contract"),
        "path" if cmd == "processing_create_config_from_example" => {
            json!(dir.join("from-example.toml"))
        }
        "path" => json!(dir.join("sample.duckdb")),
        "name" => json!("sample"),
        "options" => json!({}),
        "relation" | "column" => json!("sample"),
        "zone" => json!("UTC"),
        "state" => json!({ "relation": "sample" }),
        "limit" | "maxBuckets" => json!(10),
        "offset" | "rowId" | "id" => json!(1),
        "by" => json!(["sample"]),
        "parent" if cmd == "processing_set_output" => json!(dir),
        "parent" | "exceptChips" => json!([]),
        "paths" => json!([dir.join("Collection-WS01.zip")]),
        "failedOnly" => json!(false),
        "order" => json!("commonest"),
        "after" | "contains" | "zoneTimes" | "from" | "to" => Value::Null,
        "backward" | "end" | "confirmOrphans" => json!(false),
        "windows" => json!([60]),
        "ranges" => json!([[0, 1]]),
        "ids" => json!([1]),
        "source" => json!({ "around": { "host": "WS01", "at": "2026-01-05T02:14:00Z",
                                        "window_seconds": 60 } }),
        "kind" => json!("view"),
        "pattern" => json!("*"),
        "doc" => json!({}),
        "settings" => serde_json::to_value(oxl_app::settings::Settings::default()).unwrap(),
        "binary" => json!(dir.join("no-such-suite")),
        "config" => json!(dir.join("triage.toml")),
        "profile" => Value::Null,
        "queryIds" => json!(["contract-cancel"]),
        "request" => json!({ "value": "203.0.113.7", "mode": "exact", "hosts": [],
                             "from": null, "to": null }),
        "cap" => json!(10),
        "key" => json!("0".repeat(64)),
        "sql" => json!("SELECT 1"),
        "params" => json!({ "time": "2026-01-05T02:14:00Z" }),
        "timeLimitSeconds" => json!(30),
        "title" | "description" => json!("sample"),
        "position" => json!(0),
        "sqlType" => json!("TIMESTAMP"),
        "semantics" => json!("utc"),
        other => panic!("no sample for argument {other}"),
    }
}

fn invoke(
    webview: &tauri::WebviewWindow<tauri::test::MockRuntime>,
    cmd: &str,
    args: Value,
) -> Result<Value, Value> {
    let url = if cfg!(any(windows, target_os = "android")) {
        "http://tauri.localhost"
    } else {
        "tauri://localhost"
    };
    tauri::test::get_ipc_response(
        webview,
        tauri::webview::InvokeRequest {
            cmd: cmd.into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: url.parse().unwrap(),
            body: tauri::ipc::InvokeBody::Json(args),
            headers: Default::default(),
            invoke_key: tauri::test::INVOKE_KEY.to_string(),
        },
    )
    .map(|body| body.deserialize::<Value>().unwrap())
}

/// Tauri's own refusal of a call whose arguments do not fit the command,
/// as opposed to the command's answer (a `CmdError` object).
fn refused_arguments(answer: &Result<Value, Value>) -> Option<String> {
    match answer {
        Err(Value::String(message)) => Some(message.clone()),
        _ => None,
    }
}

#[test]
fn every_command_takes_the_contract_arguments() {
    let dir = oxl_fixtures::tempdir().unwrap();
    let app = tauri::test::mock_builder()
        .invoke_handler(oxl_app::invoke_handler())
        .build(tauri::test::mock_context(tauri::test::noop_assets()))
        .unwrap();
    app.manage(AppState::new(SettingsStore::in_memory(), Arc::new(NoSink)));
    let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .unwrap();

    let cfg = contract::config();
    for sig in contract::signatures(&cfg) {
        let all: Map<String, Value> = sig
            .args
            .iter()
            .map(|a| (a.name.to_string(), sample(sig.name, a.name, dir.path())))
            .collect();
        // With every argument, the command runs: it answers, or fails with
        // its own error, never Tauri's refusal of the arguments.
        let answer = invoke(&webview, sig.name, Value::Object(all.clone()));
        if let Some(refusal) = refused_arguments(&answer) {
            panic!("{} refused the contract's arguments: {refusal}", sig.name);
        }
        if let Err(e) = &answer {
            assert!(
                e.get("code").is_some_and(Value::is_string),
                "{}: {e}",
                sig.name
            );
        }
        // Each argument the contract requires, left out, is missed by name;
        // each it marks optional is not.
        for arg in &sig.args {
            let mut fewer = all.clone();
            fewer.remove(arg.name);
            let answer = invoke(&webview, sig.name, Value::Object(fewer));
            match (arg.optional, refused_arguments(&answer)) {
                (false, Some(refusal)) => assert!(
                    refusal.contains(arg.name),
                    "{} without {}: {refusal}",
                    sig.name,
                    arg.name
                ),
                (false, None) => panic!(
                    "{} ran without {}, which the contract requires",
                    sig.name, arg.name
                ),
                (true, Some(refusal)) => panic!(
                    "{} refused to run without {}, which the contract makes optional: {refusal}",
                    sig.name, arg.name
                ),
                (true, None) => {}
            }
        }
    }
}

/// Each `export const NAME = <integer>;` line of a generated TypeScript
/// file, by name.
fn ts_integers(text: &str) -> BTreeMap<String, u64> {
    text.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("export const ")?.strip_suffix(';')?;
            let (name, value) = rest.split_once(" = ")?;
            Some((name.to_string(), value.parse().ok()?))
        })
        .collect()
}

/// The source of a front-end file, by its path below `app/src`.
fn app_source(path: &str) -> String {
    let at = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../app/src")
        .join(path);
    std::fs::read_to_string(&at).unwrap_or_else(|e| panic!("{}: {e}", at.display()))
}

/// The limits the front end holds come from the engine: the checked-in
/// `limits.ts` is what the engine's constants generate (byte for byte, by
/// `generated_types_are_current`), holds exactly those values, and the
/// selection takes `MAX_ACTION_ROWS` from it rather than a copy of its own.
#[test]
fn limits_come_from_the_engine() {
    let fresh = oxl_fixtures::tempdir().unwrap();
    contract::generate(fresh.path()).unwrap();
    let want = std::fs::read_to_string(fresh.path().join("limits.ts")).unwrap();
    let values = ts_integers(&want);
    assert_eq!(
        values,
        BTreeMap::from([
            (
                "MAX_ACTION_ROWS".to_string(),
                oxl_engine::MAX_ACTION_ROWS as u64
            ),
            ("MAX_LIMIT".to_string(), u64::from(oxl_engine::MAX_LIMIT)),
            (
                "MAX_HIGHLIGHTS".to_string(),
                oxl_engine::MAX_HIGHLIGHTS as u64
            ),
            (
                "FIND_BREAKDOWN_CAP".to_string(),
                oxl_engine::FIND_BREAKDOWN_CAP
            ),
        ])
    );
    let have = std::fs::read_to_string(generated_dir().join("limits.ts")).unwrap_or_default();
    assert_eq!(
        have, want,
        "app/src/contract/generated/limits.ts is not what the engine's constants generate: \
         run `OXL_WRITE_CONTRACT=1 cargo test -p oxl-app --test contract`"
    );

    let selection = app_source("grid/selection.ts");
    assert!(
        selection.lines().any(|l| l.contains("MAX_ACTION_ROWS")
            && l.contains("from \"../contract/generated/limits\"")),
        "grid/selection.ts does not take MAX_ACTION_ROWS from the generated limits"
    );
    for name in ["MAX_ACTION_ROWS", "MAX_LIMIT"] {
        assert!(
            !selection.contains(&format!("const {name}")),
            "grid/selection.ts defines its own {name}"
        );
    }
}
