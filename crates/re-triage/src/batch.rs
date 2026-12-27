//! The BatchCsvOut record (RECmd-master/RECmd/BatchCsvOut.cs) — one row per
//! matched key/value. Field order is the canonical 15-column CSV order; the
//! existing OutputRouter serializes it to both CSV and NDJSON.

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct BatchRecord {
    #[serde(rename = "HivePath")]
    pub hive_path: String,
    #[serde(rename = "HiveType")]
    pub hive_type: String,
    #[serde(rename = "Description")]
    pub description: String,
    #[serde(rename = "Category")]
    pub category: String,
    #[serde(rename = "KeyPath")]
    pub key_path: String,
    #[serde(rename = "ValueName")]
    pub value_name: String,
    #[serde(rename = "ValueType")]
    pub value_type: String,
    #[serde(rename = "ValueData")]
    pub value_data: String,
    #[serde(rename = "ValueData2")]
    pub value_data2: String,
    #[serde(rename = "ValueData3")]
    pub value_data3: String,
    #[serde(rename = "Comment")]
    pub comment: String,
    /// .NET bool: capitalized "True"/"False" to match RECmd's C# serialization.
    #[serde(rename = "Recursive")]
    pub recursive: String,
    /// .NET bool: capitalized "True"/"False" to match RECmd's C# serialization.
    #[serde(rename = "Deleted")]
    pub deleted: String,
    /// ISO-8601 UTC (project rule); empty when the key has no timestamp.
    #[serde(rename = "LastWriteTimestamp")]
    pub last_write_timestamp: String,
    #[serde(rename = "PluginDetailFile")]
    pub plugin_detail_file: String,
}

/// .NET bool serialization: capitalized "True"/"False", mirroring the
/// convention established in jle-triage/src/lib.rs `dotnet_bool`.
fn dotnet_bool(b: bool) -> String {
    if b {
        "True".to_string()
    } else {
        "False".to_string()
    }
}

// ─── Batch engine ───────────────────────────────────────────────────────────

use crate::plugins::key_snapshot::{plugin_value, recovered_plugin_value};
use crate::plugins::plugins_to_activate;
use crate::reb::KeyEntry;
use notatin::cell_key_node::CellKeyNode;
use notatin::cell_key_value::CellKeyValue;
use notatin::cell_key_value::CellKeyValueDataTypes;
use triage_core::error::TriageError;
use triage_core::output::layout::SideCarReference;
use triage_core::timestamp::WinTimestamp;
use triage_registry::deleted::{RecoveredContent, RecoveredKey, RecoveredValue, Recovery};
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};
use triage_registry::value::{
    apply_binary_convert, data_type_from_raw, render, render_value_data, BinaryConvert,
};

/// One hive as the batch engine sees it: the path that goes into the
/// `HivePath` column, the stem this hive's per-plugin detail side-cars are
/// named from (`<PluginName>_<detail_stem>.csv`), and the router's own rule
/// for turning such a filename into the reference that names it.
///
/// All three travel together on purpose. `PluginDetailFile` is an *index
/// into* those side-car files, and every part of it the engine worked out for
/// itself is a part that went wrong:
///
/// * The engine derived its own stem from the hive's file name while
///   `RegistryTool::parse` derived the real one from `crate::detail_stem`.
///   The moment that stem gained a qualifier the two disagreed silently: on
///   one capture, 3,089 `(plugin)` batch rows cited a side-car holding a
///   different hive's rows, or one that did not exist at all.
/// * The filename alone was then written as the reference, which ignored
///   what `OutputRouter` does to it -- the identity it folds into a per-user
///   side-car's name, and the directory the Velo layout puts per-user output
///   in. On a two-profile capture 1,646 rows named a file that was not
///   there.
///
/// `crate::detail_stem` is the single producer of the stem and
/// `OutputLayout::side_car_reference` of the reference, so the index and the
/// file it names cannot be computed apart.
pub struct HiveSource<'a> {
    /// Written verbatim into the `HivePath` column.
    pub path: &'a str,
    /// `crate::detail_stem`'s result for this hive.
    pub detail_stem: &'a str,
    /// The router's naming rule for the detail side-cars, snapshotted for the
    /// identity this hive is attributed to
    /// (`OutputRouter::side_car_reference`).
    pub detail_reference: &'a SideCarReference,
}

/// Emit batch rows for one hive under one batch entry, mirroring RECmd's
/// ProcessBatchKey/BatchDumpKey/BuildBatchCsvOut.
///
/// `plugins`      — the full plugin registry (see `crate::plugins::registry()`).
/// `recovery`     — the hive's recovery overlay (`--recover`, RECmd's
///                  default), or `None`. With it, the tree walked is the one
///                  Registry builds with `RecoverDeleted` on: a live key's
///                  values are followed by its extra values and its subkeys
///                  by the deleted keys hung under it.
/// `sink`         — receives each `BatchRecord`.
/// `detail_sink`  — receives `(plugin_name, PluginRow)` for per-plugin detail
///                  CSVs. Wired to a per-plugin CSV writer in `RegistryTool::parse`
///                  (implemented in Task 9). Each unique `plugin_name` gets its
///                  own `<PluginName>_<source.detail_stem>.csv` side-car file.
// The engine's inputs and its two sinks: `Batch` bundles the four inputs the
// recursion threads through unchanged, and the public entry point takes
// them one by one so its callers need no knowledge of that bundle.
#[allow(clippy::too_many_arguments)]
pub fn process_entry(
    hive: &mut Hive,
    source: &HiveSource<'_>,
    entry: &KeyEntry,
    plugins: &[Box<dyn RegistryPlugin>],
    recovery: Option<&Recovery>,
    sink: &mut dyn FnMut(BatchRecord) -> Result<(), TriageError>,
    detail_sink: &mut dyn FnMut(&str, PluginRow) -> Result<(), TriageError>,
) -> Result<(), TriageError> {
    // ProcessBatch: skip entries whose hive type doesn't match this hive.
    if hive.hive_type() != entry.hive_type {
        return Ok(());
    }
    let batch = Batch {
        source,
        entry,
        plugins,
        recovery,
    };
    if entry.key_path == "*" {
        if let Some(root) = hive.root() {
            process_key(hive, &batch, Node::Live(root), sink, detail_sink)?;
        }
        return Ok(());
    }
    if entry.key_path.contains('*') {
        // Wildcard path (RECmd Program.cs lines 2023-2068):
        // ExpandKeyPath returns all matched keys. For each match, RECmd checks
        // if the ValueName exists BEFORE calling ProcessBatchKey (lines 2039-2050).
        // If the value is NOT found, RECmd does `continue` — skipping that key AND
        // ALL its descendants. This differs from the non-wildcard path (line 2080)
        // which calls ProcessBatchKey unconditionally. Mirror this guard here.
        for start in expand_key_path(hive, &entry.key_path, recovery) {
            if let Some(vn) = &entry.value_name {
                let has_value = start
                    .values(recovery)
                    .iter()
                    .any(|v| v.name.eq_ignore_ascii_case(vn));
                if !has_value {
                    // RECmd `continue`: skip this expanded key and all its subkeys.
                    continue;
                }
            }
            process_key(hive, &batch, start, sink, detail_sink)?;
        }
    } else {
        // Non-wildcard path (RECmd Program.cs lines 2070-2081):
        // GetKey returns the exact key; ProcessBatchKey is called directly
        // without a prior value-existence check. ProcessBatchKey internally
        // decides whether to emit (based on value_name) and recurses regardless.
        // Registry's `_keyPathKeyMap` holds the live paths first, so a
        // recovered key is found only at a path no live key has.
        let start = match hive.get_key(&entry.key_path) {
            Some(live) => Some(Node::Live(live)),
            None => recovered_by_path(hive, &entry.key_path, recovery).map(Node::Recovered),
        };
        if let Some(start) = start {
            process_key(hive, &batch, start, sink, detail_sink)?;
        }
    }
    Ok(())
}

/// What every key of one entry's walk shares.
struct Batch<'a> {
    source: &'a HiveSource<'a>,
    entry: &'a KeyEntry,
    plugins: &'a [Box<dyn RegistryPlugin>],
    recovery: Option<&'a Recovery>,
}

/// A key the batch walks: one notatin reads from the live tree, or one the
/// recovery hung under it (`Deleted=True`).
// Nodes are held only on the walk's stack and in one key's child list;
// boxing every live key (nearly all of them) to shrink the rare recovered
// one would add an allocation per key and save nothing that lives long.
#[allow(clippy::large_enum_variant)]
enum Node<'r> {
    Live(CellKeyNode),
    Recovered(&'r RecoveredKey),
}

/// One value of a key as `BuildBatchCsvOut` reads it.
struct BatchValue {
    name: String,
    value_type: String,
    /// `ValueData` before BinaryConvert: notatin's rendering for a live
    /// value; for a recovered one its decoded content's, or the block's hex
    /// where Registry's `ValueData` is the block.
    rendered: String,
    /// `ValueDataRaw`, what BinaryConvert reads.
    raw: Vec<u8>,
    /// `None` for a type notatin's enum does not name.
    data_type: Option<CellKeyValueDataTypes>,
}

impl BatchValue {
    fn live(v: &CellKeyValue) -> BatchValue {
        let rendered = render(v);
        BatchValue {
            name: v.get_pretty_name(),
            value_type: rendered.value_type,
            rendered: rendered.value_data,
            raw: triage_registry::value::raw_bytes(v),
            data_type: Some(v.data_type),
        }
    }

    fn recovered(v: &RecoveredValue) -> BatchValue {
        let block = v.block();
        let rendered = match v.content_of(&block) {
            RecoveredContent::Value(content) => render_value_data(&content),
            RecoveredContent::Hex(hex) => hex,
        };
        BatchValue {
            name: v.name.clone(),
            value_type: v.value_type(),
            rendered,
            raw: v.raw_of(&block),
            data_type: data_type_from_raw(v.data_type_raw),
        }
    }
}

impl<'r> Node<'r> {
    /// notatin's path form, `\ROOT\...`.
    fn path(&self) -> &str {
        match self {
            Node::Live(key) => &key.path,
            Node::Recovered(key) => &key.path,
        }
    }

    /// `KeyPath`: RECmd's has no leading separator (`ROOT\...`).
    fn key_path(&self) -> String {
        self.path().trim_start_matches('\\').to_string()
    }

    /// `LastWriteTimestamp`; empty for a recovered key whose FILETIME is out
    /// of range.
    fn last_write(&self) -> String {
        match self {
            Node::Live(key) => {
                let kw = key.last_key_written_date_and_time();
                WinTimestamp::from_unix_nanos(kw.timestamp(), kw.timestamp_subsec_nanos())
                    .to_string()
            }
            Node::Recovered(key) => key
                .last_write()
                .map_or_else(WinTimestamp::none, |kw| {
                    WinTimestamp::from_unix_nanos(kw.timestamp(), kw.timestamp_subsec_nanos())
                })
                .to_string(),
        }
    }

    /// `Deleted` (`NkRecord.IsDeleted`): a recovered key's rows only. notatin
    /// reads the live tree with its own recovery off, so its cell state is
    /// never deleted there.
    fn deleted(&self) -> bool {
        match self {
            Node::Live(key) => key.cell_state.is_deleted(),
            Node::Recovered(_) => true,
        }
    }

    /// `key.Values`: a live key's values, then its extra values; a recovered
    /// key's recovered values.
    fn values(&self, recovery: Option<&Recovery>) -> Vec<BatchValue> {
        match self {
            Node::Live(key) => key
                .value_iter()
                .map(|v| BatchValue::live(&v))
                .chain(
                    recovery
                        .map_or(&[][..], |r| r.extra_values_of(key))
                        .iter()
                        .map(BatchValue::recovered),
                )
                .collect(),
            Node::Recovered(key) => key.values.iter().map(BatchValue::recovered).collect(),
        }
    }

    /// `key.SubKeys`: a live key's subkeys, then the deleted keys hung under
    /// it; a recovered key's recovered subkeys.
    fn sub_keys(&mut self, hive: &mut Hive, recovery: Option<&'r Recovery>) -> Vec<Node<'r>> {
        match self {
            Node::Live(key) => {
                let deleted = recovery.map_or(&[][..], |r| r.deleted_sub_keys_of(key));
                hive.sub_keys(key)
                    .into_iter()
                    .map(Node::Live)
                    .chain(deleted.iter().map(Node::Recovered))
                    .collect()
            }
            Node::Recovered(key) => key.sub_keys.iter().map(Node::Recovered).collect(),
        }
    }
}

/// Registry's `GetKey(path)` over the paths recovery added: the path as
/// given, then under the root's name.
fn recovered_by_path<'r>(
    hive: &mut Hive,
    key_path: &str,
    recovery: Option<&'r Recovery>,
) -> Option<&'r RecoveredKey> {
    let recovery = recovery?;
    let trimmed = key_path.trim_matches(|c| c == '\\' || c == '/');
    recovery.by_path(&format!("\\{trimmed}")).or_else(|| {
        let root = hive.root()?;
        recovery.by_path(&format!("{}\\{trimmed}", root.path))
    })
}

/// ProcessBatchKey: emit this key (or one value), then recurse if Recursive.
fn process_key<'r>(
    hive: &mut Hive,
    batch: &Batch<'r>,
    mut node: Node<'r>,
    sink: &mut dyn FnMut(BatchRecord) -> Result<(), TriageError>,
    detail_sink: &mut dyn FnMut(&str, PluginRow) -> Result<(), TriageError>,
) -> Result<(), TriageError> {
    dump_key(hive, batch, &mut node, sink, detail_sink)?;
    if batch.entry.recursive {
        for sub in node.sub_keys(hive, batch.recovery) {
            process_key(hive, batch, sub, sink, detail_sink)?;
        }
    }
    Ok(())
}

/// BatchDumpKey: if plugins match this key and `!entry.disable_plugin`, run
/// the plugin path (RECmd: `if (plugins.Count > 0) {...} else {...}`). When
/// any plugin activates, emit `(plugin)` batch rows and collect detail rows,
/// then skip the default dump. Otherwise fall through to the default path.
/// Plugins run on live keys only; a recovered key always takes the default
/// dump.
fn dump_key(
    hive: &mut Hive,
    batch: &Batch<'_>,
    node: &mut Node<'_>,
    sink: &mut dyn FnMut(BatchRecord) -> Result<(), TriageError>,
    detail_sink: &mut dyn FnMut(&str, PluginRow) -> Result<(), TriageError>,
) -> Result<(), TriageError> {
    let entry = batch.entry;
    let source = batch.source;
    // ── Plugin dispatch (RECmd BatchDumpKey, "if plugins.Count > 0" branch) ──
    if let (false, Node::Live(key)) = (entry.disable_plugin, &mut *node) {
        // Use get_pretty_path() (root-stripped) because plugin `key_paths`
        // patterns are root-stripped (e.g. "ControlSet00*\Services\bam\...").
        // RECmd calls Helpers.StripRootKeyNameFromKeyPath before matching;
        // notatin's equivalent is get_pretty_path(). Passing key.path (which
        // includes the root segment, e.g. "\SYSTEM\ControlSet001\...") would
        // cause plugin matching to never fire on real hives.
        let matched = plugins_to_activate(
            batch.plugins,
            key.get_pretty_path(),
            entry.value_name.as_deref(),
        );
        if !matched.is_empty() {
            // RECmd BatchDumpKey semantic (Program.cs): "if pluginsToActivate.Count > 0"
            // takes the plugin path; the default path is skipped. This is independent
            // of whether any plugin rows are actually emitted — RECmd returns early
            // after the plugin loop even when all matched plugins yielded zero rows.
            //
            // The key's values as plugins see them (Registry's `key.Values`):
            // the live ones, then the extra values recovery found. Built
            // once, shared by all matched plugins.
            let extra = batch.recovery.map_or(&[][..], |r| r.extra_values_of(key));
            let plugin_values: Vec<PluginValue> = key
                .value_iter()
                .map(|v| plugin_value(&v))
                .chain(extra.iter().map(recovered_plugin_value))
                .collect();

            for plugin in &matched {
                // The detail-CSV basename: `<PluginName>_<detail_stem>.csv`.
                // The stem is handed in rather than recomputed from
                // `source.path` here -- see `HiveSource` -- so this value and
                // the file `RegistryTool::parse`'s detail sink actually
                // writes are the same string from the same producer.
                let detail_basename =
                    format!("{}_{}.csv", plugin.plugin_name(), source.detail_stem);
                // ...and the reference an analyst follows is that filename put
                // through the router's own routing rules, because the router
                // is what decides the directory and the identity suffix the
                // file ends up with. See `HiveSource::detail_reference`.
                let detail_reference = source.detail_reference.for_file(&detail_basename);

                // process_with_recovery defaults to process_with_hive, which
                // defaults to process(): plugins that need subkey iteration
                // (AppPaths, UnInstall, ProfileList, Products) override one of
                // them, and those that must see recovered subkeys (UnInstall,
                // UserAccounts) override the first.
                let rows = plugin.process_with_recovery(key, &plugin_values, hive, batch.recovery);
                for row in rows {
                    // Emit one batch record per plugin row (ValueType = "(plugin)").
                    let kw = key.last_key_written_date_and_time();
                    let last_write =
                        WinTimestamp::from_unix_nanos(kw.timestamp(), kw.timestamp_subsec_nanos())
                            .to_string();
                    let rec = BatchRecord {
                        hive_path: source.path.to_string(),
                        hive_type: format!("{:?}", entry.hive_type),
                        description: entry.description.clone(),
                        category: entry.category.clone(),
                        // RECmd emits KeyPath without a leading backslash
                        // (e.g. "ROOT\Microsoft\..."), but notatin's key.path
                        // has one (e.g. "\ROOT\Microsoft\..."). Strip the
                        // leading separator so our output matches RECmd's.
                        key_path: key.path.trim_start_matches('\\').to_string(),
                        value_name: row.batch_value_name.clone(),
                        value_type: "(plugin)".to_string(),
                        value_data: row.batch_value_data1.clone(),
                        value_data2: row.batch_value_data2.clone(),
                        value_data3: row.batch_value_data3.clone(),
                        comment: entry.comment.clone(),
                        recursive: dotnet_bool(entry.recursive),
                        deleted: dotnet_bool(key.cell_state.is_deleted()),
                        last_write_timestamp: last_write,
                        plugin_detail_file: detail_reference.clone(),
                    };
                    sink(rec)?;
                    // Forward the detail row to the detail sink.
                    detail_sink(plugin.plugin_name(), row)?;
                }
            }
            // RECmd-exact semantic: skip default dump whenever plugins MATCHED
            // (pluginsToActivate.Count > 0), regardless of whether any rows
            // were emitted. The Task-7 "fall through on zero rows" hack is removed.
            return Ok(());
        }
    }

    // ── Default dump (no-plugin path) ────────────────────────────────────────
    let values = node.values(batch.recovery);
    if let Some(vn) = &entry.value_name {
        // WATCH-POINT (Task 8): the default value's name is matched using
        // get_pretty_name(), which notatin returns as "(default)". RECmd uses
        // Eric's Registry library whose default-value ValueName spelling is
        // unverified ("(default)" vs ""). If Task 8 fixtures show RECmd emits
        // "" for the default value, switch to the raw value name here and at
        // the value_name assignment in build_record. Do not change without a
        // fixture.
        if let Some(v) = first_named(&values, vn, |v| v.name.clone()) {
            sink(build_record(source.path, entry, node, Some(v)))?;
        }
        return Ok(());
    }
    if values.is_empty() {
        sink(build_record(source.path, entry, node, None))?;
    }
    for v in &values {
        sink(build_record(source.path, entry, node, Some(v)))?;
    }
    Ok(())
}

/// The value a batch entry's `ValueName` selects: the first whose name matches
/// case-insensitively. A key can hold the same name twice; RECmd 2026.10 takes
/// the first (`FirstOrDefault`; 2026.5's `SingleOrDefault` threw).
fn first_named<'a, T>(
    values: &'a [T],
    name: &str,
    name_of: impl Fn(&T) -> String,
) -> Option<&'a T> {
    values
        .iter()
        .find(|v| name_of(v).eq_ignore_ascii_case(name))
}

/// BuildBatchCsvOut: construct one BatchRecord for a key/value pair.
fn build_record(
    hive_path: &str,
    entry: &KeyEntry,
    node: &Node<'_>,
    value: Option<&BatchValue>,
) -> BatchRecord {
    // HiveType column: RECmd's HiveType.ToString() yields the enum member name
    // (NtUser, Software, UsrClass, System, ...). Rust Debug for our HiveType
    // enum yields the same variant names. This is fixture-pinned in Task 8.
    let hive_type = format!("{:?}", entry.hive_type);

    let mut rec = BatchRecord {
        hive_path: hive_path.to_string(),
        hive_type,
        description: entry.description.clone(),
        category: entry.category.clone(),
        // RESOLVED (Task 8): RECmd emits KeyPath as "ROOT\..." (no leading backslash).
        // notatin's key.path is "\ROOT\..." (leading backslash). Strip the leading
        // separator so our output matches RECmd (verified against DFIRBatch.reb fixtures).
        key_path: node.key_path(),
        value_name: String::new(),
        value_type: String::new(),
        value_data: String::new(),
        value_data2: String::new(),
        value_data3: String::new(),
        comment: entry.comment.clone(),
        recursive: dotnet_bool(entry.recursive),
        deleted: dotnet_bool(node.deleted()),
        last_write_timestamp: node.last_write(),
        plugin_detail_file: String::new(),
    };

    if let Some(v) = value {
        // WATCH-POINT (Task 8): the default value's name is rendered "(default)"
        // by notatin's get_pretty_name(). RECmd uses Eric's Registry library
        // whose default-value ValueName spelling is unverified ("(default)" vs
        // ""). If Task 8 fixtures show RECmd emits "" for the default value,
        // switch to the raw value name here and at the match site in dump_key.
        // Do not change without a fixture.
        rec.value_name = v.name.clone();
        rec.value_type = v.value_type.clone();
        rec.value_data = compute_value_data(v.data_type, &v.rendered, entry, &v.raw);
    }

    rec
}

/// ValueData per BuildBatchCsvOut: RegBinary → "(Binary data)" unless
/// IncludeBinary, then BinaryConvert(raw); other types → rendered, but
/// only the 5 BinaryConvert cases that RECmd's non-binary switch handles
/// are applied (Epoch, Filetime, Systemtime, DateTimeTicks, OLE). Ip and
/// Sid have no case in RECmd's non-binary switch (Program.cs ~line 2573)
/// and fall through to the rendered string unchanged.
fn compute_value_data(
    dt: Option<CellKeyValueDataTypes>,
    rendered: &str,
    entry: &KeyEntry,
    raw: &[u8],
) -> String {
    if dt == Some(CellKeyValueDataTypes::REG_BIN) {
        if !entry.include_binary {
            return "(Binary data)".to_string();
        }
        // Binary branch: RECmd's binary switch covers all conversions including
        // Ip and Sid.
        return apply_binary_convert(entry.binary_convert, raw)
            .unwrap_or_else(|| triage_registry::value::bytes_to_hex_dashed(raw));
    }
    // Non-binary branch: RECmd's switch (Program.cs ~line 2573) only handles
    // Epoch, Filetime, Systemtime, DateTimeTicks, OLE — Ip, Sid, and None
    // have no case and keep the rendered string.
    match entry.binary_convert {
        BinaryConvert::Epoch
        | BinaryConvert::Filetime
        | BinaryConvert::Systemtime
        | BinaryConvert::DateTimeTicks
        | BinaryConvert::Ole => {
            apply_binary_convert(entry.binary_convert, raw).unwrap_or_else(|| rendered.to_string())
        }
        _ => rendered.to_string(),
    }
}

/// Expand a KeyPath that may contain `*` wildcards into concrete start keys.
/// No wildcard → at most one GetKey result. With `*`, walk segment-by-segment
/// matching subkey names (RECmd ExpandKeyPath), then add the paths recovery
/// gave `_keyPathKeyMap` that match the same pattern, in the order Registry
/// added them (after every live path, as in the map).
fn expand_key_path<'r>(
    hive: &mut Hive,
    key_path: &str,
    recovery: Option<&'r Recovery>,
) -> Vec<Node<'r>> {
    if !key_path.contains('*') {
        return hive.get_key(key_path).into_iter().map(Node::Live).collect();
    }
    let Some(root) = hive.root() else {
        return Vec::new();
    };
    let root_name = root.key_name.clone();
    let segments: Vec<&str> = key_path.split('\\').collect();
    let mut frontier = vec![root];
    for seg in &segments {
        let mut next = Vec::new();
        for mut node in frontier {
            for mut sub in hive.sub_keys(&mut node) {
                if segment_matches(seg, &sub.key_name) {
                    next.push(std::mem::take(&mut sub));
                }
            }
        }
        frontier = next;
    }
    let mut starts: Vec<Node<'r>> = frontier.into_iter().map(Node::Live).collect();
    if let Some(recovery) = recovery {
        let pattern: Vec<&str> = std::iter::once(root_name.as_str())
            .chain(segments.iter().copied())
            .collect();
        for path in recovery.paths() {
            let names: Vec<&str> = path.trim_start_matches('\\').split('\\').collect();
            let matches = names.len() == pattern.len()
                && pattern
                    .iter()
                    .zip(&names)
                    .all(|(seg, name)| segment_matches(seg, name));
            if matches {
                starts.extend(recovery.by_path(path).map(Node::Recovered));
            }
        }
    }
    starts
}

/// One path segment against one key name: `*`-glob or exact, both
/// case-insensitive.
fn segment_matches(seg: &str, name: &str) -> bool {
    if seg.contains('*') {
        wildcard_match(&seg.to_lowercase(), &name.to_lowercase())
    } else {
        name.eq_ignore_ascii_case(seg)
    }
}

/// Simple `*`-glob match (no `?`), matching RECmd's wildcard semantics.
/// Made `pub(crate)` so Task 7's plugin matcher can reuse it.
pub(crate) fn wildcard_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut pos = 0usize;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        match text[pos..].find(part) {
            Some(idx) => {
                if i == 0 && idx != 0 && !pattern.starts_with('*') {
                    return false;
                }
                pos += idx + part.len();
            }
            None => return false,
        }
    }
    if let Some(last) = parts.last() {
        if !last.is_empty() && !pattern.ends_with('*') {
            return text.ends_with(last);
        }
    }
    true
}

// ─── Engine integration test (env-gated) ───────────────────────────────────

#[cfg(test)]
mod engine_tests {
    use super::*;
    use crate::reb::{parse_reb, DFIR_BATCH};
    use triage_registry::hive::Hive;

    #[test]
    fn software_run_keys_emit_rows() {
        let Some((primary, logs)) = crate::testsupport::find_hive("SOFTWARE") else {
            eprintln!("SKIP: no SOFTWARE hive in test captures");
            return;
        };
        // Use recover=false to keep this test fast — the CLI default is true
        // (matching RECmd), but recover=true can take ~90s per hive. Overriding
        // to false here is intentional: do not change for test speed.
        let mut hive = Hive::open(&primary, &logs, false).unwrap();
        let entries = parse_reb(DFIR_BATCH).unwrap();
        let plugins = crate::plugins::registry();
        let mut rows = Vec::new();
        // No layout: this test drives the engine directly, with no router, so
        // a side-car reference is just the filename (`SideCarReference::new`).
        let detail_reference =
            SideCarReference::new(None, triage_core::attribution::Identity::System);
        for e in &entries {
            process_entry(
                &mut hive,
                &HiveSource {
                    path: "C:\\Windows\\System32\\config\\SOFTWARE",
                    detail_stem: "SOFTWARE",
                    detail_reference: &detail_reference,
                },
                e,
                &plugins,
                None,
                &mut |r| {
                    rows.push(r);
                    Ok(())
                },
                &mut |_name, _row| Ok(()),
            )
            .unwrap();
        }
        assert!(!rows.is_empty(), "DFIRBatch should match SOFTWARE keys");
        // All rows from a SOFTWARE hive must have hive_type == "Software"
        assert!(
            rows.iter().all(|r| r.hive_type == "Software"),
            "unexpected hive_type in rows"
        );
    }
}

// ─── Recovery (Task 23.3) ───────────────────────────────────────────────────

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use crate::reb::KeyEntry;
    use std::cell::RefCell;
    use std::rc::Rc;
    use triage_registry::hivetype::HiveType;
    use triage_testkit::regf::{DeletedKey, Parent, RegfBuilder, Vk, VkData, VkName};

    const RECENT: i64 = 0x01DC_0000_0000_0000;

    fn dword(name: &str, v: u32) -> Vk {
        Vk {
            name: VkName::Latin1(name.as_bytes().to_vec()),
            data_type: 4,
            data: VkData::Resident {
                len: 4,
                field: v.to_le_bytes(),
            },
            cell_slack: Vec::new(),
        }
    }

    fn entry(key_path: &str, value_name: Option<&str>, recursive: bool) -> KeyEntry {
        KeyEntry {
            description: "d".into(),
            hive_type: HiveType::NtUser,
            category: "c".into(),
            key_path: key_path.into(),
            value_name: value_name.map(str::to_owned),
            recursive,
            disable_plugin: false,
            include_binary: false,
            binary_convert: BinaryConvert::None,
            comment: String::new(),
        }
    }

    /// `image` opened as an NTUSER.DAT with notatin's recovery off.
    fn open(image: &[u8]) -> (tempfile::TempDir, Hive) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("NTUSER.DAT");
        std::fs::write(&path, image).expect("write hive");
        let hive = Hive::open(&path, &[], false).expect("open synthetic hive");
        (dir, hive)
    }

    /// The batch rows of `entry` over `image` and the plugin rows, with
    /// recovery when `recover`.
    fn run_with(
        image: &[u8],
        e: &KeyEntry,
        recover: bool,
        plugins: &[Box<dyn RegistryPlugin>],
    ) -> (Vec<BatchRecord>, Vec<(String, PluginRow)>) {
        let (_dir, mut hive) = open(image);
        let recovery = recover.then(|| Recovery::build(&mut hive));
        let reference = SideCarReference::new(None, triage_core::attribution::Identity::System);
        let mut rows = Vec::new();
        let mut details = Vec::new();
        process_entry(
            &mut hive,
            &HiveSource {
                path: "NTUSER.DAT",
                detail_stem: "NTUSER.DAT",
                detail_reference: &reference,
            },
            e,
            plugins,
            recovery.as_ref(),
            &mut |r| {
                rows.push(r);
                Ok(())
            },
            &mut |name, row| {
                details.push((name.to_owned(), row));
                Ok(())
            },
        )
        .expect("process_entry");
        (rows, details)
    }

    fn run(image: &[u8], e: &KeyEntry) -> Vec<BatchRecord> {
        run_with(image, e, true, &[]).0
    }

    /// (KeyPath, ValueName, ValueType, ValueData, Deleted) of each row.
    fn cells(rows: &[BatchRecord]) -> Vec<[&str; 5]> {
        rows.iter()
            .map(|r| {
                [
                    r.key_path.as_str(),
                    r.value_name.as_str(),
                    r.value_type.as_str(),
                    r.value_data.as_str(),
                    r.deleted.as_str(),
                ]
            })
            .collect()
    }

    fn free_value_image() -> Vec<u8> {
        RegfBuilder::new()
            .value(dword("v", 1))
            .free_value(dword("Gone", 5))
            .build()
    }

    fn deleted_key_image() -> Vec<u8> {
        let mut gone = DeletedKey::new(b"Gone", Parent::Root, RECENT);
        gone.values = vec![dword("a", 7)];
        RegfBuilder::new().deleted_key(gone).build()
    }

    #[test]
    fn extra_value_is_dumped_with_deleted_false() {
        let rows = run(&free_value_image(), &entry("*", None, false));
        // An entry naming the root itself: notatin resolves `ROOT` through
        // the root, so the live key is found by path.
        assert_eq!(
            cells(&rows),
            [
                ["ROOT", "v", "RegDword", "1", "False"],
                ["ROOT", "Gone", "RegDword", "5", "False"],
            ]
        );
    }

    #[test]
    fn deleted_subkey_is_dumped_by_a_recursive_entry() {
        let rows = run(&deleted_key_image(), &entry("*", None, true));
        let gone: Vec<_> = cells(&rows)
            .into_iter()
            .filter(|c| c[0] == r"ROOT\Gone")
            .collect();
        assert_eq!(gone, [[r"ROOT\Gone", "a", "RegDword", "7", "True"]]);
        let row = rows.iter().find(|r| r.key_path == r"ROOT\Gone").unwrap();
        let expected = triage_core::timestamp::filetime_to_datetime(i128::from(RECENT))
            .map(triage_core::timestamp::dt_to_iso8601)
            .unwrap();
        assert_eq!(row.last_write_timestamp, expected);
    }

    #[test]
    fn value_named_entry_finds_an_extra_value() {
        let rows = run(&free_value_image(), &entry("*", Some("Gone"), false));
        assert_eq!(cells(&rows), [["ROOT", "Gone", "RegDword", "5", "False"]]);
    }

    #[test]
    fn exact_path_entry_reaches_a_recovered_key() {
        let rows = run(&deleted_key_image(), &entry("Gone", None, false));
        assert_eq!(cells(&rows), [[r"ROOT\Gone", "a", "RegDword", "7", "True"]]);
    }

    #[test]
    fn wildcard_entry_reaches_a_recovered_key() {
        let rows = run(&deleted_key_image(), &entry("G*", None, false));
        assert_eq!(cells(&rows), [[r"ROOT\Gone", "a", "RegDword", "7", "True"]]);
    }

    /// Review Focus 1: a deleted key named as a live sibling is dumped with
    /// it, but a lookup by that path finds the live one (`_keyPathKeyMap`
    /// keeps the first path).
    #[test]
    fn recovered_namesake_is_dumped_but_not_looked_up() {
        let mut twin = DeletedKey::new(b"Twin", Parent::Root, RECENT);
        twin.values = vec![dword("d", 2)];
        let image = RegfBuilder::new()
            .sub_key(b"Twin")
            .deleted_key(twin)
            .build();

        let looked_up = run(&image, &entry("Twin", None, false));
        assert_eq!(cells(&looked_up), [[r"ROOT\Twin", "", "", "", "False"]]);
        // A wildcard expands over `_keyPathKeyMap`, which holds the path
        // once, for the live key: still only the live row.
        let expanded = run(&image, &entry("T*", None, false));
        assert_eq!(cells(&expanded), [[r"ROOT\Twin", "", "", "", "False"]]);

        let dumped = run(&image, &entry("*", None, true));
        let twins: Vec<_> = cells(&dumped)
            .into_iter()
            .filter(|c| c[0] == r"ROOT\Twin")
            .collect();
        assert_eq!(
            twins,
            [
                [r"ROOT\Twin", "", "", "", "False"],
                [r"ROOT\Twin", "d", "RegDword", "2", "True"],
            ]
        );
    }

    /// Review Focus 5: without a recovery the output is the live tree's,
    /// as for a hive with no free cells.
    #[test]
    fn recover_false_emits_no_recovered_rows() {
        let entries = [
            entry("*", None, true),
            entry("*", Some("Gone"), false),
            entry("Gone", None, false),
            entry("G*", None, false),
        ];
        // Each image with what recovery reads, and the same live tree
        // without it.
        let pairs = [
            (
                free_value_image(),
                RegfBuilder::new().value(dword("v", 1)).build(),
            ),
            (deleted_key_image(), RegfBuilder::new().build()),
        ];
        let rows = |rows: &[BatchRecord]| -> Vec<String> {
            rows.iter()
                .map(|r| {
                    format!(
                        "{:?} {}",
                        cells(std::slice::from_ref(r)),
                        r.last_write_timestamp
                    )
                })
                .collect()
        };
        for (image, live_only) in &pairs {
            for e in &entries {
                let without = run_with(image, e, false, &[]).0;
                let baseline = run_with(live_only, e, false, &[]).0;
                assert_eq!(rows(&without), rows(&baseline), "entry {}", e.key_path);
            }
        }
    }

    /// A plugin that records what the batch engine hands it.
    struct Probe {
        paths: &'static [&'static str],
        seen: Rc<RefCell<Vec<String>>>,
    }

    impl RegistryPlugin for Probe {
        fn plugin_name(&self) -> &'static str {
            "Probe"
        }

        fn key_paths(&self) -> &[&'static str] {
            self.paths
        }

        fn process_with_recovery(
            &self,
            key: &mut CellKeyNode,
            values: &[PluginValue],
            _hive: &mut Hive,
            recovery: Option<&Recovery>,
        ) -> Vec<PluginRow> {
            let mut seen = self.seen.borrow_mut();
            seen.push(key.path.clone());
            seen.extend(
                values
                    .iter()
                    .map(|v| format!("{}={}", v.name, v.value_data)),
            );
            seen.push(format!("recovery={}", recovery.is_some()));
            Vec::new()
        }
    }

    /// A live plugin key's extra values reach the plugin after its live
    /// ones, with the recovery itself; a deleted key never runs one, and
    /// takes the default dump.
    #[test]
    fn plugins_see_extra_values_and_never_run_on_a_deleted_key() {
        let seen = Rc::new(RefCell::new(Vec::new()));
        let plugins: Vec<Box<dyn RegistryPlugin>> = vec![Box::new(Probe {
            // The root (whose pretty path is `\ROOT`) and anything ending
            // in `one`, as `ROOT\Gone` does.
            paths: &["*oot", "*one"],
            seen: Rc::clone(&seen),
        })];
        let (rows, _) = run_with(
            &free_value_image(),
            &entry("*", None, false),
            true,
            &plugins,
        );
        assert!(rows.is_empty(), "the plugin path skips the default dump");
        assert_eq!(*seen.borrow(), [r"\ROOT", "v=1", "Gone=5", "recovery=true"]);

        seen.borrow_mut().clear();
        let (rows, _) = run_with(
            &deleted_key_image(),
            &entry("Gone", None, false),
            true,
            &plugins,
        );
        assert!(seen.borrow().is_empty(), "{:?}", seen.borrow());
        assert_eq!(cells(&rows), [[r"ROOT\Gone", "a", "RegDword", "7", "True"]]);
    }
}

// ─── Existing header test ────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// RECmd 2026.10 (`FirstOrDefault`, was `SingleOrDefault`): a key that
    /// holds the same value name twice yields the first, compared
    /// case-insensitively.
    #[test]
    fn a_repeated_value_name_takes_the_first_match() {
        let values = [("Other", 1), ("Run", 2), ("RUN", 3), ("run", 4)];
        let found = first_named(&values, "run", |v| v.0.to_string());
        assert_eq!(found, Some(&("Run", 2)));
        assert_eq!(first_named(&values, "Missing", |v| v.0.to_string()), None);
    }

    /// Guard: the emitted CSV header must match RECmd's BatchCsvOut header exactly.
    /// Any field rename or reorder will break compat with RECmd consumers.
    #[test]
    fn batch_record_csv_header_matches_recmd() {
        let record = BatchRecord {
            hive_path: String::new(),
            hive_type: String::new(),
            description: String::new(),
            category: String::new(),
            key_path: String::new(),
            value_name: String::new(),
            value_type: String::new(),
            value_data: String::new(),
            value_data2: String::new(),
            value_data3: String::new(),
            comment: String::new(),
            recursive: dotnet_bool(false),
            deleted: dotnet_bool(false),
            last_write_timestamp: String::new(),
            plugin_detail_file: String::new(),
        };

        let mut buf = Vec::new();
        {
            let mut wtr = csv::Writer::from_writer(&mut buf);
            wtr.serialize(&record).expect("serialize");
            wtr.flush().expect("flush");
        }

        let text = String::from_utf8(buf).expect("utf8");
        let header = text.lines().next().expect("header line");
        assert_eq!(
            header,
            "HivePath,HiveType,Description,Category,KeyPath,ValueName,ValueType,\
ValueData,ValueData2,ValueData3,Comment,Recursive,Deleted,LastWriteTimestamp,PluginDetailFile"
        );
    }

    /// Guard: Recursive and Deleted must serialize as C# "True"/"False" (not
    /// Rust "true"/"false") to match RECmd's BatchCsvOut output.
    #[test]
    fn bool_columns_serialize_as_dotnet_capitalized() {
        let record_true_false = BatchRecord {
            hive_path: String::new(),
            hive_type: String::new(),
            description: String::new(),
            category: String::new(),
            key_path: String::new(),
            value_name: String::new(),
            value_type: String::new(),
            value_data: String::new(),
            value_data2: String::new(),
            value_data3: String::new(),
            comment: String::new(),
            recursive: dotnet_bool(true),
            deleted: dotnet_bool(false),
            last_write_timestamp: String::new(),
            plugin_detail_file: String::new(),
        };

        let mut buf = Vec::new();
        {
            let mut wtr = csv::Writer::from_writer(&mut buf);
            wtr.serialize(&record_true_false).expect("serialize");
            wtr.flush().expect("flush");
        }

        let text = String::from_utf8(buf).expect("utf8");
        let row = text.lines().nth(1).expect("data row");
        let fields: Vec<&str> = row.split(',').collect();
        // Recursive is column index 11, Deleted is index 12 (0-based).
        assert_eq!(
            fields[11], "True",
            "Recursive=true must serialize as \"True\", got {:?}",
            fields[11]
        );
        assert_eq!(
            fields[12], "False",
            "Deleted=false must serialize as \"False\", got {:?}",
            fields[12]
        );
    }
}
