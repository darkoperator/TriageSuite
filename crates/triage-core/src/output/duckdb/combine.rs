//! Merging a run's inventory into the one an earlier run left in the same
//! output folder.
//!
//! A second run into one `--out` used to replace the inventory, so the first
//! run's files vanished from the views while still sitting on disk. Combining
//! keeps the newest run per host and dataset and records which run produced
//! each file (`DatasetFile::run_id`), so `_triage_run_id` stays truthful.

use crate::output::duckdb::inventory::{Dataset, DatasetFile, Inventory, Status, SCHEMA_VERSION};
use std::collections::BTreeSet;
use std::path::Path;

/// Parse an earlier `datasets.json`. `Err` carries the warning to record;
/// an earlier inventory that cannot be used is never an error for the run.
pub fn parse_previous(text: &str) -> Result<Inventory, String> {
    let previous: Inventory = serde_json::from_str(text)
        .map_err(|e| format!("earlier duckdb/datasets.json ignored: not readable ({e})"))?;
    if previous.schema_version > SCHEMA_VERSION {
        return Err(format!(
            "earlier duckdb/datasets.json ignored: schema version {} is newer than {}",
            previous.schema_version, SCHEMA_VERSION
        ));
    }
    Ok(previous)
}

/// Combine `new` with the inventory from an earlier run into the same output
/// folder. `exists` says whether a file (joined onto `out_root`) is still on
/// disk.
pub fn combine(
    mut new: Inventory,
    previous: Option<Inventory>,
    exists: &dyn Fn(&Path) -> bool,
) -> Inventory {
    let Some(previous) = previous else {
        stamp_new(&mut new);
        return new;
    };
    stamp_new(&mut new);
    if previous.status != Status::Ok {
        new.warnings.push(format!(
            "earlier run {} ignored: its inventory status was not ok",
            previous.run_id
        ));
        return new;
    }
    if previous.schema_version > SCHEMA_VERSION {
        new.warnings.push(format!(
            "earlier run {} ignored: schema version {} is newer than {}",
            previous.run_id, previous.schema_version, SCHEMA_VERSION
        ));
        return new;
    }

    if new.status == Status::RunRejected {
        new.warnings.push(format!(
            "run {} was rejected; views describe earlier runs only",
            new.run_id
        ));
    }

    let previous_run = previous.run_id.clone();
    let mut warnings = Vec::new();
    let mut carried: Vec<Dataset> = Vec::new();
    for mut old in previous.datasets {
        for file in &mut old.files {
            if file.run_id.is_none() {
                file.run_id = Some(previous_run.clone());
            }
        }
        let matched = new
            .datasets
            .iter_mut()
            .find(|d| d.tool == old.tool && d.dataset_id == old.dataset_id);
        match matched {
            Some(target) => merge_into(target, old, &new.out_root, exists, &mut warnings),
            None => {
                let kept = keep_present(old.files, &new.out_root, exists, &mut warnings);
                if !kept.is_empty() {
                    old.files = kept;
                    carried.push(old);
                }
            }
        }
    }
    new.datasets.extend(carried);
    new.warnings.extend(warnings);
    if !new.datasets.is_empty() {
        new.status = Status::Ok;
    }
    new
}

fn stamp_new(new: &mut Inventory) {
    new.schema_version = SCHEMA_VERSION;
    let run_id = new.run_id.clone();
    for file in new.datasets.iter_mut().flat_map(|d| d.files.iter_mut()) {
        file.run_id = Some(run_id.clone());
    }
}

/// Drop files that are gone from disk, with a warning each.
fn keep_present(
    files: Vec<DatasetFile>,
    out_root: &Path,
    exists: &dyn Fn(&Path) -> bool,
    warnings: &mut Vec<String>,
) -> Vec<DatasetFile> {
    files
        .into_iter()
        .filter(|file| {
            if exists(&out_root.join(&file.path)) {
                return true;
            }
            warnings.push(format!(
                "{}: listed by run {} but no longer present; left out",
                file.path.display(),
                file.run_id.as_deref().unwrap_or("?")
            ));
            false
        })
        .collect()
}

fn merge_into(
    target: &mut Dataset,
    old: Dataset,
    out_root: &Path,
    exists: &dyn Fn(&Path) -> bool,
    warnings: &mut Vec<String>,
) {
    let new_hosts: BTreeSet<String> = target.files.iter().map(|f| f.host.clone()).collect();
    let survivors: Vec<DatasetFile> = old
        .files
        .into_iter()
        .filter(|f| !new_hosts.contains(&f.host))
        .collect();
    let survivors = keep_present(survivors, out_root, exists, warnings);

    let meta = &target.metadata_columns;
    let reserved = [&meta.run_id, &meta.host, &meta.identity, &meta.output_file];
    let mut kept = Vec::new();
    for file in survivors {
        let clash = file
            .header
            .as_ref()
            .is_some_and(|h| h.iter().any(|c| reserved.contains(&c)));
        if clash {
            warnings.push(format!(
                "{}: its header uses a metadata column name of the combined view; left out",
                file.path.display()
            ));
        } else {
            kept.push(file);
        }
    }
    if kept.is_empty() {
        return;
    }

    let mut seen: BTreeSet<String> = target.columns.iter().cloned().collect();
    for file in &kept {
        if !file.included_in_view {
            continue;
        }
        for name in file.header.iter().flatten() {
            if seen.insert(name.clone()) {
                target.columns.push(name.clone());
            }
        }
    }
    for (key, value) in old.effective_types {
        target.effective_types.entry(key).or_insert(value);
    }
    target.files.extend(kept);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::duckdb::inventory::{FileRole, MetadataColumns};
    use std::path::PathBuf;

    fn file(host: &str, run: Option<&str>, header: &[&str]) -> DatasetFile {
        DatasetFile {
            path: PathBuf::from(format!("{host}/EvtxTriage/events.csv")),
            host: host.into(),
            identity: None,
            role: FileRole::Primary,
            included_in_view: true,
            derived_into: None,
            header: Some(header.iter().map(|s| s.to_string()).collect()),
            warnings: Vec::new(),
            run_id: run.map(str::to_string),
        }
    }

    fn dataset(tool: &str, id: &str, files: Vec<DatasetFile>) -> Dataset {
        let columns = files
            .first()
            .and_then(|f| f.header.clone())
            .unwrap_or_default();
        Dataset {
            view: format!("{tool}_{id}"),
            raw_view: format!("{tool}_{id}_raw"),
            tool: tool.into(),
            dataset_id: id.into(),
            source: "internal".into(),
            metadata_columns: MetadataColumns {
                run_id: "_triage_run_id".into(),
                host: "_triage_host".into(),
                identity: "_triage_identity".into(),
                output_file: "_triage_output_file".into(),
            },
            evidence_path_column: None,
            columns,
            effective_types: Default::default(),
            files,
        }
    }

    fn inventory(run: &str, schema: u32, datasets: Vec<Dataset>) -> Inventory {
        let mut inv = Inventory::empty(run, "gen", "now", Path::new("out"), Status::Ok);
        inv.schema_version = schema;
        inv.datasets = datasets;
        inv
    }

    fn present(_: &Path) -> bool {
        true
    }

    #[test]
    fn newer_run_replaces_only_its_hosts() {
        let old = inventory(
            "R1",
            2,
            vec![dataset(
                "evtxtriage",
                "events",
                vec![
                    file("WS01", Some("R1"), &["A"]),
                    file("WS02", Some("R1"), &["A"]),
                ],
            )],
        );
        let new = inventory(
            "R2",
            2,
            vec![dataset(
                "evtxtriage",
                "events",
                vec![file("WS01", None, &["A"])],
            )],
        );
        let got = combine(new, Some(old), &present);
        let files = &got.datasets[0].files;
        assert_eq!(files.len(), 2);
        assert_eq!(
            (files[0].host.as_str(), files[0].run_id.as_deref()),
            ("WS01", Some("R2"))
        );
        assert_eq!(
            (files[1].host.as_str(), files[1].run_id.as_deref()),
            ("WS02", Some("R1"))
        );
    }

    #[test]
    fn dataset_only_in_previous_is_carried_over() {
        let old = inventory(
            "R1",
            2,
            vec![dataset(
                "lnktriage",
                "links",
                vec![file("WS02", Some("R1"), &["L"])],
            )],
        );
        let new = inventory(
            "R2",
            2,
            vec![dataset(
                "evtxtriage",
                "events",
                vec![file("WS01", None, &["A"])],
            )],
        );
        let got = combine(new, Some(old), &present);
        assert_eq!(got.datasets.len(), 2);
        assert_eq!(got.datasets[1].dataset_id, "links");
        assert_eq!(got.datasets[1].files[0].run_id.as_deref(), Some("R1"));
    }

    #[test]
    fn host_processed_without_that_dataset_keeps_old_files() {
        // The new run covered WS01 but produced only another dataset for it.
        let old = inventory(
            "R1",
            2,
            vec![dataset(
                "lnktriage",
                "links",
                vec![file("WS01", Some("R1"), &["L"])],
            )],
        );
        let new = inventory(
            "R2",
            2,
            vec![dataset(
                "evtxtriage",
                "events",
                vec![file("WS01", None, &["A"])],
            )],
        );
        let got = combine(new, Some(old), &present);
        let links = got
            .datasets
            .iter()
            .find(|d| d.dataset_id == "links")
            .expect("links");
        assert_eq!(links.files.len(), 1);
        assert_eq!(links.files[0].run_id.as_deref(), Some("R1"));
    }

    #[test]
    fn missing_previous_file_is_dropped_with_warning() {
        let old = inventory(
            "R1",
            2,
            vec![dataset(
                "evtxtriage",
                "events",
                vec![file("WS02", Some("R1"), &["A"])],
            )],
        );
        let new = inventory(
            "R2",
            2,
            vec![dataset(
                "evtxtriage",
                "events",
                vec![file("WS01", None, &["A"])],
            )],
        );
        let got = combine(new, Some(old), &|_| false);
        assert_eq!(got.datasets[0].files.len(), 1);
        assert!(
            got.warnings.iter().any(|w| w
                == "WS02/EvtxTriage/events.csv: listed by run R1 but no longer present; left out"),
            "{:?}",
            got.warnings
        );
    }

    #[test]
    fn schema_one_previous_gets_its_inventory_run_id() {
        let old = inventory(
            "R1",
            1,
            vec![dataset(
                "evtxtriage",
                "events",
                vec![file("WS02", None, &["A"])],
            )],
        );
        let new = inventory(
            "R2",
            2,
            vec![dataset(
                "evtxtriage",
                "events",
                vec![file("WS01", None, &["A"])],
            )],
        );
        let got = combine(new, Some(old), &present);
        let ws02 = got.datasets[0]
            .files
            .iter()
            .find(|f| f.host == "WS02")
            .expect("ws02");
        assert_eq!(ws02.run_id.as_deref(), Some("R1"));
    }

    #[test]
    fn rejected_run_keeps_earlier_views() {
        let old = inventory(
            "R1",
            2,
            vec![dataset(
                "evtxtriage",
                "events",
                vec![file("WS01", Some("R1"), &["A"])],
            )],
        );
        let new = Inventory::empty("R2", "gen2", "now", Path::new("out"), Status::RunRejected);
        let got = combine(new, Some(old), &present);
        assert_eq!(got.status, Status::Ok);
        assert_eq!(got.run_id, "R2");
        assert_eq!(got.datasets.len(), 1);
        assert!(got
            .warnings
            .contains(&"run R2 was rejected; views describe earlier runs only".to_string()));
    }

    #[test]
    fn unparseable_or_newer_previous_is_ignored() {
        assert!(parse_previous("{ not json").is_err());

        let mut newer = inventory(
            "R1",
            3,
            vec![dataset(
                "evtxtriage",
                "events",
                vec![file("WS02", Some("R1"), &["A"])],
            )],
        );
        let text = serde_json::to_string(&newer).expect("json");
        assert!(parse_previous(&text).is_err());

        let new = inventory(
            "R2",
            2,
            vec![dataset(
                "evtxtriage",
                "events",
                vec![file("WS01", None, &["A"])],
            )],
        );
        let got = combine(new.clone(), Some(newer.clone()), &present);
        assert_eq!(got.datasets[0].files.len(), 1);
        assert!(!got.warnings.is_empty());

        newer.schema_version = 2;
        newer.status = Status::NoCsvOutput;
        let got = combine(new, Some(newer), &present);
        assert_eq!(got.datasets[0].files.len(), 1);
        assert!(!got.warnings.is_empty());
    }

    #[test]
    fn previous_file_using_a_metadata_name_is_dropped() {
        let old = inventory(
            "R1",
            2,
            vec![dataset(
                "evtxtriage",
                "events",
                vec![file("WS02", Some("R1"), &["A", "_triage_host"])],
            )],
        );
        let new = inventory(
            "R2",
            2,
            vec![dataset(
                "evtxtriage",
                "events",
                vec![file("WS01", None, &["A"])],
            )],
        );
        let got = combine(new, Some(old), &present);
        assert_eq!(got.datasets[0].files.len(), 1);
        assert_eq!(got.warnings.len(), 1);
    }
}
