//! SumETriage: SumECmd-compatible Windows SUM / User Access Logging parser.

pub mod datasets;
pub mod detail;
pub mod helpers;
pub mod identity;

use std::path::Path;

use crate::datasets::ChainedDbInfo;

use triage_core::error::TriageError;
use triage_core::output::dataset::{DatasetSpec, JsonFraming};
use triage_core::output::router::OutputRouter;
use triage_core::tool::{Scope, Tool};

pub const DATASETS: &[DatasetSpec] = &[
    DatasetSpec {
        id: "system_ident",
        default_basename: "SumETriage_SystemIdentInfo_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_SystemIdentInfo"),
    },
    DatasetSpec {
        id: "role_infos",
        default_basename: "SumETriage_RoleInfos_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_RoleInfos"),
    },
    DatasetSpec {
        id: "chained_db",
        default_basename: "SumETriage_ChainedDbInfo_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_ChainedDbInfo"),
    },
    DatasetSpec {
        id: "clients",
        default_basename: "SumETriage_Clients_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_Clients"),
    },
    DatasetSpec {
        id: "clients_detailed",
        default_basename: "SumETriage_ClientsDetailed_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_ClientsDetailed"),
    },
    DatasetSpec {
        id: "dns_info",
        default_basename: "SumETriage_DnsInfo_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_DnsInfo"),
    },
    DatasetSpec {
        id: "role_accesses",
        default_basename: "SumETriage_RoleAccesses_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_RoleAccesses"),
    },
    DatasetSpec {
        id: "vm_info",
        default_basename: "SumETriage_VmInfo_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_VmInfo"),
    },
];

pub struct SumTool;

impl Default for SumTool {
    fn default() -> Self {
        SumTool
    }
}

impl Tool for SumTool {
    fn binary_name(&self) -> &'static str {
        "SumETriage"
    }

    fn patterns(&self) -> &[&'static str] {
        &["SystemIdentity.mdb"]
    }

    fn validate_legacy(&self, path: &Path) -> bool {
        triage_ese::header::is_ese(path)
    }

    fn invalid_content_is_corrupt(&self) -> bool {
        true
    }

    fn datasets(&self) -> &'static [DatasetSpec] {
        DATASETS
    }

    fn scope(&self) -> Scope {
        Scope::SystemWide
    }

    fn resource_class(&self) -> triage_core::tool::ResourceClass {
        triage_core::tool::ResourceClass::Heavy
    }

    fn parse(&self, path: &Path, out: &mut OutputRouter) -> Result<u64, TriageError> {
        let artifact_err = |e: triage_ese::EseError| TriageError::Artifact {
            path: path.to_path_buf(),
            message: e.to_string(),
        };

        let db = triage_ese::Database::open(path).map_err(artifact_err)?;
        if db.is_dirty() {
            eprintln!(
                "SumETriage: {}: WARNING — database was not cleanly shut down (dirty); \
                 emitted records may be incomplete or inconsistent",
                path.display()
            );
        }

        let ident = identity::read(&db).map_err(artifact_err)?;

        let mut count = 0u64;
        for rec in &ident.system_idents {
            out.write("system_ident", rec)?;
            count += 1;
        }
        for rec in &ident.role_infos {
            out.write("role_infos", rec)?;
            count += 1;
        }
        for rec in &ident.chained {
            out.write("chained_db", rec)?;
            count += 1;
        }

        // --- DETAIL pass: Current.mdb, the chained .mdb, then unlisted .mdb ---
        let dir = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let names: Vec<String> = std::fs::read_dir(&dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| e.path().is_file())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default();

        for (filename, year) in work_list(&names, &ident.chained) {
            let db_path = dir.join(&filename);
            let fallback = fallback_year(&ident.chained, modified_year(&db_path));
            let sib = match triage_ese::Database::open(&db_path) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("SumETriage: {}: skipping ({e})", db_path.display());
                    continue;
                }
            };
            if sib.is_dirty() {
                eprintln!(
                    "SumETriage: {}: WARNING — database was not cleanly shut down (dirty); \
                     emitted records may be incomplete or inconsistent",
                    db_path.display()
                );
            }
            let det = detail::read(&sib, &ident.role_map, year, fallback, &filename);
            for rec in &det.clients {
                out.write("clients", rec)?;
                count += 1;
            }
            for rec in &det.clients_detailed {
                out.write("clients_detailed", rec)?;
                count += 1;
            }
            for rec in &det.dns {
                out.write("dns_info", rec)?;
                count += 1;
            }
            for rec in &det.role_accesses {
                out.write("role_accesses", rec)?;
                count += 1;
            }
            for rec in &det.vms {
                out.write("vm_info", rec)?;
                count += 1;
            }
        }

        Ok(count)
    }
}

/// The detail databases to read from a SUM directory listing, in SumECmd
/// 2026.10's order, each with its stored year (`None`: dated from its data):
/// Current.mdb, then each CHAINED_DATABASES entry that exists, then every other
/// `.mdb` the list omits. Names match case-insensitively, as on NTFS; the
/// on-disk spelling is kept for SourceFile.
fn work_list(names: &[String], chained: &[ChainedDbInfo]) -> Vec<(String, Option<i32>)> {
    let find = |want: &str| names.iter().find(|n| n.eq_ignore_ascii_case(want));
    let mut out = Vec::new();
    if let Some(current) = find(CURRENT_MDB) {
        out.push((current.clone(), None));
    }
    for c in chained {
        if let Some(name) = find(&c.file_name) {
            out.push((name.clone(), Some(c.year as i32)));
        }
    }
    let mut others: Vec<&String> = names
        .iter()
        .filter(|n| {
            n.len() > 4
                && n.is_char_boundary(n.len() - 4)
                && n[n.len() - 4..].eq_ignore_ascii_case(".mdb")
        })
        .filter(|n| {
            !n.eq_ignore_ascii_case(SYSTEM_IDENTITY_MDB)
                && !n.eq_ignore_ascii_case(CURRENT_MDB)
                && !chained.iter().any(|c| n.eq_ignore_ascii_case(&c.file_name))
        })
        .collect();
    others.sort_by_key(|n| n.to_uppercase());
    out.extend(others.into_iter().map(|n| (n.clone(), None)));
    out
}

/// The year for a database with none stored and no dated rows: the year after
/// the newest chained database, else the year the file was last written.
fn fallback_year(chained: &[ChainedDbInfo], modified_year: i32) -> i32 {
    chained
        .iter()
        .map(|c| c.year as i32)
        .max()
        .map_or(modified_year, |y| y.saturating_add(1))
}

/// The UTC year `path` was last written; the current year if unknown.
fn modified_year(path: &Path) -> i32 {
    use chrono::Datelike;
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .map(chrono::DateTime::<chrono::Utc>::from)
        .unwrap_or_else(|_| chrono::Utc::now())
        .year()
}

const SYSTEM_IDENTITY_MDB: &str = "SystemIdentity.mdb";
const CURRENT_MDB: &str = "Current.mdb";

#[cfg(test)]
mod tests {
    use super::*;

    fn chained(year: i64, file_name: &str) -> ChainedDbInfo {
        ChainedDbInfo {
            year,
            file_name: file_name.to_string(),
        }
    }

    #[test]
    fn work_list_is_current_then_chained_then_unlisted() {
        let names: Vec<String> = [
            "{B}.mdb",
            "SystemIdentity.mdb",
            "current.mdb",
            "{C}.MDB",
            "Svc.log",
            "{a}.mdb",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let list = work_list(
            &names,
            &[chained(2025, "{b}.mdb"), chained(2024, "{gone}.mdb")],
        );
        assert_eq!(
            list,
            vec![
                ("current.mdb".to_string(), None),
                ("{B}.mdb".to_string(), Some(2025)),
                ("{a}.mdb".to_string(), None),
                ("{C}.MDB".to_string(), None),
            ]
        );
    }

    #[test]
    fn fallback_year_is_after_the_newest_chained_database() {
        assert_eq!(
            fallback_year(&[chained(2024, "a"), chained(2025, "b")], 1999),
            2026
        );
        assert_eq!(fallback_year(&[], 1999), 1999);
    }
}
