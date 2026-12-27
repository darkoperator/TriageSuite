//! Read one Current/chained .mdb: CLIENTS (+ day expansion), DNS, ROLE_ACCESS,
//! VIRTUALMACHINES. Joins RoleGuid->RoleName from the identity map; stamps the
//! bare filename as SourceFile.

use std::collections::HashMap;

use triage_core::timestamp::WinTimestamp;
use triage_ese::{Database, EseValue};

use crate::datasets::{
    ClientDayDetail, ClientEntry, DnsEntry, RoleAccessEntry, VmEntry, CLIENTS_TABLE, DNS_TABLE,
    ROLE_ACCESS_TABLE, VIRTUALMACHINES_TABLE,
};
use crate::helpers::{bytes_to_ip, day_to_date, filetime_to_wints, format_guid};

pub const UNKNOWN_ROLE: &str = "(Unknown Role Guid)";

/// Read a timestamp cell robustly: a DateTime coltyp arrives as
/// `EseValue::DateTime`; an Int64 FILETIME arrives as `EseValue::Int`.
fn read_ts(v: &EseValue) -> WinTimestamp {
    if let Some(ts) = v.as_timestamp() {
        *ts
    } else {
        filetime_to_wints(v.as_i64().unwrap_or(0))
    }
}

/// All DETAIL rows from one database.
#[derive(Default)]
pub struct Detail {
    pub clients: Vec<ClientEntry>,
    pub clients_detailed: Vec<ClientDayDetail>,
    pub dns: Vec<DnsEntry>,
    pub role_accesses: Vec<RoleAccessEntry>,
    pub vms: Vec<VmEntry>,
}

fn indexer(db: &Database, table: &str) -> Option<HashMap<String, usize>> {
    let cols = db.columns(table).ok()?;
    Some(
        cols.into_iter()
            .enumerate()
            .map(|(i, c)| (c.name, i))
            .collect(),
    )
}

fn role_desc(role_map: &HashMap<String, String>, guid: &str) -> String {
    role_map
        .get(guid)
        .cloned()
        .unwrap_or_else(|| UNKNOWN_ROLE.to_string())
}

/// `year` is the calendar year for CLIENTS Day{n}->Date expansion: the
/// CHAINED_DATABASES.Year of a listed database, or `None` for one whose year is
/// not stored (Current.mdb, or a yearly .mdb the list omits), which then takes
/// [`year_from_data`], else `fallback_year`. `source_file` is the bare filename.
pub fn read(
    db: &Database,
    role_map: &HashMap<String, String>,
    year: Option<i32>,
    fallback_year: i32,
    source_file: &str,
) -> Detail {
    let mut out = Detail::default();
    read_clients(db, role_map, source_file, &mut out);
    read_dns(db, source_file, &mut out);
    read_role_accesses(db, role_map, source_file, &mut out);
    read_vms(db, source_file, &mut out);
    date_days(&mut out, year, fallback_year);
    out
}

/// The year of a database that does not store one: the latest year among its
/// client, role and DNS access times (SumECmd 2026.10 `YearFromData`), ignoring
/// unset and 1601 values. `None` when there are none.
pub fn year_from_data(d: &Detail) -> Option<i32> {
    use chrono::Datelike;
    d.clients
        .iter()
        .map(|c| c.last_access)
        .chain(d.role_accesses.iter().map(|r| r.last_seen))
        .chain(d.dns.iter().map(|r| r.last_seen))
        .filter_map(|t| t.datetime())
        .filter(|t| t.year() > 1601)
        .max()
        .map(|t| t.year())
}

/// Fill each ClientsDetailed `Date` once the database's year is known.
fn date_days(d: &mut Detail, year: Option<i32>, fallback_year: i32) {
    let year = year.or_else(|| year_from_data(d)).unwrap_or(fallback_year);
    for row in &mut d.clients_detailed {
        row.date = day_to_date(year, row.day_number);
    }
}

/// A Day{n} cell is an unsigned 16-bit count; a signed read of one over
/// 32,767 comes back negative.
pub fn day_count(raw: i64) -> i64 {
    i64::from(raw as u16)
}

fn read_clients(
    db: &Database,
    role_map: &HashMap<String, String>,
    source_file: &str,
    out: &mut Detail,
) {
    if !db.table_exists(CLIENTS_TABLE) {
        return;
    }
    let Some(ix) = indexer(db, CLIENTS_TABLE) else {
        return;
    };
    let g = |n: &str| ix.get(n).copied();
    let Ok(rows) = db.rows(CLIENTS_TABLE) else {
        return;
    };

    // Pre-resolve Day1..Day366 indices once.
    let day_idx: Vec<(i64, usize)> = (1..=366)
        .filter_map(|n| g(&format!("Day{n}")).map(|i| (n, i)))
        .collect();

    for row in rows {
        let cell = |opt: Option<usize>| opt.map(|i| &row[i]);
        let role_guid = cell(g("RoleGuid"))
            .and_then(|v| v.as_bytes())
            .map(format_guid)
            .unwrap_or_default();
        let role_description = role_desc(role_map, &role_guid);
        let authenticated_user_name = cell(g("AuthenticatedUserName"))
            .and_then(|v| v.as_text())
            .unwrap_or_default()
            .to_string();
        let total_accesses = cell(g("TotalAccesses"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let insert_date = cell(g("InsertDate"))
            .map(read_ts)
            .unwrap_or_else(WinTimestamp::none);
        let last_access = cell(g("LastAccess"))
            .map(read_ts)
            .unwrap_or_else(WinTimestamp::none);
        let ip_address = cell(g("Address"))
            .and_then(|v| v.as_bytes())
            .map(bytes_to_ip)
            .unwrap_or_default();
        let client_name = cell(g("ClientName"))
            .and_then(|v| v.as_text())
            .unwrap_or_default()
            .to_string();
        let tenant_id = cell(g("TenantId"))
            .and_then(|v| v.as_bytes())
            .map(format_guid)
            .unwrap_or_default();

        out.clients.push(ClientEntry {
            role_guid: role_guid.clone(),
            role_description: role_description.clone(),
            authenticated_user_name: authenticated_user_name.clone(),
            total_accesses,
            insert_date,
            last_access,
            ip_address: ip_address.clone(),
            client_name: client_name.clone(),
            tenant_id: tenant_id.clone(),
            source_file: source_file.to_string(),
        });

        // Day expansion: one ClientsDetailed row per day column present (sparse
        // tagged column; absent days are Null/None and skipped). `Date` is
        // filled by `date_days` once the database's year is known.
        for (n, idx) in &day_idx {
            if let Some(raw) = row[*idx].as_i64() {
                out.clients_detailed.push(ClientDayDetail {
                    date: String::new(),
                    count: day_count(raw),
                    day_number: *n,
                    role_guid: role_guid.clone(),
                    role_description: role_description.clone(),
                    authenticated_user_name: authenticated_user_name.clone(),
                    total_accesses,
                    insert_date,
                    last_access,
                    ip_address: ip_address.clone(),
                    client_name: client_name.clone(),
                    tenant_id: tenant_id.clone(),
                    source_file: source_file.to_string(),
                });
            }
        }
    }
}

fn read_dns(db: &Database, source_file: &str, out: &mut Detail) {
    if !db.table_exists(DNS_TABLE) {
        return;
    }
    let Some(ix) = indexer(db, DNS_TABLE) else {
        return;
    };
    let g = |n: &str| ix.get(n).copied();
    let Ok(rows) = db.rows(DNS_TABLE) else { return };
    for row in rows {
        let cell = |opt: Option<usize>| opt.map(|i| &row[i]);
        out.dns.push(DnsEntry {
            host_name: cell(g("HostName"))
                .and_then(|v| v.as_text())
                .unwrap_or_default()
                .to_string(),
            address: cell(g("Address"))
                .and_then(|v| v.as_text())
                .unwrap_or_default()
                .to_string(),
            last_seen: cell(g("LastSeen"))
                .map(read_ts)
                .unwrap_or_else(WinTimestamp::none),
            source_file: source_file.to_string(),
        });
    }
}

fn read_role_accesses(
    db: &Database,
    role_map: &HashMap<String, String>,
    source_file: &str,
    out: &mut Detail,
) {
    if !db.table_exists(ROLE_ACCESS_TABLE) {
        return;
    }
    let Some(ix) = indexer(db, ROLE_ACCESS_TABLE) else {
        return;
    };
    let g = |n: &str| ix.get(n).copied();
    let Ok(rows) = db.rows(ROLE_ACCESS_TABLE) else {
        return;
    };
    for row in rows {
        let cell = |opt: Option<usize>| opt.map(|i| &row[i]);
        let role_guid = cell(g("RoleGuid"))
            .and_then(|v| v.as_bytes())
            .map(format_guid)
            .unwrap_or_default();
        out.role_accesses.push(RoleAccessEntry {
            role_description: role_desc(role_map, &role_guid),
            role_guid,
            first_seen: cell(g("FirstSeen"))
                .map(read_ts)
                .unwrap_or_else(WinTimestamp::none),
            last_seen: cell(g("LastSeen"))
                .map(read_ts)
                .unwrap_or_else(WinTimestamp::none),
            source_file: source_file.to_string(),
        });
    }
}

fn read_vms(db: &Database, source_file: &str, out: &mut Detail) {
    if !db.table_exists(VIRTUALMACHINES_TABLE) {
        return;
    }
    let Some(ix) = indexer(db, VIRTUALMACHINES_TABLE) else {
        return;
    };
    let g = |n: &str| ix.get(n).copied();
    let Ok(rows) = db.rows(VIRTUALMACHINES_TABLE) else {
        return;
    };
    for row in rows {
        let cell = |opt: Option<usize>| opt.map(|i| &row[i]);
        out.vms.push(VmEntry {
            serial_number: cell(g("SerialNumber"))
                .and_then(|v| v.as_text())
                .unwrap_or_default()
                .to_string(),
            creation_time: cell(g("CreationTime"))
                .map(read_ts)
                .unwrap_or_else(WinTimestamp::none),
            last_seen_active: cell(g("LastSeenActive"))
                .map(read_ts)
                .unwrap_or_else(WinTimestamp::none),
            bios_guid: cell(g("BIOSGuid"))
                .and_then(|v| v.as_bytes())
                .map(format_guid)
                .unwrap_or_default(),
            vm_guid: cell(g("VmGuid"))
                .and_then(|v| v.as_bytes())
                .map(format_guid)
                .unwrap_or_default(),
            source_file: source_file.to_string(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use triage_testkit::boundary::{assert_total, EXTREME_I64};

    fn at(unix: i64) -> WinTimestamp {
        WinTimestamp::from_unix(unix)
    }

    fn client(last_access: WinTimestamp) -> ClientEntry {
        ClientEntry {
            role_guid: String::new(),
            role_description: String::new(),
            authenticated_user_name: String::new(),
            total_accesses: 0,
            insert_date: WinTimestamp::none(),
            last_access,
            ip_address: String::new(),
            client_name: String::new(),
            tenant_id: String::new(),
            source_file: String::new(),
        }
    }

    #[test]
    fn year_from_data_takes_the_latest_access_across_tables() {
        let mut d = Detail::default();
        d.clients.push(client(at(1_735_689_600))); // 2025-01-01
        d.dns.push(DnsEntry {
            host_name: String::new(),
            address: String::new(),
            last_seen: at(1_767_225_600), // 2026-01-01
            source_file: String::new(),
        });
        assert_eq!(year_from_data(&d), Some(2026));
    }

    #[test]
    fn year_from_data_ignores_unset_and_1601_times() {
        let mut d = Detail::default();
        d.clients.push(client(WinTimestamp::none()));
        d.clients.push(client(WinTimestamp::from_filetime(1)));
        assert_eq!(year_from_data(&d), None);
    }

    #[test]
    fn day_counts_are_unsigned_16_bit() {
        // A signed Int16 cell holding a count over 32,767 reads back negative.
        assert_eq!(day_count(-1), 65_535);
        assert_eq!(day_count(40_000 - 65_536), 40_000);
        assert_eq!(day_count(7), 7);
    }

    #[test]
    fn day_count_is_total() {
        assert_total("day_count", EXTREME_I64, day_count);
    }

    #[test]
    fn dates_follow_the_year_resolved_after_reading() {
        let mut d = Detail::default();
        d.clients.push(client(at(1_735_689_600))); // 2025
        d.clients_detailed.push(ClientDayDetail {
            day_number: 40,
            ..ClientDayDetail::default()
        });
        date_days(&mut d, None, 1999);
        assert_eq!(d.clients_detailed[0].date, "2025-02-09");
        date_days(&mut d, Some(2024), 1999);
        assert_eq!(d.clients_detailed[0].date, "2024-02-09");
        let mut empty = Detail::default();
        empty.clients_detailed.push(ClientDayDetail {
            day_number: 1,
            ..ClientDayDetail::default()
        });
        date_days(&mut empty, None, 1999);
        assert_eq!(empty.clients_detailed[0].date, "1999-01-01");
    }
}
