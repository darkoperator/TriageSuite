//! The read commands: thin calls into the engine's queries. Cell text,
//! column and relation names, hosts and paths go inside the `untrusted`
//! wrapper; counts, ids, flags and marks, which the tool produced, stay
//! outside.

use super::{Ctx, Reply};
use crate::args::{AroundArgs, FindArgs, FindModeArg, PageArgs, QueryArgs, StackOrderArg};
use crate::envelope::wrap;
use oxl_engine::{
    left_out_note, Chip, ChipOrigin, EngineError, FindMode, FindRequest, GridQuery, GridState,
    MergedListing, MergedRow, MergedSource, RecordMatch, Result, SearchMode, SearchState, SortKey,
    StackOrder, TimeSemantics,
};
use serde_json::{json, Value};

/// The longest `around` window: a day, in seconds.
pub(super) const MAX_WINDOW_SECONDS: u64 = 24 * 3600;

/// `text`, or the content of the file named by `@path`. The file is read
/// because the caller named it; a failure to read it is the caller's
/// mistake, so it is `invalid`.
pub(super) fn text_arg(text: &str) -> Result<String> {
    text_arg_capped(text, MAX_FILE_ARG)
}

/// The most an `@file` argument may hold: well over any filter, note, SQL text
/// or row list a person writes, and a bound on what a stray path can pull in.
const MAX_FILE_ARG: u64 = 1024 * 1024;

fn text_arg_capped(text: &str, cap: u64) -> Result<String> {
    use std::io::Read;
    let Some(path) = text.strip_prefix('@') else {
        return Ok(text.to_string());
    };
    let cannot =
        |why: &dyn std::fmt::Display| EngineError::Invalid(format!("cannot read {path}: {why}"));
    let not_regular = || cannot(&"it is not a regular file");
    // A cheap refusal first, without opening a path that is plainly no file.
    if !std::fs::metadata(path).map_err(|e| cannot(&e))?.is_file() {
        return Err(not_regular());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // Opening a FIFO for reading blocks until a writer appears, and a path
    // can become one between the check above and this open. Non-blocking, the
    // open returns at once; it makes no difference to reading a regular file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|e| cannot(&e))?;
    // The guarantee: what was opened, not what the path named a moment ago.
    if !file.metadata().map_err(|e| cannot(&e))?.is_file() {
        return Err(not_regular());
    }
    let mut bytes = Vec::new();
    // One byte past the cap is enough to know the file is over it.
    file.take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| cannot(&e))?;
    if bytes.len() as u64 > cap {
        return Err(cannot(&format!("it is larger than {cap} bytes")));
    }
    String::from_utf8(bytes).map_err(|_| cannot(&"it is not valid UTF-8"))
}

fn grid_query(relation: &str, args: &QueryArgs) -> Result<GridQuery> {
    let filter = match &args.filter {
        Some(text) => Some(oxl_engine::parse_filter(&text_arg(text)?)?),
        None => None,
    };
    let sort = args
        .sort
        .iter()
        .map(|s| parse_sort(s))
        .collect::<Result<Vec<_>>>()?;
    if let Some(columns) = &args.columns {
        named("--columns", columns)?;
    }
    Ok(GridQuery {
        relation: relation.to_string(),
        filter,
        search: args.search.clone(),
        search_regex: args.regex,
        search_case_sensitive: args.case_sensitive,
        hosts: args.hosts.clone(),
        sort,
        columns: args.columns.clone(),
    })
}

/// The grid state the query arguments describe, for the engine calls that
/// take one: the filter as a single chip, the search in filter mode, and
/// the hosts, sort and columns as given. Its `query()` is `grid_query`'s.
fn grid_state(relation: &str, args: &QueryArgs) -> Result<GridState> {
    let q = grid_query(relation, args)?;
    let chips = q
        .filter
        .into_iter()
        .map(|filter| Chip {
            id: "filter".to_string(),
            label: "--filter".to_string(),
            enabled: true,
            origin: ChipOrigin::Advanced,
            filter,
        })
        .collect();
    Ok(GridState {
        relation: q.relation,
        chips,
        search: SearchState {
            text: q.search.unwrap_or_default(),
            regex: q.search_regex,
            case_sensitive: q.search_case_sensitive,
            mode: SearchMode::Filter,
        },
        hosts: q.hosts,
        sort: q.sort,
        columns: q.columns,
        highlight: Vec::new(),
    })
}

/// A comma list with an empty entry (`a,,b`, `,`) is a typo, not a column.
fn named(flag: &str, names: &[String]) -> Result<()> {
    if names.iter().any(|c| c.is_empty()) {
        return Err(EngineError::Invalid(format!(
            "{flag} names a column with an empty name"
        )));
    }
    Ok(())
}

/// `column` or `column:desc` (`:asc` is accepted too). A colon that does not
/// end in one of those words belongs to the column's name, except a colon
/// with nothing after it, which is a direction left out by mistake.
fn parse_sort(text: &str) -> Result<SortKey> {
    if text.ends_with(':') {
        return Err(EngineError::Invalid(format!(
            "--sort {text:?} has a colon but no direction (asc or desc)"
        )));
    }
    let (column, descending) = match text.rsplit_once(':') {
        Some((column, dir)) if dir.eq_ignore_ascii_case("desc") => (column, true),
        Some((column, dir)) if dir.eq_ignore_ascii_case("asc") => (column, false),
        _ => (text, false),
    };
    if column.is_empty() {
        return Err(EngineError::Invalid(format!(
            "--sort {text:?} names no column"
        )));
    }
    Ok(SortKey {
        column: column.to_string(),
        descending,
    })
}

/// How a time is zoned, as the catalog spells it: an engine value, so it
/// goes outside the wrapper.
fn zoning(s: Option<TimeSemantics>) -> Option<&'static str> {
    s.map(|s| s.as_str())
}

/// An integer then `s`, `m` or `h`, at most 24 hours, as seconds.
fn parse_window(text: &str) -> Result<u64> {
    let invalid = || {
        EngineError::Invalid(format!(
            "--window {text:?} is not an integer followed by s, m or h (at most 24h)"
        ))
    };
    let unit = text.chars().last().ok_or_else(invalid)?;
    let digits = &text[..text.len() - unit.len_utf8()];
    let factor = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        _ => return Err(invalid()),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let seconds = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .ok_or_else(invalid)?;
    if seconds > MAX_WINDOW_SECONDS {
        return Err(invalid());
    }
    Ok(seconds)
}

pub fn rows(ctx: &Ctx, relation: &str, query: &QueryArgs, page: &PageArgs) -> Result<Reply> {
    let q = grid_query(relation, query)?;
    ctx.read(|case| {
        let p = oxl_engine::page(case, &q, page.limit, page.offset)?;
        let mut failed = Vec::new();
        let mut clipped = false;
        let cells: Vec<Vec<Option<&str>>> = p
            .cells
            .iter()
            .enumerate()
            .map(|(r, row)| {
                row.iter()
                    .enumerate()
                    .map(|(c, cell)| {
                        if cell.failed {
                            failed.push(json!([r, c]));
                        }
                        clipped |= cell.clipped;
                        cell.text.as_deref()
                    })
                    .collect()
            })
            .collect();
        let data = json!({
            "row_ids": p.row_ids,
            "marks": p.marks,
            "cells_clipped": clipped,
            "untrusted": wrap(&json!({"columns": p.columns, "cells": cells, "failed": failed})),
        });
        Ok(Reply {
            data,
            truncated: p.truncated,
            failed: None,
        })
    })
}

pub fn count(ctx: &Ctx, relation: &str, query: &QueryArgs) -> Result<Reply> {
    let q = grid_query(relation, query)?;
    ctx.read(|case| Ok(Reply::new(json!({"count": oxl_engine::count(case, &q)?}))))
}

pub fn groups(
    ctx: &Ctx,
    relation: &str,
    by: &[String],
    parent: Option<&str>,
    query: &QueryArgs,
    page: &PageArgs,
) -> Result<Reply> {
    named("--by", by)?;
    let q = grid_query(relation, query)?;
    let parent: Vec<Option<String>> = match parent {
        Some(text) => serde_json::from_str(text).map_err(|e| {
            EngineError::Invalid(format!(
                "--parent must be a JSON array of strings and nulls: {e}"
            ))
        })?,
        None => Vec::new(),
    };
    ctx.read(|case| {
        let list = oxl_engine::groups(case, &q, by, &parent, page.limit, page.offset)?;
        let groups: Vec<_> = list
            .items
            .iter()
            .map(|g| {
                json!({"key": g.key, "count": g.count, "first": g.first, "last": g.last,
                       "suspicious": g.suspicious})
            })
            .collect();
        Ok(Reply {
            data: json!({
                "groups": groups.len(),
                // A cut key is not the group's key, so it cannot go back as
                // --parent; the engine keeps the whole one for in-process callers.
                "cells_clipped": list.items.iter().any(|g| g.key_clipped),
                "untrusted": wrap(&json!({"groups": groups})),
            }),
            truncated: list.truncated,
            failed: None,
        })
    })
}

pub fn histogram(
    ctx: &Ctx,
    relation: &str,
    column: Option<&str>,
    buckets: u32,
    query: &QueryArgs,
) -> Result<Reply> {
    let q = grid_query(relation, query)?;
    ctx.read(|case| {
        // The CLI speaks UTC: storage's own zone, and the one an agent's
        // `--from`/`--at` take. The labels are the engine's own text.
        let h = oxl_engine::histogram(case, &q, column, buckets, "UTC")?;
        let list: Vec<_> = h
            .buckets
            .iter()
            .map(|b| {
                json!({"start": b.start, "label": b.label, "end_label": b.end_label,
                       "count": b.count, "suspicious": b.suspicious})
            })
            .collect();
        Ok(Reply::new(json!({
            "zone": h.zone,
            "time_semantics": zoning(h.time_semantics),
            "bucket_seconds": h.bucket_seconds,
            "untimed": h.untimed,
            "buckets": list,
            "untrusted": wrap(&json!({"column": h.column})),
        })))
    })
}

pub fn stack(
    ctx: &Ctx,
    relation: &str,
    by: &[String],
    order: StackOrderArg,
    query: &QueryArgs,
    page: &PageArgs,
) -> Result<Reply> {
    named("--by", by)?;
    let q = grid_query(relation, query)?;
    let order = match order {
        StackOrderArg::Rarest => StackOrder::Rarest,
        StackOrderArg::Commonest => StackOrder::Commonest,
    };
    ctx.read(|case| {
        let zone = oxl_engine::display_zone(case)?;
        let s = oxl_engine::stack(case, &q, by, order, page.limit, page.offset, &zone)?;
        let rows: Vec<_> = s
            .rows
            .iter()
            .map(|r| {
                json!({"values": r.values, "count": r.count, "hosts": r.hosts, "first": r.first,
                       "last": r.last, "first_shown": r.first_shown, "last_shown": r.last_shown,
                       "suspicious": r.suspicious})
            })
            .collect();
        Ok(Reply {
            data: json!({
                "hosts_total": s.hosts_total,
                "distinct": s.distinct,
                "rows_counted": s.rows_counted,
                "rows": rows.len(),
                "cells_clipped": s.cells_clipped,
                "time_semantics": zoning(s.time_semantics),
                "untrusted": wrap(&json!({"by": s.by, "rows": rows})),
            }),
            truncated: s.truncated,
            failed: None,
        })
    })
}

/// The SELECT that gives the stack's every combination, to keep or run
/// with `query`. It quotes the relation's and the case's text, so it goes
/// inside the wrapper.
pub fn stack_sql(
    ctx: &Ctx,
    relation: &str,
    by: &[String],
    order: StackOrderArg,
    query: &QueryArgs,
) -> Result<Reply> {
    named("--by", by)?;
    let state = grid_state(relation, query)?;
    let order = match order {
        StackOrderArg::Rarest => StackOrder::Rarest,
        StackOrderArg::Commonest => StackOrder::Commonest,
    };
    ctx.read(|case| {
        let sql = oxl_engine::stack_sql(case, &state, by, order)?;
        Ok(Reply::new(json!({"untrusted": wrap(&json!({"sql": sql}))})))
    })
}

/// A merged-rows reply: ids and marks outside, the readable parts inside.
fn merged_reply(listing: &MergedListing<MergedRow>) -> Reply {
    let rows = &listing.items;
    let list: Vec<_> = rows
        .iter()
        .map(|r| {
            json!({"relation": r.relation, "time": r.time, "host": r.host, "summary": r.summary})
        })
        .collect();
    Reply {
        data: json!({
            "row_ids": rows.iter().map(|r| r.row_id).collect::<Vec<_>>(),
            "marks": rows.iter().map(|r| r.mark).collect::<Vec<_>>(),
            // True for a row of a trace, which is read from event records.
            "derived": rows.iter().map(|r| r.derived).collect::<Vec<_>>(),
            "time_semantics": rows.iter().map(|r| zoning(r.time_semantics)).collect::<Vec<_>>(),
            // A find's relations left out as found in too many rows, each
            // with the note saying so; empty for any other source.
            "untrusted": wrap(&json!({
                "rows": list,
                "left_out": listing.left_out,
                "left_out_notes": listing.left_out.iter().map(|r| left_out_note(r)).collect::<Vec<_>>(),
            })),
        }),
        truncated: listing.truncated,
        failed: None,
    }
}

/// The engine's request for `find`'s arguments.
fn find_request(args: &FindArgs) -> FindRequest {
    FindRequest {
        value: args.value.clone(),
        mode: match args.mode {
            FindModeArg::Exact => FindMode::Exact,
            FindModeArg::Contains => FindMode::Contains,
            FindModeArg::Subnet24 => FindMode::Subnet24,
        },
        hosts: args.hosts.clone(),
        from: args.from.clone(),
        to: args.to.clone(),
        relations: args.relations.clone(),
        break_down: args.break_down.clone(),
    }
}

pub fn find(ctx: &Ctx, args: &FindArgs) -> Result<Reply> {
    let req = find_request(args);
    ctx.read(|case| {
        if args.rows {
            let page = args.page.page();
            let rows =
                oxl_engine::merged_rows(case, &MergedSource::Find(req), page.limit, page.offset)?;
            return Ok(merged_reply(&rows));
        }
        let zone = oxl_engine::display_zone(case)?;
        let found = oxl_engine::find(case, &req, &zone, &mut |_| true)?;
        let hits: Vec<_> = found
            .hits
            .iter()
            .map(|h| {
                json!({"relation": h.relation, "column": h.column, "host": h.host,
                       "count": h.count, "first": h.first, "last": h.last,
                       "first_shown": h.first_shown, "last_shown": h.last_shown})
            })
            .collect();
        let common: Vec<_> = found
            .common
            .iter()
            .map(|c| json!({"relation": c.relation, "rows_at_least": c.rows_at_least, "open": c.open}))
            .collect();
        Ok(Reply::new(json!({
            "hits": hits.len(),
            // One per hit, in the order of the wrapped list.
            "time_semantics": found.hits.iter().map(|h| zoning(h.time_semantics)).collect::<Vec<_>>(),
            "cancelled": found.cancelled,
            "total": found.total,
            "untrusted": wrap(&json!({
                "hits": hits,
                "common": common,
                "searched": found.searched,
                "no_hit": found.no_hit,
                "hosts_not_seen": found.hosts_not_seen,
            })),
        })))
    })
}

pub fn around(ctx: &Ctx, args: &AroundArgs) -> Result<Reply> {
    let window_seconds = parse_window(&args.window)?;
    ctx.read(|case| {
        let (host, at) = match (args.row, &args.host, &args.at) {
            (Some(row), _, _) => oxl_engine::anchor_of(case, row)?,
            (None, Some(host), Some(at)) => (host.clone(), at.clone()),
            // clap requires one anchor and pairs --host with --at.
            _ => {
                return Err(EngineError::Invalid(
                    "around needs --row, or --host with --at".to_string(),
                ))
            }
        };
        if args.rows {
            let source = MergedSource::Around {
                host,
                at,
                window_seconds,
            };
            let page = args.page.page();
            let rows = oxl_engine::merged_rows(case, &source, page.limit, page.offset)?;
            return Ok(merged_reply(&rows));
        }
        let found = oxl_engine::around(case, &host, &at, window_seconds)?;
        let counts: Vec<Value> = found
            .iter()
            .map(|c| json!({"relation": c.relation, "count": c.count}))
            .collect();
        Ok(Reply::new(json!({
            "counts": counts.len(),
            // One per count, in the order of the wrapped list.
            "time_semantics": found.iter().map(|c| zoning(c.time_semantics)).collect::<Vec<_>>(),
            "untrusted": wrap(&json!({"counts": counts})),
        })))
    })
}

pub fn row(ctx: &Ctx, id: i64) -> Result<Reply> {
    ctx.read(|case| {
        let d = oxl_engine::row_detail(case, id)?;
        let fields: Vec<_> = d
            .fields
            .iter()
            .map(|(name, cell)| json!([name, cell.text, cell.failed]))
            .collect();
        let notes: Vec<_> = d
            .notes
            .iter()
            .map(|n| {
                json!({"id": n.id, "text": n.text, "written_by": n.written_by,
                       "written_at": n.written_at})
            })
            .collect();
        Ok(Reply::new(json!({
            "row_id": d.row_id,
            "source_id": d.source_id,
            "hash": d.hash,
            "active": d.active,
            "standing": d.standing,
            "current_row": d.current_row,
            "mark": d.mark,
            "marked_by": d.marked_by,
            "tags": d.tags,
            "untrusted": wrap(&json!({
                "relation": d.relation,
                "host": d.host,
                "fields": fields,
                "notes": notes,
                "evidence_path": d.evidence_path,
                "output_file": d.output_file,
            })),
        })))
    })
}

/// The event records trace row `id` cites. What was found of each, by row id,
/// is the engine's; what the trace says of it is evidence.
pub fn row_sources(ctx: &Ctx, id: i64, page: &PageArgs) -> Result<Reply> {
    ctx.read(|case| {
        let list = oxl_engine::source_records(case, id, page.limit, page.offset)?;
        let records: Vec<_> = list
            .items
            .iter()
            .map(|r| {
                let mut record = json!({"host": r.host, "file": r.file, "channel": r.channel,
                       "event_id": r.event_id, "record_id": r.record_id, "time": r.time});
                if let RecordMatch::HostUnclear { hosts } = &r.found {
                    record["could_be"] = json!(hosts);
                }
                record
            })
            .collect();
        let found: Vec<_> = list
            .items
            .iter()
            .map(|r| match &r.found {
                // Its hosts are names out of evidence: `could_be`, wrapped.
                RecordMatch::HostUnclear { .. } => json!({"kind": "host_unclear"}),
                found => json!(found),
            })
            .collect();
        Ok(Reply {
            data: json!({
                "row_id": id,
                // One per record, in the order of the wrapped list.
                "found": found,
                "untrusted": wrap(&json!({"records": records})),
            }),
            truncated: list.truncated,
            failed: None,
        })
    })
}

/// Run one SELECT: up to `page.limit` rows from `page.offset`, stopped after
/// `time_limit`. Direct, no `Case` is opened here: `query_sql_within` takes
/// its own locked connection to the file, and a second open handle would
/// defeat the lock. Held, the query runs where the app runs one, on a
/// connection of its own (`query_sql_on`, ruling S3), stopped by `time_limit`
/// or by the app setting the cancel flag it gives the query.
pub(super) fn select(
    ctx: &Ctx,
    sql: &str,
    page: &PageArgs,
    time_limit: std::time::Duration,
) -> Result<oxl_engine::SqlResult> {
    ctx.sql(
        |path| oxl_engine::query_sql_within(path, sql, page.limit, page.offset, time_limit),
        |case, cancel| {
            oxl_engine::query_sql_on(case, sql, page.limit, page.offset, time_limit, cancel)
        },
    )
}

pub fn query(ctx: &Ctx, sql: &str, timeout_seconds: u64, page: &PageArgs) -> Result<Reply> {
    let sql = text_arg(sql)?;
    let r = select(
        ctx,
        &sql,
        page,
        std::time::Duration::from_secs(timeout_seconds),
    )?;
    Ok(Reply {
        data: json!({
            "rows_returned": r.rows.len(),
            "cells_clipped": r.cells_clipped,
            "untrusted": wrap(&json!({"columns": r.columns, "types": r.types, "rows": r.rows})),
        }),
        truncated: r.truncated,
        failed: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows() {
        assert_eq!(parse_window("30s").unwrap(), 30);
        assert_eq!(parse_window("5m").unwrap(), 300);
        assert_eq!(parse_window("24h").unwrap(), 86_400);
        for bad in [
            "",
            "s",
            "1",
            "25h",
            "1441m",
            "2d",
            "-1s",
            "+1s",
            " 1s",
            "1.5m",
            "1ss",
            "１s",
            "99999999999999999999h",
        ] {
            assert!(parse_window(bad).is_err(), "{bad:?} should be refused");
        }
    }

    #[test]
    fn sort_keys() {
        let k = parse_sort("EventId:desc").unwrap();
        assert_eq!((k.column.as_str(), k.descending), ("EventId", true));
        let k = parse_sort("a:b").unwrap();
        assert_eq!((k.column.as_str(), k.descending), ("a:b", false));
        let k = parse_sort("Name:DESC").unwrap();
        assert_eq!((k.column.as_str(), k.descending), ("Name", true));
        assert!(parse_sort(":desc").is_err());
        assert!(parse_sort("").is_err());
    }

    #[test]
    fn find_maps_break_down_and_relation_flags() {
        use crate::args::{Cli, Command};
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "oxidelens",
            "find",
            "203.0.113.7",
            "--relation",
            "evtxtriage_events",
            "--relation",
            "petriage_timeline",
            "--break-down",
            "evtxtriage_events",
            "--host",
            "WS01",
        ])
        .unwrap();
        let Command::Find(args) = cli.command else {
            panic!("not find")
        };
        let req = find_request(&args);
        assert_eq!(req.relations, ["evtxtriage_events", "petriage_timeline"]);
        assert_eq!(req.break_down, ["evtxtriage_events"]);
        assert_eq!(req.hosts, ["WS01"]);
        assert_eq!(req.value, "203.0.113.7");
        // Neither flag given: every relation, none broken down.
        let cli = Cli::try_parse_from(["oxidelens", "find", "x"]).unwrap();
        let Command::Find(args) = cli.command else {
            panic!("not find")
        };
        let req = find_request(&args);
        assert!(req.relations.is_empty() && req.break_down.is_empty());
    }
}
