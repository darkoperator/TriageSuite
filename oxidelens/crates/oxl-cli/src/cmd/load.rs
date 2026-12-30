use super::{Ctx, Reply};
use crate::envelope::wrap;
use oxl_engine::{EngineError, FileOptions, LoadReport, LoadedRelation, Result, RunOptions};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;

pub fn run(ctx: &Ctx, out_root: &Path, per_channel: bool) -> Result<Reply> {
    // Before the open, which would upgrade an older case.
    oxl_engine::refuse_agent_load(&ctx.actor)?;
    let report = ctx.write(|case| {
        oxl_engine::load_run_with(case, out_root, RunOptions { per_channel }, &ctx.actor)
    })?;
    Ok(report_reply(report))
}

pub fn file(
    ctx: &Ctx,
    path: &Path,
    name: Option<String>,
    host: Option<String>,
    sheet: Option<String>,
) -> Result<Reply> {
    // Before the open, which would upgrade an older case.
    oxl_engine::refuse_agent_load(&ctx.actor)?;
    let opts = FileOptions { name, host };
    let report = ctx.write(|case| oxl_engine::load_file(case, path, opts, sheet, &ctx.actor))?;
    Ok(report_reply(report))
}

/// Load the traces of `folder`. When one fails the others stay loaded: the
/// reply says so, and the command fails.
pub fn trace(ctx: &Ctx, folder: &Path) -> Result<Reply> {
    // Before the open, which would upgrade an older case.
    oxl_engine::refuse_agent_load(&ctx.actor)?;
    let report = ctx.write(|case| oxl_engine::load_traces(case, folder, &ctx.actor))?;
    let loaded: Vec<_> = report
        .loaded
        .iter()
        .map(|t| {
            json!({"trace": t.trace, "folder": t.folder, "source_id": t.report.source_id,
                   "relations": relations(&t.report), "hosts": hosts(&t.report),
                   "warnings": t.report.warnings})
        })
        .collect();
    let failed: Vec<_> = report
        .failed
        .iter()
        .map(|t| json!({"trace": t.trace, "reason": t.reason}))
        .collect();
    let mut reply = Reply::new(json!({
        "loaded": loaded.len(),
        "already": report.already.len(),
        "failed": failed.len(),
        "untrusted": wrap(&json!({
            "loaded": loaded,
            "already": report.already,
            "failed": failed,
        })),
    }));
    if !failed.is_empty() {
        let all = loaded.len() + report.already.len() + failed.len();
        reply.failed = Some(EngineError::Invalid(format!(
            "{} of {all} traces could not be loaded; data.untrusted names each in failed, with the \
             reason",
            failed.len()
        )));
    }
    Ok(reply)
}

fn relations(report: &LoadReport) -> Vec<Value> {
    let relation = |r: &LoadedRelation| json!({"name": r.name, "hosts": r.hosts, "rows": r.rows});
    report.relations.iter().map(relation).collect()
}

fn hosts(report: &LoadReport) -> BTreeSet<&String> {
    report.relations.iter().flat_map(|r| &r.hosts).collect()
}

fn report_reply(report: LoadReport) -> Reply {
    let rows: u64 = report.relations.iter().map(|r| r.rows).sum();
    let relations = relations(&report);
    let superseded: Vec<_> = report
        .superseded
        .iter()
        .map(|s| {
            json!({"relation": s.relation, "host": s.host, "old_source": s.old_source,
                   "moved": s.moved, "left_behind": s.left_behind})
        })
        .collect();
    // A skipped dataset's id and relation name carry a channel name from
    // the evidence, so the list goes inside the wrapper; its length does not.
    let skipped: Vec<_> = report
        .skipped
        .iter()
        .map(|s| {
            json!({"relation": s.relation, "tool": s.tool, "dataset_id": s.dataset_id,
                   "hosts": s.hosts})
        })
        .collect();
    Reply::new(json!({
        "source_id": report.source_id,
        "relations": relations.len(),
        "rows": rows,
        "superseded": superseded.len(),
        "skipped": skipped.len(),
        "untrusted": wrap(&json!({
            "relations": relations,
            "hosts": hosts(&report),
            "superseded": superseded,
            "warnings": report.warnings,
            "skipped": skipped,
        })),
    }))
}

pub fn sources(ctx: &Ctx) -> Result<Reply> {
    let list: Vec<_> = ctx
        .read(oxl_engine::sources)?
        .into_iter()
        .map(|s| {
            json!({"id": s.id, "kind": s.kind, "path": s.path, "run_id": s.run_id,
                   "hosts": s.hosts, "loaded_at": s.loaded_at, "loaded_by": s.loaded_by,
                   "removed": s.removed})
        })
        .collect();
    Ok(Reply::new(json!({
        "sources": list.len(),
        "untrusted": wrap(&json!({"sources": list})),
    })))
}

pub fn remove(ctx: &Ctx, id: i64, confirm_orphans: bool) -> Result<Reply> {
    let report =
        ctx.write(|case| oxl_engine::remove_source(case, id, confirm_orphans, &ctx.actor))?;
    Ok(Reply::new(json!({
        "orphaned_marks": report.orphaned_marks,
        "orphaned_tags": report.orphaned_tags,
        "orphaned_notes": report.orphaned_notes,
        "orphaned_evidence": report.orphaned_evidence,
        // What went wrong after the removal committed (its files left in
        // the case data folder); empty when nothing did.
        "warnings": report.warnings,
    })))
}
