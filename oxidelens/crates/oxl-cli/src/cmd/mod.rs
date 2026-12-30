//! One function per command: parsed arguments in, envelope data or an
//! `EngineError` out. `execute` is the only place that knows every command.
//!
//! A command reaches the case only through its `Ctx`, whose `CaseAccess`
//! says how: opened from the file here (`Path`), or the app's open case
//! (`Held`), which a command forwarded over the bridge runs on.

mod annot;
mod case;
mod describe;
pub(crate) mod kinds;
mod load;
mod notebook;
mod overview;
mod read;
mod record;
pub(crate) mod review;
mod skill;

use crate::args::{
    BatchCmd, CaseCmd, Cli, ColumnCmd, Command, LoadCmd, MarkCmd, NoteCmd, NotebookCmd,
    ProposalCmd, ReviewCmd, SkillCmd, SourceCmd, TagCmd,
};
use oxl_engine::{Actor, Case, EngineError, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

/// What a command returns when it did its work, or a part of it.
pub struct Reply {
    pub data: Value,
    /// True when the result was cut short (a row limit, say).
    pub truncated: bool,
    /// Why the command fails although `data` says what it did: it did a part
    /// of its work, and that part stays done.
    pub failed: Option<EngineError>,
}

impl Reply {
    pub fn new(data: Value) -> Reply {
        Reply {
            data,
            truncated: false,
            failed: None,
        }
    }
}

/// A case some other owner holds open: the app, for a command forwarded
/// over the bridge (ruling S1). Each call runs `work` once, on the owner's
/// terms: `read` on a connection that only reads, `write` through the
/// owner's one writer, telling the window `kinds` changed (ruling S4), and
/// `sql` where a query over the case runs (`query_sql_on`, ruling S3).
pub trait HeldCase: Send + Sync {
    /// The held case's file, canonicalised.
    fn case_path(&self) -> &Path;
    fn read(&self, work: &mut dyn FnMut(&Case) -> oxl_engine::Result<()>)
        -> oxl_engine::Result<()>;
    fn write(
        &self,
        kinds: &[&str],
        work: &mut dyn FnMut(&mut Case) -> oxl_engine::Result<()>,
    ) -> oxl_engine::Result<()>;
    /// `work` is given the owner's cancel flag for the query: the query runs
    /// on a connection of its own (`query_sql_on`), so setting the flag is
    /// what stops it (ruling R7-2).
    fn sql(
        &self,
        work: &mut dyn FnMut(&Case, &Arc<AtomicBool>) -> oxl_engine::Result<()>,
    ) -> oxl_engine::Result<()>;
}

/// How a command reaches its case.
#[derive(Clone)]
pub enum CaseAccess {
    /// This process opens the case file for each command: the file the
    /// arguments name (`--case` or `OXIDELENS_CASE`), else this one.
    Path(Option<PathBuf>),
    /// The app's open case serves the command.
    Held(Arc<dyn HeldCase>),
}

/// The global options a command may need, and its way to the case.
pub struct Ctx {
    access: CaseAccess,
    /// The case the command names (`Path`: the file it opens).
    case: Option<PathBuf>,
    /// The command's path (`mark set`), which says what a write changes.
    command: String,
    pub actor: Actor,
}

impl Ctx {
    /// Run `work` on the case to read it. Direct, the case is opened read
    /// only, so that any number of such commands run at once.
    pub fn read<T>(&self, work: impl FnOnce(&Case) -> Result<T>) -> Result<T> {
        match &self.access {
            CaseAccess::Path(_) => work(&Case::open_read_only(self.case_path()?)?),
            CaseAccess::Held(held) => once(work, |w| held.read(w)),
        }
    }

    /// Run `work` on the case to change it. Direct, the case is opened to
    /// change it, which holds it to this process alone; an older case is
    /// upgraded first, but only for an analyst: an agent's open of one is
    /// refused and leaves it as it is (`Case::open_by`). Held, the change
    /// goes through the app's writer, which tells the window what changed:
    /// the kinds `kinds.rs` lists for this command.
    pub fn write<T>(&self, work: impl FnOnce(&mut Case) -> Result<T>) -> Result<T> {
        let kinds = kinds::of_write(&self.command).ok_or_else(|| {
            EngineError::Internal(format!(
                "{} changes the case but kinds.rs lists no case-changed kinds for it",
                self.command
            ))
        })?;
        match &self.access {
            CaseAccess::Path(_) => work(&mut Case::open_by(self.case_path()?, &self.actor)?),
            CaseAccess::Held(held) => once_mut(work, |w| held.write(kinds, w)),
        }
    }

    /// Run `work`, which reads the case and writes a file beside it (an
    /// export), so that no load can make the file part of a source while
    /// it is checked and renamed into place. Direct, the case is opened read
    /// only: this process holds it, and loads nothing meanwhile. Held, the
    /// work runs under the app's write gate, as the window's own exports
    /// do, telling the window nothing changed (no kinds).
    pub fn read_gated<T>(&self, work: impl FnOnce(&Case) -> Result<T>) -> Result<T> {
        if !kinds::GATED_READS.contains(&self.command.as_str()) {
            return Err(EngineError::Internal(format!(
                "{} is not listed in kinds.rs as an export",
                self.command
            )));
        }
        match &self.access {
            CaseAccess::Path(_) => work(&Case::open_read_only(self.case_path()?)?),
            CaseAccess::Held(held) => once_mut(|case| work(case), |w| held.write(&[], w)),
        }
    }

    /// One SELECT over the case: direct, `direct` is given the case file
    /// to take its own locked connection to; held, `held` runs where the
    /// app runs a query (ruling S3, `query_sql_on`), with the app's cancel
    /// flag for it.
    pub fn sql<T>(
        &self,
        direct: impl FnOnce(&Path) -> Result<T>,
        held: impl FnOnce(&Case, &AtomicBool) -> Result<T>,
    ) -> Result<T> {
        match &self.access {
            CaseAccess::Path(_) => direct(self.case_path()?),
            CaseAccess::Held(h) => {
                let mut held = Some(held);
                let mut value = None;
                h.sql(&mut |case, cancel| {
                    let held = held.take().ok_or_else(ran_twice)?;
                    value = Some(held(case, cancel)?);
                    Ok(())
                })?;
                value.ok_or_else(never_ran)
            }
        }
    }

    fn case_path(&self) -> Result<&Path> {
        self.case.as_deref().ok_or_else(no_case)
    }

    /// The path `case new` creates: its own argument, else the case option.
    /// Never for a held case: the app makes no case for a request.
    pub fn new_case_path<'a>(&'a self, given: Option<&'a Path>) -> Result<&'a Path> {
        if let CaseAccess::Held(_) = self.access {
            return Err(bridge_refusal(&self.command));
        }
        given.or(self.case.as_deref()).ok_or_else(|| {
            EngineError::Invalid(
                "case new needs a path: case new <path>, or --case <path> or OXIDELENS_CASE"
                    .to_string(),
            )
        })
    }
}

/// `work` run once through `call`, which takes it as the `FnMut` a held
/// case is given, and its value.
fn once<T>(
    work: impl FnOnce(&Case) -> Result<T>,
    call: impl FnOnce(&mut dyn FnMut(&Case) -> Result<()>) -> Result<()>,
) -> Result<T> {
    let mut work = Some(work);
    let mut value = None;
    call(&mut |case| {
        let work = work.take().ok_or_else(ran_twice)?;
        value = Some(work(case)?);
        Ok(())
    })?;
    value.ok_or_else(never_ran)
}

/// `once` for a change.
fn once_mut<T>(
    work: impl FnOnce(&mut Case) -> Result<T>,
    call: impl FnOnce(&mut dyn FnMut(&mut Case) -> Result<()>) -> Result<()>,
) -> Result<T> {
    let mut work = Some(work);
    let mut value = None;
    call(&mut |case| {
        let work = work.take().ok_or_else(ran_twice)?;
        value = Some(work(case)?);
        Ok(())
    })?;
    value.ok_or_else(never_ran)
}

fn ran_twice() -> EngineError {
    EngineError::Internal("the held case ran a command's work twice".to_string())
}

fn never_ran() -> EngineError {
    EngineError::Internal("the held case answered without running the command".to_string())
}

fn no_case() -> EngineError {
    EngineError::Invalid("no case: pass --case <path> or set OXIDELENS_CASE".to_string())
}

/// The refusal of a `BRIDGE_REFUSED` command over the bridge (ruling S3).
fn bridge_refusal(command: &str) -> EngineError {
    EngineError::Refused(format!(
        "{command} runs only with the app closed: close the case in the window first"
    ))
}

/// What a held case lets a command do before it runs: not one of the
/// `BRIDGE_REFUSED`, and only on the held case, named by `--case`.
fn check_held(command: &str, named: Option<&Path>, held: &dyn HeldCase) -> Result<()> {
    if crate::BRIDGE_REFUSED.contains(&command) {
        return Err(bridge_refusal(command));
    }
    let named = named.ok_or_else(no_case)?;
    let canonical = |p: &Path| std::fs::canonicalize(p).ok();
    let held_path = canonical(held.case_path());
    if held_path.is_none() || canonical(named) != held_path {
        return Err(EngineError::Refused(format!(
            "this request names the case {}, and the app holds {}; nothing was run",
            named.display(),
            held.case_path().display()
        )));
    }
    Ok(())
}

pub fn execute(cli: &Cli, command: &str, access: CaseAccess) -> Result<Reply> {
    // A command kinds.rs does not list could change the case without the
    // window hearing of it; the table test keeps this from happening.
    if !kinds::is_listed(command) {
        return Err(EngineError::Internal(format!(
            "{command} is listed in kinds.rs neither as a write nor as a read"
        )));
    }
    let case = match &access {
        CaseAccess::Held(held) => {
            check_held(command, cli.case.as_deref(), held.as_ref())?;
            cli.case.clone()
        }
        CaseAccess::Path(fallback) => cli.case.clone().or_else(|| fallback.clone()),
    };
    let ctx = Ctx {
        access,
        case,
        command: command.to_string(),
        actor: match cli.command {
            // `capabilities` needs no actor, so a bad --as does not stop it.
            Command::Capabilities => Actor::from_os_user(""),
            _ => resolve_actor(cli.actor.as_deref())?,
        },
    };
    match &cli.command {
        Command::Case(CaseCmd::New { path, name }) => case::new(&ctx, path.as_deref(), name),
        Command::Case(CaseCmd::Info) => case::info(&ctx),
        Command::Case(CaseCmd::Compact { out }) => case::compact(&ctx, out),
        Command::Load(LoadCmd::Run {
            out_root,
            per_channel,
        }) => load::run(&ctx, out_root, *per_channel),
        Command::Load(LoadCmd::File {
            path,
            name,
            host,
            sheet,
        }) => load::file(&ctx, path, name.clone(), host.clone(), sheet.clone()),
        Command::Load(LoadCmd::Trace { folder }) => load::trace(&ctx, folder),
        Command::Sources => load::sources(&ctx),
        Command::Source(SourceCmd::Remove {
            id,
            confirm_orphans,
        }) => load::remove(&ctx, *id, *confirm_orphans),
        Command::Capabilities => Ok(describe::capabilities()),
        Command::Overview => overview::overview(&ctx),
        Command::Attention => overview::attention(&ctx),
        Command::Notebook(c) => match c {
            NotebookCmd::List { page } => notebook::list(&ctx, page),
            NotebookCmd::Show { key } => notebook::show(&ctx, key),
            NotebookCmd::Add {
                title,
                sql,
                description,
            } => notebook::add(&ctx, title, sql, description),
            NotebookCmd::Edit {
                key,
                title,
                sql,
                description,
            } => notebook::edit(
                &ctx,
                key,
                title.as_deref(),
                sql.as_deref(),
                description.as_deref(),
            ),
            NotebookCmd::Move { key, position } => notebook::move_to(&ctx, key, *position),
            NotebookCmd::Remove { key } => notebook::remove(&ctx, key),
            NotebookCmd::Export { path } => notebook::export(&ctx, path),
            NotebookCmd::Import { path } => notebook::import(&ctx, path),
            NotebookCmd::Run {
                key,
                params,
                timeout,
                page,
            } => notebook::run(&ctx, key, params, *timeout, page),
        },
        Command::Schema { relation } => describe::schema(&ctx, relation.as_deref()),
        Command::Rows {
            relation,
            query,
            page,
        } => read::rows(&ctx, relation, query, page),
        Command::Count { relation, query } => read::count(&ctx, relation, query),
        Command::Groups {
            relation,
            by,
            parent,
            query,
            page,
        } => read::groups(&ctx, relation, by, parent.as_deref(), query, page),
        Command::Histogram {
            relation,
            column,
            buckets,
            query,
        } => read::histogram(&ctx, relation, column.as_deref(), *buckets, query),
        Command::Stack {
            relation,
            by,
            order,
            sql,
            query,
            page,
        } if *sql => read::stack_sql(&ctx, relation, by, *order, query),
        Command::Stack {
            relation,
            by,
            order,
            query,
            page,
            ..
        } => read::stack(&ctx, relation, by, *order, query, &page.page()),
        Command::Find(args) => read::find(&ctx, args),
        Command::Around(args) => read::around(&ctx, args),
        Command::Row(args) if args.sources => read::row_sources(&ctx, args.id, &args.page.page()),
        Command::Row(args) => read::row(&ctx, args.id),
        Command::Query { sql, timeout, page } => read::query(&ctx, sql, *timeout, page),
        Command::Mark(MarkCmd::Set {
            rows,
            malicious,
            reason,
        }) => annot::mark_set(&ctx, &rows.rows, *malicious, reason.reason.as_deref()),
        Command::Mark(MarkCmd::Clear(a)) => annot::mark_clear(&ctx, &a.rows),
        Command::Mark(MarkCmd::List { by, page }) => annot::mark_list(&ctx, by.as_deref(), page),
        Command::Tag(TagCmd::Add { rows, tag }) => annot::tag_add(&ctx, &rows.rows, tag),
        Command::Tag(TagCmd::Remove { rows, tag }) => annot::tag_remove(&ctx, &rows.rows, tag),
        Command::Tag(TagCmd::List { page }) => annot::tag_list(&ctx, page),
        Command::Note(NoteCmd::Add { row, text }) => annot::note_add(&ctx, *row, text),
        Command::Note(NoteCmd::Delete { id }) => annot::note_delete(&ctx, *id),
        Command::Note(NoteCmd::List { row, page }) => annot::note_list(&ctx, *row, page),
        Command::Column(ColumnCmd::Declare {
            relation,
            column,
            sql_type,
            semantics,
        }) => annot::declare(&ctx, relation, column, *sql_type, *semantics),
        Command::Column(ColumnCmd::PrimaryTime {
            relation,
            column,
            none,
        }) => annot::primary_time(&ctx, relation, column.as_deref().filter(|_| !*none)),
        Command::History { kind, id, page } => {
            annot::history(&ctx, kind.as_deref(), id.as_deref(), page)
        }
        Command::Entry(c) => record::entry(&ctx, c),
        Command::Evidence(c) => record::evidence(&ctx, c),
        Command::Host(c) => record::host(&ctx, c),
        Command::Account(c) => record::account(&ctx, c),
        Command::Ioc(c) => record::ioc(&ctx, c),
        Command::Link(c) => record::link(&ctx, c),
        Command::Review(c) => match c {
            ReviewCmd::List { kind, agent, page } => {
                review::list(&ctx, kind.map(|k| k.kind()), agent.as_deref(), page)
            }
            ReviewCmd::Counts => review::counts(&ctx),
            ReviewCmd::Accept { item, edited } => review::accept(&ctx, item, edited.as_deref()),
            ReviewCmd::Reject { item } => review::reject(&ctx, item),
        },
        Command::Proposal(c) => match c {
            ProposalCmd::List { state, page } => {
                review::proposal_list(&ctx, state.map(|s| s.state()), page)
            }
            ProposalCmd::Show { id } => review::proposal_show(&ctx, *id),
            ProposalCmd::Withdraw { id } => review::proposal_withdraw(&ctx, *id),
        },
        Command::Batch(c) => match c {
            BatchCmd::List { state, page } => {
                review::batch_list(&ctx, state.map(|s| s.state()), page)
            }
            BatchCmd::Rows { id, page } => review::batch_rows(&ctx, *id, page),
        },
        Command::Skill(c) => match c {
            SkillCmd::Install { dir, force } => skill::install(dir, *force),
            SkillCmd::Show => Ok(skill::show()),
        },
        Command::Candidates { row } => record::candidates(&ctx, *row),
        Command::Export(c) => record::export(&ctx, c),
    }
}

/// `--as` or `OXIDELENS_ACTOR`, else the OS user name reduced to what an
/// actor name accepts.
pub(crate) fn resolve_actor(given: Option<&str>) -> Result<Actor> {
    if let Some(text) = given {
        return Actor::parse(text);
    }
    let user = std::env::var(if cfg!(windows) { "USERNAME" } else { "USER" }).unwrap_or_default();
    Ok(Actor::from_os_user(&user))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_actor_is_parsed() {
        assert_eq!(
            resolve_actor(Some("agent:claude")).unwrap(),
            Actor::Agent("claude".into())
        );
        assert!(resolve_actor(Some("root:x")).is_err());
    }
}
