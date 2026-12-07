//! One function per command: parsed arguments in, envelope data or an
//! `EngineError` out. `execute` is the only place that knows every command.

mod annot;
mod case;
mod describe;
mod load;
mod notebook;
mod overview;
mod read;
mod record;

use crate::args::{
    CaseCmd, Cli, ColumnCmd, Command, LoadCmd, MarkCmd, NoteCmd, NotebookCmd, SourceCmd, TagCmd,
};
use oxl_engine::{Actor, Case, EngineError, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// What a command returns on success.
pub struct Reply {
    pub data: Value,
    /// True when the result was cut short (a row limit, say).
    pub truncated: bool,
}

impl Reply {
    pub fn new(data: Value) -> Reply {
        Reply {
            data,
            truncated: false,
        }
    }
}

/// The global options a command may need.
pub struct Ctx {
    case: Option<PathBuf>,
    pub actor: Actor,
}

impl Ctx {
    /// Open the case named by `--case` or `OXIDELENS_CASE` to change it,
    /// which holds it to this process alone. An older case is upgraded
    /// first, but only for an analyst: an agent's open of one is refused
    /// and leaves it as it is (`Case::open_by`).
    pub fn open_case(&self) -> Result<Case> {
        Case::open_by(self.case_path()?, &self.actor)
    }

    /// Open the same case for a command that only reads it, so that any
    /// number of such commands run at once.
    pub fn read_case(&self) -> Result<Case> {
        Case::open_read_only(self.case_path()?)
    }

    /// The case file's path, for the engine calls that open their own
    /// connection and so must not find the case already open here.
    pub fn case_path(&self) -> Result<&Path> {
        self.case.as_deref().ok_or_else(no_case)
    }

    /// The path `case new` creates: its own argument, else the case option.
    pub fn new_case_path<'a>(&'a self, given: Option<&'a Path>) -> Result<&'a Path> {
        given.or(self.case.as_deref()).ok_or_else(|| {
            EngineError::Invalid(
                "case new needs a path: case new <path>, or --case <path> or OXIDELENS_CASE"
                    .to_string(),
            )
        })
    }
}

fn no_case() -> EngineError {
    EngineError::Invalid("no case: pass --case <path> or set OXIDELENS_CASE".to_string())
}

pub fn execute(cli: &Cli) -> Result<Reply> {
    let ctx = Ctx {
        case: cli.case.clone(),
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
        Command::Row { id } => read::row(&ctx, *id),
        Command::Query { sql, timeout, page } => read::query(&ctx, sql, *timeout, page),
        Command::Mark(MarkCmd::Set(a)) => annot::mark_set(&ctx, &a.rows),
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
        Command::Candidates { row } => record::candidates(&ctx, *row),
        Command::Export(c) => record::export(&ctx, c),
    }
}

/// `--as` or `OXIDELENS_ACTOR`, else the OS user name reduced to what an
/// actor name accepts.
fn resolve_actor(given: Option<&str>) -> Result<Actor> {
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
