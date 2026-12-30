//! The command line, as clap parses it. Tasks that add commands add a
//! variant here and a function in `cmd/`.

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use oxl_engine::DEFAULT_LIMIT;
use std::path::PathBuf;

/// `query --timeout` when not given, and the most it may be: the engine's.
pub const QUERY_SECONDS_DEFAULT: u64 = oxl_engine::SQL_TIME_LIMIT.as_secs();
pub const QUERY_SECONDS_MAX: u64 = oxl_engine::SQL_TIME_LIMIT_MAX.as_secs();

#[derive(Parser, Debug)]
#[command(
    name = "oxidelens",
    version,
    disable_help_subcommand = true,
    about = "Work an OxideLens case: load TriageSuite output, query it, and record findings"
)]
pub struct Cli {
    /// The case file (required by every command except `capabilities`; `case new` takes it when given no path).
    #[arg(long, global = true, env = "OXIDELENS_CASE", hide_env_values = true)]
    pub case: Option<PathBuf>,
    /// Who is acting: analyst:<name> or agent:<name>.
    #[arg(
        long = "as",
        global = true,
        env = "OXIDELENS_ACTOR",
        hide_env_values = true
    )]
    pub actor: Option<String>,
    /// Compact one-line JSON instead of pretty-printed.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Create a case or show its details.
    #[command(subcommand)]
    Case(CaseCmd),
    /// Load a run's output, trace reports or a loose file into the case.
    #[command(subcommand)]
    Load(LoadCmd),
    /// List every source loaded into the case.
    Sources,
    /// Act on one source.
    #[command(subcommand)]
    Source(SourceCmd),
    /// Print the version, command list and limits. Needs no case.
    Capabilities,
    /// List relations, or describe one relation's columns.
    Schema {
        /// The relation to describe; every relation is listed without it.
        relation: Option<String>,
    },
    /// The case at a glance: a card per host and the coverage of every dataset.
    Overview,
    /// Run the Needs-attention checks; each says what it found or why it did not run.
    Attention,
    /// The notebook: saved SQL queries, the starter set and the case's own.
    #[command(subcommand)]
    Notebook(NotebookCmd),
    /// Show a page of a relation's rows.
    Rows {
        relation: String,
        #[command(flatten)]
        query: QueryArgs,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Count the rows a query selects.
    Count {
        relation: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Group rows by one level of a column list.
    Groups {
        relation: String,
        /// Columns to group by, outermost first.
        #[arg(long, value_delimiter = ',', required = true)]
        by: Vec<String>,
        /// The keys of the levels above, as a JSON array of strings and nulls.
        #[arg(long)]
        parent: Option<String>,
        #[command(flatten)]
        query: QueryArgs,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Count rows per time bucket.
    Histogram {
        relation: String,
        /// The timestamp column; the relation's primary time when absent.
        #[arg(long)]
        column: Option<String>,
        #[arg(long, default_value_t = 60)]
        buckets: u32,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Count distinct value combinations across hosts.
    Stack {
        relation: String,
        #[arg(long, value_delimiter = ',', required = true)]
        by: Vec<String>,
        #[arg(long, value_enum, default_value_t = StackOrderArg::Rarest)]
        order: StackOrderArg,
        /// Print the SELECT that gives the stack, every combination and not
        /// a page, to keep or run with `query`; it takes no --limit or --offset.
        #[arg(long)]
        sql: bool,
        #[command(flatten)]
        query: QueryArgs,
        #[command(flatten)]
        page: StackPageArgs,
    },
    /// Find a value in every relation.
    Find(FindArgs),
    /// Count (or list) what happened around a row or a moment.
    Around(AroundArgs),
    /// Show one row in full.
    Row(RowArgs),
    /// Mark rows suspicious, clear marks, or list them.
    #[command(subcommand)]
    Mark(MarkCmd),
    /// Tag rows, remove tags, or list the tags.
    #[command(subcommand)]
    Tag(TagCmd),
    /// Write, delete or list notes on a row.
    #[command(subcommand)]
    Note(NoteCmd),
    /// Declare a column's type or a relation's primary time.
    #[command(subcommand)]
    Column(ColumnCmd),
    /// Work the case's timeline entries: list, show, write, review, attach evidence.
    #[command(subcommand)]
    Entry(EntryCmd),
    /// List the rows attached to an entry as evidence.
    #[command(subcommand)]
    Evidence(EvidenceCmd),
    /// Work the case's host records.
    #[command(subcommand)]
    Host(HostCmd),
    /// Work the case's account records, and read an account's logons.
    #[command(subcommand)]
    Account(AccountCmd),
    /// Work the case's IOC records, and read an IOC's sightings.
    #[command(subcommand)]
    Ioc(IocCmd),
    /// Link an entry to a host, account or IOC record, or remove the link.
    #[command(subcommand)]
    Link(LinkCmd),
    /// The accounts and IOCs a row names, for the analyst to record.
    Candidates {
        /// The row to read.
        #[arg(long)]
        row: i64,
    },
    /// Write the timeline, a workbook or a report to a file.
    #[command(subcommand)]
    Export(ExportCmd),
    /// List the changes made to the case, newest first.
    History {
        /// Only this kind of target: source, relation, row_mark, row_tag, note, case,
        /// saved_view, entry, evidence, host, account, ioc or link.
        #[arg(long)]
        kind: Option<String>,
        /// Only this target's changes; needs --kind. An entry, host, account or IOC by
        /// its id (12 or E-12); an evidence link as <entry>:<row>.
        #[arg(long, requires = "kind")]
        id: Option<String>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// What an agent wrote that waits for the analyst: list it, count it, accept or reject it.
    #[command(subcommand)]
    Review(ReviewCmd),
    /// An agent's changes to the analyst's work, kept for the analyst to decide.
    #[command(subcommand)]
    Proposal(ProposalCmd),
    /// An agent's mark calls, each kept as one batch for the analyst to decide.
    #[command(subcommand)]
    Batch(BatchCmd),
    /// The investigation skill that ships with this tool: install it or print it.
    #[command(subcommand)]
    Skill(SkillCmd),
    /// Run one SELECT over the case.
    Query {
        /// The SQL, or @file to read it from a file.
        sql: String,
        /// Seconds the query may run before it is stopped, 1 to 600.
        #[arg(long, default_value_t = QUERY_SECONDS_DEFAULT,
              value_parser = clap::value_parser!(u64).range(1..=QUERY_SECONDS_MAX))]
        timeout: u64,
        #[command(flatten)]
        page: PageArgs,
    },
}

/// What narrows a relation: shared by every command that reads one.
#[derive(Args, Debug)]
pub struct QueryArgs {
    /// A filter document as JSON, or @file.
    #[arg(long)]
    pub filter: Option<String>,
    /// Search every column for this text.
    #[arg(long)]
    pub search: Option<String>,
    /// Read the search text as a regular expression.
    #[arg(long)]
    pub regex: bool,
    #[arg(long)]
    pub case_sensitive: bool,
    /// Restrict to a host; repeat for several.
    #[arg(long = "host")]
    pub hosts: Vec<String>,
    /// Sort key as column or column:desc; repeat for several.
    #[arg(long)]
    pub sort: Vec<String>,
    /// The columns to show, comma-separated.
    #[arg(long, value_delimiter = ',')]
    pub columns: Option<Vec<String>>,
}

#[derive(Args, Debug)]
pub struct FindArgs {
    pub value: String,
    #[arg(long, value_enum, default_value_t = FindModeArg::Exact)]
    pub mode: FindModeArg,
    /// Restrict to a host; repeat for several.
    #[arg(long = "host")]
    pub hosts: Vec<String>,
    /// Earliest UTC time.
    #[arg(long)]
    pub from: Option<String>,
    /// Latest UTC time.
    #[arg(long)]
    pub to: Option<String>,
    /// Search only this relation; repeat for several. Default: every relation.
    #[arg(long = "relation")]
    pub relations: Vec<String>,
    /// Break this relation down by column and host however many rows the
    /// value is found in (past 1,000,000 it is otherwise a note); repeat
    /// for several.
    #[arg(long = "break-down")]
    pub break_down: Vec<String>,
    /// Return the matching rows, merged and in time order, not the summary.
    #[arg(long)]
    pub rows: bool,
    #[command(flatten)]
    pub page: RowsPageArgs,
}

#[derive(Args, Debug)]
pub struct RowArgs {
    pub id: i64,
    /// List the event records a trace row cites, not the row; none for a
    /// trace that was removed.
    #[arg(long)]
    pub sources: bool,
    #[command(flatten)]
    pub page: SourcesPageArgs,
}

#[derive(Args, Debug)]
#[command(group(ArgGroup::new("anchor").required(true).args(["row", "host"])))]
pub struct AroundArgs {
    /// Centre on this row's host and time.
    #[arg(long, conflicts_with_all = ["host", "at"])]
    pub row: Option<i64>,
    #[arg(long, requires = "at")]
    pub host: Option<String>,
    /// A UTC time.
    #[arg(long, requires = "host")]
    pub at: Option<String>,
    /// Half-width of the window: an integer then s, m or h; at most 24h.
    #[arg(long)]
    pub window: String,
    /// Return the merged rows of the window, not the per-relation counts.
    #[arg(long)]
    pub rows: bool,
    #[command(flatten)]
    pub page: RowsPageArgs,
}

#[derive(Args, Debug)]
pub struct PageArgs {
    /// Rows to return, at least 1; the engine enforces the maximum.
    #[arg(long, default_value_t = DEFAULT_LIMIT, value_parser = clap::value_parser!(u32).range(1..))]
    pub limit: u32,
    #[arg(long, default_value_t = 0)]
    pub offset: u64,
}

/// `--limit` and `--offset` of a command that pages only with `--rows`: given
/// without it they would change nothing, and a silent no-op hides a mistake.
#[derive(Args, Debug)]
pub struct RowsPageArgs {
    /// Rows to return, at least 1; needs --rows.
    #[arg(long, requires = "rows", value_parser = clap::value_parser!(u32).range(1..))]
    limit: Option<u32>,
    /// Rows to skip; needs --rows.
    #[arg(long, requires = "rows")]
    offset: Option<u64>,
}

impl RowsPageArgs {
    /// The page asked for, the defaults where a flag was left out.
    pub fn page(&self) -> PageArgs {
        PageArgs {
            limit: self.limit.unwrap_or(DEFAULT_LIMIT),
            offset: self.offset.unwrap_or(0),
        }
    }
}

/// `--limit` and `--offset` of `row`, which pages only with `--sources`, as
/// `RowsPageArgs` does with `--rows`.
#[derive(Args, Debug)]
pub struct SourcesPageArgs {
    /// Records to return, at least 1; needs --sources.
    #[arg(long, requires = "sources", value_parser = clap::value_parser!(u32).range(1..))]
    limit: Option<u32>,
    /// Records to skip; needs --sources.
    #[arg(long, requires = "sources")]
    offset: Option<u64>,
}

impl SourcesPageArgs {
    /// The page asked for, the defaults where a flag was left out.
    pub fn page(&self) -> PageArgs {
        PageArgs {
            limit: self.limit.unwrap_or(DEFAULT_LIMIT),
            offset: self.offset.unwrap_or(0),
        }
    }
}

/// `--limit` and `--offset` of `stack`: refused with `--sql`, which prints
/// every combination and so has no page.
#[derive(Args, Debug)]
pub struct StackPageArgs {
    /// Rows to return, at least 1; not with --sql.
    #[arg(long, conflicts_with = "sql", value_parser = clap::value_parser!(u32).range(1..))]
    limit: Option<u32>,
    /// Rows to skip; not with --sql.
    #[arg(long, conflicts_with = "sql")]
    offset: Option<u64>,
}

impl StackPageArgs {
    pub fn page(&self) -> PageArgs {
        PageArgs {
            limit: self.limit.unwrap_or(DEFAULT_LIMIT),
            offset: self.offset.unwrap_or(0),
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum StackOrderArg {
    Rarest,
    Commonest,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum FindModeArg {
    Exact,
    Contains,
    /// The cell holds an IPv4 address in the value's /24.
    Subnet24,
}

#[derive(Subcommand, Debug)]
pub enum CaseCmd {
    /// Create a new case file.
    New {
        /// The new case file; --case or OXIDELENS_CASE when left out.
        path: Option<PathBuf>,
        #[arg(long)]
        name: String,
    },
    /// Show the case's name, format and creator, and its size.
    Info,
    /// Write a copy of the case without the space removed sources left
    /// free; the case itself is left as it is.
    Compact {
        /// The new case file to write; it must not exist.
        out: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum LoadCmd {
    /// Load a TriageSuite run output root.
    Run {
        out_root: PathBuf,
        /// Also load EvtxTriage's per-channel copies of the event log
        /// (Individual/<channel>), which repeat every event of its
        /// aggregate and are left out by default.
        #[arg(long)]
        per_channel: bool,
    },
    /// Load a loose CSV, TSV or XLSX file.
    File {
        path: PathBuf,
        /// The relation's name; derived from the file name when absent.
        #[arg(long)]
        name: Option<String>,
        /// The host the file's rows describe.
        #[arg(long)]
        host: Option<String>,
        /// The worksheet of an XLSX workbook to load; its first worksheet
        /// when absent.
        #[arg(long)]
        sheet: Option<String>,
    },
    /// Load the reports of TriageSuite trace.
    Trace {
        /// A trace's folder, or a folder that holds traces: a `trace`
        /// folder, or the output root it is in.
        folder: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum SourceCmd {
    /// Remove a source (analyst only).
    Remove {
        id: i64,
        /// Remove even when annotations on its rows will be orphaned.
        #[arg(long)]
        confirm_orphans: bool,
    },
}

/// The rows a batch command acts on.
#[derive(Args, Debug)]
pub struct RowsArg {
    /// Row ids, comma-separated, or @file holding them separated by commas,
    /// spaces or new lines.
    #[arg(long)]
    pub rows: String,
}

/// Why the caller made a change (ruling S9). An agent's reason is its own
/// words, shown to the analyst who reviews the item; an analyst's is kept
/// and shown nowhere else.
#[derive(Args, Debug, Default)]
pub struct ReasonArg {
    /// Why: 1 to 10,000 characters, no control character but line feed and tab.
    #[arg(long)]
    pub reason: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum MarkCmd {
    /// Mark rows suspicious, or malicious with --malicious. An agent's call is one batch for the
    /// analyst to review.
    Set {
        #[command(flatten)]
        rows: RowsArg,
        /// Store a Malicious mark (an analyst's call; not with --reason).
        #[arg(long)]
        malicious: bool,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Clear the mark on rows.
    Clear(RowsArg),
    /// List marked rows.
    List {
        /// Only marks set by this actor (analyst:<name> or agent:<name>).
        #[arg(long)]
        by: Option<String>,
        #[command(flatten)]
        page: PageArgs,
    },
}

#[derive(Subcommand, Debug)]
pub enum TagCmd {
    /// Add a tag to rows.
    Add {
        #[command(flatten)]
        rows: RowsArg,
        #[arg(long)]
        tag: String,
    },
    /// Remove a tag from rows.
    Remove {
        #[command(flatten)]
        rows: RowsArg,
        #[arg(long)]
        tag: String,
    },
    /// List the tags with the rows carrying each.
    List {
        #[command(flatten)]
        page: PageArgs,
    },
}

#[derive(Subcommand, Debug)]
pub enum NoteCmd {
    /// Write a note on a row.
    Add {
        #[arg(long)]
        row: i64,
        /// The note's text, or @file to read it from a file.
        #[arg(long)]
        text: String,
    },
    /// Delete a note.
    Delete { id: i64 },
    /// List the notes on a row.
    List {
        #[arg(long)]
        row: i64,
        #[command(flatten)]
        page: PageArgs,
    },
}

#[derive(Subcommand, Debug)]
pub enum ColumnCmd {
    /// Type a column (analyst only).
    Declare {
        relation: String,
        column: String,
        #[arg(long = "type", value_enum)]
        sql_type: SqlTypeArg,
        /// Required for a TIMESTAMP, and only for one: utc or unknown.
        #[arg(long, value_enum)]
        semantics: Option<SemanticsArg>,
    },
    /// Set the timestamp column a relation's timeline runs on, or clear it
    /// (analyst only).
    PrimaryTime {
        relation: String,
        #[arg(required_unless_present = "none", conflicts_with = "none")]
        column: Option<String>,
        /// Clear the primary time.
        #[arg(long)]
        none: bool,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum SqlTypeArg {
    #[value(name = "TIMESTAMP", alias = "timestamp")]
    Timestamp,
    #[value(name = "BIGINT", alias = "bigint")]
    BigInt,
    #[value(name = "UBIGINT", alias = "ubigint")]
    UBigInt,
    #[value(name = "BOOLEAN", alias = "boolean")]
    Boolean,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum SemanticsArg {
    Utc,
    Unknown,
}

impl Command {
    /// The name the envelope reports for this command.
    pub fn name(&self) -> &'static str {
        match self {
            Command::Case(CaseCmd::New { .. }) => "case new",
            Command::Case(CaseCmd::Info) => "case info",
            Command::Case(CaseCmd::Compact { .. }) => "case compact",
            Command::Load(LoadCmd::Run { .. }) => "load run",
            Command::Load(LoadCmd::File { .. }) => "load file",
            Command::Load(LoadCmd::Trace { .. }) => "load trace",
            Command::Sources => "sources",
            Command::Source(SourceCmd::Remove { .. }) => "source remove",
            Command::Capabilities => "capabilities",
            Command::Overview => "overview",
            Command::Attention => "attention",
            Command::Notebook(c) => match c {
                NotebookCmd::List { .. } => "notebook list",
                NotebookCmd::Show { .. } => "notebook show",
                NotebookCmd::Add { .. } => "notebook add",
                NotebookCmd::Edit { .. } => "notebook edit",
                NotebookCmd::Move { .. } => "notebook move",
                NotebookCmd::Remove { .. } => "notebook remove",
                NotebookCmd::Export { .. } => "notebook export",
                NotebookCmd::Import { .. } => "notebook import",
                NotebookCmd::Run { .. } => "notebook run",
            },
            Command::Schema { .. } => "schema",
            Command::Rows { .. } => "rows",
            Command::Count { .. } => "count",
            Command::Groups { .. } => "groups",
            Command::Histogram { .. } => "histogram",
            Command::Stack { .. } => "stack",
            Command::Find(_) => "find",
            Command::Around(_) => "around",
            Command::Row(_) => "row",
            Command::Query { .. } => "query",
            Command::Mark(MarkCmd::Set { .. }) => "mark set",
            Command::Mark(MarkCmd::Clear(_)) => "mark clear",
            Command::Mark(MarkCmd::List { .. }) => "mark list",
            Command::Tag(TagCmd::Add { .. }) => "tag add",
            Command::Tag(TagCmd::Remove { .. }) => "tag remove",
            Command::Tag(TagCmd::List { .. }) => "tag list",
            Command::Note(NoteCmd::Add { .. }) => "note add",
            Command::Note(NoteCmd::Delete { .. }) => "note delete",
            Command::Note(NoteCmd::List { .. }) => "note list",
            Command::Column(ColumnCmd::Declare { .. }) => "column declare",
            Command::Column(ColumnCmd::PrimaryTime { .. }) => "column primary-time",
            Command::History { .. } => "history",
            Command::Entry(c) => match c {
                EntryCmd::List { .. } => "entry list",
                EntryCmd::Show { .. } => "entry show",
                EntryCmd::Add { .. } => "entry add",
                EntryCmd::Edit { .. } => "entry edit",
                EntryCmd::Status { .. } => "entry status",
                EntryCmd::Delete { .. } => "entry delete",
                EntryCmd::Promote { .. } => "entry promote",
                EntryCmd::Attach { .. } => "entry attach",
                EntryCmd::Detach { .. } => "entry detach",
            },
            Command::Evidence(EvidenceCmd::List { .. }) => "evidence list",
            Command::Host(c) => match c {
                HostCmd::List { .. } => "host list",
                HostCmd::Show { .. } => "host show",
                HostCmd::Add { .. } => "host add",
                HostCmd::Edit { .. } => "host edit",
                HostCmd::Delete { .. } => "host delete",
                HostCmd::Merge { .. } => "host merge",
                HostCmd::Status { .. } => "host status",
            },
            Command::Account(c) => match c {
                AccountCmd::List { .. } => "account list",
                AccountCmd::Show { .. } => "account show",
                AccountCmd::Add { .. } => "account add",
                AccountCmd::Edit { .. } => "account edit",
                AccountCmd::Delete { .. } => "account delete",
                AccountCmd::Merge { .. } => "account merge",
                AccountCmd::Status { .. } => "account status",
                AccountCmd::Logons { .. } => "account logons",
            },
            Command::Ioc(c) => match c {
                IocCmd::List { .. } => "ioc list",
                IocCmd::Show { .. } => "ioc show",
                IocCmd::Add { .. } => "ioc add",
                IocCmd::Edit { .. } => "ioc edit",
                IocCmd::Delete { .. } => "ioc delete",
                IocCmd::Merge { .. } => "ioc merge",
                IocCmd::Status { .. } => "ioc status",
                IocCmd::Sightings { .. } => "ioc sightings",
            },
            Command::Review(c) => match c {
                ReviewCmd::List { .. } => "review list",
                ReviewCmd::Counts => "review counts",
                ReviewCmd::Accept { .. } => "review accept",
                ReviewCmd::Reject { .. } => "review reject",
            },
            Command::Proposal(c) => match c {
                ProposalCmd::List { .. } => "proposal list",
                ProposalCmd::Show { .. } => "proposal show",
                ProposalCmd::Withdraw { .. } => "proposal withdraw",
            },
            Command::Batch(c) => match c {
                BatchCmd::List { .. } => "batch list",
                BatchCmd::Rows { .. } => "batch rows",
            },
            Command::Skill(c) => match c {
                SkillCmd::Install { .. } => "skill install",
                SkillCmd::Show => "skill show",
            },
            Command::Link(LinkCmd::Add(_)) => "link add",
            Command::Link(LinkCmd::Remove(_)) => "link remove",
            Command::Candidates { .. } => "candidates",
            Command::Export(c) => match c {
                ExportCmd::Timeline { .. } => "export timeline",
                ExportCmd::Workbook { .. } => "export workbook",
                ExportCmd::Report { .. } => "export report",
            },
        }
    }
}

/// `12` or `<letter>-12` (an id as the case shows it: `E-12`) as 12.
fn shown_id(text: &str, prefix: char) -> Result<i64, String> {
    let digits = match text.split_once('-') {
        Some((p, rest)) if p.eq_ignore_ascii_case(&prefix.to_string()) => rest,
        _ => text,
    };
    let shown = || text.chars().take(40).collect::<String>();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "an id is a number, or {prefix}- and a number; not {:?}",
            shown()
        ));
    }
    digits
        .parse::<i64>()
        .map_err(|_| format!("{:?} is too large for an id", shown()))
}

/// The history target id for `text` as typed: an entry, host, account or IOC
/// by its shown id (`E-12`) is its number, anything else is left as it is.
pub fn target_id(kind: &str, text: &str) -> String {
    let prefix = match kind {
        "entry" => 'E',
        "host" => 'H',
        "account" => 'A',
        "ioc" => 'I',
        _ => return text.to_string(),
    };
    shown_id(text, prefix).map_or_else(|_| text.to_string(), |n| n.to_string())
}

/// The id of a record of `kind` as typed: `12`, or `H-12` for a host.
pub fn record_id_of(kind: oxl_engine::RecordKind, text: &str) -> oxl_engine::Result<i64> {
    let prefix = kind.prefix().chars().next().unwrap_or('?');
    shown_id(text, prefix).map_err(oxl_engine::EngineError::Invalid)
}

fn entry_id(text: &str) -> Result<i64, String> {
    shown_id(text, 'E')
}
fn host_id(text: &str) -> Result<i64, String> {
    shown_id(text, 'H')
}
fn account_id(text: &str) -> Result<i64, String> {
    shown_id(text, 'A')
}
fn ioc_id(text: &str) -> Result<i64, String> {
    shown_id(text, 'I')
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum EntryStatusArg {
    Draft,
    Unreviewed,
    Reviewed,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum RecordStatusArg {
    Unreviewed,
    Reviewed,
}

#[derive(Subcommand, Debug)]
pub enum EntryCmd {
    /// List the live entries in the timeline's order (by time, undated last).
    List {
        /// Only entries with this status; repeat for several.
        #[arg(long = "status", value_enum)]
        status: Vec<EntryStatusArg>,
        /// Only entries linked to the host record of this name.
        #[arg(long)]
        host: Option<String>,
        /// Only entries with this ATT&CK tactic.
        #[arg(long)]
        tactic: Option<String>,
        /// Only entries whose title or description contains this text.
        #[arg(long)]
        text: Option<String>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Show one entry and a page of its evidence.
    Show {
        #[arg(value_parser = entry_id)]
        id: i64,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Write a new entry.
    Add {
        #[arg(long)]
        title: String,
        /// The description, or @file to read it from a file.
        #[arg(long)]
        description: Option<String>,
        /// A UTC time, YYYY-MM-DDTHH:MM:SS[.f]Z; none leaves the entry undated.
        #[arg(long)]
        time: Option<String>,
        /// One of the fourteen ATT&CK Enterprise tactics.
        #[arg(long)]
        tactic: Option<String>,
        /// ATT&CK technique ids, comma-separated (T1059 or T1059.001).
        #[arg(long = "technique", value_delimiter = ',')]
        techniques: Vec<String>,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Change the fields given; the others stay as they are.
    Edit {
        #[arg(value_parser = entry_id)]
        id: i64,
        #[arg(long)]
        title: Option<String>,
        /// The description, or @file to read it from a file.
        #[arg(long)]
        description: Option<String>,
        /// A UTC time; an empty value clears it.
        #[arg(long)]
        time: Option<String>,
        /// A tactic; an empty value clears it.
        #[arg(long)]
        tactic: Option<String>,
        /// Technique ids, comma-separated; they replace the entry's.
        #[arg(long = "technique", value_delimiter = ',')]
        techniques: Vec<String>,
        /// Remove every technique id.
        #[arg(long, conflicts_with = "techniques")]
        clear_techniques: bool,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Set an entry's status (analyst only).
    Status {
        #[arg(value_parser = entry_id)]
        id: i64,
        #[arg(value_enum)]
        status: EntryStatusArg,
    },
    /// Delete an entry; its history stays.
    Delete {
        #[arg(value_parser = entry_id)]
        id: i64,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Make an entry from each row, as M does in the app.
    Promote {
        #[command(flatten)]
        rows: RowsArg,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Attach rows to an entry as evidence.
    Attach {
        #[arg(value_parser = entry_id)]
        id: i64,
        #[command(flatten)]
        rows: RowsArg,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Detach a row from an entry.
    Detach {
        #[arg(value_parser = entry_id)]
        id: i64,
        #[arg(long)]
        row: i64,
        #[command(flatten)]
        reason: ReasonArg,
    },
}

#[derive(Subcommand, Debug)]
pub enum EvidenceCmd {
    /// The rows attached to an entry, each compared with the case now.
    List {
        #[arg(long, value_parser = entry_id)]
        entry: i64,
        #[command(flatten)]
        page: PageArgs,
    },
}

#[derive(Subcommand, Debug)]
pub enum HostCmd {
    /// List the live host records.
    List {
        #[command(flatten)]
        page: PageArgs,
    },
    /// Show one host record and a page of the entries linked to it.
    Show {
        #[arg(value_parser = host_id)]
        id: i64,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Write a new host record.
    Add {
        #[arg(long)]
        name: String,
        #[arg(long)]
        role: Option<String>,
        /// The note, or @file to read it from a file.
        #[arg(long)]
        note: Option<String>,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Change the fields given; the others stay as they are.
    Edit {
        #[arg(value_parser = host_id)]
        id: i64,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        role: Option<String>,
        /// The note, or @file to read it from a file.
        #[arg(long)]
        note: Option<String>,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Delete a host record; its links to entries are removed.
    Delete {
        #[arg(value_parser = host_id)]
        id: i64,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Merge one host record into another; the first is deleted.
    Merge {
        #[arg(long, value_parser = host_id)]
        from: i64,
        #[arg(long, value_parser = host_id)]
        into: i64,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Set a host record's status (analyst only).
    Status {
        #[arg(value_parser = host_id)]
        id: i64,
        #[arg(value_enum)]
        status: RecordStatusArg,
    },
}

#[derive(Subcommand, Debug)]
pub enum AccountCmd {
    /// List the live account records.
    List {
        #[command(flatten)]
        page: PageArgs,
    },
    /// Show one account record and a page of the entries linked to it.
    Show {
        #[arg(value_parser = account_id)]
        id: i64,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Write a new account record.
    Add {
        #[arg(long)]
        name: String,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long)]
        sid: Option<String>,
        /// The description, or @file to read it from a file.
        #[arg(long)]
        description: Option<String>,
        /// standard, local_admin, domain_admin, service or unknown (the default).
        #[arg(long)]
        privilege: Option<String>,
        /// The note, or @file to read it from a file.
        #[arg(long)]
        note: Option<String>,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Change the fields given; the others stay as they are. An empty
    /// --domain or --sid clears it.
    Edit {
        #[arg(value_parser = account_id)]
        id: i64,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long)]
        sid: Option<String>,
        /// The description, or @file to read it from a file.
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        privilege: Option<String>,
        /// The note, or @file to read it from a file.
        #[arg(long)]
        note: Option<String>,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Delete an account record; its links to entries are removed.
    Delete {
        #[arg(value_parser = account_id)]
        id: i64,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Merge one account record into another; the first is deleted.
    Merge {
        #[arg(long, value_parser = account_id)]
        from: i64,
        #[arg(long, value_parser = account_id)]
        into: i64,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Set an account record's status (analyst only).
    Status {
        #[arg(value_parser = account_id)]
        id: i64,
        #[arg(value_enum)]
        status: RecordStatusArg,
    },
    /// Count the account's Security 4624 and 4625 logons by host and logon type.
    Logons {
        #[arg(long, value_parser = account_id)]
        id: i64,
    },
}

#[derive(Subcommand, Debug)]
pub enum IocCmd {
    /// List the live IOC records.
    List {
        /// Only this type: ip, domain, hostname, url, email, md5, sha1, sha256, file_name,
        /// file_path, registry_key, service, scheduled_task or other.
        #[arg(long = "type")]
        ioc_type: Option<String>,
        /// Only IOCs of this tool.
        #[arg(long)]
        tool: Option<String>,
        /// Only IOCs whose value, tool or note contains this text.
        #[arg(long)]
        text: Option<String>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Show one IOC record and a page of the entries linked to it.
    Show {
        #[arg(value_parser = ioc_id)]
        id: i64,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Write a new IOC record.
    Add {
        #[arg(long = "type")]
        ioc_type: String,
        #[arg(long)]
        value: String,
        #[arg(long)]
        tool: Option<String>,
        /// ATT&CK technique ids, comma-separated.
        #[arg(long = "attack-id", value_delimiter = ',')]
        attack_ids: Vec<String>,
        /// The note, or @file to read it from a file.
        #[arg(long)]
        note: Option<String>,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Change the fields given; the others stay as they are. An empty --tool clears it.
    Edit {
        #[arg(value_parser = ioc_id)]
        id: i64,
        #[arg(long = "type")]
        ioc_type: Option<String>,
        #[arg(long)]
        value: Option<String>,
        #[arg(long)]
        tool: Option<String>,
        /// ATT&CK technique ids, comma-separated; they replace the IOC's.
        #[arg(long = "attack-id", value_delimiter = ',')]
        attack_ids: Vec<String>,
        /// Remove every ATT&CK id.
        #[arg(long, conflicts_with = "attack_ids")]
        clear_attack_ids: bool,
        /// The note, or @file to read it from a file.
        #[arg(long)]
        note: Option<String>,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Delete an IOC record; its links to entries are removed.
    Delete {
        #[arg(value_parser = ioc_id)]
        id: i64,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Merge one IOC record into another; the first is deleted.
    Merge {
        #[arg(long, value_parser = ioc_id)]
        from: i64,
        #[arg(long, value_parser = ioc_id)]
        into: i64,
        #[command(flatten)]
        reason: ReasonArg,
    },
    /// Set an IOC record's status (analyst only).
    Status {
        #[arg(value_parser = ioc_id)]
        id: i64,
        #[arg(value_enum)]
        status: RecordStatusArg,
    },
    /// Where the IOC's value occurs in the loaded data (Find, exact).
    Sightings {
        #[arg(long, value_parser = ioc_id)]
        id: i64,
    },
}

/// Which link `link add` or `link remove` acts on.
#[derive(Args, Debug)]
pub struct LinkArgs {
    #[arg(long, value_parser = entry_id)]
    pub entry: i64,
    /// host, account or ioc.
    #[arg(long)]
    pub kind: String,
    /// The record's id, as the case shows it (12 or H-12, A-12, I-12).
    #[arg(long)]
    pub id: String,
    #[command(flatten)]
    pub reason: ReasonArg,
}

#[derive(Subcommand, Debug)]
pub enum LinkCmd {
    /// Link an entry to a record.
    Add(LinkArgs),
    /// Remove the link from an entry to a record.
    Remove(LinkArgs),
}

#[derive(Subcommand, Debug)]
pub enum ExportCmd {
    /// The live entries as CSV, in the timeline's order.
    Timeline {
        /// The file to write; it is made new, never over a folder or the case.
        path: PathBuf,
    },
    /// The timeline, hosts, accounts and IOCs as an XLSX workbook, every cell a string.
    Workbook { path: PathBuf },
    /// The timeline, hosts, accounts and IOCs as a Markdown report with evidence text escaped.
    Report { path: PathBuf },
}

/// The notebook's commands. A query is named by its key: `starter:<name>`
/// for the read-only starter set, `case:<id>` for the case's own.
#[derive(Subcommand, Debug)]
pub enum NotebookCmd {
    /// List the starter set, then the case's queries.
    List {
        #[command(flatten)]
        page: PageArgs,
    },
    /// Show one query in full.
    Show { key: String },
    /// Add a query to the case's notebook; it is kept as text and not run.
    Add {
        #[arg(long)]
        title: String,
        /// The SQL, or @file to read it from a file.
        #[arg(long)]
        sql: String,
        /// What the query is for, or @file.
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Change a case query's title, SQL or description (analyst only).
    Edit {
        key: String,
        #[arg(long)]
        title: Option<String>,
        /// The SQL, or @file.
        #[arg(long)]
        sql: Option<String>,
        /// The description, or @file.
        #[arg(long)]
        description: Option<String>,
    },
    /// Move a case query to a position among the case's queries, from 0 (analyst only).
    Move {
        key: String,
        #[arg(long)]
        position: u32,
    },
    /// Remove a case query; the history keeps it (analyst only).
    Remove { key: String },
    /// Write the case's queries to a notebook file.
    Export {
        /// The file to write.
        path: PathBuf,
    },
    /// Add the queries of a notebook file to the case's notebook.
    Import {
        /// The notebook file to read.
        path: PathBuf,
    },
    /// Fill a query's placeholders and run it as `query` does.
    Run {
        key: String,
        /// A placeholder's value as name=value; repeat for several.
        #[arg(long = "param", value_name = "NAME=VALUE")]
        params: Vec<String>,
        /// Seconds the query may run before it is stopped, 1 to 600.
        #[arg(long, default_value_t = QUERY_SECONDS_DEFAULT,
              value_parser = clap::value_parser!(u64).range(1..=QUERY_SECONDS_MAX))]
        timeout: u64,
        #[command(flatten)]
        page: PageArgs,
    },
}

/// What a review list may be narrowed to.
#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum ReviewKindArg {
    Entry,
    Record,
    Batch,
    Proposal,
}

impl ReviewKindArg {
    pub fn kind(self) -> oxl_engine::ReviewKind {
        match self {
            ReviewKindArg::Entry => oxl_engine::ReviewKind::Entry,
            ReviewKindArg::Record => oxl_engine::ReviewKind::Record,
            ReviewKindArg::Batch => oxl_engine::ReviewKind::Batch,
            ReviewKindArg::Proposal => oxl_engine::ReviewKind::Proposal,
        }
    }
}

/// The longest id a review item is named by (`record:H-` and nineteen
/// digits is the longest the engine accepts); anything longer is refused
/// before it is looked at, and never echoed whole.
const MAX_REVIEW_ID: usize = 40;

/// `<kind>:<id>` as a review item: `entry:E-12`, `record:H-3` (or `A-`,
/// `I-`), `batch:2`, `proposal:5`. Total: any text is an item or an
/// explanation, never a panic. An entry's id may be given as `12` or `e-12`
/// and a record's prefix in lower case, as the other commands take them;
/// whether the item exists is the engine's to say.
pub fn review_ref(text: &str) -> Result<oxl_engine::ReviewRef, String> {
    use oxl_engine::ReviewKind;
    let shown: String = text.chars().take(MAX_REVIEW_ID).collect();
    let form = || {
        format!(
            "an item is <kind>:<id>: entry:E-12, record:H-3 (or A-, I-), batch:2 or \
             proposal:5; not {shown:?}"
        )
    };
    let (kind, id) = text.split_once(':').ok_or_else(form)?;
    if id.is_empty() || id.chars().count() > MAX_REVIEW_ID {
        return Err(form());
    }
    let kind = match kind.to_ascii_lowercase().as_str() {
        "entry" => ReviewKind::Entry,
        "record" => ReviewKind::Record,
        "batch" => ReviewKind::Batch,
        "proposal" => ReviewKind::Proposal,
        _ => return Err(form()),
    };
    let id = match kind {
        ReviewKind::Entry => format!("E-{}", shown_id(id, 'E').map_err(|_| form())?),
        ReviewKind::Record => {
            let prefix = id
                .chars()
                .next()
                .map(|c| c.to_ascii_uppercase())
                .filter(|c| matches!(c, 'H' | 'A' | 'I'))
                .ok_or_else(form)?;
            // A record's prefix is one ASCII letter; any other second byte
            // ends here, before `shown_id` reads on.
            if id.as_bytes().get(1) != Some(&b'-') {
                return Err(form());
            }
            format!("{prefix}-{}", shown_id(id, prefix).map_err(|_| form())?)
        }
        ReviewKind::Batch | ReviewKind::Proposal => {
            let digits = id.bytes().all(|b| b.is_ascii_digit());
            match id.parse::<i64>() {
                Ok(n) if digits => n.to_string(),
                _ => return Err(form()),
            }
        }
    };
    Ok(oxl_engine::ReviewRef { kind, id })
}

#[derive(Subcommand, Debug)]
pub enum ReviewCmd {
    /// List what waits for the analyst, oldest first: agent entries and records
    /// not yet reviewed, open mark batches, open and stale proposals.
    List {
        /// Only this kind of item.
        #[arg(long, value_enum)]
        kind: Option<ReviewKindArg>,
        /// Only what this agent made (claude or agent:claude).
        #[arg(long)]
        agent: Option<String>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// How many items of each kind wait.
    Counts,
    /// Accept an item (analyst only): entry:E-12, record:H-3, batch:2 or proposal:5.
    Accept {
        #[arg(value_parser = review_ref)]
        item: oxl_engine::ReviewRef,
        /// For a proposal: the analyst's own values, as a JSON object, applied
        /// in place of the agent's.
        #[arg(long)]
        edited: Option<String>,
    },
    /// Reject an item (analyst only): entry:E-12, record:H-3, batch:2 or proposal:5.
    Reject {
        #[arg(value_parser = review_ref)]
        item: oxl_engine::ReviewRef,
    },
}

/// A proposal's state, for a filter.
#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum ProposalStateArg {
    Open,
    Accepted,
    Rejected,
    Withdrawn,
    Stale,
}

impl ProposalStateArg {
    pub fn state(self) -> oxl_engine::ProposalState {
        match self {
            ProposalStateArg::Open => oxl_engine::ProposalState::Open,
            ProposalStateArg::Accepted => oxl_engine::ProposalState::Accepted,
            ProposalStateArg::Rejected => oxl_engine::ProposalState::Rejected,
            ProposalStateArg::Withdrawn => oxl_engine::ProposalState::Withdrawn,
            ProposalStateArg::Stale => oxl_engine::ProposalState::Stale,
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum ProposalCmd {
    /// List proposals, oldest first.
    List {
        /// Only proposals in this state.
        #[arg(long, value_enum)]
        state: Option<ProposalStateArg>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Show one proposal: what it changes, as it was and as asked.
    Show { id: i64 },
    /// Take back your own open proposal (the agent that made it only).
    Withdraw { id: i64 },
}

/// A mark batch's state, for a filter.
#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum BatchStateArg {
    Open,
    Accepted,
    Rejected,
}

impl BatchStateArg {
    pub fn state(self) -> oxl_engine::BatchState {
        match self {
            BatchStateArg::Open => oxl_engine::BatchState::Open,
            BatchStateArg::Accepted => oxl_engine::BatchState::Accepted,
            BatchStateArg::Rejected => oxl_engine::BatchState::Rejected,
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum BatchCmd {
    /// List the agents' mark batches, oldest first.
    List {
        /// Only batches in this state.
        #[arg(long, value_enum)]
        state: Option<BatchStateArg>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// The rows a batch still marks for its agent.
    Rows {
        id: i64,
        #[command(flatten)]
        page: PageArgs,
    },
}

#[derive(Subcommand, Debug)]
pub enum SkillCmd {
    /// Write the investigation skill into a skills folder, as <dir>/investigating-with-oxidelens/.
    Install {
        /// The skills folder to write into.
        #[arg(long)]
        dir: PathBuf,
        /// Replace files that differ from the skill's; without it they are refused.
        #[arg(long)]
        force: bool,
    },
    /// Print the skill's SKILL.md.
    Show,
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxl_engine::ReviewKind;
    use triage_testkit::boundary::{assert_total, EXTREME_I64, EXTREME_U64};

    fn parsed(text: &str) -> (ReviewKind, String) {
        let r = review_ref(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        (r.kind, r.id)
    }

    #[test]
    fn a_review_item_is_a_kind_and_an_id() {
        assert_eq!(parsed("entry:E-12"), (ReviewKind::Entry, "E-12".into()));
        assert_eq!(parsed("entry:12"), (ReviewKind::Entry, "E-12".into()));
        assert_eq!(parsed("Entry:e-12"), (ReviewKind::Entry, "E-12".into()));
        assert_eq!(parsed("record:H-3"), (ReviewKind::Record, "H-3".into()));
        assert_eq!(parsed("record:i-40"), (ReviewKind::Record, "I-40".into()));
        assert_eq!(parsed("batch:2"), (ReviewKind::Batch, "2".into()));
        assert_eq!(parsed("proposal:5"), (ReviewKind::Proposal, "5".into()));
    }

    #[test]
    fn text_that_is_no_item_is_explained() {
        for bad in [
            "",
            ":",
            "entry",
            "entry:",
            ":E-1",
            "thing:1",
            "entry:E-",
            "entry:E-x",
            "entry:H-1",
            "entry:E-1:2",
            "entry:\u{202e}",
            "record:3",
            "record:X-3",
            "record:H3",
            "record:\u{e9}-3",
            "batch:\0",
            "batch:-1",
            "batch:1x",
            "proposal: 5",
        ] {
            let got = review_ref(bad);
            assert!(got.is_err(), "{bad:?} -> {got:?}");
        }
        let long = format!("proposal:{}", "9".repeat(10_000));
        let e = review_ref(&long).unwrap_err();
        assert!(
            e.len() < 400,
            "an error repeats the whole text: {}",
            e.len()
        );
        assert!(review_ref("thing:1").unwrap_err().contains("<kind>:<id>"));
    }

    /// A decoder is total: every integer, in every position of the text,
    /// gives an item or an explanation.
    #[test]
    fn the_review_item_decoder_is_total() {
        for kind in ["entry", "record", "batch", "proposal", "", "x"] {
            assert_total("args::review_ref", EXTREME_I64, |n| {
                review_ref(&format!("{kind}:{n}"))
            });
            assert_total("args::review_ref", EXTREME_U64, |n| {
                review_ref(&format!("{kind}:E-{n}"))
            });
            assert_total("args::review_ref", EXTREME_I64, |n| {
                review_ref(&format!("{kind}:H-{n}:{n}"))
            });
        }
        let texts = [
            "\u{0}",
            "\u{202e}",
            "é",
            "::",
            "entry:\u{1F600}",
            "entry:E-\u{FFFF}",
            " ",
        ];
        for t in texts {
            assert_total("args::review_ref", &[t], review_ref);
        }
    }
}
