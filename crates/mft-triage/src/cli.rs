use std::path::PathBuf;

/// MFTriage-specific flags (alongside the shared CommonArgs).
#[derive(Debug, clap::Args)]
pub struct MftArgs {
    /// Include DOS (8.3) short names in $MFT output
    #[arg(long)]
    pub sn: bool,

    /// Include all $FILE_NAME (0x30) timestamps, not only when they differ from 0x10
    #[arg(long)]
    pub at: bool,

    /// Also emit the $MFT file-listing dataset
    #[arg(long)]
    pub fl: bool,

    /// $MFT used to resolve $J and $LogFile paths (default: the sibling $MFT in the NTFS root)
    #[arg(long)]
    pub mft: Option<PathBuf>,

    /// Start datetime UTC ISO 8601: skip $J records before this ($MFT and $Boot are not filtered)
    #[arg(long)]
    pub sd: Option<String>,

    /// End datetime UTC ISO 8601: skip $J records after this ($MFT and $Boot are not filtered)
    #[arg(long)]
    pub ed: Option<String>,

    /// Dump every resident $DATA attribute of the $MFT to <json or csv root>/Resident
    /// (needs exactly one -f input)
    #[arg(long)]
    pub dr: bool,

    /// Directory to write the FILE record chosen with --do to (MFTriage_FILE_Offset0x<OFFSET>.bin)
    #[arg(long, value_name = "DIR", requires = "do_offset")]
    pub dd: Option<PathBuf>,

    /// FILE record to dump with --dd: an entry number, decimal or 0x-prefixed hex
    #[arg(
        long = "do",
        id = "do_offset",
        value_name = "OFFSET",
        requires = "dd",
        allow_hyphen_values = true
    )]
    pub do_offset: Option<String>,

    /// Print the details of one FILE record to stderr: an entry number, or
    /// ENTRY-SEQUENCE, decimal or 0x-prefixed hex (needs no --csv)
    #[arg(long, value_name = "ENTRY", allow_hyphen_values = true)]
    pub de: Option<String>,

    /// Print one $SDS security descriptor to stderr by its id: decimal or
    /// 0x-prefixed hex (needs no --csv)
    #[arg(long, value_name = "ID", allow_hyphen_values = true)]
    pub ds: Option<String>,
}

impl MftArgs {
    /// Build the `$J` time range from `--sd`/`--ed`.
    pub fn time_range(&self) -> Result<triage_core::timestamp::TimeRange, String> {
        triage_core::timestamp::TimeRange::from_flags(self.sd.as_deref(), self.ed.as_deref())
    }
}
