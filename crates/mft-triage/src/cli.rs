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

    /// $MFT used to resolve $J parent paths (default: the sibling $MFT next to $J)
    #[arg(long)]
    pub mft: Option<PathBuf>,

    /// Start datetime UTC ISO 8601: skip $J records before this ($MFT and $Boot are not filtered)
    #[arg(long)]
    pub sd: Option<String>,

    /// End datetime UTC ISO 8601: skip $J records after this ($MFT and $Boot are not filtered)
    #[arg(long)]
    pub ed: Option<String>,
}

impl MftArgs {
    /// Build the `$J` time range from `--sd`/`--ed`.
    pub fn time_range(&self) -> Result<triage_core::timestamp::TimeRange, String> {
        fn bound(
            flag: &str,
            value: &Option<String>,
        ) -> Result<Option<chrono::DateTime<chrono::Utc>>, String> {
            value
                .as_deref()
                .map(|v| {
                    chrono::DateTime::parse_from_rfc3339(v)
                        .map(|d| d.with_timezone(&chrono::Utc))
                        .map_err(|_| format!("invalid {flag} date: {v}"))
                })
                .transpose()
        }
        let range = triage_core::timestamp::TimeRange {
            start: bound("--sd", &self.sd)?,
            end: bound("--ed", &self.ed)?,
        };
        if let (Some(s), Some(e)) = (range.start, range.end) {
            if e < s {
                return Err("--ed is before --sd".into());
            }
        }
        Ok(range)
    }
}
