//! Reading an XLSX workbook as a loose file (Q14).
//!
//! `calamine` reads one worksheet: the first, or the one asked for by name.
//! Each cell becomes text ([`xlsx_cell_text`]), and the sheet is written as a
//! CSV in the loose-file loader's own dialect to a temporary file beside the
//! case, which the loader then reads exactly as it reads a CSV: every column
//! text, with the types DuckDB's sniffer detects offered as companions. The
//! text goes through a file rather than straight into a table because that
//! sniffer, which decides the companions, only reads CSV; a table of text
//! would load without them, unlike the same rows saved as CSV.
//!
//! The workbook is opened read-only and only ever read. Its size is checked
//! on the open handle before calamine reads a byte. A formula reads as the
//! value Excel cached for it, never evaluated; a merged range as the value
//! stored in its first cell (the others are empty).

use crate::error::{EngineError, Result};
use calamine::{Data, ExcelDateTime, ExcelDateTimeType, Range, Reader, SheetType, Xlsx};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use tempfile::NamedTempFile;

/// The largest workbook that loads: 200 MiB, checked on the file's size
/// before it is read.
pub const MAX_XLSX_BYTES: u64 = 200 * 1024 * 1024;

/// The last whole-day serial each date system reaches, 9999-12-31: past it
/// calamine clamps to that day, which the cell never held. Its constants
/// `MAX_SERIAL_DAYS_1900` and `MAX_SERIAL_DAYS_1904` (calamine 0.38.0,
/// `src/datatype.rs`).
const LAST_DAY_1900: f64 = 2_958_465.0;
const LAST_DAY_1904: f64 = 2_957_003.0;

/// Milliseconds in a day: a serial's fraction of a day is its time.
const MS_PER_DAY: f64 = 86_400_000.0;

/// A worksheet converted to CSV text, and the sheet it came from. The file
/// is removed when this is dropped, whichever way the load ends.
pub(super) struct Converted {
    pub sheet: String,
    pub csv: NamedTempFile,
}

/// Convert the worksheet `sheet` (the first worksheet when `None`) of the
/// workbook at `path` to a CSV in `dir`, the case's directory.
///
/// `Invalid` for a file over [`MAX_XLSX_BYTES`], one that is not a workbook
/// calamine can read, a workbook with no worksheet and an empty sheet;
/// `NotFound` for a sheet the workbook does not have, naming those it has.
pub(super) fn convert(path: &Path, sheet: Option<&str>, dir: &Path) -> Result<Converted> {
    let shown = path.display();
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    if size > MAX_XLSX_BYTES {
        return Err(EngineError::Invalid(format!(
            "{shown} is {size} bytes, larger than the 200 MiB ({MAX_XLSX_BYTES} bytes) a \
             workbook may be"
        )));
    }
    // AssertUnwindSafe: the reader owns everything it touches and nothing
    // of it is used after a panic, which only becomes this file's error.
    // calamine parses attacker-controlled bytes; a panic in it is the
    // workbook's fault, not a reason to take the caller down.
    let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read_sheet(file, sheet)))
        .unwrap_or_else(|_| Err(Reading::Unreadable("the reader failed on it".to_string())));
    let (name, range) = read.map_err(|e| match e {
        Reading::Unreadable(reason) => EngineError::Invalid(format!(
            "{shown} cannot be read as an XLSX workbook: {reason}"
        )),
        Reading::NoWorksheet => EngineError::Invalid(format!(
            "{shown} has no worksheet: it is not an XLSX workbook, or holds only charts"
        )),
        Reading::NoSheet { asked, have } => EngineError::NotFound(format!(
            "the workbook {shown} has no worksheet {asked:?}; its worksheets are: {}",
            have.join(", ")
        )),
    })?;
    if range.is_empty() {
        return Err(EngineError::Invalid(format!(
            "the sheet {name:?} of the workbook {shown} is empty: a sheet loads when its \
             first row is a header"
        )));
    }
    let csv = write_csv(&range, dir)?;
    Ok(Converted { sheet: name, csv })
}

/// Why a workbook gave no sheet.
enum Reading {
    Unreadable(String),
    NoWorksheet,
    NoSheet { asked: String, have: Vec<String> },
}

fn read_sheet(
    file: File,
    sheet: Option<&str>,
) -> std::result::Result<(String, Range<Data>), Reading> {
    let unreadable = |e: calamine::XlsxError| Reading::Unreadable(e.to_string());
    let mut book = Xlsx::new(BufReader::new(file)).map_err(unreadable)?;
    // Chart and dialog sheets hold no cells.
    let worksheets: Vec<String> = book
        .sheets_metadata()
        .iter()
        .filter(|s| s.typ == SheetType::WorkSheet)
        .map(|s| s.name.clone())
        .collect();
    let name = match sheet {
        Some(asked) => worksheets
            .iter()
            .find(|n| n.as_str() == asked)
            .cloned()
            .ok_or_else(|| Reading::NoSheet {
                asked: asked.to_string(),
                have: worksheets.clone(),
            })?,
        None => worksheets.first().cloned().ok_or(Reading::NoWorksheet)?,
    };
    let range = book.worksheet_range(&name).map_err(unreadable)?;
    Ok((name, range))
}

/// `range` as CSV in the dialect `read_csv` is told (`,`, `"` quoting with
/// `""` as the escape, LF line ends), in a new temporary file in `dir`.
fn write_csv(range: &Range<Data>, dir: &Path) -> Result<NamedTempFile> {
    let mut temp = tempfile::Builder::new()
        .prefix(".oxl-xlsx-")
        .suffix(".csv")
        .tempfile_in(dir)?;
    // The writer buffers; its flush writes everything to the file.
    let mut out = csv::WriterBuilder::new()
        .terminator(csv::Terminator::Any(b'\n'))
        .from_writer(temp.as_file_mut());
    for row in range.rows() {
        out.write_record(row.iter().map(xlsx_cell_text))
            .map_err(csv_error)?;
    }
    out.flush()?;
    drop(out);
    Ok(temp)
}

fn csv_error(e: csv::Error) -> EngineError {
    match e.into_kind() {
        csv::ErrorKind::Io(io) => EngineError::Io(io),
        other => EngineError::Internal(format!("writing a sheet as CSV: {other:?}")),
    }
}

/// The text a workbook cell loads as. Total: every cell has a text.
///
/// - text as written; an empty cell empty;
/// - a number its shortest round-trip text ([`number_text`]);
/// - a boolean `TRUE` or `FALSE`;
/// - a date ISO 8601 without a zone (`2026-01-05T02:14:00`, with `.mmm`
///   when it has milliseconds), a time of day alone (a serial below 1) as
///   `HH:MM:SS`, and a serial outside Excel's dates as its number;
/// - a duration ISO 8601 (`PT36H0M0S`), or its number when it is too large
///   to count in milliseconds;
/// - an error `#ERR:` and Excel's literal without its `#` (`#ERR:DIV/0!`).
pub fn xlsx_cell_text(cell: &Data) -> String {
    match cell {
        Data::Empty => String::new(),
        Data::String(s) | Data::DateTimeIso(s) | Data::DurationIso(s) => s.clone(),
        Data::Int(i) => i.to_string(),
        Data::Float(f) => number_text(*f),
        Data::Bool(true) => "TRUE".to_string(),
        Data::Bool(false) => "FALSE".to_string(),
        Data::DateTime(dt) if dt.is_duration() => duration_text(dt.as_f64()),
        Data::DateTime(dt) => date_text(dt),
        Data::Error(e) => {
            let literal = e.to_string();
            format!("#ERR:{}", literal.strip_prefix('#').unwrap_or(&literal))
        }
    }
}

/// `v` in the fewest digits that read back as `v`. Plain decimal from 1e-7
/// up to 1e21 (as JavaScript writes a number, so `100000` stays `100000`),
/// exponent form outside (`1e21`, `1.5e-10`); `NaN`, `inf` and `-inf` as
/// Rust writes them.
fn number_text(v: f64) -> String {
    let magnitude = v.abs();
    if !v.is_finite() || v == 0.0 || (1e-7..1e21).contains(&magnitude) {
        format!("{v}")
    } else {
        format!("{v:e}")
    }
}

/// A date cell's text: see [`xlsx_cell_text`].
fn date_text(dt: &ExcelDateTime) -> String {
    let v = dt.as_f64();
    // calamine does not say which system a date is in, but compares it:
    // the same serial in the 1904 system is equal only if this one is.
    let is_1904 = *dt == ExcelDateTime::new(v, ExcelDateTimeType::DateTime, true);
    let last = if is_1904 {
        LAST_DAY_1904
    } else {
        LAST_DAY_1900
    };
    if v.is_nan() || v < 0.0 || v >= last + 1.0 {
        return number_text(v);
    }
    let (year, month, day, hour, minute, second, milli) = dt.to_ymd_hms_milli();
    let mut text = if v < 1.0 {
        format!("{hour:02}:{minute:02}:{second:02}")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}")
    };
    if milli > 0 {
        text.push_str(&format!(".{milli:03}"));
    }
    text
}

/// A duration cell's text, `v` days: see [`xlsx_cell_text`].
fn duration_text(v: f64) -> String {
    let ms = (v * MS_PER_DAY).round();
    // Within i64 with room to spare; both infinities are past it.
    if ms.is_nan() || ms.abs() >= 9e18 {
        return number_text(v);
    }
    // Exact: |ms| < 9e18 is an integer-valued f64 inside i64.
    let total = ms as i64;
    let sign = if total < 0 { "-" } else { "" };
    let total = total.unsigned_abs();
    let (hours, rest) = (total / 3_600_000, total % 3_600_000);
    let (minutes, rest) = (rest / 60_000, rest % 60_000);
    let (seconds, milli) = (rest / 1000, rest % 1000);
    if milli > 0 {
        format!("{sign}PT{hours}H{minutes}M{seconds}.{milli:03}S")
    } else {
        format!("{sign}PT{hours}H{minutes}M{seconds}S")
    }
}
