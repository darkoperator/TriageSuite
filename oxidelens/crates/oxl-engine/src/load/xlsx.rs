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
//! The workbook is opened read-only and only ever read. A formula reads as
//! the value Excel cached for it, never evaluated; a merged range as the
//! value stored in its first cell (the others are empty).
//!
//! What a workbook may make the process hold is bounded before calamine
//! sees it, because an allocation that fails aborts the process and no
//! `catch_unwind` recovers it:
//!
//! - the file is at most [`MAX_XLSX_BYTES`], on the open handle's size;
//! - its zip entries expand to at most [`MAX_XLSX_EXPANDED_BYTES`], each
//!   and all together, first as the central directory declares them and
//!   then as they actually inflate (a declared size is only a claim);
//! - the shared-strings part's `uniqueCount`, from which calamine 0.38.0
//!   reserves its string table when it opens the workbook
//!   (`Xlsx::read_shared_strings`, `src/xlsx/mod.rs`), is at most the number
//!   of `<si/>` elements its bytes could hold, and so is its `count`;
//! - the sheet is read cell by cell (`worksheet_cells_reader`), never as
//!   calamine's dense `Range`, which `Range::from_sparse` allocates as the
//!   whole rectangle from the first used cell to the last; that rectangle is
//!   at most [`MAX_XLSX_CELLS`].
//!
//! The only other count calamine 0.38.0 reserves from is the sheet's
//! `<dimension>`, and only below 100,000 cells (`worksheet_range_ref`,
//! `worksheet_formula`), which this reader does not call. The shared
//! formula index it grows a table to (`si`, `src/xlsx/cells_reader.rs`) is
//! read only when formulas are asked for, which they are not.

use crate::error::{EngineError, Result};
use calamine::{Data, DataRef, ExcelDateTime, ExcelDateTimeType, Reader, SheetType, Xlsx};
use std::fs::File;
use std::io::{BufReader, Read, Seek};
use std::path::Path;
use tempfile::NamedTempFile;

/// The largest workbook that loads: 200 MiB, checked on the file's size
/// before it is read.
pub const MAX_XLSX_BYTES: u64 = 200 * 1024 * 1024;

/// The most bytes a workbook's zip entries may expand to: 1 GiB, each entry
/// and all of them together, as declared and as actually inflated.
pub const MAX_XLSX_EXPANDED_BYTES: u64 = 1 << 30;

/// The most cells the sheet loaded may span, its rows times its columns
/// from the first used cell to the last: 20 million (a million rows of
/// twenty columns).
pub const MAX_XLSX_CELLS: u64 = 20_000_000;

/// The fewest bytes one shared string, or one reference to it, can take:
/// `<si/>`, five. A `uniqueCount` above the shared-strings part's bytes over
/// this, or a `count` above the workbook's, cannot be true.
const MIN_SHARED_STRING_BYTES: u64 = 5;

/// The last whole-day serial each date system reaches, 9999-12-31: past it
/// calamine clamps to that day, which the cell never held. Its constants
/// `MAX_SERIAL_DAYS_1900` and `MAX_SERIAL_DAYS_1904` (calamine 0.38.0,
/// `src/datatype.rs`).
const LAST_DAY_1900: f64 = 2_958_465.0;
const LAST_DAY_1904: f64 = 2_957_003.0;

/// Serial 60 of the 1900 system: Excel's 1900-02-29, a day that never was
/// (Lotus 1-2-3's leap-year bug, which Excel keeps; ECMA-376 Part 1,
/// 18.17.4.1). calamine returns that impossible date for it.
const PHANTOM_LEAP_DAY: f64 = 60.0;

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
/// `Invalid` for a file past any bound in the module's list, one that is
/// not a workbook calamine can read, a workbook with no worksheet and an
/// empty sheet; `NotFound` for a sheet the workbook does not have, naming
/// those it has.
pub(super) fn convert(path: &Path, sheet: Option<&str>, dir: &Path) -> Result<Converted> {
    let shown = path.display();
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    if size > MAX_XLSX_BYTES {
        return Err(EngineError::Invalid(format!(
            "{shown} is {size} bytes, larger than the 200 MiB ({MAX_XLSX_BYTES} bytes) a \
             workbook may be"
        )));
    }
    let invalid = |e: Reading| match e {
        Reading::Unreadable(reason) => EngineError::Invalid(format!(
            "{shown} cannot be read as an XLSX workbook: {reason}"
        )),
        Reading::Bound(reason) => EngineError::Invalid(format!("{shown}: {reason}")),
        Reading::NoWorksheet => EngineError::Invalid(format!(
            "{shown} has no worksheet: it is not an XLSX workbook, or holds only charts"
        )),
        Reading::NoSheet { asked, have } => EngineError::NotFound(format!(
            "the workbook {shown} has no worksheet {asked:?}; its worksheets are: {}",
            have.join(", ")
        )),
    };
    // AssertUnwindSafe: each reader owns everything it touches and nothing
    // of it is used after a panic, which only becomes this file's error.
    // Both parse attacker-controlled bytes; a panic in either is the
    // workbook's fault, not a reason to take the caller down.
    fn panicked<T>(_: Box<dyn std::any::Any + Send>) -> Reads<T> {
        Err(Reading::Unreadable("the reader failed on it".to_string()))
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| preflight(&mut file)))
        .unwrap_or_else(panicked)
        .map_err(invalid)?;
    // The same handle calamine then reads: the bytes checked are the bytes
    // read.
    file.rewind()?;
    let (name, sheet) =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read_sheet(file, sheet)))
            .unwrap_or_else(panicked)
            .map_err(invalid)?;
    if sheet.cells.is_empty() {
        return Err(EngineError::Invalid(format!(
            "the sheet {name:?} of the workbook {shown} is empty: a sheet loads when its \
             first row is a header"
        )));
    }
    let csv = write_csv(sheet, dir)?;
    Ok(Converted { sheet: name, csv })
}

/// Why a workbook gave no sheet.
enum Reading {
    Unreadable(String),
    /// Past one of the module's bounds, saying which.
    Bound(String),
    NoWorksheet,
    NoSheet {
        asked: String,
        have: Vec<String>,
    },
}

type Reads<T> = std::result::Result<T, Reading>;

fn zip_error(e: xlsx_zip::result::ZipError) -> Reading {
    Reading::Unreadable(e.to_string())
}

/// Bound what the archive at `file` expands to, and the shared-string
/// counts calamine reserves from, before calamine opens it.
fn preflight(file: &mut File) -> Reads<()> {
    let mut zip = xlsx_zip::ZipArchive::new(file).map_err(zip_error)?;
    let cap = MAX_XLSX_EXPANDED_BYTES;
    let mut declared: u64 = 0;
    for i in 0..zip.len() {
        let entry = zip.by_index_raw(i).map_err(zip_error)?;
        let size = entry.size();
        if size > cap {
            return Err(Reading::Bound(format!(
                "the entry {} declares {size} bytes expanded, more than the 1 GiB ({cap} \
                 bytes) a workbook may expand to",
                entry.name().map_err(zip_error)?
            )));
        }
        declared = declared.saturating_add(size);
    }
    if declared > cap {
        return Err(Reading::Bound(format!(
            "its entries declare {declared} bytes expanded, more than the 1 GiB ({cap} bytes) \
             a workbook may expand to"
        )));
    }
    let mut inflated: u64 = 0;
    let mut counts = Vec::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(zip_error)?;
        let name = entry.name().map_err(zip_error)?.into_owned();
        let left = cap - inflated;
        // One byte past what is left shows the cap is passed.
        let mut limited = (&mut entry).take(left + 1);
        let shared = name.to_ascii_lowercase().ends_with("sharedstrings.xml");
        let mut counting = Counting {
            inner: &mut limited,
            read: 0,
        };
        // The counts are read first; whatever the XML reader buffered past
        // the root is counted already, and the rest is counted after it.
        let found = if shared {
            Some(sst_counts(&mut counting)?)
        } else {
            None
        };
        std::io::copy(&mut counting, &mut std::io::sink())
            .map_err(|e| Reading::Unreadable(e.to_string()))?;
        let read = counting.read;
        if read > left {
            return Err(Reading::Bound(format!(
                "it expands past 1 GiB ({cap} bytes), at the entry {name}, whatever its \
                 headers declare"
            )));
        }
        inflated += read;
        if let Some(found) = found {
            counts.push((name, read, found));
        }
    }
    for (name, bytes, (unique, count)) in counts {
        let most = bytes / MIN_SHARED_STRING_BYTES;
        if let Some(unique) = unique.filter(|&u| u > u128::from(most)) {
            return Err(Reading::Bound(format!(
                "{name} gives uniqueCount {unique}, more shared strings than its {bytes} bytes \
                 could hold (one takes at least {MIN_SHARED_STRING_BYTES}, <si/>)"
            )));
        }
        let most = inflated / MIN_SHARED_STRING_BYTES;
        if let Some(count) = count.filter(|&c| c > u128::from(most)) {
            return Err(Reading::Bound(format!(
                "{name} gives count {count}, more string references than the workbook's \
                 {inflated} expanded bytes could hold"
            )));
        }
    }
    Ok(())
}

/// Counts the bytes read through it.
struct Counting<R> {
    inner: R,
    read: u64,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        Ok(n)
    }
}

/// The `uniqueCount` and `count` of the shared-strings part read from
/// `part`, found as calamine 0.38.0 finds them (`Xlsx::read_shared_strings`,
/// `xml_reader`, `src/xlsx/mod.rs`): its XML reader, configured as calamine
/// configures it, and the first start tag whose local name is `sst`, so
/// what the reader skips (the declaration, comments, processing
/// instructions, CDATA, a doctype) is skipped here too, and a decoy there
/// is never read. Every attribute of that name counts, the largest
/// standing, so a duplicate cannot hide the one calamine reads.
///
/// A value that is not a plain number is `None`: calamine's own parse
/// fails on it and reserves nothing. A number too long for `u128` reads as
/// `u128::MAX`, past any bound. A part with no `sst` gives `None` for both,
/// and calamine refuses it itself.
fn sst_counts(part: impl Read) -> Reads<(Option<u128>, Option<u128>)> {
    use xlsx_xml::events::Event;
    let mut xml = xlsx_xml::Reader::from_reader(BufReader::new(part));
    let config = xml.config_mut();
    config.check_end_names = false;
    config.trim_text(false);
    config.check_comments = false;
    config.expand_empty_elements = true;
    let malformed = |e: String| Reading::Unreadable(format!("its shared strings: {e}"));
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(e)) if e.local_name().as_ref() == "sst" => {
                let (mut unique, mut count) = (None, None);
                for attr in e.attributes().with_checks(false) {
                    let attr = attr.map_err(|e| malformed(e.to_string()))?;
                    let slot = match attr.key.as_ref() {
                        "uniqueCount" => &mut unique,
                        "count" => &mut count,
                        _ => continue,
                    };
                    *slot = (*slot).max(plain_number(attr.value.as_bytes()));
                }
                return Ok((unique, count));
            }
            Ok(Event::Eof) => return Ok((None, None)),
            Err(e) => return Err(malformed(e.to_string())),
            _ => (),
        }
    }
}

/// `raw` as a plain decimal number (an optional `+`, then digits), or
/// `None`.
fn plain_number(raw: &[u8]) -> Option<u128> {
    let digits = raw.strip_prefix(b"+").unwrap_or(raw);
    (!digits.is_empty() && digits.iter().all(u8::is_ascii_digit)).then(|| {
        std::str::from_utf8(digits)
            .ok()
            .and_then(|d| d.parse::<u128>().ok())
            .unwrap_or(u128::MAX)
    })
}

/// A sheet's cells that hold something, and the rows and columns they span.
struct Sheet {
    /// `((row, column), value)`, in the order the sheet wrote them.
    cells: Vec<((u32, u32), Data)>,
    rows: (u32, u32),
    columns: (u32, u32),
}

fn read_sheet(file: File, sheet: Option<&str>) -> Reads<(String, Sheet)> {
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
    let mut reader = book.worksheet_cells_reader(&name).map_err(unreadable)?;
    let mut cells: Vec<((u32, u32), Data)> = Vec::new();
    let (mut rows, mut columns) = ((u32::MAX, 0), (u32::MAX, 0));
    let mut read: u64 = 0;
    while let Some(cell) = reader.next_cell().map_err(unreadable)? {
        // Every `<c>` read counts, empty or not and wherever it is: one cell
        // written over and over spans one cell but is read every time.
        read += 1;
        if read > MAX_XLSX_CELLS {
            return Err(Reading::Bound(format!(
                "the sheet {name:?} writes more than {MAX_XLSX_CELLS} cells, the most a sheet \
                 may be read in, counting each cell written again"
            )));
        }
        if matches!(cell.get_value(), DataRef::Empty) {
            continue;
        }
        let (row, column) = cell.get_position();
        rows = (rows.0.min(row), rows.1.max(row));
        columns = (columns.0.min(column), columns.1.max(column));
        let spans = span(rows) * span(columns);
        if spans > MAX_XLSX_CELLS {
            return Err(Reading::Bound(format!(
                "the sheet {name:?} spans {spans} cells or more, more than the {MAX_XLSX_CELLS} \
                 a sheet may span from its first used cell to its last"
            )));
        }
        let value = Data::from(cell.get_value().clone());
        // A cell written again straight after itself replaces it; one
        // written again later is resolved when the CSV is written, the
        // later standing either way.
        match cells.last_mut() {
            Some((at, last)) if *at == (row, column) => *last = value,
            _ => cells.push(((row, column), value)),
        }
    }
    Ok((
        name,
        Sheet {
            cells,
            rows,
            columns,
        },
    ))
}

/// How many rows (or columns) `first..=last` holds.
fn span((first, last): (u32, u32)) -> u64 {
    u64::from(last.saturating_sub(first)) + 1
}

/// `sheet` as CSV in the dialect `read_csv` is told (`,`, `"` quoting with
/// `""` as the escape, LF line ends), in a new temporary file in `dir`: one
/// record per row from its first used row to its last, one field per
/// column from its first used column to its last, an absent cell empty.
/// Where a sheet wrote one cell twice, the later stands, as in calamine's
/// own `Range`.
fn write_csv(mut sheet: Sheet, dir: &Path) -> Result<NamedTempFile> {
    let mut temp = tempfile::Builder::new()
        .prefix(".oxl-xlsx-")
        .suffix(".csv")
        .tempfile_in(dir)?;
    // Stable, so of two cells at one place the later written stays later.
    sheet.cells.sort_by_key(|(at, _)| *at);
    let width = usize::try_from(span(sheet.columns)).unwrap_or(usize::MAX);
    let mut cells = sheet.cells.iter().peekable();
    let mut record = vec![String::new(); width];
    // The writer buffers; its flush writes everything to the file.
    let mut out = csv::WriterBuilder::new()
        .terminator(csv::Terminator::Any(b'\n'))
        .from_writer(temp.as_file_mut());
    for row in sheet.rows.0..=sheet.rows.1 {
        record.iter_mut().for_each(String::clear);
        while let Some(((_, column), value)) = cells.next_if(|((r, _), _)| *r == row) {
            // Within the span: every column was counted into it.
            let at = (column - sheet.columns.0) as usize;
            record[at] = xlsx_cell_text(value);
        }
        out.write_record(&record).map_err(csv_error)?;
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
///   `HH:MM:SS`, and a serial outside Excel's dates, or the 1900 system's
///   phantom 1900-02-29 (serial 60), as its number;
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
    let phantom = !is_1904 && v.floor() == PHANTOM_LEAP_DAY;
    if phantom || v.is_nan() || v < 0.0 || v >= last + 1.0 {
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
