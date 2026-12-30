//! A record as EvtxECmd renders it.
//!
//! EvtxECmd does not use a stock XML rendering: it resolves a record's
//! template itself, formats each substituted value with its own rules, and
//! runs its map paths over that tree. This module does the same from the
//! `evtx` crate's resolved IR tree (vendored with array expansion off; see
//! `vendor/evtx/PATCHES.md`), and writes the result as XML that an XML parser
//! reads back as EvtxECmd's tree, so the paths and the payload see the same
//! text EvtxECmd's do.
//!
//! Transcribed from EricZimmerman/evtx (master d1364c1e59, read 2026-12-16):
//! `BinXml/ValueFormatter.cs` for the values, `BinXml/XmlOutput.cs`
//! (`Renderer`, `XmlTextOutput.LoadedChildren`, `XPathTextValue`,
//! `AttributeValue`) and `BinXml/OutNavigator.cs` for the tree the paths see.

use std::fmt::Write as _;

use evtx::binxml::value_variant::BinXmlValue;
use evtx::model::ir::{Element, IrTree, Node, Text};
use evtx::{Budget, Utf16LeSlice, NODE_COST};

/// The most rendering one record may cost, in the unit of [`Budget`]. The
/// costliest value a chunk has room for, shown once, is 16,000 reals: 26
/// million (see `vendor/evtx/PATCHES.md`).
const MAX_RECORD_COST: usize = 32 << 20;

/// The most namespaces a record may declare. An XML parser copies an
/// element's into each child that declares any, and compares them with one
/// another. Real records declare at most 2.
const MAX_NAMESPACES: usize = 32;

/// Why a record is not rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("the record costs too much to render")]
    TooCostly,
    #[error("a name holds characters that XML names cannot")]
    BadName,
    #[error("the record declares too many namespaces")]
    TooManyNamespaces,
}

/// `record`'s tree as XML that reads back as EvtxECmd's: adjacent text
/// merged, whitespace-only text dropped, line breaks in text as CRLF and in
/// attribute values as spaces, characters XML cannot hold as U+FFFD.
///
/// One element or value can be shown any number of times, so each is charged
/// to `budget` each time.
pub fn render_xml(tree: &IrTree<'_>, budget: &mut Budget) -> Result<String, Refused> {
    let mut renderer = Renderer {
        tree,
        out: String::with_capacity(2048),
        budget,
        left: MAX_RECORD_COST,
        namespaces: 0,
    };
    renderer.element(tree.root_element())?;
    Ok(renderer.out)
}

struct Renderer<'t, 'a> {
    tree: &'t IrTree<'a>,
    out: String,
    budget: &'t mut Budget,
    /// What is left of `MAX_RECORD_COST`.
    left: usize,
    /// Those declared so far.
    namespaces: usize,
}

/// What an element's content renders to, before it is written.
enum Part {
    Text(String),
    CData(String),
    Element(evtx::model::ir::ElementId),
}

impl Renderer<'_, '_> {
    fn charge(&mut self, cost: usize) -> Result<(), Refused> {
        self.left = self.left.checked_sub(cost).ok_or(Refused::TooCostly)?;
        self.budget.charge(cost).map_err(|_| Refused::TooCostly)
    }

    fn element(&mut self, element: &Element<'_>) -> Result<(), Refused> {
        let start = self.out.len();
        let name = element.name.as_str();
        self.out.push('<');
        self.name(name)?;
        for attr in element.attrs.iter() {
            let mut value = String::new();
            for node in attr.value.iter() {
                self.inline(node, &mut value)?;
            }
            let name = attr.name.as_str();
            if name.starts_with("xmlns") {
                self.namespaces += 1;
                if self.namespaces > MAX_NAMESPACES {
                    return Err(Refused::TooManyNamespaces);
                }
            }
            self.out.push(' ');
            self.name(name)?;
            self.out.push_str("=\"");
            escape_attribute(&value, &mut self.out);
            self.out.push('"');
        }
        let parts = self.loaded_children(element)?;
        // The nodes, and what they wrote. Child elements charge their own.
        // An XML parser compares each attribute with those before it, and
        // looks for each name's prefix among the namespaces.
        let names = 1 + element.attrs.len();
        let each = PART_COST + 12 * (element.attrs.len() + self.namespaces);
        self.charge(names * each + written_cost(&self.out[start..]))?;
        if parts.is_empty() {
            self.out.push_str("/>");
            return Ok(());
        }
        self.out.push('>');
        for part in parts {
            let start = self.out.len();
            match part {
                Part::Text(text) => escape_text(&crlf(&text), &mut self.out),
                Part::CData(text) => escape_text(&text, &mut self.out),
                Part::Element(id) => {
                    self.element(self.tree.element(id))?;
                    continue;
                }
            }
            self.charge(PART_COST + written_cost(&self.out[start..]))?;
        }
        self.out.push_str("</");
        self.out.push_str(name);
        self.out.push('>');
        self.charge(written_cost(name))
    }

    /// Names come from the file, and one with a space or a quote in it would
    /// read back as something else.
    fn name(&mut self, name: &str) -> Result<(), Refused> {
        let bad = |b| {
            matches!(
                b,
                b'<' | b'>' | b'&' | b'"' | b'\'' | b'=' | b'/' | b'\0'..=b' '
            )
        };
        // Without stopping at the first, which is several times faster.
        if name.bytes().fold(false, |found, b| found | bad(b)) {
            return Err(Refused::BadName);
        }
        self.out.push_str(name);
        // Beside writing it: a parser looks at each of its characters.
        self.charge(4 * name.len())
    }

    /// `XmlTextOutput.LoadedChildren`: adjacent text merged, whitespace-only
    /// text dropped. A NULL substitution renders nothing
    /// (`RenderSubstitution`). Processing instructions are left out: no map
    /// or payload reads them.
    fn loaded_children(&mut self, element: &Element<'_>) -> Result<Vec<Part>, Refused> {
        // Before room is made for them.
        self.charge(NODE_COST * element.children.len())?;
        let mut parts = Vec::new();
        let mut text: Option<String> = None;
        let flush = |text: &mut Option<String>, parts: &mut Vec<Part>| {
            if let Some(t) = text.take() {
                if !is_whitespace(&t) {
                    parts.push(Part::Text(t));
                }
            }
        };
        for node in element.children.iter() {
            match node {
                Node::Element(id) => {
                    flush(&mut text, &mut parts);
                    parts.push(Part::Element(*id));
                }
                Node::CData(t) => {
                    flush(&mut text, &mut parts);
                    let mut cdata = String::new();
                    self.inline(&Node::CData(t.clone()), &mut cdata)?;
                    parts.push(Part::CData(cdata));
                }
                Node::PITarget(_) | Node::PIData(_) | Node::Placeholder(_) => {}
                Node::Value(BinXmlValue::NullType) => {}
                other => self.inline(other, text.get_or_insert_with(String::new))?,
            }
        }
        flush(&mut text, &mut parts);
        Ok(parts)
    }

    /// Text, a value, or a reference, as the text it stands for.
    fn inline(&mut self, node: &Node<'_>, out: &mut String) -> Result<(), Refused> {
        self.charge(format_cost(node))?;
        match node {
            Node::Text(t) | Node::CData(t) => out.push_str(&text_of(t)),
            Node::Value(v) => out.push_str(&format_value(v)),
            Node::EntityRef(name) => out.push_str(&entity(name.as_str())),
            Node::CharRef(c) => out.push(char::from_u32(u32::from(*c)).unwrap_or('\u{FFFD}')),
            Node::Element(_) | Node::PITarget(_) | Node::PIData(_) | Node::Placeholder(_) => {}
        }
        Ok(())
    }
}

/// The charge for writing one element, attribute or text, and for parsing it.
const PART_COST: usize = 288;

/// The charge for `xml`, which is parsed and copied into the payload. A
/// parser takes far longer over a reference than over other text, and all steps
/// somewhat longer over characters that JSON escapes or that are not ASCII.
fn written_cost(xml: &str) -> usize {
    let (references, slow) = xml.bytes().fold((0, 0), |(references, slow), b| {
        (
            references + usize::from(b == b'&'),
            slow + usize::from(!b.is_ascii() || b == b'"' || b == b'\\'),
        )
    });
    5 * xml.len() + 48 * references + 6 * slow
}

/// The charge for making `node`'s text, whether or not it shows: a value can
/// be all NULs, or an array of empty strings. The weights are measured times.
fn format_cost(node: &Node<'_>) -> usize {
    use BinXmlValue as V;
    const TEXT_BYTE: usize = 4;
    const TEXT: usize = 128;
    const HEX_BYTE: usize = 48;
    const SID_BYTE: usize = 40;
    const ITEM: usize = 288;
    let value = match node {
        Node::Text(t) | Node::CData(t) => {
            let bytes = match (t.as_utf8(), t.as_utf16()) {
                (Some(s), _) => s.len(),
                (None, Some(u)) => u.as_bytes().len(),
                (None, None) => 0,
            };
            return TEXT + TEXT_BYTE * bytes;
        }
        Node::EntityRef(name) => return TEXT_BYTE * name.as_str().len(),
        Node::Value(value) => value,
        _ => return NODE_COST,
    };
    let items = value.expandable_array_len().unwrap_or(1);
    let each = match value {
        V::StringType(s) => return TEXT + TEXT_BYTE * s.as_bytes().len(),
        V::AnsiStringType(s) => return TEXT + TEXT_BYTE * s.len(),
        V::StringArrayType(a) => {
            return a
                .iter()
                .map(|s| ITEM + TEXT_BYTE * s.as_bytes().len())
                .sum()
        }
        V::BinaryType(b) => return HEX_BYTE * b.len(),
        V::SidType(s) => return SID_BYTE * s.as_bytes().len(),
        V::SidArrayType(a) => return a.iter().map(|s| ITEM + SID_BYTE * s.as_bytes().len()).sum(),
        V::Real32Type(_) | V::Real64Type(_) | V::Real32ArrayType(_) | V::Real64ArrayType(_) => 1600,
        V::GuidType(_) | V::GuidArrayType(_) => 800,
        V::FileTimeType(_)
        | V::SysTimeType(_)
        | V::FileTimeArrayType(_)
        | V::SysTimeArrayType(_) => 1000,
        _ if value.expandable_array_len().is_none() => 160,
        _ => ITEM,
    };
    each * items
}

/// `Renderer.Entity`: the five predefined entities as their characters, any
/// other as its own reference text.
fn entity(name: &str) -> String {
    match name {
        "amp" => "&".into(),
        "lt" => "<".into(),
        "gt" => ">".into(),
        "quot" => "\"".into(),
        "apos" => "'".into(),
        other => format!("&{other};"),
    }
}

fn text_of(t: &Text<'_>) -> String {
    match (t.as_utf8(), t.as_utf16()) {
        (Some(s), _) => s.to_string(),
        (None, Some(u)) => utf16(&u),
        (None, None) => String::new(),
    }
}

fn utf16(s: &Utf16LeSlice<'_>) -> String {
    let units: Vec<u16> = s
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

/// `OutElement.IsWhitespace`: only spaces, tabs, CRs and LFs.
fn is_whitespace(s: &str) -> bool {
    s.chars().all(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
}

/// `XmlTextOutput.XPathTextValue`: every line break (CRLF, CR or LF) as CRLF.
fn crlf(s: &str) -> String {
    if !s.contains(['\r', '\n']) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 8);
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("\r\n");
            }
            '\n' => out.push_str("\r\n"),
            c => out.push(c),
        }
    }
    out
}

/// A character XML 1.0 can hold (`XmlTextOutput.AppendChar`); the rest
/// become U+FFFD.
fn valid(c: char) -> char {
    match c {
        '\t' | '\n' | '\r' => c,
        c if c < ' ' => '\u{FFFD}',
        '\u{FFFE}' | '\u{FFFF}' => '\u{FFFD}',
        c => c,
    }
}

/// Text escaped so a parser reads back exactly these characters: line
/// breaks as character references, which parsers do not normalize.
fn escape_text(s: &str, out: &mut String) {
    let mut plain = 0;
    for (at, b) in s.bytes().enumerate() {
        let (len, escaped) = match b {
            b'&' => (1, "&amp;"),
            b'<' => (1, "&lt;"),
            b'>' => (1, "&gt;"),
            b'\r' => (1, "&#13;"),
            b'\n' => (1, "&#10;"),
            b'\t' => (1, "&#9;"),
            0..b' ' => (1, "\u{FFFD}"),
            // U+FFFE and U+FFFF.
            0xEF if matches!(s.as_bytes()[at..], [_, 0xBF, 0xBE | 0xBF, ..]) => (3, "\u{FFFD}"),
            _ => continue,
        };
        out.push_str(&s[plain..at]);
        out.push_str(escaped);
        plain = at + len;
    }
    out.push_str(&s[plain..]);
}

/// `XmlTextOutput.AttributeValue` and `AppendAttribute`: a line break (CRLF
/// counted once) or a tab is a space.
fn escape_attribute(s: &str, out: &mut String) {
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match valid(c) {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(' ');
            }
            '\n' | '\t' => out.push(' '),
            c => out.push(c),
        }
    }
}

// ---------------------------------------------------------------------------
// Values: ValueFormatter.cs
// ---------------------------------------------------------------------------

/// `ValueFormatter.Format` for a substituted value (`inline: false`).
pub fn format_value(v: &BinXmlValue<'_>) -> String {
    use BinXmlValue as V;
    match v {
        V::NullType => String::new(),
        V::StringType(s) => clean_string(utf16(s).trim_matches('\0')),
        V::AnsiStringType(s) => clean_string(s.trim_matches('\0')),
        V::Int8Type(n) => n.to_string(),
        V::UInt8Type(n) => n.to_string(),
        V::Int16Type(n) => n.to_string(),
        V::UInt16Type(n) => n.to_string(),
        V::Int32Type(n) => n.to_string(),
        V::UInt32Type(n) => n.to_string(),
        V::Int64Type(n) => n.to_string(),
        V::UInt64Type(n) => n.to_string(),
        V::Real32Type(n) => dotnet_real(f64::from(*n), &format!("{n:e}"), 7),
        V::Real64Type(n) => dotnet_real(*n, &format!("{n:e}"), 15),
        V::BoolType(b) => bool_name(*b).to_string(),
        V::BinaryType(b) => hex_bytes(b),
        V::GuidType(g) => g.to_string().to_lowercase(),
        V::SizeTType(n) => format!("0x{n:X}"),
        V::FileTimeType(t) | V::SysTimeType(t) => time(t),
        V::SidType(s) => sid(s.as_bytes()),
        V::HexInt32Type(n) => format!("0x{n:X}"),
        V::HexInt64Type(n) => format!("0x{n:X}"),
        V::EvtHandle | V::EvtXml => "UNKNOWN: Please submit to saericzimmerman@gmail.com!".into(),
        V::BinXmlType(_) => "BinaryXML".into(),
        // FormatArray: strings joined with ", " (empty items removed), the
        // rest with ",".
        V::StringArrayType(items) => items
            .iter()
            .map(utf16)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        V::Int8ArrayType(a) => join(a.iter()),
        V::UInt8ArrayType(a) => join(a.iter()),
        V::Int16ArrayType(a) => join(a.iter()),
        V::UInt16ArrayType(a) => join(a.iter()),
        V::Int32ArrayType(a) => join(a.iter()),
        V::UInt32ArrayType(a) => join(a.iter()),
        V::Int64ArrayType(a) => join(a.iter()),
        V::UInt64ArrayType(a) => join(a.iter()),
        V::Real32ArrayType(a) => a
            .iter()
            .map(|n| dotnet_real(f64::from(*n), &format!("{n:e}"), 7))
            .collect::<Vec<_>>()
            .join(","),
        V::Real64ArrayType(a) => a
            .iter()
            .map(|n| dotnet_real(*n, &format!("{n:e}"), 15))
            .collect::<Vec<_>>()
            .join(","),
        V::BoolArrayType(a) => a
            .iter()
            .map(|b| bool_name(*b))
            .collect::<Vec<_>>()
            .join(","),
        V::GuidArrayType(a) => a
            .iter()
            .map(|g| g.to_string().to_lowercase())
            .collect::<Vec<_>>()
            .join(","),
        V::FileTimeArrayType(a) | V::SysTimeArrayType(a) => {
            a.iter().map(time).collect::<Vec<_>>().join(",")
        }
        V::SidArrayType(a) => a
            .iter()
            .map(|s| sid(s.as_bytes()))
            .collect::<Vec<_>>()
            .join(","),
        V::HexInt32ArrayType(a) => a
            .iter()
            .map(|n| format!("0x{n:X}"))
            .collect::<Vec<_>>()
            .join(","),
        V::HexInt64ArrayType(a) => a
            .iter()
            .map(|n| format!("0x{n:X}"))
            .collect::<Vec<_>>()
            .join(","),
        // The crate keeps no bytes for these, where EvtxECmd would write them
        // as hex.
        V::AnsiStringArrayType
        | V::BinaryArrayType
        | V::SizeTArrayType
        | V::EvtArrayHandle
        | V::BinXmlArrayType
        | V::EvtXmlArrayType => String::new(),
    }
}

fn join<T: std::fmt::Display>(items: impl Iterator<Item = T>) -> String {
    items.map(|n| n.to_string()).collect::<Vec<_>>().join(",")
}

/// .NET's `bool.ToString()`.
fn bool_name(b: bool) -> &'static str {
    if b {
        "True"
    } else {
        "False"
    }
}

/// `BitConverter.ToString`: `AA-BB`, empty for no bytes.
fn hex_bytes(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len() * 3);
    for (i, byte) in b.iter().enumerate() {
        if i > 0 {
            out.push('-');
        }
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// `ValueFormatter.FileTime`/`SystemTime`: `yyyy-MM-dd HH:mm:ss.fffffff`, UTC.
fn time(t: &evtx::Timestamp) -> String {
    let nanos = t.as_nanosecond();
    match time::OffsetDateTime::from_unix_timestamp_nanos(nanos) {
        Ok(dt) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:07}",
            dt.year(),
            u8::from(dt.month()),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second(),
            dt.nanosecond() / 100
        ),
        Err(_) => String::new(),
    }
}

/// `ValueFormatter.Sid`: revision, 48-bit big-endian authority, then the
/// sub-authorities there are room for; hex when shorter than a SID header.
fn sid(b: &[u8]) -> String {
    if b.len() < 8 {
        return hex_bytes(b);
    }
    let count = usize::from(b[1]).min((b.len() - 8) / 4);
    let authority = b[2..8].iter().fold(0u64, |a, x| (a << 8) | u64::from(*x));
    let mut out = format!("S-{}-{}", b[0], authority);
    for sub in b[8..8 + 4 * count].as_chunks::<4>().0 {
        let _ = write!(out, "-{}", u32::from_le_bytes(*sub));
    }
    out
}

/// .NET's shortest round-trip `ToString()` for a float, from Rust's shortest
/// round-trip digits (`sci`, as `{:e}` writes them): fixed notation unless
/// the decimal exponent is at least `precision` (15 for double, 7 for single)
/// or at most -5 (the "G" format's rule), then `d.dddE+XX`.
fn dotnet_real(n: f64, sci: &str, precision: i32) -> String {
    if n.is_nan() {
        return "NaN".into();
    }
    if n.is_infinite() {
        return if n > 0.0 {
            "Infinity".into()
        } else {
            "-Infinity".into()
        };
    }
    let (mantissa, exp) = sci.split_once('e').unwrap_or((sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let (sign, mantissa) = match mantissa.strip_prefix('-') {
        Some(m) => ("-", m),
        None => ("", mantissa),
    };
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    if digits.chars().all(|c| c == '0') {
        return format!("{sign}0");
    }
    if exp >= precision || exp <= -5 {
        let (first, rest) = digits.split_at(1);
        let frac = if rest.is_empty() {
            String::new()
        } else {
            format!(".{rest}")
        };
        let esign = if exp < 0 { '-' } else { '+' };
        return format!("{sign}{first}{frac}E{esign}{:02}", exp.unsigned_abs());
    }
    let len = i32::try_from(digits.len()).unwrap_or(i32::MAX);
    if exp < 0 {
        let zeros = "0".repeat(exp.unsigned_abs() as usize - 1);
        format!("{sign}0.{zeros}{digits}")
    } else if exp + 1 >= len {
        let zeros = "0".repeat((exp + 1 - len) as usize);
        format!("{sign}{digits}{zeros}")
    } else {
        let (int, frac) = digits.split_at((exp + 1) as usize);
        format!("{sign}{int}.{frac}")
    }
}

/// `ValueFormatter.CleanString`: each run of control characters becomes ", ".
fn clean_string(s: &str) -> String {
    if !s.chars().any(char::is_control) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 8);
    let mut in_run = false;
    for c in s.chars() {
        if c.is_control() {
            if !in_run {
                out.push_str(", ");
                in_run = true;
            }
        } else {
            out.push(c);
            in_run = false;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real64(n: f64) -> String {
        dotnet_real(n, &format!("{n:e}"), 15)
    }

    fn real32(n: f32) -> String {
        dotnet_real(f64::from(n), &format!("{n:e}"), 7)
    }

    /// .NET Core 3.0+ `double.ToString(CultureInfo.InvariantCulture)` and
    /// `float.ToString(...)`, as ValueFormatter calls them: shortest
    /// round-trip digits, scientific from 1E+15 (1E+07 for float) and from
    /// 1E-05 down.
    #[test]
    fn reals_are_written_as_dotnet_writes_them() {
        for (n, want) in [
            (0.0, "0"),
            (-0.0, "-0"),
            (1.0, "1"),
            (-2.5, "-2.5"),
            (0.1, "0.1"),
            (123.456, "123.456"),
            (100_000_000_000_000.0, "100000000000000"),
            (1e15, "1E+15"),
            (1.5e20, "1.5E+20"),
            (0.0001, "0.0001"),
            (0.00001, "1E-05"),
            (1.5e-7, "1.5E-07"),
            (f64::NAN, "NaN"),
            (f64::INFINITY, "Infinity"),
            (f64::NEG_INFINITY, "-Infinity"),
        ] {
            assert_eq!(real64(n), want, "{n:e}");
        }
        assert_eq!(real32(1_234_567.0), "1234567");
        assert_eq!(real32(1e7), "1E+07");
        assert_eq!(real32(0.1), "0.1");
    }

    /// `CleanString`: runs of control characters are ", "; `Format` trims
    /// NULs from a substituted string first.
    #[test]
    fn substituted_strings_are_cleaned() {
        assert_eq!(clean_string("a\r\nb\tc"), "a, b, c");
        assert_eq!(clean_string("plain"), "plain");
        assert_eq!(clean_string("\u{1}x"), ", x");
        let units: Vec<u8> = "a\nb\0\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let s = Utf16LeSlice::new(&units, 5);
        assert_eq!(format_value(&BinXmlValue::StringType(s)), "a, b");
    }

    /// The value types EvtxECmd's maps see: times with seven fractional
    /// digits, GUIDs lower-case without braces, hex as `0x` and upper-case,
    /// binary as `AA-BB`, booleans as `True`/`False`, arrays joined.
    #[test]
    fn values_are_formatted_as_evtxecmd() {
        let t = evtx::Timestamp::new(1_719_626_678, 92_518_900).unwrap();
        assert_eq!(
            format_value(&BinXmlValue::FileTimeType(t)),
            "2024-06-29 02:04:38.0925189"
        );
        let t = evtx::Timestamp::new(1_719_626_565, 500_000_000).unwrap();
        assert_eq!(
            format_value(&BinXmlValue::SysTimeType(t)),
            "2024-06-29 02:02:45.5000000"
        );
        assert_eq!(format_value(&BinXmlValue::HexInt32Type(0x3e7)), "0x3E7");
        assert_eq!(
            format_value(&BinXmlValue::HexInt64Type(0x8020_0000_0000_0000)),
            "0x8020000000000000"
        );
        assert_eq!(format_value(&BinXmlValue::SizeTType(0x1f)), "0x1F");
        assert_eq!(
            format_value(&BinXmlValue::BinaryType(&[0xaa, 0x0b])),
            "AA-0B"
        );
        assert_eq!(format_value(&BinXmlValue::BinaryType(&[])), "");
        assert_eq!(format_value(&BinXmlValue::BoolType(true)), "True");
        assert_eq!(format_value(&BinXmlValue::Int32Type(-5)), "-5");
        assert_eq!(
            format_value(&BinXmlValue::UInt32ArrayType(&[1, 2, 3])),
            "1,2,3"
        );
        assert_eq!(
            format_value(&BinXmlValue::BoolArrayType(&[true, false])),
            "True,False"
        );
        assert_eq!(
            format_value(&BinXmlValue::HexInt32ArrayType(&[10, 255])),
            "0xA,0xFF"
        );
        let a: Vec<u8> = "one".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let b: Vec<u8> = "two".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let items = [
            Utf16LeSlice::new(&a, 3),
            Utf16LeSlice::empty(),
            Utf16LeSlice::new(&b, 3),
        ];
        assert_eq!(
            format_value(&BinXmlValue::StringArrayType(&items)),
            "one, two"
        );
    }

    /// `Sid`: S-revision-authority-subauthorities, as many as fit.
    #[test]
    fn sids_are_formatted_as_evtxecmd() {
        let system = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        assert_eq!(sid(&system), "S-1-5-18");
        let short = [1u8, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0];
        assert_eq!(sid(&short), "S-1-5-32");
        assert_eq!(sid(&[1, 2, 3]), "01-02-03");
    }

    #[test]
    fn text_reads_back_as_written() {
        let mut out = String::new();
        escape_text(&crlf("a\nb\r\nc\rd<&>\u{1}"), &mut out);
        let xml = format!("<x>{out}</x>");
        let doc = roxmltree::Document::parse(&xml).unwrap();
        assert_eq!(
            doc.root_element().text(),
            Some("a\r\nb\r\nc\r\nd<&>\u{FFFD}")
        );
        let mut attr = String::new();
        escape_attribute("a\r\nb\tc\"", &mut attr);
        let xml = format!("<x y=\"{attr}\"/>");
        let doc = roxmltree::Document::parse(&xml).unwrap();
        assert_eq!(doc.root_element().attribute("y"), Some("a b c\""));
    }

    /// The decoders above take any value of their input types without
    /// panicking.
    #[test]
    fn value_formatting_is_total() {
        for n in [i64::MIN, -1, 0, 1, i64::MAX] {
            let _ = format_value(&BinXmlValue::Int64Type(n));
        }
        for n in [
            f64::MIN,
            f64::MIN_POSITIVE,
            f64::MAX,
            f64::EPSILON,
            -f64::EPSILON,
        ] {
            let _ = real64(n);
        }
        for n in [f32::MIN, f32::MIN_POSITIVE, f32::MAX] {
            let _ = real32(n);
        }
        for len in 0..16usize {
            let mut b = vec![0xffu8; len];
            if len > 1 {
                b[1] = 0xff;
            }
            let _ = sid(&b);
        }
        for t in [
            evtx::Timestamp::MIN,
            evtx::Timestamp::MAX,
            evtx::Timestamp::UNIX_EPOCH,
        ] {
            let _ = time(&t);
        }
    }
}
