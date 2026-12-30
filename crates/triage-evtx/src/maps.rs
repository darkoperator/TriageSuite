//! EvtxECmd's event maps: loading, the path subset the bundled maps use, and
//! applying a map to an event.
//!
//! Every rule here is transcribed from EricZimmerman/evtx (master d1364c1e59,
//! read 2026-12-16): `EventLog.LoadMaps` for loading, `EventLogMap.cs` for
//! the format and its validators, and `EventRecord.ApplyMap`/`MapValue` for
//! applying a map. The parity oracle is EvtxECmd 2026.10.1's output over the
//! DESKTOP capture (`private/fixtures/evtxecmd`).

use std::collections::{BTreeMap, HashMap};

use serde::Deserialize;

use crate::refine::{MapWork, Refine};

/// One `.map` file. Every field is optional here so that a map missing one
/// fails `validate` with a reason instead of failing to parse.
#[derive(Debug, Clone, Deserialize)]
pub struct EventMap {
    #[serde(rename = "Author", default)]
    pub author: Option<String>,
    #[serde(rename = "Description", default)]
    pub description: Option<String>,
    #[serde(rename = "EventId", default)]
    pub event_id: Option<i64>,
    #[serde(rename = "Channel", default)]
    pub channel: Option<String>,
    #[serde(rename = "Provider", default)]
    pub provider: Option<String>,
    #[serde(rename = "Maps", default)]
    pub maps: Option<Vec<MapEntry>>,
    #[serde(rename = "Lookups", default)]
    pub lookups: Option<Vec<Lookup>>,
}

/// One entry of a map's `Maps` list: the column it fills (`Property`), the
/// template (`PropertyValue`) and the values substituted into it.
#[derive(Debug, Clone, Deserialize)]
pub struct MapEntry {
    #[serde(rename = "Property", default)]
    pub property: Option<String>,
    #[serde(rename = "PropertyValue", default)]
    pub property_value: Option<String>,
    #[serde(rename = "Values", default)]
    pub values: Option<Vec<MapValue>>,
}

/// A value: a name, the path it is read from, and an optional `Refine` regex.
#[derive(Debug, Clone, Deserialize)]
pub struct MapValue {
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Value", default)]
    pub value: String,
    #[serde(rename = "Refine", default)]
    pub refine: Option<String>,
}

/// A lookup table for the value of the same name. Keys are the map file's
/// own text (`0x1A` stays `0x1A`), as YamlDotNet reads them into strings.
#[derive(Debug, Clone, Deserialize)]
pub struct Lookup {
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Default", default)]
    pub default: String,
    #[serde(rename = "Values", default)]
    pub values: BTreeMap<String, String>,
}

/// The columns a map entry may fill (`MapEntryValidator`), compared without
/// regard to case.
const PROPERTIES: [&str; 9] = [
    "UserName",
    "RemoteHost",
    "ExecutableInfo",
    "PayloadData1",
    "PayloadData2",
    "PayloadData3",
    "PayloadData4",
    "PayloadData5",
    "PayloadData6",
];

fn not_empty(s: &Option<String>) -> bool {
    s.as_deref().is_some_and(|s| !s.is_empty())
}

impl EventMap {
    /// `EventLogMapValidator` and `ValidXPaths`: the reasons the map would be
    /// skipped, empty when it is valid.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.event_id.is_none() {
            errors.push("EventId is missing".to_string());
        }
        for (field, value) in [
            ("Channel", &self.channel),
            ("Provider", &self.provider),
            ("Author", &self.author),
            ("Description", &self.description),
        ] {
            if !not_empty(value) {
                errors.push(format!("{field} is empty"));
            }
        }
        if let Some(maps) = &self.maps {
            if maps.is_empty() {
                errors.push("Maps is empty".to_string());
            }
            for (i, entry) in maps.iter().enumerate() {
                let property = entry.property.as_deref().unwrap_or("");
                if property.is_empty() {
                    errors.push(format!("Maps[{i}]: Property is empty"));
                } else if !PROPERTIES.iter().any(|p| p.eq_ignore_ascii_case(property)) {
                    errors.push(format!(
                        "Maps[{i}]: Property {property:?} must be one of {}",
                        PROPERTIES.join("|")
                    ));
                }
                if !not_empty(&entry.property_value) {
                    errors.push(format!("Maps[{i}]: PropertyValue is empty"));
                }
                if let Some(values) = &entry.values {
                    if values.is_empty() {
                        errors.push(format!("Maps[{i}]: Values is empty"));
                    }
                    for v in values {
                        if let Err(e) = Path::compile(&v.value) {
                            errors.push(format!("Maps[{i}]: {:?}: {e}", v.value));
                        }
                    }
                }
            }
        }
        errors
    }

    fn key(&self) -> Option<MapKey> {
        Some(MapKey::new(
            self.event_id?,
            self.channel.as_deref()?,
            self.provider.as_deref()?,
        ))
    }
}

/// `{EventId}-{CHANNEL}-{PROVIDER}`, the key EvtxECmd files maps under and
/// looks records up by: channel and provider upper-cased.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MapKey(i64, String, String);

impl MapKey {
    fn new(event_id: i64, channel: &str, provider: &str) -> Self {
        Self(event_id, channel.to_uppercase(), provider.to_uppercase())
    }
}

/// A map ready to apply: paths compiled, regexes built once.
#[derive(Debug)]
pub struct LoadedMap {
    pub description: String,
    entries: Vec<LoadedEntry>,
    lookups: Vec<Lookup>,
}

#[derive(Debug)]
struct LoadedEntry {
    property: String,
    template: String,
    values: Vec<LoadedValue>,
}

#[derive(Debug)]
struct LoadedValue {
    name: String,
    path: Path,
    /// `None` without a Refine, or when the pattern does not compile (as
    /// EvtxECmd, which leaves the value unrefined then).
    refine: Option<Refine>,
}

impl LoadedMap {
    fn new(map: EventMap) -> Self {
        let entries = map
            .maps
            .unwrap_or_default()
            .into_iter()
            .map(|e| LoadedEntry {
                property: e.property.unwrap_or_default().to_uppercase(),
                template: e.property_value.unwrap_or_default(),
                values: e
                    .values
                    .unwrap_or_default()
                    .into_iter()
                    .map(|v| LoadedValue {
                        refine: v
                            .refine
                            .as_deref()
                            .filter(|r| !r.is_empty())
                            .and_then(Refine::new),
                        path: Path::compile(&v.value).unwrap_or_default(),
                        name: v.name,
                    })
                    .collect(),
            })
            .collect();
        Self {
            description: map.description.unwrap_or_default(),
            entries,
            lookups: map.lookups.unwrap_or_default(),
        }
    }

    /// `EventRecord.ApplyMap` over `doc`: each entry's values read, refined
    /// and looked up, substituted into its template, and the result put in
    /// its column. An entry with no values fills nothing.
    ///
    /// Patterns, and values that name other values, are charged to `work`.
    /// The rest takes no longer than reading the record did, for each value
    /// the map names. Without work left every column is still filled, from
    /// the values as they are logged.
    pub fn apply(&self, doc: &roxmltree::Document<'_>, work: &mut MapWork) -> Mapped {
        let mut out = Mapped {
            description: self.description.clone(),
            ..Mapped::default()
        };
        for entry in &self.entries {
            let mut props: Vec<(&str, String)> = Vec::new();
            for v in &entry.values {
                let value = match v.path.select(doc) {
                    Some(mut value) => {
                        if let Some(refine) = &v.refine {
                            value = refine.apply(value, work);
                        }
                        self.look_up(&v.name, value)
                    }
                    None => String::new(),
                };
                // A later value of the same name replaces an earlier one.
                match props.iter_mut().find(|(n, _)| *n == v.name.as_str()) {
                    Some(slot) => slot.1 = value,
                    None => props.push((&v.name, value)),
                }
            }
            if props.is_empty() {
                continue;
            }
            let text = substitute(&entry.template, &props, work);
            out.set(&entry.property, text);
        }
        out
    }

    /// The lookup named like the value (names compared without regard to
    /// case): its entry for the value, or `"{Default} ({value})"`.
    fn look_up(&self, name: &str, value: String) -> String {
        let upper = name.to_uppercase();
        match self.lookups.iter().find(|l| l.name.to_uppercase() == upper) {
            Some(l) => match l.values.get(&value) {
                Some(found) => found.clone(),
                None => format!("{} ({value})", l.default),
            },
            None => value,
        }
    }
}

/// The most text a column may hold because values name other values. A chunk
/// holds at most 96 KB of text, and a template shows a value once.
const MAX_GROWN: usize = 1 << 20;

/// `template` with each `%name%` replaced by its value, one name after the
/// other, so that a value can hold a later name. That can make any amount of
/// text of a little: past `MAX_GROWN`, or without work left for it, only the
/// template's own names are replaced.
fn substitute(template: &str, props: &[(&str, String)], work: &mut MapWork) -> String {
    let mut text = template.to_owned();
    for (name, value) in props {
        let name = format!("%{name}%");
        let count = text.matches(&name).count();
        if count > template.matches(&name).count() {
            let grown = text.len().saturating_add(count.saturating_mul(value.len()));
            if grown > MAX_GROWN {
                work.leave_out();
                return substitute_own(template, props);
            }
            if !work.charge(grown) {
                return substitute_own(template, props);
            }
        }
        text = text.replace(&name, value);
    }
    text
}

/// `template` with its own names replaced, and none that a value holds.
fn substitute_own(template: &str, props: &[(&str, String)]) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('%') {
        let (before, from) = rest.split_at(start);
        out.push_str(before);
        let named = props.iter().find_map(|(name, value)| {
            let after = from.strip_prefix('%')?.strip_prefix(name)?;
            Some((after.strip_prefix('%')?, value.as_str()))
        });
        let (after, value) = named.unwrap_or((&from[1..], "%"));
        out.push_str(value);
        rest = after;
    }
    out.push_str(rest);
    out
}

/// The columns a map filled. `None` is a column it did not touch.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Mapped {
    pub description: String,
    pub user_name: Option<String>,
    pub remote_host: Option<String>,
    pub executable_info: Option<String>,
    pub payload: [Option<String>; 6],
}

impl Mapped {
    fn set(&mut self, property: &str, text: String) {
        let slot = match property {
            "USERNAME" => &mut self.user_name,
            "REMOTEHOST" => &mut self.remote_host,
            "EXECUTABLEINFO" => &mut self.executable_info,
            "PAYLOADDATA1" => &mut self.payload[0],
            "PAYLOADDATA2" => &mut self.payload[1],
            "PAYLOADDATA3" => &mut self.payload[2],
            "PAYLOADDATA4" => &mut self.payload[3],
            "PAYLOADDATA5" => &mut self.payload[4],
            "PAYLOADDATA6" => &mut self.payload[5],
            _ => return,
        };
        *slot = Some(text);
    }
}

/// The loaded maps, by `{EventId}-{CHANNEL}-{PROVIDER}`.
#[derive(Debug, Default)]
pub struct MapIndex {
    index: HashMap<MapKey, LoadedMap>,
    warnings: Vec<String>,
}

impl MapIndex {
    /// Every `*.map` in `maps_dir`. A directory that cannot be read gives
    /// an empty index.
    pub fn load(maps_dir: &std::path::Path) -> Self {
        let Ok(entries) = std::fs::read_dir(maps_dir) else {
            return Self::default();
        };
        let mut files: Vec<(String, String)> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("map"))
            .filter_map(|p| {
                let name = p.file_name()?.to_str()?.to_string();
                let text = std::fs::read_to_string(&p).ok()?;
                Some((name, text))
            })
            .collect();
        files.sort();
        Self::from_contents(files.iter().map(|(n, t)| (n.as_str(), t.as_str())))
    }

    /// `(file name, contents)` pairs, loaded as `EventLog.LoadMaps` does: in
    /// file-name order, each validated; an invalid map, or a second map for
    /// a key already taken, is skipped with a warning.
    pub fn from_contents<'a>(items: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut items: Vec<(&str, &str)> = items.into_iter().collect();
        items.sort_by(|a, b| a.0.cmp(b.0));
        let mut out = Self::default();
        for (name, content) in items {
            let map = match serde_yml::from_str::<EventMap>(content) {
                Ok(map) => map,
                Err(e) => {
                    out.warn(format!("skipping map {name}: {e}"));
                    continue;
                }
            };
            let errors = map.validate();
            if !errors.is_empty() {
                out.warn(format!("skipping map {name}: {}", errors.join("; ")));
                continue;
            }
            let Some(key) = map.key() else { continue };
            if out.index.contains_key(&key) {
                out.warn(format!(
                    "skipping map {name}: a map for event {} with channel {} and provider {} already exists",
                    key.0, key.1, key.2
                ));
                continue;
            }
            out.index.insert(key, LoadedMap::new(map));
        }
        out
    }

    fn warn(&mut self, message: String) {
        crate::warn(&message);
        self.warnings.push(message);
    }

    /// The map for an event, by its id, channel and provider.
    pub fn lookup(&self, event_id: u32, channel: &str, provider: &str) -> Option<&LoadedMap> {
        self.index
            .get(&MapKey::new(i64::from(event_id), channel, provider))
    }

    /// How many maps were loaded.
    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Why maps were skipped while loading.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

// ---------------------------------------------------------------------------
// Paths: the subset of XPath 1.0 the bundled maps use
// ---------------------------------------------------------------------------

/// A location path: absolute child steps, each with an optional
/// `[@attr="value"]` or `[n]` predicate, optionally ending in `/@attr`.
#[derive(Debug, Clone, Default)]
pub struct Path {
    steps: Vec<Step>,
    attribute: Option<String>,
}

#[derive(Debug, Clone)]
struct Step {
    name: String,
    predicate: Option<Predicate>,
}

#[derive(Debug, Clone)]
enum Predicate {
    Attribute(String, String),
    Position(usize),
}

impl Path {
    /// Compile `text`; an error names what this subset does not handle, and
    /// the map carrying it is skipped (EvtxECmd's `ValidXPaths` skips a map
    /// whose path is not valid XPath; a valid path outside this subset is
    /// skipped too, with the reason in the warning).
    pub fn compile(text: &str) -> Result<Path, String> {
        let text = text.trim();
        let rest = text
            .strip_prefix('/')
            .ok_or_else(|| "only absolute paths are handled".to_string())?;
        if rest.is_empty() {
            return Err("an empty path".to_string());
        }
        let mut path = Path::default();
        let parts: Vec<&str> = split_steps(rest)?;
        for (i, part) in parts.iter().enumerate() {
            if let Some(attr) = part.strip_prefix('@') {
                if i + 1 != parts.len() || !is_name(attr) {
                    return Err(format!("attribute step {part:?} not last or not a name"));
                }
                path.attribute = Some(attr.to_string());
                continue;
            }
            let (name, predicate) = match part.find('[') {
                Some(open) => {
                    let inner = part[open..]
                        .strip_prefix('[')
                        .and_then(|p| p.strip_suffix(']'))
                        .ok_or_else(|| format!("unclosed predicate in {part:?}"))?;
                    (&part[..open], Some(parse_predicate(inner.trim())?))
                }
                None => (*part, None),
            };
            if !is_name(name) {
                return Err(format!("step {part:?} is not an element name"));
            }
            path.steps.push(Step {
                name: name.to_string(),
                predicate,
            });
        }
        if path.steps.is_empty() {
            return Err("no element step".to_string());
        }
        Ok(path)
    }

    /// The string value of the first node the path selects, in document
    /// order (`SelectSingleNode(...).Value`): an element's descendant text,
    /// or an attribute's value. `None` when it selects nothing.
    pub fn select(&self, doc: &roxmltree::Document<'_>) -> Option<String> {
        let root = doc.root_element();
        let first = &self.steps[0];
        if root.tag_name().name() != first.name || !matches(root, first, 1) {
            return None;
        }
        let mut set = vec![root];
        for step in &self.steps[1..] {
            let mut next = Vec::new();
            for node in &set {
                let mut position = 0;
                for child in node.children() {
                    if !child.is_element() {
                        continue;
                    }
                    if child.tag_name().name() != step.name {
                        continue;
                    }
                    position += 1;
                    if matches(child, step, position) {
                        next.push(child);
                    }
                }
            }
            if next.is_empty() {
                return None;
            }
            set = next;
        }
        match &self.attribute {
            Some(attr) => set
                .iter()
                .find_map(|n| n.attributes().find(|a| a.name() == attr))
                .map(|a| a.value().to_string()),
            None => set.first().map(|n| string_value(*n)),
        }
    }
}

/// An element's XPath string value: all its descendant text, in order.
fn string_value(node: roxmltree::Node<'_, '_>) -> String {
    node.descendants()
        .filter(|d| d.is_text())
        .filter_map(|d| d.text())
        .collect()
}

fn matches(node: roxmltree::Node<'_, '_>, step: &Step, position: usize) -> bool {
    match &step.predicate {
        None => true,
        Some(Predicate::Position(n)) => position == *n,
        Some(Predicate::Attribute(name, value)) => node
            .attributes()
            .any(|a| a.name() == name && a.value() == value),
    }
}

/// Split at `/` outside predicates; `//` (a descendant step) is refused.
fn split_steps(rest: &str) -> Result<Vec<&str>, String> {
    let mut parts = Vec::new();
    let (mut depth, mut start, mut quote) = (0usize, 0usize, None::<char>);
    for (i, c) in rest.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '[') => depth += 1,
            (None, ']') => depth = depth.saturating_sub(1),
            (None, '/') if depth == 0 => {
                if i == start {
                    return Err("descendant steps (//) are not handled".to_string());
                }
                parts.push(&rest[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if start >= rest.len() {
        return Err("a path ending in /".to_string());
    }
    parts.push(&rest[start..]);
    Ok(parts)
}

fn parse_predicate(inner: &str) -> Result<Predicate, String> {
    if let Ok(n) = inner.parse::<usize>() {
        return if n >= 1 {
            Ok(Predicate::Position(n))
        } else {
            Err(format!("position [{inner}] is below 1"))
        };
    }
    let (left, right) = inner
        .split_once('=')
        .ok_or_else(|| format!("predicate [{inner}] is not handled"))?;
    let name = left
        .trim()
        .strip_prefix('@')
        .filter(|n| is_name(n))
        .ok_or_else(|| format!("predicate [{inner}] is not handled"))?;
    let right = right.trim();
    let value = right
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .or_else(|| right.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')))
        .ok_or_else(|| format!("predicate [{inner}] compares with an unquoted value"))?;
    Ok(Predicate::Attribute(name.to_string(), value.to_string()))
}

fn is_name(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_alphabetic() || c == '_')
        && chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVENT: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing"/>
    <EventID>4624</EventID>
    <Channel>Security</Channel>
    <Computer>WORKSTATION01</Computer>
    <Correlation ActivityID="{AAAA}"/>
  </System>
  <EventData>
    <Data Name="SubjectUserName">SYSTEM</Data>
    <Data Name="SubjectDomainName">NT AUTHORITY</Data>
    <Data Name="LogonType">10</Data>
    <Data Name="Nested">a<b>b</b>c</Data>
    <Data>first</Data>
    <Data>second</Data>
  </EventData>
</Event>"#;

    fn select(path: &str) -> Option<String> {
        let doc = roxmltree::Document::parse(EVENT).unwrap();
        Path::compile(path).unwrap().select(&doc)
    }

    fn map(yaml: &str) -> MapIndex {
        MapIndex::from_contents([("t.map", yaml)])
    }

    const HEAD: &str = "Author: t\nDescription: Logon\nEventId: 4624\nChannel: Security\n\
                        Provider: Microsoft-Windows-Security-Auditing\n";

    fn apply(index: &MapIndex) -> Mapped {
        let doc = roxmltree::Document::parse(EVENT).unwrap();
        index
            .lookup(4624, "Security", "Microsoft-Windows-Security-Auditing")
            .expect("map loaded")
            .apply(&doc, &mut MapWork::new(u64::MAX))
    }

    #[test]
    fn paths_select_as_xpath_does() {
        assert_eq!(
            select("/Event/System/Computer").as_deref(),
            Some("WORKSTATION01")
        );
        assert_eq!(
            select(r#"/Event/EventData/Data[@Name="LogonType"]"#).as_deref(),
            Some("10")
        );
        assert_eq!(
            select("/Event/EventData/Data[@Name='SubjectUserName']").as_deref(),
            Some("SYSTEM")
        );
        // An element's string value is all of its descendant text.
        assert_eq!(
            select(r#"/Event/EventData/Data[@Name="Nested"]"#).as_deref(),
            Some("abc")
        );
        // Positions count same-named siblings.
        assert_eq!(select("/Event/EventData/Data[5]").as_deref(), Some("first"));
        assert_eq!(
            select("/Event/EventData/Data[6]").as_deref(),
            Some("second")
        );
        assert_eq!(
            select("/Event/System/Correlation/@ActivityID").as_deref(),
            Some("{AAAA}")
        );
        // No predicate: the first in document order.
        assert_eq!(select("/Event/EventData/Data").as_deref(), Some("SYSTEM"));
        assert_eq!(select(r#"/Event/EventData/Data[@Name="Nope"]"#), None);
        assert_eq!(select("/Event/UserData/X"), None);
        assert_eq!(select("/Other/System"), None);
    }

    #[test]
    fn paths_outside_the_subset_do_not_compile() {
        for bad in [
            "Event/System",
            "//Data",
            "/Event//Data",
            "/Event/Data[",
            "/Event/Data[0]",
            "/Event/Data[@Name=x]",
            "/Event/@A/B",
            "round(/Event/A div 2)",
            "/",
            "",
        ] {
            assert!(Path::compile(bad).is_err(), "{bad:?} compiled");
        }
    }

    /// `EventLog.LoadMaps`: file-name order, the first map for a key wins;
    /// the key includes the provider (issue #241), so two providers of one
    /// event id each keep their map.
    #[test]
    fn maps_are_keyed_by_event_channel_and_provider() {
        let a = format!("{HEAD}Maps:\n  - Property: PayloadData1\n    PropertyValue: a\n");
        let b = format!("{HEAD}Maps:\n  - Property: PayloadData1\n    PropertyValue: b\n");
        let other =
            "Author: t\nDescription: Other\nEventId: 4624\nChannel: Security\nProvider: Other\n";
        let index = MapIndex::from_contents([
            ("b.map", b.as_str()),
            ("a.map", a.as_str()),
            ("c.map", other),
        ]);
        assert_eq!(index.len(), 2);
        assert_eq!(index.warnings().len(), 1, "{:?}", index.warnings());
        let m = index
            .lookup(4624, "security", "MICROSOFT-WINDOWS-SECURITY-AUDITING")
            .unwrap();
        assert_eq!(m.description, "Logon");
        assert_eq!(
            index.lookup(4624, "Security", "Other").unwrap().description,
            "Other"
        );
        assert!(index.lookup(4624, "Security", "Third").is_none());
        assert!(index.lookup(4625, "Security", "Other").is_none());
    }

    /// `EventLogMapValidator`/`MapEntryValidator`: each of these is skipped.
    #[test]
    fn invalid_maps_are_skipped() {
        let entry = "Maps:\n  - Property: PayloadData1\n    PropertyValue: x\n";
        let cases = [
            format!("Description: d\nEventId: 1\nChannel: C\nProvider: P\n{entry}"),
            format!("Author: a\nEventId: 1\nChannel: C\nProvider: P\n{entry}"),
            format!("Author: a\nDescription: d\nEventId: 1\nChannel: C\n{entry}"),
            format!("Author: a\nDescription: d\nChannel: C\nProvider: P\n{entry}"),
            "Author: a\nDescription: d\nEventId: 1\nChannel: C\nProvider: P\nMaps:\n  - Property: MapDescription\n    PropertyValue: x\n".to_string(),
            "Author: a\nDescription: d\nEventId: 1\nChannel: C\nProvider: P\nMaps:\n  - Property: PayloadData1\n".to_string(),
            "Author: a\nDescription: d\nEventId: 1\nChannel: C\nProvider: P\nMaps: []\n".to_string(),
            "Author: a\nDescription: d\nEventId: 1\nChannel: C\nProvider: P\nMaps:\n  - Property: PayloadData1\n    PropertyValue: x\n    Values:\n      - Name: v\n        Value: //Data\n".to_string(),
            "not: [yaml".to_string(),
        ];
        for case in &cases {
            assert!(map(case).is_empty(), "loaded: {case}");
        }
        // Property names are compared without regard to case.
        let ok = format!("{HEAD}Maps:\n  - Property: Username\n    PropertyValue: u\n    Values:\n      - Name: x\n        Value: /Event/System/Computer\n");
        assert_eq!(apply(&map(&ok)).user_name.as_deref(), Some("u"));
    }

    /// `ApplyMap`: values substituted into the template, a value that
    /// selects nothing is empty, an entry with no values fills nothing.
    #[test]
    fn entries_fill_their_columns() {
        let yaml = format!(
            "{HEAD}Maps:
  - Property: PayloadData1
    PropertyValue: \"Target: %domain%\\\\%user%\"
    Values:
      - Name: domain
        Value: /Event/EventData/Data[@Name=\"SubjectDomainName\"]
      - Name: user
        Value: /Event/EventData/Data[@Name=\"SubjectUserName\"]
  - Property: RemoteHost
    PropertyValue: \"[%missing%]\"
    Values:
      - Name: missing
        Value: /Event/EventData/Data[@Name=\"Nope\"]
  - Property: PayloadData2
    PropertyValue: \"no values\"
"
        );
        let m = apply(&map(&yaml));
        assert_eq!(
            m.payload[0].as_deref(),
            Some(r"Target: NT AUTHORITY\SYSTEM")
        );
        assert_eq!(m.remote_host.as_deref(), Some("[]"));
        assert_eq!(m.payload[1], None);
        assert_eq!(m.description, "Logon");
    }

    /// A value can hold a later value's name, as in EvtxECmd; when that
    /// makes too much text, the template's own names are still replaced.
    #[test]
    fn values_that_name_values_grow_only_so_far() {
        let props = |a: &str| vec![("a", a.to_owned()), ("b", "x".repeat(1000))];
        let mut work = MapWork::new(u64::MAX);
        let text = substitute("%a%-%b%-%c%", &props("%b%"), &mut work);
        assert_eq!(text.len(), 1000 + 1 + 1000 + 4);
        assert!(!work.incomplete());

        let many = "%b%".repeat(5000);
        let text = substitute("50% %a%-%b%-%c%%", &props(&many), &mut work);
        assert_eq!(text, format!("50% {many}-{}-%c%%", "x".repeat(1000)));
        assert!(work.incomplete());

        let mut work = MapWork::new(0);
        let text = substitute("%a%-%b%", &props("%b%"), &mut work);
        assert_eq!(text, format!("%b%-{}", "x".repeat(1000)));
        assert_eq!(substitute("%a%", &props("1"), &mut MapWork::new(0)), "1");
    }

    /// `ApplyMap`'s Lookups: matched by the value's name without regard to
    /// case, keyed by the map file's own text; a miss is
    /// "{Default} ({value})". Refine runs first.
    #[test]
    fn lookups_name_values() {
        let yaml = format!(
            "{HEAD}Maps:
  - Property: PayloadData1
    PropertyValue: \"Type: %LogonType%\"
    Values:
      - Name: LogonType
        Value: /Event/EventData/Data[@Name=\"LogonType\"]
  - Property: PayloadData2
    PropertyValue: \"Domain: %dom%\"
    Values:
      - Name: dom
        Value: /Event/EventData/Data[@Name=\"SubjectDomainName\"]
        Refine: \"AUTH\\\\w+\"
Lookups:
  - Name: logontype
    Default: Unknown
    Values:
      10: RemoteInteractive
      0x1A: hex
  - Name: dom
    Default: Unknown dom
    Values:
      AUTHORITY: found
"
        );
        let m = apply(&map(&yaml));
        assert_eq!(m.payload[0].as_deref(), Some("Type: RemoteInteractive"));
        assert_eq!(m.payload[1].as_deref(), Some("Domain: found"));

        let miss = yaml.replace("10: RemoteInteractive", "11: Other");
        assert_eq!(
            apply(&map(&miss)).payload[0].as_deref(),
            Some("Type: Unknown (10)")
        );
    }

    /// Every bundled map loads: none is malformed, invalid, a duplicate key,
    /// or outside the path subset.
    #[test]
    fn the_bundled_maps_all_load() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../resources/evtx-maps");
        let files = std::fs::read_dir(&dir).unwrap().count();
        let index = MapIndex::load(&dir);
        assert!(index.warnings().is_empty(), "{:#?}", index.warnings());
        assert_eq!(index.len(), files);
    }
}
