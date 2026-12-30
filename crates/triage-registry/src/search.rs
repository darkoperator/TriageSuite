//! Registry search: key-name, value-name, value-data, and value-slack hits
//! across a hive, with literal/regex matching, base64 decoding, and a minimum
//! size gate. Mirrors RECmd DoKeySearch/DoValueSearch/DoValueDataSearch.

use crate::deleted::{RecoveredContent, RecoveredKey, RecoveredValue};
use crate::value::{render_value_data, value_content};
use chrono::{DateTime, Utc};
use notatin::cell_key_node::CellKeyNode;

/// What part of the registry a hit matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitType {
    KeyName,
    ValueName,
    ValueData,
    /// Value slack bytes. Slack is reachable through `Hive::value_data_slack`;
    /// search does not use it yet (RECmd `--sd` slack search not ported), so
    /// this variant is never emitted by `search_subtree`.
    ValueSlack,
}

/// One search hit (search-mode CSV row).
#[derive(Debug, Clone)]
pub struct SearchHit {
    pub hit_type: HitType,
    pub key_path: String,
    pub value_name: String,
    pub value_data: String,
    pub last_write: Option<chrono::DateTime<chrono::Utc>>,
    pub deleted: bool,
}

/// Matcher built from RECmd search flags.
pub struct Matcher {
    needle: String,
    regex: Option<regex::Regex>,
    // Retained for future CLI flag plumbing; behaviour is already encoded in
    // `regex` being None when literal mode is requested.
    #[allow(dead_code)]
    literal: bool,
}

impl Matcher {
    /// `literal` forces substring (case-insensitive) instead of regex.
    pub fn new(needle: &str, use_regex: bool, literal: bool) -> Matcher {
        let regex = if use_regex && !literal {
            regex::RegexBuilder::new(needle)
                .case_insensitive(true)
                .build()
                .ok()
        } else {
            None
        };
        Matcher {
            needle: needle.to_lowercase(),
            regex,
            literal,
        }
    }

    pub fn matches(&self, haystack: &str) -> bool {
        if let Some(re) = &self.regex {
            re.is_match(haystack)
        } else {
            haystack.to_lowercase().contains(&self.needle)
        }
    }
}

/// Which HitTypes a search pass tests. Named fields rather than three
/// positional `bool`s: at a call site `(true, false, false)` and
/// `(false, true, false)` look alike, and swapping two of them silently
/// searches the wrong thing rather than failing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SearchTargets {
    pub keys: bool,
    pub value_names: bool,
    pub value_data: bool,
}

impl SearchTargets {
    pub fn keys() -> Self {
        SearchTargets {
            keys: true,
            ..Default::default()
        }
    }

    pub fn value_names() -> Self {
        SearchTargets {
            value_names: true,
            ..Default::default()
        }
    }

    pub fn value_data() -> Self {
        SearchTargets {
            value_data: true,
            ..Default::default()
        }
    }
}

/// Search every key/value in `subtree_root` (preorder), collecting hits.
/// `hive` provides subkey reads; `targets` selects which HitTypes to test.
///
/// With a recovery overlay attached to the hive ([`Hive::attach_recovery`],
/// RETriage's default `--recover true`), the search covers what RECmd's
/// `FindIn*` cover over Registry's `_keyPathKeyMap` with recovery on:
///
/// - each live key's extra values, after its own values, carrying the
///   key's flag (`deleted == false`, as RECmd's `Deleted` is the key's);
/// - once the live walk is done (Registry adds recovered paths after every
///   live one), the deleted subtrees hung under the live keys visited, each
///   recovered key with `deleted == true`. A recovered key whose path a
///   live key, or an earlier recovered key, already has is not in
///   `_keyPathKeyMap`, so neither it nor its values are tested; its
///   subkeys still are, when their own paths are new.
///
/// Recovered value data renders as the batch renders it: the decoded
/// content, or the block's hex where Registry's `ValueData` is the block.
///
/// NOTE: value slack (HitType::ValueSlack) is not collected here. Slack is
/// reachable through `Hive::value_data_slack`; search does not use it yet
/// (RECmd `--sd` slack search not ported).
///
/// [`Hive::attach_recovery`]: crate::hive::Hive::attach_recovery
pub fn search_subtree(
    hive: &mut crate::hive::Hive,
    root: CellKeyNode,
    matcher: &Matcher,
    targets: SearchTargets,
    min_size: usize,
) -> Vec<SearchHit> {
    // One source of truth for the overlay: the hive, as plugin snapshots
    // read it. A shared handle, so it outlives the mutable borrows below.
    let recovery = hive.recovery();
    let mut pass = Pass {
        matcher,
        targets,
        min_size,
        hits: Vec::new(),
    };
    let mut deleted_roots: Vec<&RecoveredKey> = Vec::new();
    let mut stack = vec![root];
    while let Some(mut key) = stack.pop() {
        let at = At {
            path: key.path.clone(),
            last_write: Some(key.last_key_written_date_and_time()),
            deleted: key.cell_state.is_deleted(),
        };
        pass.key(&key.key_name, &at);

        if pass.wants_values() {
            // Collect values first to avoid borrow conflict with sub_keys(&mut key) below.
            let values: Vec<_> = key.value_iter().collect();
            for value in values {
                pass.value(&at, &value.get_pretty_name(), || {
                    render_value_data(&value_content(&value))
                });
            }
            if let Some(r) = recovery.as_deref() {
                for value in r.extra_values_of(&key) {
                    pass.recovered_value(&at, value);
                }
            }
        }
        if let Some(r) = recovery.as_deref() {
            deleted_roots.extend(r.deleted_sub_keys_of(&key));
        }

        for sub in hive.sub_keys(&mut key) {
            stack.push(sub);
        }
    }

    if let Some(r) = recovery.as_deref() {
        let mut stack: Vec<&RecoveredKey> = deleted_roots.into_iter().rev().collect();
        while let Some(key) = stack.pop() {
            // In `_keyPathKeyMap` only when the path is this key's.
            if r.by_path(&key.path).is_some_and(|k| std::ptr::eq(k, key)) {
                let at = At {
                    path: key.path.clone(),
                    last_write: key.last_write(),
                    deleted: true,
                };
                pass.key(&key.name, &at);
                if pass.wants_values() {
                    for value in &key.values {
                        pass.recovered_value(&at, value);
                    }
                }
            }
            stack.extend(key.sub_keys.iter().rev());
        }
    }
    pass.hits
}

/// The key a hit is reported on.
struct At {
    path: String,
    last_write: Option<DateTime<Utc>>,
    deleted: bool,
}

/// One search pass: what it tests and the hits so far.
struct Pass<'m> {
    matcher: &'m Matcher,
    targets: SearchTargets,
    min_size: usize,
    hits: Vec<SearchHit>,
}

impl Pass<'_> {
    fn wants_values(&self) -> bool {
        self.targets.value_names || self.targets.value_data
    }

    fn hit(&mut self, hit_type: HitType, at: &At, value_name: String, value_data: String) {
        self.hits.push(SearchHit {
            hit_type,
            key_path: at.path.clone(),
            value_name,
            value_data,
            last_write: at.last_write,
            deleted: at.deleted,
        });
    }

    fn key(&mut self, name: &str, at: &At) {
        if self.targets.keys && self.matcher.matches(name) {
            self.hit(HitType::KeyName, at, String::new(), String::new());
        }
    }

    /// Tests a value's name, then its data (rendered only when searched).
    fn value(&mut self, at: &At, name: &str, data: impl FnOnce() -> String) {
        if self.targets.value_names && self.matcher.matches(name) {
            self.hit(HitType::ValueName, at, name.to_owned(), String::new());
        }
        if self.targets.value_data {
            let data = data();
            if data.len() >= self.min_size && self.matcher.matches(&data) {
                self.hit(HitType::ValueData, at, name.to_owned(), data);
            }
        }
    }

    fn recovered_value(&mut self, at: &At, value: &RecoveredValue) {
        self.value(at, &value.name, || match value.content_of(&value.block()) {
            RecoveredContent::Value(content) => render_value_data(&content),
            RecoveredContent::Hex(hex) => hex,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_substring_ci() {
        let m = Matcher::new("Run", false, true);
        assert!(m.matches("CurrentVersion\\Run"));
        assert!(m.matches("autorun"));
        assert!(!m.matches("startup"));
    }

    use crate::deleted::Recovery;
    use crate::hive::Hive;
    use std::sync::Arc;
    use triage_core::timestamp::filetime_to_datetime;
    use triage_testkit::regf::{DeletedKey, Parent, RegfBuilder, Vk, VkData, VkName};

    const RECENT: i64 = 0x01DC_0000_0000_0000;

    /// `image` opened from a tempdir; with `recover`, the recovery overlay
    /// attached as RETriage attaches it under its default `--recover true`.
    fn opened(image: &[u8], recover: bool) -> (tempfile::TempDir, Hive) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("NAME");
        std::fs::write(&path, image).expect("write hive");
        let mut hive = Hive::open(&path, &[], false).expect("open synthetic hive");
        if recover {
            let recovery = Recovery::build(&mut hive);
            hive.attach_recovery(Arc::new(recovery));
        }
        (dir, hive)
    }

    fn search(hive: &mut Hive, needle: &str, targets: SearchTargets) -> Vec<SearchHit> {
        let root = hive.root().expect("root");
        search_subtree(hive, root, &Matcher::new(needle, false, false), targets, 0)
    }

    fn sz(name: &str, s: &str) -> Vk {
        let data = s
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        Vk {
            name: VkName::Latin1(name.as_bytes().to_vec()),
            data_type: 1,
            data: VkData::Cell {
                data,
                slack: Vec::new(),
            },
            cell_slack: Vec::new(),
        }
    }

    fn dword(name: &str, v: u32) -> Vk {
        Vk {
            name: VkName::Latin1(name.as_bytes().to_vec()),
            data_type: 4,
            data: VkData::Resident {
                len: 4,
                field: v.to_le_bytes(),
            },
            cell_slack: Vec::new(),
        }
    }

    fn gone_with_value() -> Vec<u8> {
        let mut key = DeletedKey::new(b"Gone", Parent::Root, RECENT);
        key.values = vec![sz("Path", "needle-data")];
        RegfBuilder::new().deleted_key(key).build()
    }

    #[test]
    fn search_finds_a_deleted_key_name() {
        let image = RegfBuilder::new()
            .deleted_key(DeletedKey::new(b"Gone", Parent::Root, RECENT))
            .build();
        let (_dir, mut hive) = opened(&image, true);
        let hits = search(&mut hive, "gon", SearchTargets::keys());
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].hit_type, HitType::KeyName);
        assert_eq!(hits[0].key_path, r"\ROOT\Gone");
        assert!(hits[0].deleted);
        assert_eq!(hits[0].last_write, filetime_to_datetime(i128::from(RECENT)));
    }

    #[test]
    fn search_finds_an_extra_value_name() {
        let image = RegfBuilder::new()
            .value(dword("v", 1))
            .free_value(sz("Gone", "x"))
            .build();
        let (_dir, mut hive) = opened(&image, true);
        let hits = search(&mut hive, "gon", SearchTargets::value_names());
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].hit_type, HitType::ValueName);
        assert_eq!(hits[0].key_path, r"\ROOT");
        assert_eq!(hits[0].value_name, "Gone");
        // A live key's extra value carries the key's flag, as RECmd's
        // `FindInValueName` over `_keyPathKeyMap` does: not deleted.
        assert!(!hits[0].deleted);
    }

    #[test]
    fn search_finds_a_deleted_key_value_name_and_data() {
        let (_dir, mut hive) = opened(&gone_with_value(), true);
        let names = search(&mut hive, "path", SearchTargets::value_names());
        assert_eq!(names.len(), 1, "{names:?}");
        assert_eq!(names[0].key_path, r"\ROOT\Gone");
        assert_eq!(names[0].value_name, "Path");
        assert!(names[0].deleted);

        let data = search(&mut hive, "needle", SearchTargets::value_data());
        assert_eq!(data.len(), 1, "{data:?}");
        assert_eq!(data[0].hit_type, HitType::ValueData);
        assert_eq!(data[0].value_name, "Path");
        assert_eq!(data[0].value_data, "needle-data");
        assert!(data[0].deleted);
    }

    #[test]
    fn search_without_the_overlay_sees_only_the_live_tree() {
        let (_dir, mut hive) = opened(&gone_with_value(), false);
        assert!(search(&mut hive, "gon", SearchTargets::keys()).is_empty());
        assert!(search(&mut hive, "path", SearchTargets::value_names()).is_empty());
        assert!(search(&mut hive, "needle", SearchTargets::value_data()).is_empty());
    }

    /// A deleted key whose path a live key already has is not in
    /// `_keyPathKeyMap`, so RECmd's `FindIn*` never visits it: the live
    /// key is the one hit.
    #[test]
    fn recovered_namesake_of_a_live_key_is_not_searched() {
        let image = RegfBuilder::new()
            .sub_key(b"Gone")
            .deleted_key(DeletedKey::new(b"Gone", Parent::Root, RECENT))
            .build();
        let (_dir, mut hive) = opened(&image, true);
        assert_eq!(
            hive.recovery()
                .map(|r| r.deleted_sub_keys(triage_testkit::regf::ROOT_OFFSET).len()),
            Some(1),
            "the namesake is recovered and hung under the root"
        );
        let hits = search(&mut hive, "gon", SearchTargets::keys());
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(!hits[0].deleted);
    }

    #[test]
    fn regex_mode() {
        let m = Matcher::new(r"^\d+$", true, false);
        assert!(m.matches("12345"));
        assert!(!m.matches("12a45"));
    }
}
