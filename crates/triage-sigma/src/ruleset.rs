//! Loading the rules of a run and evaluating them together.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::PathBuf;

use walkdir::{DirEntry, WalkDir};

use crate::builtin::BUILTIN;
use crate::prefilter::Prefilter;
use crate::{
    compile, parse_documents, CompiledRule, Event, Hit, Level, LoadError, Parsed, Rule, RuleOrigin,
};

/// Which rules to load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetOptions {
    /// Include the rules that ship inside the binary.
    pub builtin: bool,
    /// Rule files, and directories searched recursively for `*.yml` and
    /// `*.yaml` files.
    pub paths: Vec<PathBuf>,
    /// Rules below this level are left out.
    pub min_level: Level,
}

impl Default for RuleSetOptions {
    fn default() -> Self {
        RuleSetOptions {
            builtin: true,
            paths: Vec::new(),
            min_level: Level::Informational,
        }
    }
}

/// The rules of a run, ready to be evaluated from any number of threads.
#[derive(Debug, Clone)]
pub struct RuleSet {
    rules: Vec<CompiledRule>,
    prefilter: Prefilter,
    /// One line for each rule left out because its log source is not a web
    /// server.
    pub skipped: Vec<String>,
    /// Built-in rules an analyst rule took the place of.
    pub replaced: Vec<ReplacedRule>,
    pub min_level: Level,
}

/// A built-in rule replaced by an analyst rule with the same id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplacedRule {
    /// The built-in rule's id, as it spells it.
    pub id: String,
    pub builtin_title: String,
    /// The file the replacing rule is in.
    pub by: PathBuf,
}

impl fmt::Display for ReplacedRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} replaces built-in rule {} ({})",
            self.by.display(),
            self.id,
            self.builtin_title
        )
    }
}

/// What [`check`] found: the rules that load and what is wrong with the rest.
#[derive(Debug)]
pub struct CheckReport {
    pub rules: Vec<CompiledRule>,
    pub skipped: Vec<String>,
    pub replaced: Vec<ReplacedRule>,
    pub errors: Vec<LoadError>,
}

/// Loads and compiles every rule asked for, or returns everything that is wrong
/// with them: there is no partly loaded set.
pub fn load(opts: &RuleSetOptions) -> Result<RuleSet, Vec<LoadError>> {
    RuleSet::new(check(opts), opts.min_level)
}

/// Like [`load`], but keeps the rules that are good when others are not, for
/// reporting on a rule collection. Do not detect with a report that has errors.
///
/// An analyst rule replaces the built-in rule with the same id, whatever its
/// level; two analyst rules cannot share one.
pub fn check(opts: &RuleSetOptions) -> CheckReport {
    let mut loader = Loader::default();
    if opts.builtin {
        for (file, origin, text) in BUILTIN {
            loader.add(text, origin.clone(), file);
        }
    }
    let builtin = std::mem::take(&mut loader.rules);
    for path in rule_files(&opts.paths, &mut loader.errors) {
        let file = path.display().to_string();
        match fs::read_to_string(&path) {
            Ok(text) => loader.add(&text, RuleOrigin::Analyst(path), &file),
            Err(err) => loader.errors.push(unreadable(file, &err)),
        }
    }
    let Loader {
        rules: analyst,
        skipped,
        errors,
        analyst_ids,
    } = loader;
    let mut replaced = Vec::new();
    let mut rules = Vec::new();
    for rule in builtin {
        match analyst_ids.get(&id_key(&rule.meta.id)) {
            Some(by) => replaced.push(ReplacedRule {
                id: rule.meta.id,
                builtin_title: rule.meta.title,
                by: by.clone(),
            }),
            None => rules.push(rule),
        }
    }
    rules.extend(analyst);
    rules.retain(|rule| rule.meta.level >= opts.min_level);
    CheckReport {
        rules,
        skipped,
        replaced,
        errors,
    }
}

#[derive(Default)]
struct Loader {
    rules: Vec<CompiledRule>,
    skipped: Vec<String>,
    errors: Vec<LoadError>,
    /// The file each analyst rule's id was first seen in.
    analyst_ids: HashMap<String, PathBuf>,
}

impl Loader {
    /// Adds the rules of one file.
    fn add(&mut self, text: &str, origin: RuleOrigin, file: &str) {
        let documents = parse_documents(text, origin, file);
        if documents.is_empty() {
            // Empty or only comments: a save that failed, more likely than not.
            self.errors.push(LoadError {
                file: file.to_string(),
                rule: None,
                message: "no rule in this file".into(),
            });
        }
        for parsed in documents {
            match parsed {
                Ok(Parsed::Rule(rule)) => self.add_rule(rule, file),
                Ok(Parsed::Skipped {
                    file,
                    title,
                    logsource,
                }) => self.skipped.push(format!(
                    "{file}: {title}: log source is not a web server ({logsource})"
                )),
                Err(err) => self.errors.push(err),
            }
        }
    }

    fn add_rule(&mut self, rule: Rule, file: &str) {
        let mut taken = false;
        if let RuleOrigin::Analyst(path) = &rule.origin {
            match self.analyst_ids.entry(id_key(&rule.meta.id)) {
                Entry::Occupied(first) => {
                    taken = true;
                    self.errors.push(LoadError {
                        file: file.to_string(),
                        rule: Some(rule.meta.title.clone()),
                        message: format!(
                            "id `{}` is already used by {}",
                            rule.meta.id,
                            first.get().display()
                        ),
                    });
                }
                Entry::Vacant(entry) => {
                    entry.insert(path.clone());
                }
            }
        }
        // Compiled even when its id is taken, to report all its faults at once.
        match compile(rule) {
            Ok(rule) if !taken => self.rules.push(rule),
            Ok(_) => {}
            Err(err) => self.errors.push(err),
        }
    }
}

/// Rule ids are UUIDs, which are the same in either case.
fn id_key(id: &str) -> String {
    id.to_ascii_lowercase()
}

/// The files to read for `paths`, each once however many of them lead to it. A
/// directory gives its YAML files in name order; a path to a file gives that
/// file, whatever its extension. A path that gives none is an error, so that no
/// path does nothing unnoticed.
fn rule_files(paths: &[PathBuf], errors: &mut Vec<LoadError>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    for path in paths {
        let errors_before = errors.len();
        let mut found = false;
        for entry in WalkDir::new(path).follow_links(true).sort_by_file_name() {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => {
                    let file = err.path().unwrap_or(path).display().to_string();
                    errors.push(match err.io_error() {
                        Some(io) => unreadable(file, io),
                        None => unreadable(file, &err),
                    });
                    continue;
                }
            };
            let wanted = !entry.file_type().is_dir() && (entry.depth() == 0 || is_yaml(&entry));
            if wanted {
                // Set for a file already seen too: this path does give rules.
                found = true;
                let file = entry.into_path();
                if seen.insert(fs::canonicalize(&file).unwrap_or_else(|_| file.clone())) {
                    files.push(file);
                }
            }
        }
        // A path that could not be read has its error already.
        if !found && errors.len() == errors_before {
            let path = path.display().to_string();
            errors.push(LoadError {
                message: format!("no .yml/.yaml rule files under {path}"),
                file: path,
                rule: None,
            });
        }
    }
    files
}

fn is_yaml(entry: &DirEntry) -> bool {
    entry
        .path()
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"))
}

fn unreadable(file: String, err: &dyn std::error::Error) -> LoadError {
    LoadError {
        file,
        rule: None,
        message: format!("cannot read rules: {err}"),
    }
}

impl RuleSet {
    /// The rules of a report, loaded with this minimum level, or the errors in
    /// it: a rule that failed to load must not go missing quietly.
    pub fn new(report: CheckReport, min_level: Level) -> Result<Self, Vec<LoadError>> {
        if !report.errors.is_empty() {
            return Err(report.errors);
        }
        Ok(RuleSet {
            prefilter: Prefilter::new(&report.rules),
            rules: report.rules,
            skipped: report.skipped,
            replaced: report.replaced,
            min_level,
        })
    }

    /// The loaded rules, in load order.
    pub fn rules(&self) -> &[CompiledRule] {
        &self.rules
    }

    /// Every rule that matches the event, in load order.
    pub fn evaluate<'a, 'e>(
        &'a self,
        e: &'e dyn Event,
    ) -> impl Iterator<Item = (&'a CompiledRule, Hit)> + use<'a, 'e> {
        self.prefilter
            .candidates(e)
            .into_iter()
            .map(|index| &self.rules[index])
            .filter_map(move |rule| rule.evaluate(e).map(|hit| (rule, hit)))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use tempfile::TempDir;

    use super::*;
    use crate::{FieldKey, FieldValue, SIGMAHQ_COMMIT};

    /// The id of SigmaHQ's `web_source_code_enumeration.yml`.
    const GIT_RULE: &str = "953d460b-f810-420a-97a2-cfca4c98e602";
    const GIT_TITLE: &str = "Source Code Enumeration Detection by Keyword";

    fn rule(id: &str, title: &str, level: &str) -> String {
        format!(
            "title: {title}\nid: {id}\nlevel: {level}\nlogsource:\n    category: webserver\ndetection:\n    keywords:\n        - marker\n    condition: keywords\n"
        )
    }

    fn dir(files: &[(&str, &str)]) -> TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in files {
            let path = dir.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        dir
    }

    fn analyst_only(paths: &[&Path]) -> RuleSetOptions {
        RuleSetOptions {
            builtin: false,
            paths: paths.iter().map(|p| p.to_path_buf()).collect(),
            ..RuleSetOptions::default()
        }
    }

    fn titles(set: &RuleSet) -> Vec<&str> {
        set.rules().iter().map(|r| r.meta.title.as_str()).collect()
    }

    #[test]
    fn all_builtin_rules_load() {
        let set = load(&RuleSetOptions::default()).unwrap();
        assert!(!BUILTIN.is_empty());
        assert_eq!(set.rules().len(), BUILTIN.len());
        assert!(set.skipped.is_empty(), "{:?}", set.skipped);
        assert!(set.replaced.is_empty());
        assert_eq!(set.min_level, Level::Informational);
        let ids: HashSet<_> = set.rules().iter().map(|r| &r.meta.id).collect();
        assert_eq!(ids.len(), set.rules().len(), "ids are unique");
        // The license asks for the authors to be kept.
        for rule in set.rules() {
            if rule.origin == RuleOrigin::BuiltinSigmaHq {
                assert!(rule.meta.author.is_some(), "{}", rule.meta.title);
            }
        }
    }

    #[test]
    fn builtin_table_lists_every_bundled_file() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules");
        let mut bundled = BTreeSet::new();
        for entry in WalkDir::new(&root) {
            let entry = entry.unwrap();
            if entry.file_type().is_file() {
                let path = entry.path().strip_prefix(&root).unwrap();
                let name = path.to_str().unwrap().replace('\\', "/");
                bundled.insert((name, fs::read_to_string(entry.path()).unwrap()));
            }
        }
        let listed: BTreeSet<_> = BUILTIN
            .iter()
            .map(|(file, _, text)| ((*file).to_string(), (*text).to_string()))
            .collect();
        assert_eq!(listed.len(), BUILTIN.len(), "a file is listed twice");
        let names = |set: &BTreeSet<(String, String)>| -> Vec<String> {
            set.iter().map(|(name, _)| name.clone()).collect()
        };
        assert_eq!(names(&listed), names(&bundled));
        assert!(listed == bundled, "a file is listed with another's text");
        for (file, origin, _) in BUILTIN {
            let sigmahq = file.starts_with("sigmahq/");
            assert_eq!(*origin == RuleOrigin::BuiltinSigmaHq, sigmahq, "{file}");
        }
    }

    #[test]
    fn notice_names_the_vendored_commit() {
        let notice = include_str!("../NOTICE");
        assert!(notice.contains(&format!("Commit:   {SIGMAHQ_COMMIT}")));
        assert!(notice.contains(&format!("/tree/{SIGMAHQ_COMMIT}/")));
    }

    #[test]
    fn analyst_rule_with_builtin_id_replaces_it() {
        // Ids are UUIDs, which do not depend on case.
        for id in [GIT_RULE.to_string(), GIT_RULE.to_uppercase()] {
            let dir = dir(&[("mine.yml", &rule(&id, "Mine", "low"))]);
            let mut opts = RuleSetOptions {
                paths: vec![dir.path().to_path_buf()],
                ..RuleSetOptions::default()
            };
            let set = load(&opts).unwrap();
            let replaced = [ReplacedRule {
                id: GIT_RULE.into(),
                builtin_title: GIT_TITLE.into(),
                by: dir.path().join("mine.yml"),
            }];
            assert_eq!(set.replaced, replaced);
            assert_eq!(set.rules().len(), BUILTIN.len());
            let same_id: Vec<_> = set
                .rules
                .iter()
                .filter(|r| r.meta.id.eq_ignore_ascii_case(&id))
                .collect();
            assert_eq!(same_id.len(), 1);
            assert_eq!(same_id[0].meta.title, "Mine");

            // The built-in stays replaced when the level leaves its
            // replacement out.
            opts.min_level = Level::Medium;
            let set = load(&opts).unwrap();
            assert_eq!(set.replaced, replaced);
            assert!(set
                .rules()
                .iter()
                .all(|r| !r.meta.id.eq_ignore_ascii_case(&id)));

            // Without the built-in rules there is nothing to replace.
            opts.builtin = false;
            assert!(load(&opts).unwrap().replaced.is_empty());
        }
    }

    #[test]
    fn check_keeps_the_good_rules_beside_the_errors() {
        let skipped = rule("other", "Windows", "low")
            .replace("category: webserver", "category: process_creation");
        let bad = rule("bad", "Bad", "low").replace("condition: keywords", "condition: nope");
        let dir = dir(&[
            ("a.yml", &rule(GIT_RULE, "Mine", "low")),
            ("b.yml", &bad),
            ("c.yml", &skipped),
            ("d.yml", &rule(GIT_RULE, "Duplicate", "low")),
        ]);
        let report = check(&RuleSetOptions {
            paths: vec![dir.path().to_path_buf()],
            ..RuleSetOptions::default()
        });
        assert!(report.rules.iter().any(|r| r.meta.title == "Mine"));
        assert_eq!(report.rules.len(), BUILTIN.len());
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.replaced[0].id, GIT_RULE);
        assert!(!report.rules.iter().any(|r| r.meta.title == "Duplicate"));
        let failed: Vec<_> = report.errors.iter().map(|e| e.rule.as_deref()).collect();
        assert_eq!(failed, [Some("Bad"), Some("Duplicate")]);

        // The good rules of such a report do not make a set.
        let errors: Vec<String> = report.errors.iter().map(|e| e.to_string()).collect();
        assert!(!errors.is_empty());
        let refused = RuleSet::new(report, Level::Informational).unwrap_err();
        let refused: Vec<String> = refused.iter().map(|e| e.to_string()).collect();
        assert_eq!(refused, errors);
    }

    #[test]
    fn two_analyst_rules_same_id_is_an_error() {
        // Also when it is a built-in rule's id, or a rule has other faults.
        for id in ["test-1", GIT_RULE] {
            let broken = rule(id, "Third", "low").replace("condition: keywords", "condition: nope");
            let dir = dir(&[
                ("a.yml", &rule(id, "First", "low")),
                ("b.yml", &rule(id, "Second", "low")),
                ("c.yml", &broken),
            ]);
            let first = dir.path().join("a.yml");
            let errors = load(&RuleSetOptions {
                paths: vec![dir.path().to_path_buf()],
                min_level: Level::Critical,
                ..RuleSetOptions::default()
            })
            .unwrap_err();
            let duplicate = format!("id `{id}` is already used by {}", first.display());
            let found: Vec<_> = errors
                .iter()
                .map(|e| (e.rule.as_deref().unwrap(), e.message.as_str()))
                .collect();
            assert_eq!(
                found,
                [
                    ("Second", duplicate.as_str()),
                    ("Third", duplicate.as_str()),
                    ("Third", "condition: unknown identifier `nope`"),
                ]
            );
            assert_eq!(errors[0].file, dir.path().join("b.yml").to_str().unwrap());
        }
    }

    #[test]
    fn a_file_reached_twice_is_loaded_once() {
        let dir = dir(&[("sub/a.yml", &rule("test-1", "First", "low"))]);
        let sub = dir.path().join("sub");
        let set = load(&analyst_only(&[
            dir.path(),
            &sub.join("a.yml"),
            &sub.join("..").join("sub"),
        ]))
        .unwrap();
        assert_eq!(titles(&set), ["First"]);
    }

    #[test]
    fn all_errors_reported_at_once() {
        let dir = dir(&[
            ("a.yml", "title: [unclosed"),
            (
                "b.yml",
                &rule("test-1", "Bad Level", "low").replace("low", "severe"),
            ),
            ("c.yml", &rule("test-2", "Good", "low")),
        ]);
        let errors = load(&analyst_only(&[dir.path()])).unwrap_err();
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].file.ends_with("a.yml"));
        assert!(errors[1].file.ends_with("b.yml"));

        // Along with a path that is not there and a file that is not text.
        let missing = dir.path().join("nowhere");
        let binary = dir.path().join("d.yml");
        fs::write(&binary, [0xff, 0xfe, 0x00]).unwrap();
        let errors = load(&analyst_only(&[&missing, dir.path()])).unwrap_err();
        assert_eq!(errors.len(), 4, "{errors:?}");
        assert_eq!(errors[0].file, missing.to_str().unwrap());
        assert!(errors[0].message.starts_with("cannot read rules: "));
        assert_eq!(errors[3].file, binary.to_str().unwrap());
    }

    #[test]
    fn a_file_without_a_rule_is_an_error() {
        let good = rule("test-1", "Good", "low");
        let dir = dir(&[
            ("a.yml", ""),
            ("b.yml", "# title: Not saved yet\n\n# level: low\n"),
            ("c.yml", "---\n---\n"),
            // An empty document beside a rule is only a stray separator.
            ("d.yml", &format!("---\n{good}---\n")),
        ]);
        let report = check(&analyst_only(&[dir.path()]));
        let found: Vec<_> = report
            .errors
            .iter()
            .map(|e| (PathBuf::from(&e.file), e.rule.clone(), e.message.as_str()))
            .collect();
        let empty = |name| (dir.path().join(name), None, "no rule in this file");
        assert_eq!(found, [empty("a.yml"), empty("b.yml"), empty("c.yml")]);
        assert_eq!(report.rules.len(), 1);
    }

    #[test]
    fn mixed_rules_dir_skips_other_logsources_and_rejects_non_rules() {
        let windows = rule("test-1", "Windows Rule", "low")
            .replace("category: webserver", "product: windows");
        let dir = dir(&[
            ("win.yml", &windows),
            ("web.yml", &rule("test-2", "Web Rule", "low")),
        ]);
        let set = load(&analyst_only(&[dir.path()])).unwrap();
        assert_eq!(titles(&set), ["Web Rule"]);
        let file = dir.path().join("win.yml");
        assert_eq!(
            set.skipped,
            [format!(
                "{}: Windows Rule: log source is not a web server (product: windows)",
                file.display()
            )]
        );

        let workflow = dir.path().join("ci.yml");
        fs::write(&workflow, "name: CI\non: push\n").unwrap();
        let errors = load(&analyst_only(&[dir.path()])).unwrap_err();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].file, workflow.to_str().unwrap());
        assert_eq!(errors[0].message, "rule has no detection");
    }

    #[test]
    fn directories_are_searched_in_order_for_yaml_files_only() {
        let dir = dir(&[
            ("z.yml", &rule("z", "Z", "low")),
            ("b/2.YAML", &rule("b2", "B2", "low")),
            ("b/1.yml", &rule("b1", "B1", "low")),
            ("a.yaml", &rule("a", "A", "low")),
            ("README.md", "not a rule"),
            ("rule.txt", &rule("txt", "Text", "low")),
        ]);
        let set = load(&analyst_only(&[dir.path()])).unwrap();
        assert_eq!(titles(&set), ["A", "B1", "B2", "Z"]);
        // A file named outright is read whatever its extension.
        let set = load(&analyst_only(&[&dir.path().join("rule.txt")])).unwrap();
        assert_eq!(titles(&set), ["Text"]);
    }

    #[test]
    fn a_path_without_rule_files_is_an_error() {
        let dir = dir(&[
            ("rules/a.yml", &rule("a", "A", "low")),
            ("other/README.md", "not a rule"),
            ("other/sub/rule.txt", &rule("txt", "Text", "low")),
        ]);
        let [rules, other, empty] = ["rules", "other", "empty"].map(|name| dir.path().join(name));
        fs::create_dir(&empty).unwrap();
        let expected = |path: &Path| LoadError {
            file: path.display().to_string(),
            rule: None,
            message: format!("no .yml/.yaml rule files under {}", path.display()),
        };
        for path in [&empty, &other] {
            assert_eq!(load(&analyst_only(&[path])).unwrap_err(), [expected(path)]);
        }
        // A valid path next to them does not hide it.
        assert_eq!(
            load(&analyst_only(&[&empty, &rules, &other])).unwrap_err(),
            [expected(&empty), expected(&other)]
        );
        // A path that is not there has one error, not two.
        let missing = dir.path().join("nowhere");
        assert_eq!(load(&analyst_only(&[&missing])).unwrap_err().len(), 1);
        // Files another path already gave still count.
        assert!(load(&analyst_only(&[&rules, &rules])).is_ok());
    }

    #[test]
    fn min_level_drops_lower_rules() {
        let dir = dir(&[
            ("a.yml", &rule("a", "Low", "low")),
            ("b.yml", &rule("b", "Medium", "medium")),
            ("c.yml", &rule("c", "High", "high")),
        ]);
        let mut opts = analyst_only(&[dir.path()]);
        opts.min_level = Level::Medium;
        let set = load(&opts).unwrap();
        assert_eq!(titles(&set), ["Medium", "High"]);
        assert_eq!(set.min_level, Level::Medium);
        opts.builtin = true;
        let set = load(&opts).unwrap();
        assert!(set.rules().iter().all(|r| r.meta.level >= Level::Medium));
    }

    #[test]
    fn evaluate_yields_every_matching_rule() {
        struct Line(&'static str);
        impl Event for Line {
            fn field(&self, _: &FieldKey) -> Option<FieldValue<'_>> {
                None
            }
            fn raw_line(&self) -> &str {
                self.0
            }
        }
        let dir = dir(&[
            ("a.yml", &rule("a", "A", "low")),
            (
                "b.yml",
                &rule("b", "B", "low").replace("marker", "elsewhere"),
            ),
            ("c.yml", &rule("c", "C", "high")),
        ]);
        let set = load(&analyst_only(&[dir.path()])).unwrap();
        // The rules outlive the event they matched.
        let hits: Vec<_> = {
            let line = Line("GET /marker");
            set.evaluate(&line).collect()
        };
        let hits: Vec<_> = hits
            .iter()
            .map(|(rule, hit)| (rule.meta.title.as_str(), hit.selections.as_slice()))
            .collect();
        let keywords = ["keywords".to_string()];
        assert_eq!(hits, [("A", &keywords[..]), ("C", &keywords[..])]);
    }

    #[test]
    fn ruleset_is_send_sync() {
        fn check<T: Send + Sync>() {}
        check::<RuleSet>();
    }
}
