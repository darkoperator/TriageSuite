//! `[iis.detections]`: from the settings to the rules a run detects with.
//!
//! `run` and `config check` both go through [`load`], so a config that checks
//! clean is one a run accepts.

use std::path::Path;

use triage_sigma::{Level, LoadError, RuleSet, RuleSetOptions};

use crate::external::config::IisDetectionsConfig;

/// The `--only`/`--skip` key of the tool these settings are for.
pub const TOOL_KEY: &str = "iis";

/// Something in the settings a run refuses to start with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The `config check` finding code.
    pub code: &'static str,
    /// The setting, as `config check` names it below `iis`.
    pub key: &'static str,
    pub message: String,
}

/// Why a run would not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub problems: Vec<Problem>,
    /// `RuleSet::skipped`: it can be why there are no rules to run.
    pub skipped: Vec<String>,
}

fn problem(code: &'static str, key: &'static str, message: impl Into<String>) -> Problem {
    Problem {
        code,
        key,
        message: message.into(),
    }
}

/// Loads the rules the settings ask for, or returns everything wrong with them.
/// `None` means detection is off. Relative rule paths are taken from
/// `config_dir`, the directory the config file is in.
pub fn load(cfg: &IisDetectionsConfig, config_dir: &Path) -> Result<Option<RuleSet>, Refusal> {
    if !cfg.enabled {
        if cfg.detections_only {
            return Err(Refusal {
                problems: vec![problem(
                    "detections_only_disabled",
                    "detections.detections_only",
                    "only the detections are asked for, but detection is disabled",
                )],
                skipped: Vec::new(),
            });
        }
        return Ok(None);
    }
    let mut problems = Vec::new();
    let mut opts = RuleSetOptions {
        builtin: cfg.builtin,
        ..RuleSetOptions::default()
    };
    // An empty string is an unset one, as in the other tools' tables.
    if let Some(level) = cfg.min_level.as_deref().filter(|l| !l.is_empty()) {
        match level.parse::<Level>() {
            Ok(level) => opts.min_level = level,
            Err(e) => problems.push(problem(
                "unknown_level",
                "detections.min_level",
                format!("{e}; use informational, low, medium, high or critical"),
            )),
        }
    }
    for rule in &cfg.rules {
        // Joined, it would name the config directory itself.
        if rule.is_empty() {
            problems.push(problem(
                "detection_rule_invalid",
                "detections.rules",
                "rules has an empty path",
            ));
            continue;
        }
        let path = config_dir.join(rule);
        // A path that cannot be looked up may well exist: loading it reports
        // the cause.
        if !matches!(path.try_exists(), Ok(false)) {
            opts.paths.push(path);
        } else {
            problems.push(problem(
                "detection_rules_missing",
                "detections.rules",
                format!("rules not found: {}", path.display()),
            ));
        }
    }
    let report = triage_sigma::check(&opts);
    let invalid =
        |e: &LoadError| problem("detection_rule_invalid", "detections.rules", e.to_string());
    problems.extend(report.errors.iter().map(invalid));
    // A run that could detect nothing would pass for one that found nothing.
    if problems.is_empty() && report.rules.is_empty() {
        problems.push(problem(
            "no_detection_rules",
            "detections",
            "no detection rules to run",
        ));
    }
    if !problems.is_empty() {
        return Err(Refusal {
            problems,
            skipped: report.skipped,
        });
    }
    RuleSet::new(report, opts.min_level)
        .map(Some)
        .map_err(|errors| Refusal {
            problems: errors.iter().map(invalid).collect(),
            skipped: Vec::new(),
        })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    const RULE: &str = "title: Marker\nid: marker\nlevel: low\n\
        logsource:\n  category: webserver\n\
        detection:\n  keywords:\n    - marker\n  condition: keywords\n";

    fn codes(cfg: &IisDetectionsConfig, dir: &Path) -> Vec<&'static str> {
        load(cfg, dir)
            .unwrap_err()
            .problems
            .into_iter()
            .map(|p| p.code)
            .collect()
    }

    #[test]
    fn relative_rule_paths_resolve_against_config_dir() {
        let td = TempDir::new().unwrap();
        let elsewhere = TempDir::new().unwrap();
        fs::create_dir(td.path().join("rules")).unwrap();
        fs::write(td.path().join("rules/mine.yml"), RULE).unwrap();
        fs::write(
            elsewhere.path().join("other.yml"),
            RULE.replace("id: marker", "id: other"),
        )
        .unwrap();
        let cfg = IisDetectionsConfig {
            builtin: false,
            rules: vec![
                "rules".into(),
                // An absolute path stays as it is.
                elsewhere.path().join("other.yml").display().to_string(),
            ],
            ..Default::default()
        };
        let set = load(&cfg, td.path()).unwrap().unwrap();
        let ids: Vec<_> = set.rules().iter().map(|r| r.meta.id.as_str()).collect();
        assert_eq!(ids, ["marker", "other"]);

        let problems = load(&cfg, elsewhere.path()).unwrap_err().problems;
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert_eq!(problems[0].code, "detection_rules_missing");
        let expected = elsewhere.path().join("rules").display().to_string();
        assert!(problems[0].message.contains(&expected), "{problems:?}");
    }

    #[test]
    fn min_level_is_parsed_and_empty_is_unset() {
        let level = |text: &str| {
            let cfg = IisDetectionsConfig {
                min_level: Some(text.into()),
                ..Default::default()
            };
            load(&cfg, Path::new("")).map(|set| set.unwrap().min_level)
        };
        assert_eq!(level(""), Ok(Level::Informational));
        assert_eq!(level("High"), Ok(Level::High));
        assert_eq!(
            level("severe").unwrap_err().problems[0].code,
            "unknown_level"
        );
    }

    #[test]
    fn an_empty_path_does_not_load_the_config_directory() {
        let td = TempDir::new().unwrap();
        fs::write(td.path().join("mine.yml"), RULE).unwrap();
        let cfg = IisDetectionsConfig {
            rules: vec![String::new()],
            ..Default::default()
        };
        assert_eq!(codes(&cfg, td.path()), ["detection_rule_invalid"]);
    }

    /// A NUL makes the path impossible to look up on every platform, standing in
    /// for one that is there but cannot be read.
    #[test]
    fn a_path_that_cannot_be_looked_up_is_not_called_missing() {
        let cfg = IisDetectionsConfig {
            rules: vec!["bad\0path".into()],
            ..Default::default()
        };
        let problems = load(&cfg, Path::new("")).unwrap_err().problems;
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert_eq!(problems[0].code, "detection_rule_invalid");
        assert!(
            problems[0].message.contains("cannot read rules"),
            "{problems:?}"
        );
    }

    #[test]
    fn disabled_detection_loads_nothing_unless_only_detections_are_asked_for() {
        let mut cfg = IisDetectionsConfig {
            enabled: false,
            rules: vec!["absent".into()],
            ..Default::default()
        };
        assert!(load(&cfg, Path::new("")).unwrap().is_none());
        cfg.detections_only = true;
        assert_eq!(codes(&cfg, Path::new("")), ["detections_only_disabled"]);
    }

    #[test]
    fn no_rules_left_is_a_problem() {
        let cfg = IisDetectionsConfig {
            builtin: false,
            ..Default::default()
        };
        assert_eq!(codes(&cfg, Path::new("")), ["no_detection_rules"]);
    }
}
