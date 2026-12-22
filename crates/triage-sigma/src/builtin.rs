//! The rules that ship inside the binary.

use crate::RuleOrigin;

/// The SigmaHQ commit the files in `rules/sigmahq/` were copied from.
pub const SIGMAHQ_COMMIT: &str = "7e5653f48a85fd2e12f79f2ead7451776e49dce0";

/// Every bundled rule file: its path under `rules/`, where it comes from and
/// its text.
pub(crate) const BUILTIN: &[(&str, RuleOrigin, &str)] = &[
    (
        "sigmahq/web_f5_tm_utility_bash_api_request.yml",
        RuleOrigin::BuiltinSigmaHq,
        include_str!("../rules/sigmahq/web_f5_tm_utility_bash_api_request.yml"),
    ),
    (
        "sigmahq/web_iis_tilt_shortname_scan.yml",
        RuleOrigin::BuiltinSigmaHq,
        include_str!("../rules/sigmahq/web_iis_tilt_shortname_scan.yml"),
    ),
    (
        "sigmahq/web_java_payload_in_access_logs.yml",
        RuleOrigin::BuiltinSigmaHq,
        include_str!("../rules/sigmahq/web_java_payload_in_access_logs.yml"),
    ),
    (
        "sigmahq/web_jndi_exploit.yml",
        RuleOrigin::BuiltinSigmaHq,
        include_str!("../rules/sigmahq/web_jndi_exploit.yml"),
    ),
    (
        "sigmahq/web_path_traversal_exploitation_attempt.yml",
        RuleOrigin::BuiltinSigmaHq,
        include_str!("../rules/sigmahq/web_path_traversal_exploitation_attempt.yml"),
    ),
    (
        "sigmahq/web_source_code_enumeration.yml",
        RuleOrigin::BuiltinSigmaHq,
        include_str!("../rules/sigmahq/web_source_code_enumeration.yml"),
    ),
    (
        "sigmahq/web_sql_injection_in_access_logs.yml",
        RuleOrigin::BuiltinSigmaHq,
        include_str!("../rules/sigmahq/web_sql_injection_in_access_logs.yml"),
    ),
    (
        "sigmahq/web_ssti_in_access_logs.yml",
        RuleOrigin::BuiltinSigmaHq,
        include_str!("../rules/sigmahq/web_ssti_in_access_logs.yml"),
    ),
    (
        "sigmahq/web_susp_useragents.yml",
        RuleOrigin::BuiltinSigmaHq,
        include_str!("../rules/sigmahq/web_susp_useragents.yml"),
    ),
    (
        "sigmahq/web_susp_windows_path_uri.yml",
        RuleOrigin::BuiltinSigmaHq,
        include_str!("../rules/sigmahq/web_susp_windows_path_uri.yml"),
    ),
    (
        "sigmahq/web_webshell_regeorg.yml",
        RuleOrigin::BuiltinSigmaHq,
        include_str!("../rules/sigmahq/web_webshell_regeorg.yml"),
    ),
    (
        "sigmahq/web_win_webshells_in_access_logs.yml",
        RuleOrigin::BuiltinSigmaHq,
        include_str!("../rules/sigmahq/web_win_webshells_in_access_logs.yml"),
    ),
    (
        "sigmahq/web_xss_in_access_logs.yml",
        RuleOrigin::BuiltinSigmaHq,
        include_str!("../rules/sigmahq/web_xss_in_access_logs.yml"),
    ),
];
