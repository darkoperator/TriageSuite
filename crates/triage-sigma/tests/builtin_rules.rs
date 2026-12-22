//! Each bundled rule against a request it must report and one, differing in a
//! single respect, that it must not.

use std::sync::LazyLock;

use triage_sigma::{load, Event, FieldKey, FieldValue, RuleSet, RuleSetOptions};

static RULES: LazyLock<RuleSet> =
    LazyLock::new(|| load(&RuleSetOptions::default()).expect("built-in rules load"));

/// A request as IIS logs it. An empty field is logged as `-`.
#[derive(Clone)]
struct TestEvent {
    method: &'static str,
    query: &'static str,
    user_agent: &'static str,
    referer: &'static str,
    status: i64,
    line: String,
}

impl TestEvent {
    fn new(method: &'static str, query: &'static str) -> Self {
        TestEvent {
            method,
            query,
            user_agent: "Mozilla/5.0",
            referer: "https://www.example.com/",
            status: 200,
            line: String::new(),
        }
        .logged()
    }

    fn get(query: &'static str) -> Self {
        Self::new("GET", query)
    }

    fn method(mut self, method: &'static str) -> Self {
        self.method = method;
        self.logged()
    }

    fn status(mut self, status: i64) -> Self {
        self.status = status;
        self.logged()
    }

    fn user_agent(mut self, user_agent: &'static str) -> Self {
        self.user_agent = user_agent;
        self.logged()
    }

    fn referer(mut self, referer: &'static str) -> Self {
        self.referer = referer;
        self.logged()
    }

    fn logged(mut self) -> Self {
        let dash = |value: &'static str| if value.is_empty() { "-" } else { value };
        self.line = format!(
            "2026-01-02 03:04:05 192.0.2.10 {} /app/default.aspx {} 443 - 198.51.100.7 {} {} {} 0 0 15",
            self.method,
            dash(self.query),
            dash(self.user_agent),
            dash(self.referer),
            self.status,
        );
        self
    }
}

impl Event for TestEvent {
    fn field(&self, key: &FieldKey) -> Option<FieldValue<'_>> {
        let text = match key {
            FieldKey::CsMethod => self.method,
            FieldKey::CsUriStem => "/app/default.aspx",
            FieldKey::CsUriQuery => self.query,
            FieldKey::CsUserAgent => self.user_agent,
            FieldKey::CsReferer => self.referer,
            FieldKey::ScStatus => return Some(FieldValue::Int(self.status)),
            _ => return None,
        };
        (!text.is_empty()).then_some(FieldValue::Str(text))
    }

    fn raw_line(&self) -> &str {
        &self.line
    }
}

/// Whether the rule with this title reports the event.
fn fires(title: &str, event: &TestEvent) -> bool {
    assert!(
        RULES.rules.iter().any(|rule| rule.meta.title == title),
        "no rule is titled `{title}`"
    );
    RULES
        .evaluate(event)
        .any(|(rule, _)| rule.meta.title == title)
}

#[track_caller]
fn assert_fires(title: &str, event: &TestEvent) {
    assert!(fires(title, event), "`{title}` misses {}", event.line);
}

#[track_caller]
fn assert_silent(title: &str, event: &TestEvent) {
    assert!(!fires(title, event), "`{title}` reports {}", event.line);
}

const F5: &str = "F5 BIG-IP iControl Rest API Command Execution - Webserver";

#[test]
fn sigmahq_web_f5_tm_utility_bash_api_request_fires() {
    assert_fires(F5, &TestEvent::new("POST", "/mgmt/tm/util/bash"));
}

#[test]
fn sigmahq_web_f5_tm_utility_bash_api_request_near_miss() {
    assert_silent(F5, &TestEvent::get("/mgmt/tm/util/bash"));
    assert_silent(F5, &TestEvent::new("POST", "/mgmt/tm/util/bash/x"));
}

const SHORTNAME: &str = "Successful IIS Shortname Fuzzing Scan";

#[test]
fn sigmahq_web_iis_tilt_shortname_scan_fires() {
    assert_fires(SHORTNAME, &TestEvent::get("/*~1*/a.aspx"));
    let options = TestEvent::new("OPTIONS", "/*~1*/a.aspx").status(301);
    assert_fires(SHORTNAME, &options);
}

#[test]
fn sigmahq_web_iis_tilt_shortname_scan_near_miss() {
    assert_silent(SHORTNAME, &TestEvent::get("/*~1*/a.aspx").status(404));
    assert_silent(SHORTNAME, &TestEvent::get("/*~2*/a.aspx"));
}

const JAVA: &str = "Java Payload Strings";

#[test]
fn sigmahq_web_java_payload_in_access_logs_fires() {
    assert_fires(JAVA, &TestEvent::get("/%24%7B%28%23a%3D%40x"));
    assert_fires(JAVA, &TestEvent::get("x=getRuntime().exec('id')"));
}

#[test]
fn sigmahq_web_java_payload_in_access_logs_near_miss() {
    assert_silent(JAVA, &TestEvent::get("x=getRuntime().exit(0)"));
}

const JNDI: &str = "JNDIExploit Pattern";

#[test]
fn sigmahq_web_jndi_exploit_fires() {
    let event = TestEvent::get("x=ldap://192.0.2.1:1389/Basic/Command/Base64/aWQ=");
    assert_fires(JNDI, &event);
}

#[test]
fn sigmahq_web_jndi_exploit_near_miss() {
    let event = TestEvent::get("x=ldap://192.0.2.1:1389/Basic/Command/aWQ=");
    assert_silent(JNDI, &event);
}

const TRAVERSAL: &str = "Path Traversal Exploitation Attempts";

#[test]
fn sigmahq_web_path_traversal_exploitation_attempt_fires() {
    assert_fires(TRAVERSAL, &TestEvent::get("f=../../../etc/passwd"));
    assert_fires(TRAVERSAL, &TestEvent::get("f=%2e%2e/%2e%2e/%2e%2e/etc/x"));
}

#[test]
fn sigmahq_web_path_traversal_exploitation_attempt_near_miss() {
    assert_silent(TRAVERSAL, &TestEvent::get("f=../../etc/passwd"));
}

const SOURCE_CODE: &str = "Source Code Enumeration Detection by Keyword";

#[test]
fn sigmahq_web_source_code_enumeration_fires() {
    assert_fires(SOURCE_CODE, &TestEvent::get("f=/.git/config"));
}

#[test]
fn sigmahq_web_source_code_enumeration_near_miss() {
    assert_silent(SOURCE_CODE, &TestEvent::get("f=/.gitignore"));
}

const SQLI: &str = "SQL Injection Strings In URI";

#[test]
fn sigmahq_web_sql_injection_in_access_logs_fires() {
    assert_fires(SQLI, &TestEvent::get("id=1%20UNION%20SELECT%202"));
    // `\*` in the rule is a literal asterisk.
    assert_fires(SQLI, &TestEvent::get("q=1%20select%20*%20from%20t"));
}

#[test]
fn sigmahq_web_sql_injection_in_access_logs_near_miss() {
    let event = TestEvent::get("id=1%20UNION%20SELECT%202");
    assert_silent(SQLI, &event.clone().status(404));
    assert_silent(SQLI, &event.method("POST"));
    assert_silent(SQLI, &TestEvent::get("q=1%20select%20a%20from%20t"));
}

const SSTI: &str = "Server Side Template Injection Strings";

#[test]
fn sigmahq_web_ssti_in_access_logs_fires() {
    assert_fires(SSTI, &TestEvent::get("name={{7*7}}"));
}

#[test]
fn sigmahq_web_ssti_in_access_logs_near_miss() {
    assert_silent(SSTI, &TestEvent::get("name={{7*7}}").status(404));
    assert_silent(SSTI, &TestEvent::get("name={7*7}"));
}

const RECON: &str = "Suspicious User-Agents Related To Recon Tools";

#[test]
fn sigmahq_web_susp_useragents_fires() {
    let event = TestEvent::get("id=1").user_agent("sqlmap/1.8#stable+(https://sqlmap.org)");
    assert_fires(RECON, &event);
}

#[test]
fn sigmahq_web_susp_useragents_near_miss() {
    // The tool's name anywhere but in the user agent.
    assert_silent(RECON, &TestEvent::get("q=sqlmap/1.8"));
}

const WINDOWS_PATH: &str = "Suspicious Windows Strings In URI";

#[test]
fn sigmahq_web_susp_windows_path_uri_fires() {
    assert_fires(WINDOWS_PATH, &TestEvent::get("f=C:/Windows/win.ini"));
    assert_fires(WINDOWS_PATH, &TestEvent::get("f=C%3A%5CUsers%5Ca"));
}

#[test]
fn sigmahq_web_susp_windows_path_uri_near_miss() {
    assert_silent(WINDOWS_PATH, &TestEvent::get("f=D:/Windows/win.ini"));
}

const REGEORG: &str = "Webshell ReGeorg Detection Via Web Logs";

fn regeorg() -> TestEvent {
    TestEvent::new("POST", "cmd=connect&target=192.0.2.1&port=3389")
        .user_agent("")
        .referer("")
}

#[test]
fn sigmahq_web_webshell_regeorg_fires() {
    assert_fires(REGEORG, &regeorg());
}

#[test]
fn sigmahq_web_webshell_regeorg_near_miss() {
    assert_silent(REGEORG, &regeorg().user_agent("Mozilla/5.0"));
    assert_silent(REGEORG, &regeorg().referer("https://www.example.com/"));
    assert_silent(REGEORG, &regeorg().method("GET"));
}

const WEBSHELL: &str = "Windows Webshell Strings";

#[test]
fn sigmahq_web_win_webshells_in_access_logs_fires() {
    assert_fires(WEBSHELL, &TestEvent::get("c=whoami"));
    assert_fires(WEBSHELL, &TestEvent::get("c=cmd+/c+dir"));
}

#[test]
fn sigmahq_web_win_webshells_in_access_logs_near_miss() {
    assert_silent(WEBSHELL, &TestEvent::new("POST", "c=whoami"));
    assert_silent(WEBSHELL, &TestEvent::get("c=who"));
}

const XSS: &str = "Cross Site Scripting Strings";

#[test]
fn sigmahq_web_xss_in_access_logs_fires() {
    assert_fires(XSS, &TestEvent::get("q=<script>alert(1)</script>"));
    assert_fires(XSS, &TestEvent::get("q=%3Cscript%3Ealert(1)"));
}

#[test]
fn sigmahq_web_xss_in_access_logs_near_miss() {
    let event = TestEvent::get("q=<script>alert(1)</script>");
    assert_silent(XSS, &event.status(404));
    assert_silent(XSS, &TestEvent::get("q=script"));
}
