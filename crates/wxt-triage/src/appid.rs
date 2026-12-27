//! Decode the JSON-bearing columns WxTCmd 2026.10 interprets
//! (`ActivitiesCache.cs`):
//! * `AppId` — a JSON array of `{application, platform}` -> the Executable.
//! * `Payload` — a JSON object -> DisplayText, ContentInfo, DevicePlatform,
//!   TimeZone.
//! * `ClipboardPayload` — a JSON array of `{content, formatName}` -> the text.
//!
//! Property names match in any case, and a value that is not a string is
//! rendered as its JSON text, as WxTCmd's `Property` helper does.

use base64::Engine;
use serde_json::{Map, Value};

/// A property by name, any case; the JSON text when it is not a string;
/// `None` when absent or null.
fn property(obj: &Map<String, Value>, name: &str) -> Option<String> {
    let (_, v) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(name))?;
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

/// `{known folder GUID}\rest` with the GUID replaced by the folder's name, or
/// `None` when there is none or it is unknown (WxTCmd `MapGuidPrefix`).
pub fn map_guid_prefix(path: &str) -> Option<String> {
    if !path.starts_with('{') {
        return None;
    }
    let mut segs: Vec<&str> = path.split('\\').collect();
    let name = triage_guidmap::description_for(segs[0])?;
    segs[0] = name;
    Some(segs.join("\\"))
}

/// The Executable from an `AppId` JSON array: the `windows_win32` /
/// `x_exe_path` entry, else the `windows_universal` one, else the first
/// (platforms compared in any case; entries that are not objects skipped). A
/// known folder GUID at its start is replaced by the folder's name. Empty on
/// anything that is not such an array. Activity and ActivityOperation share
/// this rule in 2026.10.
pub fn executable_from_appid(app_id_json: &str) -> String {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(app_id_json) else {
        return String::new();
    };
    let apps: Vec<(String, String)> = items
        .iter()
        .filter_map(Value::as_object)
        .map(|o| {
            (
                property(o, "platform").unwrap_or_default(),
                property(o, "application").unwrap_or_default(),
            )
        })
        .collect();
    let Some(first) = apps.first() else {
        return String::new();
    };
    let app = apps
        .iter()
        .find(|(p, _)| {
            p.eq_ignore_ascii_case("windows_win32") || p.eq_ignore_ascii_case("x_exe_path")
        })
        .or_else(|| {
            apps.iter()
                .find(|(p, _)| p.eq_ignore_ascii_case("windows_universal"))
        })
        .unwrap_or(first);
    map_guid_prefix(&app.1).unwrap_or_else(|| app.1.clone())
}

/// The DisplayText / ContentInfo / DevicePlatform / TimeZone derived from a
/// payload, plus the payload as rendered: itself when it is JSON-looking,
/// `(Binary data)` when it is anything else, empty when empty.
pub struct DecodedPayload {
    pub rendered_payload: String,
    pub display_text: String,
    pub content_info: String,
    pub device_platform: String,
    pub time_zone: String,
}

/// Parse a payload exactly as WxTCmd 2026.10 `ReadPayload` does.
pub fn decode_payload(payload: &str) -> DecodedPayload {
    let mut d = DecodedPayload {
        rendered_payload: String::new(),
        display_text: String::new(),
        content_info: String::new(),
        device_platform: String::new(),
        time_zone: String::new(),
    };
    if !payload.starts_with('{') {
        if !payload.is_empty() {
            d.rendered_payload = "(Binary data)".to_string();
        }
        return d;
    }
    d.rendered_payload = payload.to_string();
    // Not JSON, or not an object: the fields stay empty and the text is kept.
    let Ok(Value::Object(json)) = serde_json::from_str::<Value>(payload) else {
        return d;
    };
    d.time_zone = property(&json, "userTimezone").unwrap_or_default();
    d.device_platform = property(&json, "devicePlatform").unwrap_or_default();
    d.display_text = property(&json, "displayText").unwrap_or_default();

    let description = property(&json, "description");
    let content_uri = property(&json, "contentUri");
    if content_uri.is_some() || description.is_some() {
        if let Some(app) = property(&json, "appDisplayName").filter(|a| !a.is_empty()) {
            d.display_text = format!("{} ({app})", d.display_text);
        }
        let description = description.unwrap_or_default();
        let uri = content_uri
            .map(|u| decode_content_uri(&u))
            .unwrap_or_default();
        d.content_info = if uri.is_empty() {
            description
        } else {
            format!("{description} ({uri})")
        };
    }
    d
}

/// URL-decoded; a known folder GUID right after `file:` (or `file:///`) is
/// replaced by the folder's name (WxTCmd `ContentUri`).
fn decode_content_uri(content_uri: &str) -> String {
    let uri = url_decode(content_uri);
    known_folder_uri(&uri).unwrap_or(uri)
}

/// `^(file:(?:///)?)\{([0-9a-fA-F-]{36})\}(.*)$` with a mapped GUID.
fn known_folder_uri(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("file:")?;
    let (scheme, braced) = match rest.strip_prefix("///") {
        Some(r) if r.starts_with('{') => ("file:///", r),
        _ => ("file:", rest),
    };
    let inner = braced.strip_prefix('{')?;
    let guid = inner.get(..36)?;
    if !guid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return None;
    }
    let tail = inner.get(36..)?.strip_prefix('}')?;
    let name = triage_guidmap::description_for(guid)?;
    Some(format!("{scheme}{name}{tail}"))
}

/// .NET `WebUtility.UrlDecode`: `+` is a space, `%XX` a byte; the bytes are
/// read as UTF-8, an invalid sequence becoming U+FFFD.
fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                let hex = |b: u8| (b as char).to_digit(16);
                match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                        continue;
                    }
                    _ => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The text in a ClipboardPayload (WxTCmd `ClipboardText`): a JSON array of
/// `{"content": base64, "formatName": ...}`; the content of the text formats
/// (or of entries with no format) that is valid UTF-8, trailing NULs trimmed,
/// joined with ` | `. Empty for anything else.
pub fn clipboard_text(clipboard_payload: &str) -> String {
    if !clipboard_payload.trim_start().starts_with('[') {
        return String::new();
    }
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(clipboard_payload) else {
        return String::new();
    };
    let mut texts = Vec::new();
    for item in items.iter().filter_map(Value::as_object) {
        let format = property(item, "formatName");
        let Some(content) = property(item, "content").filter(|c| !c.is_empty()) else {
            continue;
        };
        if format.is_some_and(|f| !f.to_ascii_lowercase().contains("text")) {
            continue;
        }
        // Convert.FromBase64String ignores whitespace.
        let compact: String = content.chars().filter(|c| !c.is_whitespace()).collect();
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(compact) else {
            continue;
        };
        if let Ok(text) = std::str::from_utf8(&bytes) {
            texts.push(text.trim_end_matches('\0').to_string());
        }
    }
    texts.join(" | ")
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_prefers_win32_platform() {
        let j = r#"[{"Application":"firefox.exe","Platform":"windows_universal"},
                    {"Application":"C:\\app\\foo.exe","Platform":"windows_win32"}]"#;
        assert_eq!(executable_from_appid(j), "C:\\app\\foo.exe");
    }

    #[test]
    fn executable_falls_back_to_first_when_no_preferred() {
        let j = r#"[{"Application":"only.exe","Platform":"some_other"}]"#;
        assert_eq!(executable_from_appid(j), "only.exe");
    }

    #[test]
    fn executable_empty_on_bad_json() {
        assert_eq!(executable_from_appid("not json"), "");
        assert_eq!(executable_from_appid("[]"), "");
        assert_eq!(executable_from_appid(r#"{"application":"a.exe"}"#), "");
    }

    #[test]
    fn executable_matches_keys_and_platforms_in_any_case() {
        let j = r#"[{"APPLICATION":"u.exe","platform":"windows_universal"},
                    {"application":"C:\\a.exe","PLATFORM":"Windows_Win32"}]"#;
        assert_eq!(executable_from_appid(j), "C:\\a.exe");
    }

    #[test]
    fn executable_skips_non_objects_and_tolerates_missing_keys() {
        assert_eq!(
            executable_from_appid(r#"[1, {"application":"x.exe"}]"#),
            "x.exe"
        );
    }

    #[test]
    fn payload_binary_when_not_json() {
        let d = decode_payload("AAAAraw bytes");
        assert_eq!(d.rendered_payload, "(Binary data)");
        assert_eq!(d.display_text, "");
    }

    #[test]
    fn an_empty_payload_is_empty_not_binary() {
        assert_eq!(decode_payload("").rendered_payload, "");
    }

    #[test]
    fn display_text_gets_the_app_name_only_when_there_is_one() {
        let d = decode_payload(
            r#"{"displayText":"Doc","description":"open","contentUri":"file:///C:/x"}"#,
        );
        assert_eq!(d.display_text, "Doc");
        assert_eq!(d.content_info, "open (file:///C:/x)");
    }

    #[test]
    fn content_info_is_the_description_alone_without_a_uri() {
        let d =
            decode_payload(r#"{"displayText":"Doc","appDisplayName":"Word","description":"open"}"#);
        assert_eq!(d.display_text, "Doc (Word)");
        assert_eq!(d.content_info, "open");
    }

    #[test]
    fn a_known_folder_uri_is_named_whatever_its_length() {
        let d = decode_payload(
            r#"{"description":"d","contentUri":"file:///{FDD39AD0-238F-46AF-ADB4-6C85480369C7}/a/b.docx"}"#,
        );
        assert_eq!(d.content_info, "d (file:///Personal/a/b.docx)");
        let d = decode_payload(
            r#"{"description":"d","contentUri":"file:{374DE290-123F-4565-9164-39C4925E467B}\\x.zip"}"#,
        );
        assert_eq!(d.content_info, "d (file:Downloads\\x.zip)");
        // Unmapped: left as decoded.
        let d = decode_payload(
            r#"{"description":"d","contentUri":"file:///{00000000-0000-0000-0000-00000000abcd}/x"}"#,
        );
        assert_eq!(
            d.content_info,
            "d (file:///{00000000-0000-0000-0000-00000000abcd}/x)"
        );
    }

    #[test]
    fn content_uri_is_url_decoded_with_plus_as_space() {
        let d = decode_payload(r#"{"description":"d","contentUri":"file:///C:/a+b%20c%C3%A9"}"#);
        assert_eq!(d.content_info, "d (file:///C:/a b cé)");
    }

    #[test]
    fn payload_keys_match_in_any_case_and_non_strings_render_as_json() {
        let d = decode_payload(r#"{"DISPLAYTEXT":5,"UserTimezone":"UTC"}"#);
        assert_eq!(d.display_text, "5");
        assert_eq!(d.time_zone, "UTC");
    }

    #[test]
    fn clipboard_text_joins_the_utf8_text_formats() {
        // "hello" (Text), "world" (Bitmap: skipped), "world\0" (no format: kept,
        // NUL trimmed), 0xFF (not UTF-8: skipped), not base64 (skipped).
        let p = r#"[{"content":"aGVsbG8=","formatName":"Text"},
                    {"content":"d29ybGQ=","formatName":"Bitmap"},
                    {"content":"d29ybGQA"},
                    {"content":"/w==","formatName":"text"},
                    {"content":"!!","formatName":"Text"}, 7]"#;
        assert_eq!(clipboard_text(p), "hello | world");
        assert_eq!(clipboard_text(""), "");
        assert_eq!(clipboard_text(r#"{"content":"aGVsbG8="}"#), "");
        assert_eq!(clipboard_text("[not json"), "");
    }

    #[test]
    fn payload_json_extracts_fields() {
        let p = r#"{"displayText":"My Doc","devicePlatform":"Windows","userTimezone":"America/New_York"}"#;
        let d = decode_payload(p);
        assert_eq!(d.rendered_payload, p);
        assert_eq!(d.display_text, "My Doc");
        assert_eq!(d.device_platform, "Windows");
        assert_eq!(d.time_zone, "America/New_York");
        assert_eq!(d.content_info, "");
    }

    #[test]
    fn payload_with_content_uri_builds_content_info_and_displaytext() {
        let p = r#"{"displayText":"Doc","appDisplayName":"Word","description":"open",
                    "contentUri":"file:///C:/x.docx"}"#;
        let d = decode_payload(p);
        assert_eq!(d.display_text, "Doc (Word)");
        assert_eq!(d.content_info, "open (file:///C:/x.docx)");
    }

    #[test]
    fn content_uri_with_multibyte_does_not_panic() {
        let p = r#"{"description":"d","contentUri":"ééé{6D809377-6AF0-444B-8957-A3773F02200E}/x"}"#;
        let d = decode_payload(p);
        assert_eq!(
            d.content_info,
            "d (ééé{6D809377-6AF0-444B-8957-A3773F02200E}/x)"
        );
    }
}
