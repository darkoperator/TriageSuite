//! Deleted-record recovery (parent Task 23, Task 2) over the capture hives,
//! against what RECmd 2026.10.1 prints with its default `--recover true`.
//! Each test needs one specific host's evidence, so none is a sweep.

use std::path::{Path, PathBuf};

use notatin::cell_key_node::CellKeyNode;
use notatin::cell_key_value::{CellKeyValue, CellKeyValueDataTypes};
use notatin::cell_value::CellValue;
use triage_core::timestamp::dt_to_iso8601;
use triage_registry::deleted::{RecoveredContent, RecoveredKey, Recovery};
use triage_registry::value::{content_from_raw, render_value_data, value_bytes, value_content};
use triage_registry::{
    log_siblings, search_subtree, HitType, Hive, Matcher, SearchHit, SearchTargets,
};
use triage_testkit::skip_if_missing;

const STCL1: &str = "Collection-STCL1_umbralabs_dev-2026-03-11T21_20_14Z";
const DESKTOP: &str = "Collection-DESKTOP-OA8SHHC-2026-03-12T22_54_56Z";

fn capture(host: &str, rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test captures")
        .join(host)
        .join("uploads/auto/C%3A")
        .join(rel)
}

/// The hive at `path` opened with its logs, as RECmd opens it, or `None`
/// when the capture is not there (and skipping is allowed).
fn open(path: &Path, what: &str) -> Option<Hive> {
    if skip_if_missing(path, what) {
        return None;
    }
    Some(Hive::open(path, &log_siblings(path), false).expect("open capture hive"))
}

/// A live key's offset in the hive cell-offset form recovery is keyed by.
fn live_offset(hive: &mut Hive, path: &str) -> u32 {
    let key = hive
        .get_key(path)
        .unwrap_or_else(|| panic!("live key {path}"));
    u32::try_from(key.file_offset_absolute - 4096).expect("offset")
}

fn names(keys: &[RecoveredKey]) -> Vec<&str> {
    keys.iter().map(|k| k.name.as_str()).collect()
}

#[test]
fn stcl1_localadmin_recovers_what_recmd_prints() {
    let path = capture(STCL1, "Users/localadmin/NTUSER.DAT");
    let Some(mut hive) = open(&path, "STCL1 localadmin NTUSER.DAT") else {
        return;
    };
    let logs = hive.logs_applied().to_vec();
    let r = Recovery::build(&mut hive);

    let environment = live_offset(&mut hive, "Environment");
    let extra = r.extra_values(environment);
    let consumer = extra
        .iter()
        .find(|v| v.name == "OneDriveConsumer")
        .unwrap_or_else(|| panic!("OneDriveConsumer in {extra:?} (logs {logs:?})"));
    assert_eq!(consumer.value_type(), "RegExpandSz");
    assert_eq!(
        consumer.content(),
        RecoveredContent::Value(CellValue::String(r"C:\Users\localadmin\OneDrive".into())),
        "logs {logs:?}"
    );

    let hosts = live_offset(&mut hive, r"SOFTWARE\Google\Chrome\NativeMessagingHosts");
    let deleted = r.deleted_sub_keys(hosts);
    let provider = deleted
        .iter()
        .find(|k| k.name == "com.microsoft.onedrive.nucleus.auth.provider")
        .unwrap_or_else(|| panic!("provider in {:?} (logs {logs:?})", names(deleted)));
    assert_eq!(
        provider.last_write().map(dt_to_iso8601).as_deref(),
        Some("2023-03-15T15:41:19.9447154Z"),
        "logs {logs:?}"
    );

    let uninstall = live_offset(
        &mut hive,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    );
    let deleted = r.deleted_sub_keys(uninstall);
    assert!(
        names(deleted).contains(&"OneDriveSetup.exe"),
        "{:?} (logs {logs:?})",
        names(deleted)
    );
}

#[test]
fn desktop_software_recovers_the_five_deleted_run_keys() {
    let path = capture(DESKTOP, "Windows/System32/config/SOFTWARE");
    let Some(mut hive) = open(&path, "DESKTOP SOFTWARE") else {
        return;
    };
    let r = Recovery::build(&mut hive);
    // `\<root name>\rest` -> `rest`, folded.
    let stripped: Vec<String> = r
        .paths()
        .map(|p| {
            p.trim_start_matches('\\')
                .split_once('\\')
                .map_or("", |(_, rest)| rest)
                .to_lowercase()
        })
        .collect();
    let store = r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\S-1-5-21-2045929730-4291864563-4095200145-1001";
    let mut expected = Vec::new();
    for package in [
        "Microsoft.MicrosoftSolitaireCollection_4.19.5100.0_neutral_~_8wekyb3d8bbwe",
        "Microsoft.WindowsStore_22405.1401.5.0_neutral_~_8wekyb3d8bbwe",
    ] {
        for arch in ["x64", "x86"] {
            expected.push(format!(
                r"{store}\{package}\Microsoft.NET.Native.Runtime.2.2_2.2.28604.0_{arch}__8wekyb3d8bbwe"
            ));
        }
    }
    expected.push(r"Classes\ImeCommonAPIClassFactory1041\shell\runas".to_string());
    for want in expected {
        assert!(
            stripped.contains(&want.to_lowercase()),
            "{want} not recovered ({} paths)",
            stripped.len()
        );
    }
}

/// `value_content` as Task 18 wrote it, over notatin's own `get_content`:
/// the oracle `content_from_raw` is checked against. (`value_content` now
/// calls `content_from_raw`, so comparing the two would prove nothing.)
fn notatin_content(v: &CellKeyValue) -> CellValue {
    use CellKeyValueDataTypes as T;
    let size = v.detail.data_size_raw();
    let len = size & 0x7FFF_FFFF;
    let resident = size & 0x8000_0000 != 0;
    let bytes = value_bytes(v);
    match v.data_type {
        T::REG_DWORD => CellValue::U32(match bytes.get(..4) {
            Some(b) if len == 4 => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            _ => 0,
        }),
        T::REG_DWORD_BIG_ENDIAN => CellValue::U32(
            bytes
                .iter()
                .take(4)
                .fold(0u32, |acc, &b| (acc << 8) | u32::from(b)),
        ),
        _ if resident && len > 4 => CellValue::Binary(bytes),
        T::REG_QWORD => CellValue::U64(match bytes.get(..8) {
            Some(b) if len == 8 => u64::from_le_bytes(b.try_into().expect("8 bytes")),
            _ => 0,
        }),
        _ => v.get_content().0,
    }
}

/// Every value of the tree under `key`, preorder.
fn every_value(hive: &mut Hive, key: CellKeyNode, each: &mut impl FnMut(&str, &CellKeyValue)) {
    let mut stack = vec![key];
    while let Some(mut key) = stack.pop() {
        for v in key.value_iter() {
            each(&key.path, &v);
        }
        stack.extend(hive.sub_keys(&mut key));
    }
}

#[test]
fn content_from_raw_agrees_with_value_content_on_every_live_value() {
    for (host, rel) in [
        (DESKTOP, "Windows/System32/config/SOFTWARE"),
        (STCL1, "Users/localadmin/NTUSER.DAT"),
    ] {
        let path = capture(host, rel);
        let Some(mut hive) = open(&path, rel) else {
            continue;
        };
        let root = hive.root().expect("root");
        let mut seen = 0usize;
        let mut wrong = Vec::new();
        every_value(&mut hive, root, &mut |key, v| {
            seen += 1;
            let (t, size) = (v.detail.data_type_raw(), v.detail.data_size_raw());
            let ours = content_from_raw(t, size, &value_bytes(v));
            let oracle = notatin_content(v);
            // The string types follow Registry's `ValueData`, not notatin
            // (final review I4: 720 changed values on the captures agree
            // with RECmd 2026.10.1, and `strings_follow_registry_value_data`
            // pins the rule), so notatin is no oracle for them: only the
            // live and raw paths must agree.
            let is_string = matches!(t & 0x0FFF, 1 | 2 | 6 | 7);
            let differs = if is_string {
                ours != value_content(v)
            } else {
                ours != oracle || value_content(v) != oracle
            };
            if differs && wrong.len() < 10 {
                wrong.push(format!(
                    "{key} {} type {t:#x} size {size:#x}: {ours:?} != {oracle:?}",
                    v.get_pretty_name()
                ));
            }
        });
        assert!(seen > 1000, "{rel}: only {seen} values");
        assert!(wrong.is_empty(), "{host} {rel}: {wrong:#?}");
    }
}

/// Final review I4, against RECmd 2026.10.1: DESKTOP's
/// `Microsoft\Wbem\CIMOM\Autorecover MOFs` REG_MULTI_SZ starts with a NUL,
/// so notatin read an empty list; Registry splits the data before the
/// first double NUL and joins it with spaces, so RECmd prints 15830
/// characters starting with a space.
#[test]
fn multi_sz_with_a_leading_nul_renders_as_recmd_does() {
    let path = capture(DESKTOP, "Windows/System32/config/SOFTWARE");
    let Some(mut hive) = open(&path, "DESKTOP SOFTWARE") else {
        return;
    };
    let key = hive.get_key(r"Microsoft\Wbem\CIMOM").expect("CIMOM key");
    let v = key
        .value_iter()
        .find(|v| v.get_pretty_name() == "Autorecover MOFs")
        .expect("Autorecover MOFs");
    let data = render_value_data(&value_content(&v));
    assert_eq!(data.chars().count(), 15830);
    assert!(data.starts_with(r" %ProgramFiles%\windows defender\clientwmiinstall.mof "));
    assert!(data.ends_with(
        r"DATA\MICROSOFT\WINDOWS DEFENDER\PLATFORM\4.18.24060.7-0\PROTECTIONMANAGEMENT.MOF"
    ));
}

/// Ruling A (used by Task 3): RECmd's UserAccounts row for the deleted
/// user `defaultuser0` comes from a deleted `Users` subkey (RID 0x3E8) and
/// its deleted `Names` entry, whose `(default)` type field is the RID.
#[test]
fn desktop_sam_recovers_the_deleted_user_and_its_names_entry() {
    let path = capture(DESKTOP, "Windows/System32/config/SAM");
    let Some(mut hive) = open(&path, "DESKTOP SAM") else {
        return;
    };
    let r = Recovery::build(&mut hive);

    let users = live_offset(&mut hive, r"SAM\Domains\Account\Users");
    let deleted = r.deleted_sub_keys(users);
    assert_eq!(names(deleted), ["000003E8"]);
    let user = &deleted[0];
    assert_eq!(user.path, r"\ROOT\SAM\Domains\Account\Users\000003E8");
    let values: Vec<&str> = user.values.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(
        values,
        ["F", "V", "ForcePasswordReset", "SupplementalCredentials"]
    );
    let v = user.values.iter().find(|v| v.name == "V").expect("V");
    let name: Vec<u8> = "defaultuser0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(
        v.raw().windows(name.len()).any(|w| w == name.as_slice()),
        "V names defaultuser0"
    );

    let names_key = live_offset(&mut hive, r"SAM\Domains\Account\Users\Names");
    let deleted = r.deleted_sub_keys(names_key);
    assert_eq!(names(deleted), ["defaultuser0"]);
    let entry = &deleted[0].values;
    assert_eq!(entry.len(), 1);
    assert_eq!(entry[0].name, "(default)");
    assert_eq!(entry[0].data_type_raw, 0x3E8);
    assert!(r
        .by_path(r"\ROOT\SAM\Domains\Account\Users\Names\defaultuser0")
        .is_some());
}

// Search over the recovered tree (Task 4), against RECmd 2026.10.1's
// console hit list at its default `--recover true`.
// ---------------------------------------------------------------------------

/// `hive` with its recovery overlay attached, as RETriage searches it.
fn attached(mut hive: Hive) -> Hive {
    let r = Recovery::build(&mut hive);
    hive.attach_recovery(std::sync::Arc::new(r));
    hive
}

/// `\<root name>\rest` -> `rest`, as RECmd's `StripRootKeyNameFromKeyPath`.
fn strip_root(path: &str) -> &str {
    path.trim_start_matches('\\')
        .split_once('\\')
        .map_or("", |(_, rest)| rest)
}

fn search(hive: &mut Hive, needle: &str, targets: SearchTargets) -> Vec<SearchHit> {
    let root = hive.root().expect("root");
    search_subtree(hive, root, &Matcher::new(needle, false, false), targets, 0)
}

/// RECmd `--sk Run` over DESKTOP SOFTWARE: 636 hits without recovery, 641
/// with it, the five extra being these deleted keys.
#[test]
fn desktop_software_sk_run_hits_the_five_deleted_keys() {
    let path = capture(DESKTOP, "Windows/System32/config/SOFTWARE");
    let Some(hive) = open(&path, "DESKTOP SOFTWARE") else {
        return;
    };
    let mut hive = attached(hive);
    let hits = search(&mut hive, "Run", SearchTargets::keys());
    let mut deleted: Vec<String> = hits
        .iter()
        .filter(|h| h.deleted)
        .map(|h| strip_root(&h.key_path).to_lowercase())
        .collect();
    deleted.sort();

    let store = r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\S-1-5-21-2045929730-4291864563-4095200145-1001";
    let mut expected = vec![r"Classes\ImeCommonAPIClassFactory1041\shell\runas".to_lowercase()];
    for package in [
        "Microsoft.MicrosoftSolitaireCollection_4.19.5100.0_neutral_~_8wekyb3d8bbwe",
        "Microsoft.WindowsStore_22405.1401.5.0_neutral_~_8wekyb3d8bbwe",
    ] {
        for arch in ["x64", "x86"] {
            expected.push(
                format!(
                    r"{store}\{package}\Microsoft.NET.Native.Runtime.2.2_2.2.28604.0_{arch}__8wekyb3d8bbwe"
                )
                .to_lowercase(),
            );
        }
    }
    expected.sort();
    assert_eq!(deleted, expected);
    assert!(hits
        .iter()
        .all(|h| h.hit_type == HitType::KeyName && h.value_name.is_empty()));
    assert_eq!(hits.len(), 641, "RECmd's hit count with recovery");
}

/// RECmd `--sv OneDriveConsumer` over STCL1 localadmin NTUSER.DAT: no hit
/// without recovery, one with it, on the live `Environment` key's extra
/// value (`Deleted: False`, the key's flag).
#[test]
fn stcl1_localadmin_sv_onedriveconsumer_hits_environment() {
    let path = capture(STCL1, "Users/localadmin/NTUSER.DAT");
    let Some(hive) = open(&path, "STCL1 localadmin NTUSER.DAT") else {
        return;
    };
    let mut hive = attached(hive);
    let hits = search(&mut hive, "OneDriveConsumer", SearchTargets::value_names());
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].hit_type, HitType::ValueName);
    assert_eq!(strip_root(&hits[0].key_path), "Environment");
    assert_eq!(hits[0].value_name, "OneDriveConsumer");
    assert!(!hits[0].deleted);
}
