//! Port of RegistryPlugin.SAM 2026.10 (UserAccounts.cs + UserOut.cs): the
//! local accounts under SAM `Domains\Account\Users`, with their `F` record
//! (RID, login counts, times, account flags), `V` record (names, comments,
//! home directory), password hint, `InternetUserName`, the security-question
//! JSON in `ResetData`, and local group membership.
//!
//! Upstream's `PluginName` is "User accounts"; the detail file is named after
//! the class, `UserAccounts`.
//!
//! Detail-CSV columns (RECmd 2026.10, measured):
//!   ValidUserId, BatchKeyPath, BatchValueName, UserId, InvalidLoginCount,
//!   TotalLoginCount, CreatedOn, LastLoginTime, LastPasswordChange,
//!   LastIncorrectPassword, ExpiresOn, UserName, FullName, PasswordHint,
//!   Groups, Comment, UserComment, HomeDirectory, InternetUserName, ResetData,
//!   AccountDisabled, HomeDirectoryRequired, PasswordNotRequired,
//!   TempDuplicateAccount, NormalUserAccount, MnsLogonAccount,
//!   InterdomainTrustAccount, WorkstationTrustAccount, ServerTrustAccount,
//!   PasswordDoesNotExpire, AutoLocked
//! `BatchKeyPath` is the user subkey's path, `BatchValueName` is `V`.
//!
//! Batch row (ValueName `V`):
//!   ValueData1 = `Username: {u} Id: {id} ValidUserId: {True|False}`
//!   ValueData2 = `Created: {t} Last login: {t} Last password change: {t}
//!                 Last incorrect password: {t} Expires on: {t}` (one line)
//!   ValueData3 = `Account flags: {flags}` (the .NET `[Flags]` `ToString`)
//!
//! `ProcessValues`:
//! 1. No subkey named exactly `Names` → no rows.
//! 2. Groups come from every subkey's `C` value under `Domains\Builtin\Aliases`
//!    and then `Domains\Account\Aliases` ([`parse_member_group`]).
//! 3. The computer SID is the last 24 bytes of `Domains\Account`'s `V`
//!    ([`computer_sid`]).
//! 4. The name map: for each `Names` subkey with values, the RID is the raw
//!    type of its first value, mapped to the subkey's last write (the first
//!    occurrence wins). That last write is `CreatedOn`.
//! 5. Every other subkey is a user, inside a per-user `try`: `F` (when present)
//!    gives the [`FFields`], `V` (when present) gives the row. A throw, or a
//!    RID missing from the name map, drops that user.
//!
//! Group membership is matched on the full `S-1-5-21-<computer>-<RID>` SID
//! (2026.10); only when the computer SID can't be read does it fall back to
//! the SID ending in `-<RID>` ([`groups_for_user`]).
//!
//! The `year > 1700` test on each FILETIME uses the UTC year; upstream uses
//! the local-time year, which differs only within a day of 1700-01-01.

use chrono::{DateTime, Datelike, Utc};
use notatin::cell_key_node::CellKeyNode;
use triage_core::timestamp::filetime_to_datetime;
use triage_registry::deleted::{RecoveredKey, Recovery};
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::device_props::{child, iso, lit};
use super::dotnet::{bitconverter_i32, unicode_get_string, utf16le_lossy};
use super::key_snapshot::{snapshot_recovered, KeySnapshot};

pub struct UserAccounts;

/// What upstream reads from a user's `F` value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FFields {
    pub user_id: i32,
    pub invalid_logins: i16,
    pub total_logins: i16,
    pub last_login: Option<DateTime<Utc>>,
    pub last_pw_change: Option<DateTime<Utc>>,
    pub expires: Option<DateTime<Utc>>,
    pub last_incorrect_pw: Option<DateTime<Utc>>,
    pub flags: i16,
}

/// The strings upstream reads from a user's `V` value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VFields {
    pub name: String,
    pub full_name: String,
    pub comment: String,
    pub user_comment: String,
    pub home_dir: String,
}

/// One local group's name and member SIDs, as `GetGroup` reads them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberGroup {
    pub name: String,
    pub sids: Vec<String>,
}

/// `BitConverter.ToInt16/ToInt64(b, off)`'s bytes: `None` where it throws (a
/// negative offset, or too few bytes left). `ToInt32` is the shared
/// [`bitconverter_i32`].
fn le_at<const N: usize>(b: &[u8], off: i32) -> Option<[u8; N]> {
    let start = usize::try_from(off).ok()?;
    b.get(start..start.checked_add(N)?)?.try_into().ok()
}

fn i16_at(b: &[u8], off: i32) -> Option<i16> {
    le_at::<2>(b, off).map(i16::from_le_bytes)
}

fn i64_at(b: &[u8], off: i32) -> Option<i64> {
    le_at::<8>(b, off).map(i64::from_le_bytes)
}

/// `DateTimeOffset.FromFileTime(ToInt64(f, off))`, kept only when its year is
/// past 1700: outer `None` where either call throws, inner `None` for an
/// early year (0, the 1601 epoch, among them).
fn f_time(f: &[u8], off: i32) -> Option<Option<DateTime<Utc>>> {
    let dt = filetime_to_datetime(i128::from(i64_at(f, off)?))?;
    Some((dt.year() > 1700).then_some(dt))
}

/// Port of the `F` reads in `ProcessValues`; `None` where upstream throws,
/// which drops the user. The expiry FILETIME at 0x20 sits in its own `try`, so
/// a value .NET can't represent there is just absent.
pub fn parse_f(f: &[u8]) -> Option<FFields> {
    let user_id = bitconverter_i32(f, 0x30)?;
    let invalid_logins = i16_at(f, 0x40)?;
    let total_logins = i16_at(f, 0x42)?;
    let last_login = f_time(f, 0x08)?;
    let last_pw_change = f_time(f, 0x18)?;
    let expires = f_time(f, 0x20).flatten();
    let last_incorrect_pw = f_time(f, 0x28)?;
    // Upstream's `Length >= 0x38` guard always holds once 0x42 was read.
    let flags = i16_at(f, 0x38)?;
    Some(FFields {
        user_id,
        invalid_logins,
        total_logins,
        last_login,
        last_pw_change,
        expires,
        last_incorrect_pw,
        flags,
    })
}

/// Port of the `V` reads in `ProcessValues`: each string is
/// `(i32@off + 0xCC, i32@off+4)` for `off` in 0x0C, 0x18, 0x24, 0x30, 0x48.
/// `None` where upstream throws, which drops the user.
pub fn parse_v(v: &[u8]) -> Option<VFields> {
    let field = |off: i32| {
        let start = bitconverter_i32(v, off)?.wrapping_add(0xCC);
        let len = bitconverter_i32(v, off.checked_add(4)?)?;
        unicode_get_string(v, start, len)
    };
    Some(VFields {
        name: field(0x0C)?,
        full_name: field(0x18)?,
        comment: field(0x24)?,
        user_comment: field(0x30)?,
        home_dir: field(0x48)?,
    })
}

/// `ConvertHexStringToSidString`: `S-{b[0]}-{i32 BE of b[4..8]}` (signed, as
/// upstream's `ToInt32` of the reversed bytes) followed by `-{u32 LE}` for
/// each 4-byte chunk from index 8. Callers pass whole SIDs (12, 24 or 28
/// bytes); for anything shorter, missing header bytes read as 0 and a ragged
/// tail is left out.
pub fn sid_string(b: &[u8]) -> String {
    let revision = b.first().copied().unwrap_or(0);
    let mut auth = [0u8; 4];
    for (i, slot) in auth.iter_mut().enumerate() {
        *slot = b.get(i.saturating_add(4)).copied().unwrap_or(0);
    }
    let mut s = format!("S-{revision}-{}", i32::from_be_bytes(auth));
    for &sub in b.get(8..).unwrap_or_default().as_chunks::<4>().0 {
        s.push_str(&format!("-{}", u32::from_le_bytes(sub)));
    }
    s
}

/// Port of `GetGroup`; `None` where upstream adds no group (a member count
/// of 0) or throws. Members start at `i32@0x28 + 0x34`; an `i16` type of
/// `0x501` is a 28-byte SID and `0x101` a 12-byte one, and any other type
/// ends the list, keeping the SIDs read so far.
pub fn parse_member_group(c: &[u8]) -> Option<MemberGroup> {
    let name_off = bitconverter_i32(c, 0x10)?.wrapping_add(0x34);
    let name_len = bitconverter_i32(c, 0x14)?;
    let desc_off = bitconverter_i32(c, 0x1C)?.wrapping_add(0x34);
    let desc_len = bitconverter_i32(c, 0x20)?;
    let users_off = bitconverter_i32(c, 0x28)?.wrapping_add(0x34);
    // `userLen` is read (and can throw) but unused.
    bitconverter_i32(c, 0x2C)?;
    let user_count = bitconverter_i32(c, 0x30)?;
    if user_count == 0 {
        return None;
    }
    let name = unicode_get_string(c, name_off, name_len)?;
    // The description is decoded (and can throw) but not kept.
    unicode_get_string(c, desc_off, desc_len)?;

    let mut sids = Vec::new();
    let mut index = users_off;
    for _ in 0..user_count.max(0) {
        let len: i32 = match i16_at(c, index)? {
            0x501 => 0x1C,
            0x101 => 0x0C,
            _ => break,
        };
        let start = usize::try_from(index).ok()?;
        let sid = c.get(start..start.checked_add(usize::try_from(len).ok()?)?)?;
        sids.push(sid_string(sid));
        index = index.wrapping_add(len);
    }
    Some(MemberGroup { name, sids })
}

/// `GetComputerSid`: the last 24 bytes of `Domains\Account`'s `V`, accepted
/// only as revision 1, four subauthorities, NT authority (5) and a first
/// subauthority of 21.
pub fn computer_sid(account_v: &[u8]) -> Option<String> {
    let raw = account_v.get(account_v.len().checked_sub(24)?..)?;
    let first_sub = u32::from_le_bytes(raw.get(8..12)?.try_into().ok()?);
    let ok = raw.first() == Some(&1)
        && raw.get(1) == Some(&4)
        && raw.get(7) == Some(&5)
        && first_sub == 21;
    ok.then(|| sid_string(raw))
}

/// `GetGroupsForUser`: the names of the groups with a member SID equal to
/// `{computer_sid}-{user_id}`, or, without a computer SID, one ending in
/// `-{user_id}`; joined with `", "`.
pub fn groups_for_user(groups: &[MemberGroup], computer_sid: Option<&str>, user_id: i32) -> String {
    let user_sid = computer_sid.map(|c| format!("{c}-{user_id}"));
    let suffix = format!("-{user_id}");
    groups
        .iter()
        .filter(|g| {
            g.sids.iter().any(|t| match &user_sid {
                Some(u) => t == u,
                None => t.ends_with(&suffix),
            })
        })
        .map(|g| g.name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The `AccountFlags` members in value order, which is also the order of
/// the bool detail columns.
const ACCOUNT_FLAGS: [(&str, i32); 11] = [
    ("AccountDisabled", 0x0001),
    ("HomeDirectoryRequired", 0x0002),
    ("PasswordNotRequired", 0x0004),
    ("TempDuplicateAccount", 0x0008),
    ("NormalUserAccount", 0x0010),
    ("MnsLogonAccount", 0x0020),
    ("InterdomainTrustAccount", 0x0040),
    ("WorkstationTrustAccount", 0x0080),
    ("ServerTrustAccount", 0x0100),
    ("PasswordDoesNotExpire", 0x0200),
    ("AutoLocked", 0x0400),
];

/// `(AccountFlags)flags`'s `ToString()`: `None` for 0, the set members'
/// names joined with `", "` when every set bit is a member, otherwise the
/// number (the `i16` sign-extended, so `0x8010` is `-32752`).
pub fn account_flags_text(flags: i16) -> String {
    let v = i32::from(flags);
    if v == 0 {
        return "None".to_owned();
    }
    if v & !0x07FF != 0 {
        return v.to_string();
    }
    ACCOUNT_FLAGS
        .iter()
        .filter(|&&(_, bit)| v & bit == bit)
        .map(|&(name, _)| name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// `UserOut`'s eleven `HasFlag` columns, AccountDisabled..AutoLocked.
pub fn account_flag_bools(flags: i16) -> [bool; 11] {
    let v = i32::from(flags);
    ACCOUNT_FLAGS.map(|(_, bit)| v & bit == bit)
}

/// .NET `bool.ToString()`.
fn dotnet_bool(b: bool) -> String {
    if b { "True" } else { "False" }.to_owned()
}

/// One user's inputs, gathered as `ProcessValues` gathers them.
#[derive(Debug, Clone)]
pub struct UserRecord {
    /// The user subkey's path.
    pub key_path: String,
    pub valid_user_id: bool,
    /// `F`'s fields, or the defaults (RID 0, no times, flags 0) without `F`.
    pub f: FFields,
    pub v: VFields,
    pub created_on: DateTime<Utc>,
    pub groups: String,
    pub hint: String,
    pub internet_user_name: String,
    pub reset_data: String,
}

/// One user's row (`UserOut`).
pub fn user_row(u: &UserRecord) -> PluginRow {
    let f = &u.f;
    let created = Some(u.created_on);
    let mut detail = vec![
        ("ValidUserId".to_owned(), dotnet_bool(u.valid_user_id)),
        ("BatchKeyPath".to_owned(), u.key_path.clone()),
        ("BatchValueName".to_owned(), "V".to_owned()),
        ("UserId".to_owned(), f.user_id.to_string()),
        ("InvalidLoginCount".to_owned(), f.invalid_logins.to_string()),
        ("TotalLoginCount".to_owned(), f.total_logins.to_string()),
        ("CreatedOn".to_owned(), iso(created)),
        ("LastLoginTime".to_owned(), iso(f.last_login)),
        ("LastPasswordChange".to_owned(), iso(f.last_pw_change)),
        ("LastIncorrectPassword".to_owned(), iso(f.last_incorrect_pw)),
        ("ExpiresOn".to_owned(), iso(f.expires)),
        ("UserName".to_owned(), u.v.name.clone()),
        ("FullName".to_owned(), u.v.full_name.clone()),
        ("PasswordHint".to_owned(), u.hint.clone()),
        ("Groups".to_owned(), u.groups.clone()),
        ("Comment".to_owned(), u.v.comment.clone()),
        ("UserComment".to_owned(), u.v.user_comment.clone()),
        ("HomeDirectory".to_owned(), u.v.home_dir.clone()),
        ("InternetUserName".to_owned(), u.internet_user_name.clone()),
        ("ResetData".to_owned(), u.reset_data.clone()),
    ];
    for (&(name, _), set) in ACCOUNT_FLAGS.iter().zip(account_flag_bools(f.flags)) {
        detail.push((name.to_owned(), dotnet_bool(set)));
    }
    PluginRow {
        batch_value_name: "V".to_owned(),
        batch_value_data1: format!(
            "Username: {} Id: {} ValidUserId: {}",
            u.v.name,
            f.user_id,
            dotnet_bool(u.valid_user_id)
        ),
        batch_value_data2: format!(
            "Created: {} Last login: {} Last password change: {} \
             Last incorrect password: {} Expires on: {}",
            lit(created),
            lit(f.last_login),
            lit(f.last_pw_change),
            lit(f.last_incorrect_pw),
            lit(f.expires)
        ),
        batch_value_data3: format!("Account flags: {}", account_flags_text(f.flags)),
        detail_columns: detail,
    }
}

/// `int.Parse(name, NumberStyles.HexNumber)`: .NET white space trimmed, then
/// hex digits only (no sign, no `0x`), at most 32 significant bits, read as
/// two's complement (`FFFFFFFF` is -1).
pub fn parse_hex_i32(name: &str) -> Option<i32> {
    let t = name.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r'));
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let digits = t.trim_start_matches('0');
    if digits.len() > 8 {
        return None;
    }
    let n = if digits.is_empty() {
        0
    } else {
        u32::from_str_radix(digits, 16).ok()?
    };
    Some(i32::from_ne_bytes(n.to_ne_bytes()))
}

/// `Encoding.Unicode.GetString` of `key`'s first value named exactly `name`,
/// or `""` without one.
fn text_value(key: &KeySnapshot, name: &str) -> String {
    key.value(name)
        .map(|v| utf16le_lossy(&v.raw))
        .unwrap_or_default()
}

/// One user subkey's record, or `None` where upstream drops the user (a
/// throw, no `V`, or a RID missing from the name map).
pub fn user_record(
    user: &KeySnapshot,
    name_map: &[(i32, DateTime<Utc>)],
    groups: &[MemberGroup],
    computer: Option<&str>,
) -> Option<UserRecord> {
    let internet_user_name = text_value(user, "InternetUserName");
    let reset_data = text_value(user, "ResetData");
    let (f, valid_user_id) = match user.value("F") {
        Some(fv) => {
            let key_id = parse_hex_i32(&user.name)?;
            let f = parse_f(&fv.raw)?;
            let valid = key_id == f.user_id;
            (f, valid)
        }
        None => (FFields::default(), false),
    };
    let v = parse_v(&user.value("V")?.raw)?;
    let created_on = name_map
        .iter()
        .find(|(rid, _)| *rid == f.user_id)
        .map(|&(_, t)| t)?;
    Some(UserRecord {
        key_path: user.path.clone(),
        valid_user_id,
        groups: groups_for_user(groups, computer, f.user_id),
        hint: text_value(user, "UserPasswordHint"),
        f,
        v,
        created_on,
        internet_user_name,
        reset_data,
    })
}

/// The key at `path` (root-stripped), then its subkey named exactly `name`.
fn key_then_child(hive: &mut Hive, path: &str, name: &str) -> Option<CellKeyNode> {
    let mut k = hive.get_key(path)?;
    child(hive, &mut k, name)
}

/// `GetGroups`: the groups of `Domains\Builtin\Aliases` then
/// `Domains\Account\Aliases`, from each subkey's first value named `C`
/// (with recovery, the deleted subkeys and extra values included).
fn read_groups(
    hive: &mut Hive,
    account: Option<&str>,
    domains: Option<&str>,
    recovery: Option<&Recovery>,
) -> Vec<MemberGroup> {
    let builtin = domains
        .and_then(|d| key_then_child(hive, d, "Builtin"))
        .and_then(|mut b| child(hive, &mut b, "Aliases"));
    let local = account.and_then(|a| key_then_child(hive, a, "Aliases"));
    let mut groups = Vec::new();
    for mut aliases in [builtin, local].into_iter().flatten() {
        let snap = snapshot_recovered(hive, &mut aliases, 1, recovery);
        groups.extend(
            snap.subkeys
                .iter()
                .filter_map(|g| parse_member_group(&g.value("C")?.raw)),
        );
    }
    groups
}

/// The parent of a root-stripped path, `None` at the top.
fn parent(path: &str) -> Option<&str> {
    path.rsplit_once('\\').map(|(p, _)| p)
}

/// One `Names` subkey as the name map reads it: the raw type of its first
/// value (`None` without values) and its last write (`None` where
/// Registry's `LastWriteTime` throws).
pub type NameEntry = (Option<u32>, Option<DateTime<Utc>>);

/// The name map of `ProcessValues`: each RID (the first value's raw type,
/// C#'s unchecked `(int)`) to its subkey's last write, the first occurrence
/// winning; a subkey without values or without a last write is skipped.
pub fn name_map(entries: impl IntoIterator<Item = NameEntry>) -> Vec<(i32, DateTime<Utc>)> {
    let mut map: Vec<(i32, DateTime<Utc>)> = Vec::new();
    for (raw_type, last_write) in entries {
        let (Some(raw_type), Some(last_write)) = (raw_type, last_write) else {
            continue;
        };
        let rid = i32::from_ne_bytes(raw_type.to_ne_bytes());
        if !map.iter().any(|(r, _)| *r == rid) {
            map.push((rid, last_write));
        }
    }
    map
}

/// A recovered `Names` subkey's [`NameEntry`].
fn recovered_name_entry(key: &RecoveredKey) -> NameEntry {
    (
        key.values.first().map(|v| v.data_type_raw),
        key.last_write(),
    )
}

/// `namesKey.SubKeys` as name-map entries, with `namesKey` the first
/// subkey of `users` named exactly `Names`: the live one, or with recovery
/// a deleted one. `None` without either. With recovery, a live `Names`
/// lists its deleted subkeys after its live ones, and a live subkey with no
/// live values reads its first extra value.
fn names_entries(
    hive: &mut Hive,
    users: &mut CellKeyNode,
    recovery: Option<&Recovery>,
) -> Option<Vec<NameEntry>> {
    let Some(mut names) = child(hive, users, "Names") else {
        let deleted = recovery?
            .deleted_sub_keys_of(users)
            .iter()
            .find(|k| k.name == "Names")?;
        return Some(deleted.sub_keys.iter().map(recovered_name_entry).collect());
    };
    let mut entries: Vec<NameEntry> = hive
        .sub_keys(&mut names)
        .iter()
        .map(|n| {
            let first = n
                .value_iter()
                .next()
                .map(|v| v.detail.data_type_raw())
                .or_else(|| {
                    recovery
                        .and_then(|r| r.extra_values_of(n).first())
                        .map(|v| v.data_type_raw)
                });
            (first, Some(n.last_key_written_date_and_time()))
        })
        .collect();
    let deleted = recovery.map_or(&[][..], |r| r.deleted_sub_keys_of(&names));
    entries.extend(deleted.iter().map(recovered_name_entry));
    Some(entries)
}

impl RegistryPlugin for UserAccounts {
    fn plugin_name(&self) -> &'static str {
        "UserAccounts"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[r"SAM\Domains\Account\Users"]
    }

    fn process_with_hive(
        &self,
        key: &mut CellKeyNode,
        values: &[PluginValue],
        hive: &mut Hive,
    ) -> Vec<PluginRow> {
        self.process_with_recovery(key, values, hive, None)
    }

    /// With recovery, every walk sees Registry's tree with `RecoverDeleted`
    /// on: a deleted user under `Users` (DESKTOP's `defaultuser0`, RID
    /// 0x3E8) is a user, and a deleted `Names` subkey feeds the name map.
    fn process_with_recovery(
        &self,
        key: &mut CellKeyNode,
        _values: &[PluginValue],
        hive: &mut Hive,
        recovery: Option<&Recovery>,
    ) -> Vec<PluginRow> {
        let Some(entries) = names_entries(hive, key, recovery) else {
            return Vec::new();
        };
        let users_path = key.get_pretty_path().to_owned();
        let account = parent(&users_path);
        let domains = account.and_then(parent);
        let groups = read_groups(hive, account, domains, recovery);
        let computer = account
            .and_then(|a| hive.get_key(a))
            .and_then(|mut a| {
                snapshot_recovered(hive, &mut a, 0, recovery)
                    .value("V")
                    .map(|v| v.raw.clone())
            })
            .and_then(|v| computer_sid(&v));
        let name_map = name_map(entries);

        let users = snapshot_recovered(hive, key, 1, recovery);
        users
            .subkeys
            .iter()
            .filter(|u| u.name != "Names")
            .filter_map(|u| user_record(u, &name_map, &groups, computer.as_deref()))
            .map(|u| user_row(&u))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::key_snapshot::{binary, node};
    use chrono::TimeZone;

    fn put32(b: &mut [u8], at: usize, n: i32) {
        b[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }

    fn put64(b: &mut [u8], at: usize, n: i64) {
        b[at..at + 8].copy_from_slice(&n.to_le_bytes());
    }

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// 2024-06-29 02:04:37.1550159 UTC as a FILETIME.
    const CREATED_FT: i64 = 133_641_002_771_550_159;

    fn created() -> DateTime<Utc> {
        filetime_to_datetime(i128::from(CREATED_FT)).unwrap()
    }

    /// A 0x50-byte `F`: RID 500, counts 3/7, flags 0x211, every time 0.
    fn f_value() -> Vec<u8> {
        let mut f = vec![0u8; 0x50];
        put32(&mut f, 0x30, 500);
        f[0x38..0x3A].copy_from_slice(&0x211i16.to_le_bytes());
        f[0x40..0x42].copy_from_slice(&3i16.to_le_bytes());
        f[0x42..0x44].copy_from_slice(&7i16.to_le_bytes());
        f
    }

    /// A `V` with its five strings after the 0xCC header: name, full name,
    /// comment, user comment, home directory.
    fn v_value(strings: [&str; 5]) -> Vec<u8> {
        let mut v = vec![0u8; 0xCC];
        let mut data = Vec::new();
        for (s, off) in strings.iter().zip([0x0C, 0x18, 0x24, 0x30, 0x48]) {
            let b = utf16(s);
            put32(&mut v, off, i32::try_from(data.len()).unwrap());
            put32(&mut v, off + 4, i32::try_from(b.len()).unwrap());
            data.extend(b);
        }
        v.extend(data);
        v
    }

    /// A SID's bytes: revision 1, the count, 6-byte big-endian authority,
    /// little-endian subauthorities.
    fn sid_bytes(authority: u64, subs: &[u32]) -> Vec<u8> {
        let mut b = vec![1, u8::try_from(subs.len()).unwrap()];
        b.extend_from_slice(&authority.to_be_bytes()[2..]);
        for s in subs {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b
    }

    /// A group `C` value with `count` and the given member bytes.
    fn c_value(name: &str, count: i32, members: &[Vec<u8>]) -> Vec<u8> {
        let (n, d) = (utf16(name), utf16("desc"));
        let mut c = vec![0u8; 0x34];
        let len = |b: &[u8]| i32::try_from(b.len()).unwrap();
        put32(&mut c, 0x10, 0);
        put32(&mut c, 0x14, len(&n));
        put32(&mut c, 0x1C, len(&n));
        put32(&mut c, 0x20, len(&d));
        put32(&mut c, 0x28, len(&n) + len(&d));
        put32(&mut c, 0x30, count);
        c.extend(n);
        c.extend(d);
        for m in members {
            c.extend(m);
        }
        c
    }

    #[test]
    fn account_flags_text_matches_dotnet_flags_enum() {
        assert_eq!(account_flags_text(0), "None");
        assert_eq!(
            account_flags_text(0x211),
            "AccountDisabled, NormalUserAccount, PasswordDoesNotExpire"
        );
        assert_eq!(account_flags_text(0x815), "2069");
        assert_eq!(account_flags_text(0x1000), "4096");
        assert_eq!(account_flags_text(0x8010u16 as i16), "-32752");
    }

    #[test]
    fn account_flag_bools_follow_header_order() {
        assert_eq!(
            account_flag_bools(0x211),
            [true, false, false, false, true, false, false, false, false, true, false]
        );
        let neg = account_flag_bools(0x8010u16 as i16);
        assert!(neg[4] && !neg[0]);
    }

    #[test]
    fn groups_match_full_sid_not_rid_suffix() {
        let local = "S-1-5-21-1154421010-3886722957-1163649368";
        let g = vec![
            MemberGroup {
                name: "Administrators".into(),
                sids: vec![
                    format!("{local}-500"),
                    "S-1-5-21-2152347913-3754363001-4264969470-512".into(),
                ],
            },
            MemberGroup {
                name: "Remote Desktop Users".into(),
                sids: vec!["S-1-5-21-2152347913-3754363001-4264969470-1313".into()],
            },
        ];
        assert_eq!(groups_for_user(&g, Some(local), 500), "Administrators");
        assert_eq!(groups_for_user(&g, Some(local), 512), "");
        assert_eq!(groups_for_user(&g, Some(local), 1313), "");
    }

    #[test]
    fn groups_fall_back_to_rid_suffix_without_computer_sid() {
        let g = vec![MemberGroup {
            name: "Remote Desktop Users".into(),
            sids: vec!["S-1-5-21-2152347913-3754363001-4264969470-1313".into()],
        }];
        assert_eq!(groups_for_user(&g, None, 1313), "Remote Desktop Users");
    }

    #[test]
    fn groups_join_every_matching_group_in_order() {
        let local = "S-1-5-21-1-2-3";
        let g = vec![
            MemberGroup {
                name: "A".into(),
                sids: vec![format!("{local}-1001")],
            },
            MemberGroup {
                name: "B".into(),
                sids: vec!["S-1-5-4".into()],
            },
            MemberGroup {
                name: "C".into(),
                sids: vec!["S-1-5-11".into(), format!("{local}-1001")],
            },
        ];
        assert_eq!(groups_for_user(&g, Some(local), 1001), "A, C");
    }

    #[test]
    fn computer_sid_requires_nt_authority_21() {
        let mut v = vec![0xAAu8; 40];
        v.extend(sid_bytes(5, &[21, 1154421010, 3886722957, 1163649368]));
        let n = v.len();
        assert_eq!(
            computer_sid(&v).as_deref(),
            Some("S-1-5-21-1154421010-3886722957-1163649368")
        );
        let mut bad = v.clone();
        bad[n - 23] = 3;
        assert_eq!(computer_sid(&bad), None);
        let mut not21 = v.clone();
        not21[n - 16] = 32;
        assert_eq!(computer_sid(&not21), None);
        assert_eq!(computer_sid(&v[n - 23..]), None);
        assert_eq!(computer_sid(&[]), None);
    }

    #[test]
    fn sid_string_prints_authority_signed_and_subs_unsigned() {
        assert_eq!(
            sid_string(&sid_bytes(5, &[21, 4291864563, 1, 500])),
            "S-1-5-21-4291864563-1-500"
        );
        assert_eq!(sid_string(&sid_bytes(0xFFFF_FFFF, &[7])), "S-1--1-7");
        // Shorter than a SID: nothing to panic on.
        assert_eq!(sid_string(&[]), "S-0-0");
        assert_eq!(sid_string(&[1, 1, 0, 0, 0, 0, 0, 5, 9]), "S-1-5");
    }

    #[test]
    fn parse_f_rules() {
        let f = parse_f(&f_value()).unwrap();
        assert_eq!(
            (f.user_id, f.invalid_logins, f.total_logins, f.flags),
            (500, 3, 7, 0x211)
        );
        // FILETIME 0 is 1601, not past 1700: absent.
        assert_eq!(f.last_login, None);

        let mut raw = f_value();
        put64(&mut raw, 0x08, CREATED_FT);
        assert_eq!(parse_f(&raw).unwrap().last_login, Some(created()));

        for off in [0x08, 0x18, 0x28] {
            let mut raw = f_value();
            put64(&mut raw, off, -1);
            assert_eq!(parse_f(&raw), None, "-1 at {off:#x} throws");
        }
        let mut raw = f_value();
        put64(&mut raw, 0x20, i64::MAX);
        assert_eq!(parse_f(&raw).unwrap().expires, None);

        let mut raw = f_value();
        put64(&mut raw, 0x20, CREATED_FT);
        assert_eq!(parse_f(&raw).unwrap().expires, Some(created()));

        assert_eq!(parse_f(&f_value()[..0x40]), None);
        assert_eq!(parse_f(&f_value()[..0x43]), None);
        assert!(parse_f(&f_value()[..0x44]).is_some());
    }

    #[test]
    fn parse_v_reads_five_strings_and_drops_out_of_range() {
        let v = parse_v(&v_value(["Administrator", "Full", "Cmt", "UC", r"C:\h"])).unwrap();
        assert_eq!(v.name, "Administrator");
        assert_eq!(v.full_name, "Full");
        assert_eq!(v.comment, "Cmt");
        assert_eq!(v.user_comment, "UC");
        assert_eq!(v.home_dir, r"C:\h");

        let mut raw = v_value(["a", "b", "c", "d", "e"]);
        put32(&mut raw, 0x4C, 0x1000);
        assert_eq!(parse_v(&raw), None);
        let mut raw = v_value(["a", "b", "c", "d", "e"]);
        put32(&mut raw, 0x0C, -0xCC - 1);
        assert_eq!(parse_v(&raw), None);
        assert_eq!(parse_v(&[0u8; 0x40]), None);
    }

    #[test]
    fn member_group_rules() {
        let admin = sid_bytes(5, &[21, 1, 2, 3, 500]);
        let users = sid_bytes(5, &[4]);
        let g = parse_member_group(&c_value(
            "Administrators",
            2,
            &[admin.clone(), users.clone()],
        ))
        .unwrap();
        assert_eq!(g.name, "Administrators");
        assert_eq!(g.sids, ["S-1-5-21-1-2-3-500", "S-1-5-4"]);

        // A count of 0 adds no group.
        assert_eq!(parse_member_group(&c_value("Empty", 0, &[])), None);

        // An unknown type ends the list; the SIDs before it stay.
        let mut unknown = users.clone();
        unknown[1] = 2;
        let g =
            parse_member_group(&c_value("G", 3, &[admin.clone(), unknown, users.clone()])).unwrap();
        assert_eq!(g.sids, ["S-1-5-21-1-2-3-500"]);
        // Also under the largest count: no spin.
        let mut unknown = users.clone();
        unknown[0] = 9;
        let g = parse_member_group(&c_value("G", i32::MAX, &[unknown])).unwrap();
        assert!(g.sids.is_empty());

        // GetGroup tests the type as an i16: 0x101 followed by nonzero
        // authority bytes is still a 12-byte SID.
        let g = parse_member_group(&c_value("G", 1, &[sid_bytes(0x0102_0000_0005, &[4])])).unwrap();
        assert_eq!(g.sids, ["S-1-5-4"]);

        // A member cut short throws: no group.
        let mut c = c_value("G", 1, &[users]);
        c.pop();
        assert_eq!(parse_member_group(&c), None);
        // A name past the end throws: no group.
        let mut c = c_value("G", 1, &[admin]);
        put32(&mut c, 0x14, 0x1000);
        assert_eq!(parse_member_group(&c), None);
        // A negative count adds the group with no members.
        let g = parse_member_group(&c_value("G", -1, &[])).unwrap();
        assert!(g.sids.is_empty());
    }

    /// The name map keeps the first entry per RID and skips a subkey with no
    /// values or no last write; the raw type is read as C#'s unchecked
    /// `(int)` (DESKTOP's deleted `Names\defaultuser0` has type 0x3E8).
    #[test]
    fn name_map_takes_the_first_rid_and_skips_entries_it_cannot_read() {
        let t = created();
        let later = t + chrono::Duration::seconds(1);
        let map = name_map([
            (Some(0x1F4), Some(t)),
            (None, Some(t)),
            (Some(0x3E8), None),
            (Some(0x1F4), Some(later)),
            (Some(0x3E8), Some(later)),
            (Some(0xFFFF_FFFF), Some(t)),
        ]);
        assert_eq!(map, [(500, t), (1000, later), (-1, t)]);
    }

    #[test]
    fn parse_hex_i32_matches_int_parse_hexnumber() {
        assert_eq!(parse_hex_i32("000001F4"), Some(500));
        assert_eq!(parse_hex_i32("000003e9"), Some(1001));
        assert_eq!(parse_hex_i32("FFFFFFFF"), Some(-1));
        assert_eq!(parse_hex_i32(" 1F4 "), Some(500));
        assert_eq!(parse_hex_i32("0000000001F4"), Some(500));
        assert_eq!(parse_hex_i32("100000000"), None);
        assert_eq!(parse_hex_i32("+1F4"), None);
        assert_eq!(parse_hex_i32("0x1F4"), None);
        assert_eq!(parse_hex_i32("Names"), None);
        assert_eq!(parse_hex_i32(""), None);
    }

    fn user_key(name: &str, values: Vec<PluginValue>) -> KeySnapshot {
        node(
            &format!(r"ROOT\SAM\Domains\Account\Users\{name}"),
            name,
            values,
            Vec::new(),
        )
    }

    #[test]
    fn user_row_shapes() {
        let mut f = f_value();
        f[0x40..0x44].fill(0);
        let user = user_key(
            "000001F4",
            vec![
                binary("F", &f),
                binary(
                    "V",
                    &v_value([
                        "Administrator",
                        "",
                        "Built-in account for administering the computer/domain",
                        "",
                        "",
                    ]),
                ),
            ],
        );
        let groups = vec![MemberGroup {
            name: "Administrators".into(),
            sids: vec!["S-1-5-21-1-2-3-500".into()],
        }];
        let rec = user_record(&user, &[(500, created())], &groups, Some("S-1-5-21-1-2-3")).unwrap();
        let row = user_row(&rec);
        assert_eq!(row.batch_value_name, "V");
        assert_eq!(
            row.batch_value_data1,
            "Username: Administrator Id: 500 ValidUserId: True"
        );
        assert_eq!(
            row.batch_value_data2,
            "Created: 2024-06-29 02:04:37.1550159 Last login:  Last password change:  \
             Last incorrect password:  Expires on: "
        );
        assert_eq!(
            row.batch_value_data3,
            "Account flags: AccountDisabled, NormalUserAccount, PasswordDoesNotExpire"
        );
        let header: Vec<&str> = row.detail_columns.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            header.join(","),
            "ValidUserId,BatchKeyPath,BatchValueName,UserId,InvalidLoginCount,\
             TotalLoginCount,CreatedOn,LastLoginTime,LastPasswordChange,\
             LastIncorrectPassword,ExpiresOn,UserName,FullName,PasswordHint,Groups,\
             Comment,UserComment,HomeDirectory,InternetUserName,ResetData,\
             AccountDisabled,HomeDirectoryRequired,PasswordNotRequired,\
             TempDuplicateAccount,NormalUserAccount,MnsLogonAccount,\
             InterdomainTrustAccount,WorkstationTrustAccount,ServerTrustAccount,\
             PasswordDoesNotExpire,AutoLocked"
        );
        let cell = |k: &str| {
            row.detail_columns
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.as_str())
                .unwrap()
        };
        assert_eq!(cell("ValidUserId"), "True");
        assert_eq!(
            cell("BatchKeyPath"),
            r"ROOT\SAM\Domains\Account\Users\000001F4"
        );
        assert_eq!(cell("BatchValueName"), "V");
        assert_eq!(cell("CreatedOn"), "2024-06-29T02:04:37.1550159Z");
        assert_eq!(cell("LastLoginTime"), "");
        assert_eq!(cell("Groups"), "Administrators");
        assert_eq!(cell("AccountDisabled"), "True");
        assert_eq!(cell("HomeDirectoryRequired"), "False");
        assert_eq!(cell("PasswordDoesNotExpire"), "True");
        assert_eq!(cell("AutoLocked"), "False");
    }

    #[test]
    fn user_record_text_values_and_drops() {
        let v = binary("V", &v_value(["u", "", "", "", ""]));
        let map = [(500, created())];
        let user = user_key(
            "000001F4",
            vec![
                binary("F", &f_value()),
                v.clone(),
                binary("UserPasswordHint", &utf16("hint")),
                binary("InternetUserName", &utf16("a@b.c")),
                binary("ResetData", &utf16(r#"{"version":1}"#)),
            ],
        );
        let r = user_record(&user, &map, &[], None).unwrap();
        assert_eq!(r.hint, "hint");
        assert_eq!(r.internet_user_name, "a@b.c");
        assert_eq!(r.reset_data, r#"{"version":1}"#);
        // Encoding.Unicode keeps a stored NUL.
        let mut reset = utf16(r#"{"version":1}"#);
        reset.extend([0, 0]);
        let user = user_key(
            "000001F4",
            vec![
                binary("F", &f_value()),
                v.clone(),
                binary("ResetData", &reset),
            ],
        );
        assert_eq!(
            user_record(&user, &map, &[], None).unwrap().reset_data,
            "{\"version\":1}\0"
        );

        // Key name and RID differ: ValidUserId False.
        let user = user_key("000001F5", vec![binary("F", &f_value()), v.clone()]);
        assert!(!user_record(&user, &map, &[], None).unwrap().valid_user_id);
        // RID missing from the name map: dropped.
        assert!(user_record(&user, &[(501, created())], &[], None).is_none());
        // No V: dropped.
        let user = user_key("000001F4", vec![binary("F", &f_value())]);
        assert!(user_record(&user, &map, &[], None).is_none());
        // A key name int.Parse rejects: dropped.
        let user = user_key("zz", vec![binary("F", &f_value()), v.clone()]);
        assert!(user_record(&user, &map, &[], None).is_none());
        // No F: RID 0, so only a name map holding 0 keeps the user.
        let user = user_key("zz", vec![v]);
        assert!(user_record(&user, &map, &[], None).is_none());
        let r = user_record(&user, &[(0, created())], &[], None).unwrap();
        assert_eq!((r.f.user_id, r.valid_user_id), (0, false));
        assert_eq!(account_flags_text(r.f.flags), "None");
    }

    #[test]
    fn created_on_is_the_names_subkey_last_write() {
        let t = Utc.with_ymd_and_hms(2024, 6, 28, 23, 9, 31).unwrap();
        let mut f = f_value();
        put32(&mut f, 0x30, 1001);
        let user = user_key(
            "000003E9",
            vec![
                binary("F", &f),
                binary("V", &v_value(["localadmin", "", "", "", ""])),
            ],
        );
        let r = user_record(&user, &[(500, created()), (1001, t)], &[], None).unwrap();
        assert_eq!(r.created_on, t);
    }
}
