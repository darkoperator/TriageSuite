//! Port of RegistryPlugin.SAMBuiltin 2026.10 (SAMBuiltin.cs + ValuesOut.cs):
//! the local groups under SAM `Domains\Builtin\Aliases`, each with its
//! comment and member SIDs. A domain SID among the members is a domain
//! account or group nested into the local group.
//!
//! Detail-CSV columns (RECmd 2026.10, measured):
//!   GroupName, BatchKeyPath, Comment, BatchValueName, Users
//! `BatchKeyPath` is the matched `Aliases` key's path on every row (upstream
//! sets `key.KeyPath`, not the group subkey's).
//!
//! Batch row (ValueName `Multiple`):
//!   ValueData1 = `GroupName: {g}`
//!   ValueData2 = `Comment: {c}`
//!   ValueData3 = `Users: {sids}` (joined with `", "`, empty without members)
//!
//! `ProcessKey`, per subkey of `Aliases`, inside a per-subkey `try`: the first
//! value named exactly `C` is parsed ([`parse_builtin_c`]); a subkey without
//! one (`Members`, `Names`) contributes nothing, and a throw drops that group.
//!
//! The member loop (`GetSID`) runs `numUser` times, reading an `i32` type at
//! `i32@0x28 + 52 + count`: `0x101` is a 12-byte SID and `0x501` a 28-byte
//! one, each advancing `count`; any other type leaves `count` unchanged, so
//! upstream re-reads the same bytes for every remaining iteration (up to 2³¹
//! of them) to no effect. The port breaks there instead: the same string, in
//! bounded time.
//!
//! C# `int` arithmetic wraps; an offset that wraps negative throws in
//! `BitConverter`/`Encoding.GetString`, which is `None` here.

use notatin::cell_key_node::CellKeyNode;
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::dotnet::{bitconverter_i32, unicode_get_string};
use super::key_snapshot::snapshot;

pub struct SamBuiltin;

/// One group's parsed `C` value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuiltinGroup {
    pub name: String,
    pub comment: String,
    /// Member SIDs joined with `", "`.
    pub users: String,
}

/// The four bytes at `at` as a little-endian `u32` (`Bitwise`).
fn u32_le(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

/// One SID as `GetSID` formats it: `S-{revision}-{idauth}-{sub…}`, where
/// `idauth` is the low 32 bits of the 6 big-endian authority bytes (the
/// reversed array's first four bytes, read little-endian) and each
/// subauthority a little-endian `u32`, all printed unsigned.
fn sid_text(b: &[u8], subs: usize) -> Option<String> {
    let revision = *b.first()?;
    let idauth = u32::from_be_bytes(b.get(4..8)?.try_into().ok()?);
    let mut s = format!("S-{revision}-{idauth}");
    for i in 0..subs {
        let at = i.checked_mul(4)?.checked_add(8)?;
        s.push_str(&format!("-{}", u32_le(b, at)?));
    }
    Some(s)
}

/// Port of `ProcessKey`'s parse of one `C` value plus `GetSID`; `None` where
/// upstream throws, which drops the group.
pub fn parse_builtin_c(c: &[u8]) -> Option<BuiltinGroup> {
    let name_off = bitconverter_i32(c, 0x10)?;
    let name_len = bitconverter_i32(c, 0x14)?;
    let comment_off = bitconverter_i32(c, 0x1C)?;
    let comment_len = bitconverter_i32(c, 0x20)?;
    let name = unicode_get_string(c, name_off.wrapping_add(0x34), name_len)?;
    let comment = unicode_get_string(c, comment_off.wrapping_add(0x34), comment_len)?;
    let num_user = bitconverter_i32(c, 0x30)?;

    let mut sids = Vec::new();
    let mut count: i32 = 0;
    for _ in 0..num_user.max(0) {
        let offset = bitconverter_i32(c, 0x28)?
            .wrapping_add(52)
            .wrapping_add(count);
        let (len, subs) = match bitconverter_i32(c, offset)? {
            0x101 => (12, 1),
            0x501 => (28, 5),
            // Upstream re-reads these same bytes every remaining iteration.
            _ => break,
        };
        let start = usize::try_from(offset).ok()?;
        let sid = c.get(start..start.checked_add(len)?)?;
        sids.push(sid_text(sid, subs)?);
        count = count.wrapping_add(i32::try_from(len).ok()?);
    }
    Some(BuiltinGroup {
        name,
        comment,
        users: sids.join(", "),
    })
}

/// One group's row; `aliases_path` is the matched `Aliases` key's path.
pub fn builtin_row(g: &BuiltinGroup, aliases_path: &str) -> PluginRow {
    PluginRow {
        batch_value_name: "Multiple".to_owned(),
        batch_value_data1: format!("GroupName: {}", g.name),
        batch_value_data2: format!("Comment: {}", g.comment),
        batch_value_data3: format!("Users: {}", g.users),
        detail_columns: vec![
            ("GroupName".to_owned(), g.name.clone()),
            ("BatchKeyPath".to_owned(), aliases_path.to_owned()),
            ("Comment".to_owned(), g.comment.clone()),
            ("BatchValueName".to_owned(), "Multiple".to_owned()),
            ("Users".to_owned(), g.users.clone()),
        ],
    }
}

impl RegistryPlugin for SamBuiltin {
    fn plugin_name(&self) -> &'static str {
        "SAMBuiltin"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[r"SAM\Domains\Builtin\Aliases"]
    }

    fn process_with_hive(
        &self,
        key: &mut CellKeyNode,
        _values: &[PluginValue],
        hive: &mut Hive,
    ) -> Vec<PluginRow> {
        let aliases = snapshot(hive, key, 1);
        aliases
            .subkeys
            .iter()
            .filter_map(|g| parse_builtin_c(&g.value("C")?.raw))
            .map(|g| builtin_row(&g, &aliases.path))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A SID's bytes: revision 1, the subauthority count, the 6-byte
    /// big-endian authority, then each subauthority little-endian.
    fn sid_bytes(authority: u64, subs: &[u32]) -> Vec<u8> {
        let mut b = vec![1, u8::try_from(subs.len()).unwrap()];
        b.extend_from_slice(&authority.to_be_bytes()[2..]);
        for s in subs {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b
    }

    fn put(c: &mut [u8], at: usize, n: i32) {
        c[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }

    /// A `C` value: the 0x34-byte header, then name, comment and members.
    fn build_c(name: &str, comment: &str, members: &[Vec<u8>], num_user: i32) -> Vec<u8> {
        let (n, cm) = (utf16(name), utf16(comment));
        let mut c = vec![0u8; 0x34];
        let len = |v: &[u8]| i32::try_from(v.len()).unwrap();
        put(&mut c, 0x10, 0);
        put(&mut c, 0x14, len(&n));
        put(&mut c, 0x1C, len(&n));
        put(&mut c, 0x20, len(&cm));
        put(&mut c, 0x28, len(&n) + len(&cm));
        put(&mut c, 0x30, num_user);
        c.extend(n);
        c.extend(cm);
        for m in members {
            c.extend(m);
        }
        c
    }

    #[test]
    fn builtin_c_parses_group_with_mixed_sids() {
        let c = build_c(
            "Administrators",
            "Admins",
            &[
                sid_bytes(5, &[21, 2045929730, 4291864563, 4095200145, 500]),
                sid_bytes(5, &[4]),
            ],
            2,
        );
        let g = parse_builtin_c(&c).unwrap();
        assert_eq!(g.name, "Administrators");
        assert_eq!(g.comment, "Admins");
        assert_eq!(
            g.users,
            "S-1-5-21-2045929730-4291864563-4095200145-500, S-1-5-4"
        );
    }

    #[test]
    fn builtin_c_authority_prints_unsigned() {
        // Authority bytes 00 00 FF FF FF FF print unsigned. (The top two
        // authority bytes are part of the `0x101` type test, so they are 0.)
        let c = build_c("G", "", &[sid_bytes(0xFFFF_FFFF, &[7])], 1);
        assert_eq!(parse_builtin_c(&c).unwrap().users, "S-1-4294967295-7");
    }

    #[test]
    fn unknown_sid_type_with_huge_count_terminates() {
        let mut unknown = sid_bytes(5, &[4]);
        unknown[0] = 1;
        unknown[1] = 2; // 0x201: neither 0x101 nor 0x501
        let c = build_c("G", "C", &[unknown], i32::MAX);
        let start = std::time::Instant::now();
        let g = parse_builtin_c(&c).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(g.users, "");
        assert_eq!(g.name, "G");
    }

    #[test]
    fn builtin_c_members_before_unknown_type_are_kept() {
        let mut unknown = sid_bytes(5, &[4]);
        unknown[1] = 2;
        let c = build_c("G", "", &[sid_bytes(5, &[11]), unknown], 5);
        assert_eq!(parse_builtin_c(&c).unwrap().users, "S-1-5-11");
    }

    #[test]
    fn builtin_c_out_of_range_drops_group() {
        let mut c = build_c("Administrators", "Admins", &[], 0);
        put(&mut c, 0x14, 0x1000);
        assert_eq!(parse_builtin_c(&c), None);
        // A member SID cut short throws in Array.Copy.
        let mut c = build_c("G", "", &[sid_bytes(5, &[4])], 1);
        c.truncate(c.len() - 1);
        assert_eq!(parse_builtin_c(&c), None);
        // A member count with nothing behind it throws in ToInt32.
        assert_eq!(parse_builtin_c(&build_c("G", "", &[], 1)), None);
        // A header cut short.
        assert_eq!(parse_builtin_c(&[0u8; 0x30]), None);
    }

    #[test]
    fn builtin_c_no_members_is_empty_users() {
        let g = parse_builtin_c(&build_c("Power Users", "PU", &[], 0)).unwrap();
        assert_eq!(g.users, "");
        // A negative count runs the loop zero times.
        let g = parse_builtin_c(&build_c("G", "", &[], -5)).unwrap();
        assert_eq!(g.users, "");
    }

    #[test]
    fn builtin_row_shapes() {
        let g = parse_builtin_c(&build_c(
            "Power Users",
            "Power Users are included for backwards compatibility",
            &[],
            0,
        ))
        .unwrap();
        let row = builtin_row(&g, r"ROOT\SAM\Domains\Builtin\Aliases");
        assert_eq!(row.batch_value_name, "Multiple");
        assert_eq!(row.batch_value_data1, "GroupName: Power Users");
        assert_eq!(
            row.batch_value_data2,
            "Comment: Power Users are included for backwards compatibility"
        );
        assert_eq!(row.batch_value_data3, "Users: ");
        let header: Vec<&str> = row.detail_columns.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            header.join(","),
            "GroupName,BatchKeyPath,Comment,BatchValueName,Users"
        );
        assert_eq!(row.detail_columns[1].1, r"ROOT\SAM\Domains\Builtin\Aliases");
        assert_eq!(row.detail_columns[3].1, "Multiple");
    }
}
