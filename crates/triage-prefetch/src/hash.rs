//! The prefetch hash and the executable path it validates.
//!
//! Windows names a prefetch file `NAME-XXXXXXXX.pf` after a hash of the
//! executable's upper-case NT device path (e.g.
//! `\DEVICE\HARDDISKVOLUME2\WINDOWS\SYSTEM32\CMD.EXE`), and stores the same
//! hash in the header. PECmd 2026.10 uses it to pick the executable's full path
//! out of the files loaded at launch: a candidate whose hash matches is
//! validated. Ported from Prefetch `PrefetchHash` and PECmd
//! `ExecutablePathResolver`.
//!
//! Hosting processes (svchost.exe, dllhost.exe, rundll32.exe, ...) and
//! `/prefetch:N` launches hash part of their command line too, so their path
//! can never be validated from the path alone.

use crate::format::PrefetchFile;

/// Which hash algorithm a prefetch format version uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashVariant {
    /// Windows XP and Server 2003 (format version 17).
    Xp,
    /// Windows Vista and later (format versions 23 to 31). The unrolled
    /// "2008" form gives the same result.
    Vista,
}

impl HashVariant {
    /// The variant a prefetch format version uses.
    pub fn for_version(version: u32) -> Self {
        if version == 17 {
            HashVariant::Xp
        } else {
            HashVariant::Vista
        }
    }
}

/// .NET `ToUpperInvariant` per UTF-16 unit: a character's simple upper-case
/// mapping when it is a single BMP character, else the unit unchanged (so `ß`
/// stays `ß`, and surrogates pass through).
fn upper_invariant_units(path: &str) -> Vec<u16> {
    path.encode_utf16()
        .map(|u| {
            let Some(c) = char::from_u32(u32::from(u)) else {
                return u;
            };
            let mut up = c.to_uppercase();
            match (up.next(), up.next()) {
                (Some(single), None) => u16::try_from(u32::from(single)).unwrap_or(u),
                _ => u,
            }
        })
        .collect()
}

/// The prefetch hash of an NT device path with `variant`'s algorithm. Each
/// upper-cased UTF-16 unit is folded in low byte first, then high byte.
pub fn prefetch_hash(path: &str, variant: HashVariant) -> u32 {
    let units = upper_invariant_units(path);
    match variant {
        HashVariant::Xp => {
            let mut hash: u32 = 0;
            for u in units {
                hash = hash.wrapping_mul(37).wrapping_add(u32::from(u & 0xff));
                hash = hash.wrapping_mul(37).wrapping_add(u32::from(u >> 8));
            }
            hash = hash.wrapping_mul(314_159_269);
            if hash > 0x8000_0000 {
                hash = hash.wrapping_neg();
            }
            hash % 1_000_000_007
        }
        HashVariant::Vista => {
            let mut hash: u32 = 314_159;
            for u in units {
                hash = hash.wrapping_mul(37).wrapping_add(u32::from(u & 0xff));
                hash = hash.wrapping_mul(37).wrapping_add(u32::from(u >> 8));
            }
            hash
        }
    }
}

/// PECmd 2026.10's `FullPath` and `PathValidated` for a prefetch file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutablePath {
    /// The validated path; with no validated candidate, every candidate of the
    /// best rank joined by `", "`; empty when there is none.
    pub full_path: String,
    /// True when `full_path` hashes to the header hash.
    pub validated: bool,
}

/// .exe before .tmp before .bin before anything else.
fn candidate_rank(path: &str) -> usize {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".exe") {
        0
    } else if lower.ends_with(".tmp") {
        1
    } else if lower.ends_with(".bin") {
        2
    } else {
        3
    }
}

/// A loaded file is a candidate when its file name is the executable name,
/// or, for a 29-character executable name (the header truncates longer
/// names), starts with it and ranks .exe/.tmp/.bin.
fn has_executable_name(path: &str, executable: &str) -> bool {
    if path.trim().is_empty() {
        return false;
    }
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    if file.eq_ignore_ascii_case(executable) {
        return true;
    }
    executable.encode_utf16().count() == 29
        && file.len() >= executable.len()
        && file.is_char_boundary(executable.len())
        && file[..executable.len()].eq_ignore_ascii_case(executable)
        && candidate_rank(file) < 3
}

/// The paths to hash for a candidate: itself, then for a `\VOLUME{...}` path
/// (how Windows 10+ stores it) the same path on `\DEVICE\HARDDISKVOLUME1`
/// through `255`, since Windows hashes the device path and the number is not
/// kept.
fn hash_paths(candidate: &str) -> Vec<String> {
    let mut out = vec![candidate.to_string()];
    let is_volume = candidate
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("\\VOLUME{"));
    if !is_volume {
        return out;
    }
    let Some(end) = candidate.find('}') else {
        return out;
    };
    let rest = &candidate[end + 1..];
    if rest.is_empty() {
        return out;
    }
    out.extend((1..=255).map(|n| format!("\\DEVICE\\HARDDISKVOLUME{n}{rest}")));
    out
}

/// PECmd `ExecutablePathResolver.Resolve`.
pub fn resolve_executable_path(pf: &PrefetchFile) -> ExecutablePath {
    let not_found = ExecutablePath {
        full_path: String::new(),
        validated: false,
    };
    if pf.executable_name.trim().is_empty() {
        return not_found;
    }
    let mut by_rank: [Vec<&str>; 4] = Default::default();
    for path in &pf.files_loaded {
        if !has_executable_name(path, &pf.executable_name) {
            continue;
        }
        let bucket = &mut by_rank[candidate_rank(path)];
        if !bucket.iter().any(|c| c.eq_ignore_ascii_case(path)) {
            bucket.push(path);
        }
    }
    let Some(best) = by_rank.iter().find(|b| !b.is_empty()) else {
        return not_found;
    };
    let variant = HashVariant::for_version(pf.version);
    for candidate in best {
        if hash_paths(candidate)
            .iter()
            .any(|p| prefetch_hash(p, variant) == pf.hash)
        {
            return ExecutablePath {
                full_path: (*candidate).to_string(),
                validated: true,
            };
        }
    }
    ExecutablePath {
        full_path: best.join(", "),
        validated: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Upstream PrefetchHashTests.
    #[test]
    fn hash_vectors_match_upstream() {
        for p in [
            r"\DEVICE\HARDDISKVOLUME1\WINDOWS\SYSTEM32\CMD.EXE",
            r"\device\harddiskvolume1\windows\system32\cmd.exe",
        ] {
            assert_eq!(prefetch_hash(p, HashVariant::Xp), 0x087B_4001);
        }
        assert_eq!(
            prefetch_hash(
                r"\DEVICE\HARDDISKVOLUME2\WINDOWS\SYSTEM32\CMD.EXE",
                HashVariant::Vista
            ),
            0x4A81_B364
        );
        assert_eq!(
            prefetch_hash(
                r"\DEVICE\HARDDISKVOLUME1\WINDOWS\SYSTEM32\CMD.EXE",
                HashVariant::Vista
            ),
            0x8930_5D47
        );
        assert_eq!(HashVariant::for_version(17), HashVariant::Xp);
        assert_eq!(HashVariant::for_version(30), HashVariant::Vista);
    }

    fn pf(version: u32, name: &str, hash: u32, files: &[&str]) -> PrefetchFile {
        PrefetchFile {
            version,
            executable_name: name.to_string(),
            hash,
            file_size: 0,
            run_count: 0,
            run_times: vec![],
            volumes: vec![],
            files_loaded: files.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn volume_path_validates_through_its_device_path() {
        // Windows 10 stores \VOLUME{...}; the hash is of HARDDISKVOLUME2.
        let r = resolve_executable_path(&pf(
            30,
            "CMD.EXE",
            0x4A81_B364,
            &[
                r"\VOLUME{01d8-x}\WINDOWS\SYSTEM32\KERNEL32.DLL",
                r"\VOLUME{01d8-x}\WINDOWS\SYSTEM32\CMD.EXE",
            ],
        ));
        assert_eq!(r.full_path, r"\VOLUME{01d8-x}\WINDOWS\SYSTEM32\CMD.EXE");
        assert!(r.validated);
    }

    #[test]
    fn unvalidated_candidates_are_joined_best_rank_only() {
        let r = resolve_executable_path(&pf(
            30,
            "SVCHOST.EXE",
            0x1234_5678,
            &[
                r"\VOLUME{v}\WINDOWS\SYSTEM32\SVCHOST.EXE",
                r"\VOLUME{v}\WINDOWS\SYSWOW64\svchost.exe",
                r"\VOLUME{v}\WINDOWS\SYSTEM32\svchost.exe",
                r"\VOLUME{v}\TEMP\SVCHOST.EXE.TMP",
            ],
        ));
        assert_eq!(
            r.full_path,
            r"\VOLUME{v}\WINDOWS\SYSTEM32\SVCHOST.EXE, \VOLUME{v}\WINDOWS\SYSWOW64\svchost.exe"
        );
        assert!(!r.validated);
    }

    #[test]
    fn truncated_29_character_names_match_by_prefix() {
        let name = "AAAAAAAAAAAAAAAAAAAAAAAAAA.EX"; // 29 characters
        assert_eq!(name.len(), 29);
        let r = resolve_executable_path(&pf(
            30,
            name,
            0,
            &[
                r"\VOLUME{v}\APPS\AAAAAAAAAAAAAAAAAAAAAAAAAA.EXE",
                r"\VOLUME{v}\APPS\AAAAAAAAAAAAAAAAAAAAAAAAAA.EXD",
            ],
        ));
        assert_eq!(
            r.full_path,
            r"\VOLUME{v}\APPS\AAAAAAAAAAAAAAAAAAAAAAAAAA.EXE"
        );
    }

    #[test]
    fn no_candidate_is_empty_and_unvalidated() {
        let r = resolve_executable_path(&pf(30, "X.EXE", 0, &[r"\VOLUME{v}\Y.DLL"]));
        assert_eq!(r.full_path, "");
        assert!(!r.validated);
    }
}
