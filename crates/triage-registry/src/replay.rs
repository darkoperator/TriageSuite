//! Transaction-log replay for new-format (Windows 8.1 and later) registry
//! logs, done here rather than by notatin.
//!
//! notatin can replay `.LOG1`/`.LOG2` itself, but with deleted-record
//! recovery on it copies the whole hive and walks its entire key tree once
//! for every log entry. A 245 MB SYSTEM hive with 58 MB of logs never
//! finished. `replay` applies the logs to the hive image once; the caller
//! then opens the result with recovery and no logs, so recovery runs one
//! pass over the final hive, which is what RECmd does too.
//!
//! The rules follow notatin 1.0.1 (`parser.rs` `apply_transaction_logs`,
//! `transaction_log.rs` `update_parser`), which follow the format notes at
//! <https://github.com/msuhanov/regf/blob/master/Windows%20registry%20file%20format%20specification.md#new-format-1>:
//! logs are applied oldest first; a log entry applies only when both of its
//! hashes check, its sequence number is not older than the hive's, and it
//! follows the last applied entry without a gap. The first entry that fails
//! ends that log, not the replay: a log is written in a circle, so its
//! newest entries are followed by overwritten older ones, and the next log
//! carries on from the last entry applied. A primary whose base block
//! checksum is wrong takes the newest log's base block and only that log.
//! Unlike notatin, an entry whose page lies outside the hive ends its log
//! instead of failing the whole open.

/// Size of the primary file's base block; hive bins start here.
const BASE_BLOCK_LEN: usize = 4096;
/// Bytes of the base block the checksum covers and the log copies.
const HEADER_LEN: usize = 512;
const PRIMARY_SEQ: usize = 4;
const SECONDARY_SEQ: usize = 8;
const HIVE_BINS_SIZE: usize = 40;
const CHECKSUM: usize = 508;
/// A log entry's fixed header: signature through hash 2.
const ENTRY_HEADER_LEN: usize = 40;
/// Marvin32 seed for log entry hashes.
const LOG_SEED: u64 = 0x82EF_4D88_7A4E_55C5;

/// What `replay` made of a hive and its logs.
#[derive(Debug, PartialEq, Eq)]
pub enum Replayed {
    /// The hive image with every applicable log entry applied (unchanged if
    /// it was clean); open it without logs.
    Hive(Vec<u8>),
    /// Not a hive or logs this replays (no `regf` primary, or a dirty hive
    /// whose logs hold no new-format entry): open as before.
    Unsupported,
}

struct Entry<'a> {
    sequence: u32,
    hive_bins_size: u32,
    /// (offset from the first hive bin, bytes)
    pages: Vec<(usize, &'a [u8])>,
    hashes_ok: bool,
}

struct Log<'a> {
    header: &'a [u8],
    primary_seq: u32,
    entries: Vec<Entry<'a>>,
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

fn put_u32(b: &mut [u8], at: usize, v: u32) {
    if let Some(s) = b.get_mut(at..at + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

/// The base block checksum of `header` (its first 508 bytes XORed as
/// little-endian u32s, 0 written as 1 and all-ones as all-ones minus one);
/// `None` when `header` is shorter than 508 bytes.
pub fn base_block_checksum(header: &[u8]) -> Option<u32> {
    let mut sum = 0u32;
    for at in (0..CHECKSUM).step_by(4) {
        sum ^= u32_at(header, at)?;
    }
    Some(match sum {
        0 => 1,
        u32::MAX => u32::MAX - 1,
        s => s,
    })
}

/// Marvin32, as .NET's `marvin32.cpp` defines it.
pub fn marvin32(seed: u64, data: &[u8]) -> u64 {
    fn block(a: &mut u32, b: &mut u32) {
        *b ^= *a;
        *a = a.rotate_left(20).wrapping_add(*b);
        *b = b.rotate_left(9);
        *b ^= *a;
        *a = a.rotate_left(27).wrapping_add(*b);
        *b = b.rotate_left(19);
    }
    // The seed's low and high halves.
    let (mut s0, mut s1) = (seed as u32, (seed >> 32) as u32);
    let (words, tail) = data.as_chunks::<4>();
    for w in words {
        s0 = s0.wrapping_add(u32::from_le_bytes(*w));
        block(&mut s0, &mut s1);
    }
    s0 = s0.wrapping_add(match tail {
        [] => 0x80,
        [a] => 0x8000 | u32::from(*a),
        [a, b] => 0x0080_0000 | u32::from(u16::from_le_bytes([*a, *b])),
        [a, b, c] => 0x8000_0000 | (u32::from(*c) << 16) | u32::from(u16::from_le_bytes([*a, *b])),
        _ => 0,
    });
    block(&mut s0, &mut s1);
    block(&mut s0, &mut s1);
    u64::from(s0) | (u64::from(s1) << 32)
}

/// The entries of one log, from offset 512, up to the first one that does
/// not parse; `None` when `bytes` is not a log (no `regf` header).
fn parse_log(bytes: &[u8]) -> Option<Log<'_>> {
    let header = bytes.get(..HEADER_LEN)?;
    if !header.starts_with(b"regf") {
        return None;
    }
    let primary_seq = u32_at(header, PRIMARY_SEQ)?;
    let mut entries = Vec::new();
    let mut at = HEADER_LEN;
    while let Some(entry) = parse_entry(bytes, at) {
        at += entry.1;
        entries.push(entry.0);
    }
    Some(Log {
        header,
        primary_seq,
        entries,
    })
}

/// The entry at `at` and its size, if one is there whole.
fn parse_entry(bytes: &[u8], at: usize) -> Option<(Entry<'_>, usize)> {
    let rest = bytes.get(at..)?;
    if !rest.starts_with(b"HvLE") {
        return None;
    }
    let size = usize::try_from(u32_at(rest, 4)?).ok()?;
    if size < ENTRY_HEADER_LEN {
        return None;
    }
    let raw = rest.get(..size)?;
    let sequence = u32_at(raw, 12)?;
    let hive_bins_size = u32_at(raw, 16)?;
    let count = usize::try_from(u32_at(raw, 20)?).ok()?;
    let hash1 = u64_at(raw, 24)?;
    let hash2 = u64_at(raw, 32)?;
    let mut refs_at = ENTRY_HEADER_LEN;
    let mut data_at = refs_at.checked_add(count.checked_mul(8)?)?;
    let mut pages = Vec::new();
    for _ in 0..count {
        let offset = usize::try_from(u32_at(raw, refs_at)?).ok()?;
        let len = usize::try_from(u32_at(raw, refs_at + 4)?).ok()?;
        let page = raw.get(data_at..data_at.checked_add(len)?)?;
        pages.push((offset, page));
        refs_at += 8;
        data_at += len;
    }
    let hashes_ok = hash1 == marvin32(LOG_SEED, &raw[ENTRY_HEADER_LEN..])
        && hash2 == marvin32(LOG_SEED, &raw[..32]);
    Some((
        Entry {
            sequence,
            hive_bins_size,
            pages,
            hashes_ok,
        },
        size,
    ))
}

/// Apply `logs` (the hive's `.LOG1`/`.LOG2`, in any order) to `primary`.
pub fn replay(mut primary: Vec<u8>, logs: &[Vec<u8>]) -> Replayed {
    if primary.len() < BASE_BLOCK_LEN || !primary.starts_with(b"regf") {
        return Replayed::Unsupported;
    }
    let mut logs: Vec<Log<'_>> = logs.iter().filter_map(|l| parse_log(l)).collect();
    logs.sort_by_key(|l| l.primary_seq);

    let checksum_ok = base_block_checksum(&primary) == u32_at(&primary, CHECKSUM);
    if !checksum_ok {
        // Only the newest log, and its copy of the base block.
        let Some(newest) = logs.pop() else {
            return Replayed::Unsupported;
        };
        primary[..HEADER_LEN].copy_from_slice(newest.header);
        logs = vec![newest];
    }
    let (Some(primary_seq), Some(secondary_seq), Some(bins_size)) = (
        u32_at(&primary, PRIMARY_SEQ),
        u32_at(&primary, SECONDARY_SEQ),
        u32_at(&primary, HIVE_BINS_SIZE),
    ) else {
        return Replayed::Unsupported;
    };
    if primary_seq == secondary_seq {
        return Replayed::Hive(primary);
    }
    if logs.iter().all(|l| l.entries.is_empty()) {
        return Replayed::Unsupported;
    }

    let mut last: Option<u32> = None;
    let mut bins_size = bins_size;
    for log in &logs {
        if log.primary_seq < secondary_seq {
            continue;
        }
        if let Some(n) = last {
            if Some(log.primary_seq) != n.checked_add(1) {
                continue;
            }
        }
        for entry in &log.entries {
            if !entry.hashes_ok {
                break;
            }
            if entry.sequence < secondary_seq {
                continue;
            }
            if entry.hive_bins_size % 4096 != 0 {
                break;
            }
            if let Some(n) = last {
                if Some(entry.sequence) != n.checked_add(1) {
                    break;
                }
            }
            let Ok(entry_bins) = usize::try_from(entry.hive_bins_size) else {
                break;
            };
            let want = BASE_BLOCK_LEN.saturating_add(entry_bins);
            if primary.len() < want {
                primary.resize(want, 0);
            }
            let fits = entry.pages.iter().all(|(offset, page)| {
                BASE_BLOCK_LEN
                    .checked_add(*offset)
                    .and_then(|s| s.checked_add(page.len()))
                    .is_some_and(|end| end <= primary.len())
            });
            if !fits {
                break;
            }
            for (offset, page) in &entry.pages {
                let start = BASE_BLOCK_LEN + offset;
                primary[start..start + page.len()].copy_from_slice(page);
            }
            bins_size = bins_size.max(entry.hive_bins_size);
            last = Some(entry.sequence);
        }
    }
    if let Some(n) = last {
        put_u32(&mut primary, PRIMARY_SEQ, n);
        put_u32(&mut primary, SECONDARY_SEQ, n);
        put_u32(&mut primary, HIVE_BINS_SIZE, bins_size);
        if let Some(sum) = base_block_checksum(&primary) {
            put_u32(&mut primary, CHECKSUM, sum);
        }
    }
    Replayed::Hive(primary)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vectors from .NET's `MarvinTests.cs`
    /// (https://github.com/mono/corefx/blob/c4eeab9fc2faa0195a812e552cd73ee298d39386/src/Common/tests/Tests/System/MarvinTests.cs),
    /// the reference notatin's implementation cites.
    #[test]
    fn marvin32_matches_the_dotnet_vectors() {
        const S1: u64 = 0x004F_B61A_001B_DBCC;
        const S2: u64 = 0x804F_B61A_001B_DBCC;
        const S3: u64 = 0x804F_B61A_801B_DBCC;
        let d256: Vec<u8> = (0..=255).collect();
        let cases: [(u64, &[u8], u64); 21] = [
            (S1, &[], 0x30ED_35C1_00CD_3C7D),
            (S1, &[0xAF], 0x48E7_3FC7_7D75_DDC1),
            (S1, &[0xE7, 0x0F], 0xB5F6_E1FC_485D_BFF8),
            (S1, &[0x37, 0xF4, 0x95], 0xF0B0_7C78_9B8C_F7E8),
            (S1, &[0x86, 0x42, 0xDC, 0x59], 0x7008_F2E8_7E9C_F556),
            (S1, &[0x15, 0x3F, 0xB7, 0x98, 0x26], 0xE6C0_8C6D_A2AF_A997),
            (
                S1,
                &[0x09, 0x32, 0xE6, 0x24, 0x6C, 0x47],
                0x6F04_BF1A_5EA2_4060,
            ),
            (
                S1,
                &[0xAB, 0x42, 0x7E, 0xA8, 0xD1, 0x0F, 0xC7],
                0xE118_47E4_F067_8C41,
            ),
            (S1, &d256, 0x7DFC_AB33_FCEA_D72C),
            (S2, &[], 0x10A9_D5D3_996F_D65D),
            (S2, &[0xAF], 0x6820_1F91_960E_BF91),
            (S2, &[0xE7, 0x0F], 0x64B5_8163_1F6A_B378),
            (S2, &[0x37, 0xF4, 0x95], 0xE1F2_DFA6_E513_1408),
            (S2, &[0x86, 0x42, 0xDC, 0x59], 0x3628_9D96_54FB_49F6),
            (S2, &d256, 0x73B4_AE56_9E0D_B919),
            (S3, &[0x00], 0xA37F_B0DA_2ECA_E06C),
            (S3, &[0xFF], 0xFECE_F370_701A_E054),
            (S3, &[0x00, 0xFF], 0xA638_E757_0004_8880),
            (S3, &[0xFF, 0x00], 0xBDFB_46D9_6973_0E2A),
            (S3, &[0xFF, 0x00, 0xFF], 0x9D85_77C0_FE0D_30BF),
            (S3, &[0x00, 0xFF, 0x00, 0xFF], 0x24EA_A279_D9A5_29CA),
        ];
        for (seed, data, want) in cases {
            assert_eq!(marvin32(seed, data), want, "seed {seed:#x} data {data:?}");
        }
    }

    /// A primary of `bins` hive-bin bytes, dirty (primary `seq`, secondary
    /// `seq - 1`), with a correct checksum.
    fn primary(seq: u32, bins: usize) -> Vec<u8> {
        let mut p = vec![0u8; BASE_BLOCK_LEN + bins];
        p[..4].copy_from_slice(b"regf");
        put_u32(&mut p, PRIMARY_SEQ, seq);
        put_u32(&mut p, SECONDARY_SEQ, seq - 1);
        put_u32(&mut p, HIVE_BINS_SIZE, u32::try_from(bins).unwrap());
        let sum = base_block_checksum(&p).unwrap();
        put_u32(&mut p, CHECKSUM, sum);
        p
    }

    /// One log entry with `pages` at their offsets, hashed unless `corrupt`.
    fn entry(seq: u32, bins: u32, pages: &[(u32, &[u8])], corrupt: bool) -> Vec<u8> {
        let data: usize = pages.iter().map(|(_, b)| b.len()).sum();
        let size = (ENTRY_HEADER_LEN + pages.len() * 8 + data).div_ceil(512) * 512;
        let mut e = vec![0u8; size];
        e[..4].copy_from_slice(b"HvLE");
        put_u32(&mut e, 4, u32::try_from(size).unwrap());
        put_u32(&mut e, 12, seq);
        put_u32(&mut e, 16, bins);
        put_u32(&mut e, 20, u32::try_from(pages.len()).unwrap());
        let mut r = ENTRY_HEADER_LEN;
        let mut d = ENTRY_HEADER_LEN + pages.len() * 8;
        for (off, b) in pages {
            put_u32(&mut e, r, *off);
            put_u32(&mut e, r + 4, u32::try_from(b.len()).unwrap());
            e[d..d + b.len()].copy_from_slice(b);
            r += 8;
            d += b.len();
        }
        let h1 = marvin32(LOG_SEED, &e[ENTRY_HEADER_LEN..]);
        e[24..32].copy_from_slice(&h1.to_le_bytes());
        let h2 = marvin32(LOG_SEED, &e[..32]);
        e[32..40].copy_from_slice(&h2.to_le_bytes());
        if corrupt {
            let last = e.len() - 1;
            e[last] ^= 0xFF;
        }
        e
    }

    /// A log whose header says `seq`, followed by `entries`.
    fn log(seq: u32, entries: &[Vec<u8>]) -> Vec<u8> {
        let mut l = vec![0u8; HEADER_LEN];
        l[..4].copy_from_slice(b"regf");
        put_u32(&mut l, PRIMARY_SEQ, seq);
        for e in entries {
            l.extend_from_slice(e);
        }
        l
    }

    fn hive(r: Replayed) -> Vec<u8> {
        match r {
            Replayed::Hive(h) => h,
            Replayed::Unsupported => panic!("unsupported"),
        }
    }

    #[test]
    fn entries_apply_in_order_and_the_header_is_made_clean() {
        let p = primary(10, 8192);
        let a = [0xAAu8; 4096];
        let b = [0xBBu8; 4096];
        let l = log(
            9,
            &[
                entry(9, 8192, &[(0, &a)], false),
                entry(10, 12288, &[(8192, &b)], false),
            ],
        );
        let h = hive(replay(p, &[l]));
        assert_eq!(
            h.len(),
            BASE_BLOCK_LEN + 12288,
            "grown to the last entry's bins"
        );
        assert!(h[BASE_BLOCK_LEN..BASE_BLOCK_LEN + 4096]
            .iter()
            .all(|&x| x == 0xAA));
        assert!(h[BASE_BLOCK_LEN + 8192..].iter().all(|&x| x == 0xBB));
        assert_eq!(u32_at(&h, PRIMARY_SEQ), Some(10));
        assert_eq!(u32_at(&h, SECONDARY_SEQ), Some(10));
        assert_eq!(u32_at(&h, HIVE_BINS_SIZE), Some(12288));
        assert_eq!(base_block_checksum(&h), u32_at(&h, CHECKSUM));
    }

    #[test]
    fn a_bad_hash_or_a_sequence_gap_stops_the_replay() {
        let a = [0xAAu8; 512];
        let b = [0xBBu8; 512];
        // The second entry's hash is wrong: only the first applies.
        let l = log(
            9,
            &[
                entry(9, 8192, &[(0, &a)], false),
                entry(10, 8192, &[(512, &b)], true),
            ],
        );
        let h = hive(replay(primary(10, 8192), &[l]));
        assert_eq!(h[BASE_BLOCK_LEN], 0xAA);
        assert_eq!(h[BASE_BLOCK_LEN + 512], 0);
        assert_eq!(u32_at(&h, SECONDARY_SEQ), Some(9));
        // 9 then 11: the gap stops it after 9.
        let l = log(
            9,
            &[
                entry(9, 8192, &[(0, &a)], false),
                entry(11, 8192, &[(512, &b)], false),
            ],
        );
        let h = hive(replay(primary(10, 8192), &[l]));
        assert_eq!(h[BASE_BLOCK_LEN + 512], 0);
        assert_eq!(u32_at(&h, PRIMARY_SEQ), Some(9));
    }

    #[test]
    fn older_entries_are_skipped_and_the_two_logs_chain() {
        let a = [0xAAu8; 512];
        let b = [0xBBu8; 512];
        let c = [0xCCu8; 512];
        // Secondary is 9: in LOG1, entry 8 is older and skipped; LOG2 (from
        // 10) follows LOG1.
        let log1 = log(
            9,
            &[
                entry(8, 8192, &[(0, &c)], false),
                entry(9, 8192, &[(0, &a)], false),
            ],
        );
        let log2 = log(10, &[entry(10, 8192, &[(512, &b)], false)]);
        let h = hive(replay(primary(10, 8192), &[log2.clone(), log1]));
        assert_eq!(h[BASE_BLOCK_LEN], 0xAA);
        assert_eq!(h[BASE_BLOCK_LEN + 512], 0xBB);
        assert_eq!(u32_at(&h, PRIMARY_SEQ), Some(10));
        // A log whose header is older than the hive is skipped whole.
        let stale = log(8, &[entry(9, 8192, &[(0, &c)], false)]);
        let h = hive(replay(primary(10, 8192), &[stale, log2]));
        assert_eq!(h[BASE_BLOCK_LEN], 0);
        assert_eq!(h[BASE_BLOCK_LEN + 512], 0xBB);
    }

    /// Each log is a circle: its newest entries are followed by older,
    /// overwritten ones. The wrap ends that log, and the other log carries
    /// on from the last entry applied.
    #[test]
    fn a_wrapped_log_ends_and_the_other_log_carries_on() {
        let a = [0xAAu8; 512];
        let b = [0xBBu8; 512];
        let c = [0xCCu8; 512];
        let stale = [0xDDu8; 512];
        // The hive is far behind both logs (secondary 9). LOG2 holds 20-21,
        // then a stale 5; LOG1 holds 22, then a stale 6.
        let log2 = log(
            20,
            &[
                entry(20, 8192, &[(0, &a)], false),
                entry(21, 8192, &[(512, &b)], false),
                entry(5, 8192, &[(1024, &stale)], false),
            ],
        );
        let log1 = log(
            22,
            &[
                entry(22, 8192, &[(1536, &c)], false),
                entry(6, 8192, &[(2048, &stale)], false),
            ],
        );
        let h = hive(replay(primary(10, 8192), &[log1, log2]));
        assert_eq!(h[BASE_BLOCK_LEN], 0xAA);
        assert_eq!(h[BASE_BLOCK_LEN + 512], 0xBB);
        assert_eq!(h[BASE_BLOCK_LEN + 1024], 0, "a stale entry is not applied");
        assert_eq!(
            h[BASE_BLOCK_LEN + 1536],
            0xCC,
            "LOG1 carries on after LOG2's wrap"
        );
        assert_eq!(h[BASE_BLOCK_LEN + 2048], 0);
        assert_eq!(u32_at(&h, PRIMARY_SEQ), Some(22));
    }

    #[test]
    fn a_page_outside_the_hive_stops_the_replay_without_failing() {
        let a = [0xAAu8; 512];
        let l = log(
            9,
            &[
                entry(9, 8192, &[(0, &a)], false),
                entry(10, 8192, &[(u32::MAX - 100, &a)], false),
            ],
        );
        let h = hive(replay(primary(10, 8192), &[l]));
        assert_eq!(h[BASE_BLOCK_LEN], 0xAA);
        assert_eq!(u32_at(&h, PRIMARY_SEQ), Some(9));
    }

    #[test]
    fn a_clean_hive_is_returned_as_it_is() {
        let mut p = primary(10, 4096);
        put_u32(&mut p, SECONDARY_SEQ, 10);
        let sum = base_block_checksum(&p).unwrap();
        put_u32(&mut p, CHECKSUM, sum);
        let a = [0xAAu8; 512];
        let l = log(10, &[entry(10, 4096, &[(0, &a)], false)]);
        assert_eq!(replay(p.clone(), &[l]), Replayed::Hive(p));
    }

    #[test]
    fn a_bad_checksum_takes_the_newest_logs_base_block() {
        let mut p = primary(10, 8192);
        put_u32(&mut p, CHECKSUM, 0x1234);
        let a = [0xAAu8; 512];
        let b = [0xBBu8; 512];
        // The older log would write 0xAA; only the newest (0xBB) is used.
        let older = log(9, &[entry(9, 8192, &[(0, &a)], false)]);
        // The newest log (its header's primary sequence is higher) holds a
        // dirty base block, primary 11 and secondary 8.
        let mut newest = log(11, &[entry(9, 8192, &[(512, &b)], false)]);
        put_u32(&mut newest, SECONDARY_SEQ, 8);
        put_u32(&mut newest, HIVE_BINS_SIZE, 8192);
        let h = hive(replay(p, &[newest, older]));
        assert_eq!(h[BASE_BLOCK_LEN], 0, "the older log is not used");
        assert_eq!(h[BASE_BLOCK_LEN + 512], 0xBB);
        assert_eq!(base_block_checksum(&h), u32_at(&h, CHECKSUM));
    }

    #[test]
    fn not_a_hive_or_old_format_logs_are_unsupported() {
        assert_eq!(replay(vec![0u8; 8192], &[]), Replayed::Unsupported);
        assert_eq!(replay(b"regf".to_vec(), &[]), Replayed::Unsupported);
        // A dirty hive whose log has no HvLE entry (the old DIRT format).
        let mut old = log(9, &[]);
        old.extend_from_slice(b"DIRT");
        old.resize(4096, 0);
        assert_eq!(replay(primary(10, 4096), &[old]), Replayed::Unsupported);
    }

    /// Every truncation of a hive and its log replays or is refused, never
    /// panics.
    #[test]
    fn truncated_inputs_never_panic() {
        let a = [0xAAu8; 512];
        let p = primary(10, 8192);
        let l = log(
            9,
            &[
                entry(9, 8192, &[(0, &a), (4096, &a)], false),
                entry(10, 8192, &[(512, &a)], false),
            ],
        );
        for cut in (0..l.len()).step_by(7) {
            let _ = replay(p.clone(), &[l[..cut].to_vec()]);
        }
        for cut in (0..p.len()).step_by(61) {
            let _ = replay(p[..cut].to_vec(), std::slice::from_ref(&l));
        }
        // A size field that claims more than the file, or less than a header.
        let mut big = l.clone();
        put_u32(&mut big, HEADER_LEN + 4, u32::MAX);
        let _ = replay(p.clone(), &[big]);
        let mut small = l.clone();
        put_u32(&mut small, HEADER_LEN + 4, 8);
        let _ = replay(p.clone(), &[small]);
        let mut many = l;
        put_u32(&mut many, HEADER_LEN + 20, u32::MAX);
        let _ = replay(p, &[many]);
    }
}
