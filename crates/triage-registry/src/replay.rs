//! Transaction-log replay as Registry 2026.10.1 (`Registry/LogReplay.cs`)
//! performs it: [`replay`] applies a dirty primary's new-format logs
//! (`*.LOG1`/`*.LOG2`, "HvLE" entries) and returns the recovered image, byte
//! for byte the one `RegistryHive.ProcessTransactionLogs` returns. The port
//! keeps upstream's structure (`BaseBlock`, `IsNewLog`, `ApplyNewLogs`,
//! `ApplyNewLog`, `ApplyEntries`, `InvalidEntry`, `FinishBaseBlock`) and its
//! message wording. It differs in three places, each marked "Deliberate
//! difference" below: old-format logs are not applied, and two bounds keep a
//! corrupt log from growing the image without limit. Where upstream would
//! throw or index out of range, the read is checked and the entry is invalid.
//!
//! Also here: the integrity primitives a log is checked with (the Marvin32
//! hash of a log entry, the XOR-32 checksum of a base block) and [`is_dirty`],
//! the rule the EZ tools decide to replay by.

/// The seed Windows hashes log entries with (`LogReplay.MarvinSeed`).
pub const MARVIN_SEED: u64 = 0x82EF_4D88_7A4E_55C5;

/// The 64-bit Marvin32 hash of `data` under `seed`, ported from
/// `Registry/Other/Marvin.cs` (`ComputeHash`). Total over every input: the
/// arithmetic wraps, as the C# `uint` arithmetic does.
pub fn marvin32(seed: u64, data: &[u8]) -> u64 {
    let mut p0 = seed as u32;
    let mut p1 = (seed >> 32) as u32;

    let (words, tail) = data.as_chunks::<4>();
    for word in words {
        p0 = p0.wrapping_add(u32::from_le_bytes(*word));
        mix(&mut p0, &mut p1);
    }

    // The 0-3 trailing bytes, then a 0x80 terminator byte above them.
    let mut last = 0x80u32 << (8 * tail.len());
    for (i, b) in tail.iter().enumerate() {
        last |= u32::from(*b) << (8 * i);
    }
    p0 = p0.wrapping_add(last);

    mix(&mut p0, &mut p1);
    mix(&mut p0, &mut p1);
    (u64::from(p1) << 32) | u64::from(p0)
}

fn mix(rp0: &mut u32, rp1: &mut u32) {
    let mut p0 = *rp0;
    let mut p1 = *rp1;

    p1 ^= p0;
    p0 = p0.rotate_left(20);

    p0 = p0.wrapping_add(p1);
    p1 = p1.rotate_left(9);

    p1 ^= p0;
    p0 = p0.rotate_left(27);

    p0 = p0.wrapping_add(p1);
    p1 = p1.rotate_left(19);

    *rp0 = p0;
    *rp1 = p1;
}

/// The XOR-32 checksum of a base block's first 508 bytes (`LogReplay.Checksum`):
/// 0 is written as 1 and 0xFFFF_FFFF as 0xFFFF_FFFE. `None` for fewer than the
/// 512 bytes of a base block header.
pub fn checksum(block: &[u8]) -> Option<u32> {
    let head = block.get(..508).filter(|_| block.len() >= 512)?;
    let (words, _) = head.as_chunks::<4>();
    let sum = words.iter().fold(0u32, |x, w| x ^ u32::from_le_bytes(*w));
    Some(match sum {
        0 => 1,
        0xFFFF_FFFF => 0xFFFF_FFFE,
        x => x,
    })
}

/// A base block, the hive's (`BaseBlockSize`) and the size it is aligned to.
const BASE_BLOCK_SIZE: usize = 4096;
/// A new-format log's base block, and the alignment of its entries.
const LOG_BASE_BLOCK_SIZE: usize = 512;
/// A log entry's fixed header: signature, size, flags, sequence number, hive
/// bins data size, dirty pages count, hash1, hash2.
const ENTRY_HEADER: usize = 40;
const HIVE_BIN_ALIGNMENT: u32 = 4096;
/// The largest hive bins data size an entry may claim (2 GiB).
const MAX_HIVE_BINS_DATA_SIZE: u32 = 0x8000_0000;

/// A transaction log as `TransactionLogFileInfo` carries it: the file name
/// (its extension says which log it is) and its bytes.
#[derive(Debug, Clone, Copy)]
pub struct LogFile<'a> {
    pub name: &'a str,
    pub bytes: &'a [u8],
}

/// What [`replay`] made of a primary and its logs (`LogReplay.Result`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replayed {
    /// The recovered hive; the primary unchanged when `!recovered`.
    pub image: Vec<u8>,
    /// At least one log was applied, even one that held no entry to apply.
    pub recovered: bool,
    /// The sequence number of the last entry applied.
    pub last_sequence: Option<u32>,
    /// Indices into `logs`, in application order.
    pub applied: Vec<usize>,
    /// `LogReplay`'s `Result.Messages`, in its wording.
    pub messages: Vec<String>,
}

/// Which hives the EZ tools treat as dirty, and so replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DirtyRule {
    /// RECmd and AmcacheParser: the sequence numbers differ, or the checksum
    /// is wrong and there are logs to take the base block from.
    #[default]
    SequenceOrChecksum,
    /// AppCompatCacheParser: the sequence numbers differ.
    SequenceOnly,
}

/// RECmd/AmcacheParser: seq differ || (bad checksum && have_logs). AppCompatCacheParser: seq differ.
/// `false` for fewer than the 512 bytes of a base block header.
pub fn is_dirty(base_block: &[u8], rule: DirtyRule, have_logs: bool) -> bool {
    let Some(sum) = checksum(base_block) else {
        return false;
    };
    let sequence_differs = u32_at(base_block, 4) != u32_at(base_block, 8);
    let bad_checksum = u32_at(base_block, 508) != Some(sum);
    match rule {
        DirtyRule::SequenceOrChecksum => sequence_differs || (bad_checksum && have_logs),
        DirtyRule::SequenceOnly => sequence_differs,
    }
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    let bytes = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    let bytes = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

/// `BitConverter.ToUInt32` where upstream reads a field it has already
/// established is there; 0 where it would have thrown.
fn u32_or_0(b: &[u8], off: usize) -> u32 {
    u32_at(b, off).unwrap_or(0)
}

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    if let Some(slot) = b.get_mut(off..off + 4) {
        slot.copy_from_slice(&v.to_le_bytes());
    }
}

/// `Path.GetFileName`.
fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// `{n:N0}` in the invariant culture: thousands grouped with commas.
fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A base block: the fields recovery uses (`LogReplay.BaseBlock`).
struct BaseBlock {
    valid: bool,
    dirty: bool,
    primary_sequence: u32,
    secondary_sequence: u32,
    last_written: i64,
    hive_bins_data_size: u32,
    flags: u32,
}

impl BaseBlock {
    fn new(b: &[u8], primary: bool) -> Self {
        let valid = b.len() >= 512 && u32_at(b, 508) == checksum(b) && b.starts_with(b"regf");
        let primary_sequence = u32_or_0(b, 4);
        let secondary_sequence = u32_or_0(b, 8);
        let mut last_written = u64_at(b, 12).map_or(0, |v| v as i64);
        let mut hive_bins_data_size = u32_or_0(b, 40);
        if primary && !valid {
            // The base block can't be trusted: the hive bins data size from
            // the file size, and the last written time from the first hive bin.
            let bins = b.len().saturating_sub(BASE_BLOCK_SIZE) / BASE_BLOCK_SIZE * BASE_BLOCK_SIZE;
            hive_bins_data_size = u32::try_from(bins).unwrap_or(u32::MAX);
            last_written = if b.len() >= BASE_BLOCK_SIZE + 0x1C {
                u64_at(b, BASE_BLOCK_SIZE + 0x14).map_or(0, |v| v as i64)
            } else {
                0
            };
        }
        BaseBlock {
            valid,
            dirty: !valid || primary_sequence != secondary_sequence,
            primary_sequence,
            secondary_sequence,
            last_written,
            hive_bins_data_size,
            flags: u32_at(b, 144).unwrap_or(0),
        }
    }
}

/// `LogReplay.State`, with the result's lists alongside.
struct State<'a> {
    primary: BaseBlock,
    bytes: Vec<u8>,
    apply_count: u32,
    last_sequence: Option<u32>,
    hive_bins_data_size: u32,
    flags: u32,
    /// The log whose base block a recovered invalid primary takes.
    new_log_base: Option<usize>,
    /// Deliberate difference: no page may end past this (`primary.len()` plus
    /// every log's length). Every legitimate byte of growth is backed by a
    /// dirty page in a log, and the bound keeps a corrupt log from allocating
    /// gigabytes.
    growth_bound: u64,
    logs: &'a [LogFile<'a>],
    applied: Vec<usize>,
    messages: Vec<String>,
}

impl State<'_> {
    /// Writes a page, growing the image when it is past the end. The caller
    /// has checked `offset + page.len()` against `growth_bound`.
    fn write(&mut self, offset: usize, page: &[u8]) {
        let end = offset + page.len();
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
        }
        self.bytes[offset..end].copy_from_slice(page);
    }
}

/// Why a log can't be used (`NotEligibleException`'s message).
type NotEligible = String;

/// Replays `logs` (named `*.LOG`, `*.LOG1`, `*.LOG2`) over a copy of
/// `primary`, as `LogReplay.Replay` does.
pub fn replay(primary: &[u8], logs: &[LogFile<'_>]) -> Replayed {
    let base = BaseBlock::new(primary, true);
    let growth_bound = logs.iter().fold(primary.len() as u64, |n, l| {
        n.saturating_add(l.bytes.len() as u64)
    });
    let mut state = State {
        hive_bins_data_size: base.hive_bins_data_size,
        flags: base.flags,
        primary: base,
        bytes: primary.to_vec(),
        apply_count: 0,
        last_sequence: None,
        new_log_base: None,
        growth_bound,
        logs,
        applied: Vec::new(),
        messages: Vec::new(),
    };

    if !state.primary.dirty {
        state.messages.push("The hive is not dirty".into());
        return not_recovered(state);
    }

    let usable = |i: &usize| !logs[*i].bytes.is_empty();
    let named = |ext: &str| {
        (0..logs.len()).filter(usable).find(|&i| {
            let name = logs[i].name.as_bytes();
            name.len() >= ext.len()
                && name[name.len() - ext.len()..].eq_ignore_ascii_case(ext.as_bytes())
        })
    };
    let log = named(".LOG");
    let mut log1 = named(".LOG1");
    let mut log2 = named(".LOG2");

    // Logs that aren't named like the hive's: the first two as LOG1 and LOG2.
    let others: Vec<usize> = (0..logs.len())
        .filter(usable)
        .filter(|i| Some(*i) != log && Some(*i) != log1 && Some(*i) != log2)
        .collect();
    let other = |n: usize| others.get(n).copied();
    if log1.is_none() {
        log1 = other(0);
    }
    if log2.is_none() {
        log2 = other(if log1 == other(0) { 1 } else { 0 });
    }

    let new_log = is_new_log(&mut state, log);
    let new_log1 = is_new_log(&mut state, log1);
    let new_log2 = is_new_log(&mut state, log2);
    let old_log = is_old_log(&mut state, log);
    let old_log1 = is_old_log(&mut state, log1);
    let old_log2 = is_old_log(&mut state, log2);

    // The new format and the dual logging scheme first.
    let outcome = match (log1, log2, log) {
        (Some(l1), Some(l2), _) if new_log1 && new_log2 => apply_new_logs(&mut state, l1, l2),
        (Some(l1), _, _) if new_log1 => apply_new_log(&mut state, l1),
        (_, Some(l2), _) if new_log2 => apply_new_log(&mut state, l2),
        (_, _, Some(l)) if new_log => apply_new_log(&mut state, l),
        (Some(l1), Some(l2), _) if old_log1 && old_log2 => {
            // The newer of the two.
            let ts1 = BaseBlock::new(logs[l1].bytes, false).last_written;
            let ts2 = BaseBlock::new(logs[l2].bytes, false).last_written;
            apply_old_log(&mut state, if ts1 >= ts2 { l1 } else { l2 })
        }
        (Some(l1), _, _) if old_log1 => apply_old_log(&mut state, l1),
        (_, Some(l2), _) if old_log2 => apply_old_log(&mut state, l2),
        (_, _, Some(l)) if old_log => apply_old_log(&mut state, l),
        _ => {
            state
                .messages
                .push("No transaction log that can be applied was found".into());
            Ok(())
        }
    };
    if let Err(message) = outcome {
        state.messages.push(message);
    }

    if state.apply_count == 0 {
        return not_recovered(state);
    }
    finish_base_block(state)
}

fn not_recovered(state: State<'_>) -> Replayed {
    // Nothing was written: pages are only written by an applied log.
    Replayed {
        image: state.bytes,
        recovered: false,
        last_sequence: None,
        applied: Vec::new(),
        messages: state.messages,
    }
}

fn is_new_log(state: &mut State<'_>, log: Option<usize>) -> bool {
    let Some(i) = log else { return false };
    let b = state.logs[i].bytes;
    if b.len() <= LOG_BASE_BLOCK_SIZE + ENTRY_HEADER
        || !b.starts_with(b"regf")
        || u32_at(b, 28) != Some(6)
    {
        return false;
    }
    if BaseBlock::new(b, false).dirty {
        state.messages.push(format!(
            "{}: its base block is invalid or dirty, so it is not used",
            file_name(state.logs[i].name)
        ));
        return false;
    }
    true
}

fn is_old_log(state: &mut State<'_>, log: Option<usize>) -> bool {
    let Some(i) = log else { return false };
    let b = state.logs[i].bytes;
    if b.len() < LOG_BASE_BLOCK_SIZE + 4 || !b.starts_with(b"regf") {
        return false;
    }
    if !matches!(u32_at(b, 28), Some(1 | 2)) {
        return false;
    }
    let bb = BaseBlock::new(b, false);
    if bb.dirty {
        state.messages.push(format!(
            "{}: its base block is invalid or dirty, so it is not used",
            file_name(state.logs[i].name)
        ));
        return false;
    }
    b.len() as u64 >= dirty_pages_start(bb.hive_bins_data_size) + 512
        && b.get(LOG_BASE_BLOCK_SIZE..LOG_BASE_BLOCK_SIZE + 4) == Some(b"DIRT")
}

fn dirty_pages_start(hive_bins_data_size: u32) -> u64 {
    let unaligned = LOG_BASE_BLOCK_SIZE as u64 + 4 + u64::from(hive_bins_data_size / 4096);
    unaligned.div_ceil(512) * 512
}

/// Sequence number `a` is earlier than `b`, allowing for overflow.
fn is_earlier(a: u32, b: u32) -> bool {
    if a >= b {
        a - b > 0x7FFF_FFFF
    } else {
        b - a <= 0x7FFF_FFFF
    }
}

fn apply_new_logs(state: &mut State<'_>, log1: usize, log2: usize) -> Result<(), NotEligible> {
    let seq1 = u32_or_0(state.logs[log1].bytes, 4);
    let seq2 = u32_or_0(state.logs[log2].bytes, 4);
    let (first, second) = if is_earlier(seq1, seq2) {
        (log1, log2)
    } else {
        (log2, log1)
    };

    if !state.primary.valid {
        // Only the log with the latest entries, as Windows does.
        return apply_new_log(state, second);
    }

    if let Err(message) = apply_new_log(state, first) {
        state.messages.push(message);
        return apply_new_log(state, second);
    }

    let continues = state
        .last_sequence
        .is_some_and(|last| u32_or_0(state.logs[second].bytes, 4) == last.wrapping_add(1));
    if continues {
        apply_new_log(state, second)?;
    }
    Ok(())
}

fn apply_new_log(state: &mut State<'_>, log: usize) -> Result<(), NotEligible> {
    let b = state.logs[log].bytes;
    let bb = BaseBlock::new(b, false);
    let name = file_name(state.logs[log].name);

    if state.apply_count >= 2 {
        return Err(format!("{name}: no more than two logs can be applied"));
    }
    if let Some(last) = state.last_sequence {
        if is_earlier(bb.primary_sequence, last.wrapping_add(1)) {
            return Err(format!(
                "{name}: its entries are not after the last one applied"
            ));
        }
    }
    if state.primary.valid && is_earlier(bb.primary_sequence, state.primary.secondary_sequence) {
        return Err(format!(
            "{name}: its entries (from sequence number {}) are older than the hive ({})",
            bb.primary_sequence, state.primary.secondary_sequence
        ));
    }

    state.new_log_base = Some(log);
    state.flags = bb.flags;

    let applied = apply_entries(state, b, bb.primary_sequence, name);

    state.apply_count += 1;
    state.applied.push(log);
    state.messages.push(if applied > 0 {
        format!(
            "{name}: applied {} log entries (sequence numbers {} to {})",
            grouped(applied),
            bb.primary_sequence,
            state
                .last_sequence
                .map(|s| s.to_string())
                .unwrap_or_default()
        )
    } else {
        format!("{name}: no log entries to apply")
    });
    Ok(())
}

/// Applies the entries of a new-format log from `first_sequence` on, until
/// one is invalid or out of sequence; returns how many were applied.
fn apply_entries(state: &mut State<'_>, b: &[u8], first_sequence: u32, name: &str) -> usize {
    let mut expected = first_sequence;
    let mut position = LOG_BASE_BLOCK_SIZE;
    let mut applied = 0;
    while position + ENTRY_HEADER <= b.len() {
        // A log holds older entries after the current ones, so an invalid
        // entry is how most logs end (upstream only debug-logs the reason).
        let Ok(entry) = valid_entry(b, position, expected) else {
            break;
        };

        let pages_sum: u64 = entry.refs.iter().map(|&(_, size)| u64::from(size)).sum();
        if pages_sum + entry.pages as u64 > b.len() as u64 {
            state.messages.push(format!(
                "{name}: the dirty pages of the entry with sequence number {expected} are past the end of the log"
            ));
            break;
        }

        // Deliberate difference: a page whose end passes the growth bound
        // makes its entry invalid (see `State::growth_bound`).
        let past_bound = entry.refs.iter().any(|&(offset, size)| {
            BASE_BLOCK_SIZE as u64 + u64::from(offset) + u64::from(size) > state.growth_bound
        });
        if past_bound {
            state.messages.push(format!(
                "{name}: a dirty page of the entry with sequence number {expected} is past what the hive and its logs can hold, so it is not applied"
            ));
            break;
        }

        state.last_sequence = Some(expected);
        state.flags = (state.flags & !1) | (u32_or_0(b, position + 8) & 1);
        state.hive_bins_data_size = entry.hive_bins_data_size;

        let mut from = entry.pages;
        for &(offset, size) in &entry.refs {
            let size = size as usize;
            // Inside the log (checked against `pages_sum` above) and inside
            // the growth bound, which fits in memory with the logs themselves.
            let page = &b[from..from + size];
            state.write(BASE_BLOCK_SIZE + offset as usize, page);
            from += size;
        }

        applied += 1;
        position += entry.size;
        expected = expected.wrapping_add(1);
    }
    applied
}

/// A log entry `InvalidEntry` found nothing wrong with.
struct ValidEntry {
    size: usize,
    hive_bins_data_size: u32,
    /// Where the dirty pages start.
    pages: usize,
    /// (offset relative to the hive bins data, size) of each dirty page.
    refs: Vec<(u32, u32)>,
}

/// The entry at `position`, or why it can't be applied (`InvalidEntry`, its
/// checks in upstream's order). The caller has checked that the 40-byte
/// header is inside `b`.
fn valid_entry(b: &[u8], position: usize, expected: u32) -> Result<ValidEntry, String> {
    if b.get(position..position + 4) != Some(b"HvLE") {
        return Err("no log entry signature".into());
    }

    let size = u32_or_0(b, position + 4);
    if size < 512 || !size.is_multiple_of(512) {
        return Err(format!("invalid size 0x{size:X}"));
    }
    let size = size as usize;
    if position as u64 + size as u64 > b.len() as u64 {
        return Err(format!(
            "the entry (0x{size:X} bytes) is past the end of the log"
        ));
    }

    // Deliberate difference: more than 2 GiB of hive bins is invalid too.
    let hive_bins_data_size = u32_or_0(b, position + 16);
    if hive_bins_data_size < HIVE_BIN_ALIGNMENT
        || !hive_bins_data_size.is_multiple_of(HIVE_BIN_ALIGNMENT)
        || hive_bins_data_size > MAX_HIVE_BINS_DATA_SIZE
    {
        return Err(format!(
            "invalid hive bins data size 0x{hive_bins_data_size:X}"
        ));
    }

    let count = u32_or_0(b, position + 20);
    if count == 0 || ENTRY_HEADER as u64 + 8 * u64::from(count) > size as u64 {
        return Err(format!("invalid dirty pages count {count}"));
    }

    let entry = &b[position..position + size];
    let hash1 = u64_at(entry, 24);
    let hash2 = u64_at(entry, 32);
    if Some(marvin32(MARVIN_SEED, &entry[..32])) != hash2
        || Some(marvin32(MARVIN_SEED, &entry[ENTRY_HEADER..])) != hash1
    {
        return Err("invalid hashes".into());
    }

    let sequence = u32_or_0(entry, 12);
    if sequence != expected {
        return Err(format!(
            "sequence number {sequence} where {expected} was expected"
        ));
    }

    // `count` dirty page references fit in the entry, checked above.
    let refs = (0..count as usize)
        .map(|i| {
            let at = ENTRY_HEADER + 8 * i;
            (u32_or_0(entry, at), u32_or_0(entry, at + 4))
        })
        .collect();
    Ok(ValidEntry {
        size,
        hive_bins_data_size,
        pages: position + ENTRY_HEADER + 8 * count as usize,
        refs,
    })
}

/// Deliberate difference: old-format ("DIRT") logs are not applied; Task 24
/// of the EZ 2026.10 parity plan owns them. The eligibility check upstream
/// makes before applying one is kept, so its message is too.
fn apply_old_log(state: &mut State<'_>, log: usize) -> Result<(), NotEligible> {
    let bb = BaseBlock::new(state.logs[log].bytes, false);
    let name = file_name(state.logs[log].name);
    if bb.last_written < state.primary.last_written {
        return Err(format!("{name}: it is older than the hive"));
    }
    state
        .messages
        .push(format!("{name}: old format log, not applied"));
    Ok(())
}

/// The primary's base block when it is valid, else the applied log's; with
/// the sequence numbers, hive bins data size and flags recovery ended with,
/// file type 0, and its checksum (`FinishBaseBlock`).
fn finish_base_block(mut state: State<'_>) -> Replayed {
    let Some(head) = state.bytes.get(..BASE_BLOCK_SIZE) else {
        // Upstream throws here (`Buffer.BlockCopy` past the end): a primary
        // shorter than a base block whose logs applied no entry.
        state
            .messages
            .push("The recovered hive is shorter than a base block".into());
        return not_recovered(state);
    };
    let mut base_block = vec![0u8; BASE_BLOCK_SIZE];
    if state.primary.valid {
        base_block.copy_from_slice(head);
    } else if let Some(src) = state
        .new_log_base
        .and_then(|i| state.logs[i].bytes.get(..LOG_BASE_BLOCK_SIZE))
    {
        base_block[..LOG_BASE_BLOCK_SIZE].copy_from_slice(src);
    }

    let sequence = state
        .last_sequence
        .unwrap_or_else(|| u32_or_0(&base_block, 4));
    put_u32(&mut base_block, 4, sequence);
    put_u32(&mut base_block, 8, sequence);
    put_u32(&mut base_block, 40, state.hive_bins_data_size);
    put_u32(&mut base_block, 144, state.flags);
    put_u32(&mut base_block, 28, 0);
    let sum = checksum(&base_block).unwrap_or(1);
    put_u32(&mut base_block, 508, sum);

    state.bytes[..BASE_BLOCK_SIZE].copy_from_slice(&base_block);
    Replayed {
        image: state.bytes,
        recovered: true,
        last_sequence: state.last_sequence,
        applied: state.applied,
        messages: state.messages,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The published Marvin32 test vectors (the seed and inputs of the .NET
    /// runtime's `MarvinTests`).
    #[test]
    fn marvin32_matches_the_published_vectors() {
        const SEED: u64 = 0x004F_B61A_001B_DBCC;
        assert_eq!(marvin32(SEED, &[]), 0x30ED_35C1_00CD_3C7D);
        assert_eq!(marvin32(SEED, &[0xAF]), 0x48E7_3FC7_7D75_DDC1);
        assert_eq!(
            marvin32(SEED, &[0x86, 0x42, 0xDC, 0x59]),
            0x7008_F2E8_7E9C_F556
        );
        assert_eq!(
            marvin32(SEED, &[0xAB, 0x42, 0x7E, 0xA8, 0xD1, 0x0F, 0xC7]),
            0xE118_47E4_F067_8C41
        );
    }

    #[test]
    fn checksum_is_the_xor_of_the_first_127_dwords() {
        let mut block = vec![0u8; 512];
        block[0..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        block[504..508].copy_from_slice(&0x0000_00FFu32.to_le_bytes());
        // The stored checksum at 508 is not part of the sum.
        block[508..512].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(checksum(&block), Some(0x1234_5678 ^ 0xFF));
    }

    #[test]
    fn checksum_never_yields_zero_or_all_ones() {
        assert_eq!(checksum(&[0u8; 512]), Some(1));
        let mut ones = vec![0u8; 512];
        ones[0..4].copy_from_slice(&[0xFF; 4]);
        assert_eq!(checksum(&ones), Some(0xFFFF_FFFE));
    }

    #[test]
    fn checksum_needs_a_whole_base_block_header() {
        assert_eq!(checksum(&[0u8; 511]), None);
        assert_eq!(checksum(&[]), None);
    }

    #[test]
    fn marvin_seed_is_the_registry_seed() {
        assert_eq!(MARVIN_SEED, 0x82EF_4D88_7A4E_55C5);
    }
}
