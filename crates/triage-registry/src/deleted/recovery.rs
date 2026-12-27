//! What Registry 2026.10.1 recovers with `RecoverDeleted` on, as an overlay
//! on the live tree notatin reads:
//!
//! - **extra values**: the value-list scan of `GetSubKeysAndValues`, which
//!   reads past a live key's value count and keeps the free value records
//!   it finds there;
//! - **deleted keys**: `BuildDeletedRegistryKeys` phase 1 (unreferenced key
//!   nodes and their values), phase 2 (the tree they form among
//!   themselves) and phase 3 (hanging each tree under its live parent), with
//!   `UpdateChildPaths`.
//!
//! Recovered keys and values RECmd never prints (a tree whose parent is not
//! a live key, a value no key claims) are dropped.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use notatin::cell_key_node::CellKeyNode;
use notatin::cell_key_value::CellKeyValueDataTypes;
use notatin::cell_value::CellValue;
use triage_core::timestamp::filetime_to_datetime;

use super::catalogue::{catalogue, Catalogue, Record};
use super::record::{vk_data_block, DataBlock, NkRecord, VkRecord, NK_NAME};
use crate::hive::Hive;
use crate::image::{abs_size, read_hive, u32_at, BASE_BLOCK};
use crate::value::{bytes_to_hex_dashed, content_from_raw, data_type_from_raw, value_type_label};

/// `BuildDeletedRegistryKeys` skips a key node claiming more values.
const MAX_VALUE_COUNT: u32 = 10_000;
/// The deepest a recovered subtree goes below its live parent: Windows'
/// own limit on key depth. Registry has none (and its recursive
/// `UpdateChildPaths` overflows the stack long before a hostile chain
/// ends); the cut keeps building, walking and dropping a tree total.
pub const MAX_RECOVERED_DEPTH: usize = 512;
/// `DataTypeEnum.RegUwpArrayRect`: Registry reads any larger type as
/// `RegUnknown`.
const REG_UWP_LAST: u32 = 293;
/// `DateTimeOffset.FromFileTime` throws past this tick count.
const FILETIME_MAX: u64 = 2_650_467_743_999_999_999;

/// The hive image, shared by every recovered value so that none holds a
/// copy of its data (a big-data block can be as long as the image).
#[derive(Clone)]
struct SharedImage(Arc<[u8]>);

impl std::fmt::Debug for SharedImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SharedImage({} bytes)", self.0.len())
    }
}

/// A value record recovered by Registry's rules. Its data block is read on
/// demand from the hive image ([`RecoveredValue::block`]), so a recovery
/// holds the image once however many values point at the same data.
#[derive(Debug, Clone)]
pub struct RecoveredValue {
    /// Relative to the first hbin (hive cell-offset form).
    pub offset: u32,
    /// `VkCellRecord.ValueName`.
    pub name: String,
    /// The type field masked to its low 12 bits (`DataTypeRaw`).
    pub data_type_raw: u32,
    /// The data-size field as stored (bit 31 = resident).
    pub data_size_raw: u32,
    pub free: bool,
    /// How many bytes the catalogue read for the record.
    record_len: usize,
    minor_version: u32,
    image: SharedImage,
}

/// A recovered value's data as Registry's `ValueData` gives it: a decoded
/// value, or the data block itself, rendered as `BitConverter.ToString`
/// renders it, where `ValueData` returns the raw block (a free record whose
/// block is shorter than its data, a type Registry's enum does not name,
/// and every decode that throws).
#[derive(Debug, Clone, PartialEq)]
pub enum RecoveredContent {
    Value(CellValue),
    Hex(String),
}

/// A deleted key hung under a live key, with its recovered values and the
/// deleted keys under it.
#[derive(Debug, Clone)]
pub struct RecoveredKey {
    /// Relative to the first hbin (hive cell-offset form).
    pub offset: u32,
    /// `NkCellRecord.Name`.
    pub name: String,
    /// notatin's form: the live parent's path (`\ROOT\...`), then the names.
    pub path: String,
    /// The last-written FILETIME, as stored.
    pub last_write_raw: i64,
    pub values: Vec<RecoveredValue>,
    pub sub_keys: Vec<RecoveredKey>,
}

impl RecoveredKey {
    /// The last-written time; `None` when the FILETIME is out of range.
    pub fn last_write(&self) -> Option<DateTime<Utc>> {
        filetime_to_datetime(i128::from(self.last_write_raw))
    }
}

impl RecoveredValue {
    fn new(vk: &VkRecord<'_>, minor_version: u32, image: &SharedImage) -> Self {
        RecoveredValue {
            offset: vk.offset,
            name: vk.name(),
            data_type_raw: vk.data_type_raw(),
            data_size_raw: vk.data_size_raw(),
            free: vk.free(),
            record_len: vk.bytes.len(),
            minor_version,
            image: image.clone(),
        }
    }

    /// `VkCellRecord.DataBlockRaw`: [`vk_data_block`] over the record, read
    /// again from the image. Up to the image's size for a hostile big-data
    /// value; nothing keeps it.
    pub fn block(&self) -> DataBlock {
        let image = &self.image.0;
        let bytes = read_hive(
            image,
            self.offset,
            u64::try_from(self.record_len).unwrap_or(u64::MAX),
        );
        vk_data_block(
            image,
            self.minor_version,
            &VkRecord {
                offset: self.offset,
                bytes,
            },
        )
    }

    /// `ValueType`, by the live rule ([`value_type_label`]).
    pub fn value_type(&self) -> String {
        let dt =
            data_type_from_raw(self.data_type_raw).unwrap_or(CellKeyValueDataTypes::REG_UNKNOWN);
        value_type_label(dt, self.data_type_raw)
    }

    /// `ValueDataRaw`: the data part of the block, cut to the bytes there
    /// are.
    pub fn raw(&self) -> Vec<u8> {
        self.raw_of(&self.block())
    }

    /// [`RecoveredValue::raw`] over a block already read with
    /// [`RecoveredValue::block`] (one read per row for a caller that needs
    /// both the content and the raw bytes).
    pub fn raw_of(&self, block: &DataBlock) -> Vec<u8> {
        data_of(block)
    }

    /// Where the image this value reads from starts: the hive's own image,
    /// never a copy (pins the memory bound).
    #[doc(hidden)]
    pub fn image_addr(&self) -> *const u8 {
        self.image.0.as_ptr()
    }

    /// `VkCellRecord.ValueData` over the block, by Registry's type:
    ///
    /// - a free record whose block is shorter than its data length: the
    ///   block;
    /// - REG_DWORD: 0 unless the data length is 4; then the first four
    ///   bytes **of the block**, which for a value in a data cell is the
    ///   cell's size field, as Registry reads it;
    /// - REG_DWORD_BIG_ENDIAN: the block's first bytes (up to four),
    ///   folded big-endian, the size field again for a data cell;
    /// - REG_QWORD: 0 unless the data length is 8, then the eight data bytes;
    /// - REG_FILETIME: the eight bytes at the data, whatever its length,
    ///   when `DateTimeOffset.FromFileTime` takes them;
    /// - the strings, REG_LINK, REG_NONE, REG_BINARY, the resource types
    ///   (and the UWP types, see below): [`content_from_raw`] over the data
    ///   when the block holds all of it;
    /// - a type Registry does not name (12-15, 17-256, past 293): the block.
    ///
    /// Anything that does not fit is the block (`ValueData`'s catch). The
    /// UWP types (257-293) decode as live values do, not as Registry's own
    /// formatting does.
    pub fn content(&self) -> RecoveredContent {
        self.content_of(&self.block())
    }

    /// [`RecoveredValue::content`] over a block already read with
    /// [`RecoveredValue::block`].
    pub fn content_of(&self, block: &DataBlock) -> RecoveredContent {
        let hex = || RecoveredContent::Hex(bytes_to_hex_dashed(&block.bytes));
        let len = u64::from(block.data_len);
        let have = u64::try_from(block.bytes.len()).unwrap_or(u64::MAX);
        if self.free && have < len {
            return hex();
        }
        let start = block.data_start;
        let at = |n: usize| block.bytes.get(start..start.checked_add(n)?);
        let fits = u64::try_from(start).is_ok_and(|s| s.saturating_add(len) <= have);
        let decoded = |bytes: &[u8]| {
            RecoveredContent::Value(content_from_raw(
                self.data_type_raw,
                self.data_size_raw,
                bytes,
            ))
        };
        let registry_type = if self.data_type_raw > REG_UWP_LAST {
            999
        } else {
            self.data_type_raw
        };
        match registry_type {
            4 if len != 4 => RecoveredContent::Value(CellValue::U32(0)),
            4 => block.bytes.get(..4).map_or_else(hex, |b| {
                RecoveredContent::Value(CellValue::U32(u32::from_le_bytes(
                    b.try_into().unwrap_or_default(),
                )))
            }),
            5 => RecoveredContent::Value(CellValue::U32(
                block
                    .bytes
                    .iter()
                    .take(4)
                    .fold(0u32, |acc, &b| (acc << 8) | u32::from(b)),
            )),
            11 if len != 8 => RecoveredContent::Value(CellValue::U64(0)),
            11 => at(8).map_or_else(hex, |b| {
                RecoveredContent::Value(CellValue::U64(u64::from_le_bytes(
                    b.try_into().unwrap_or_default(),
                )))
            }),
            16 => match at(8) {
                Some(b)
                    if u64::from_le_bytes(b.try_into().unwrap_or([0xFF; 8])) <= FILETIME_MAX =>
                {
                    decoded(b)
                }
                _ => hex(),
            },
            0..=3 | 6..=10 | 257..=REG_UWP_LAST if fits => decoded(&data_of(block)),
            _ => hex(),
        }
    }
}

/// `ValueDataRaw` of a block: the data, or as much of it as the block
/// holds; nothing when the data would start past the block.
fn data_of(block: &DataBlock) -> Vec<u8> {
    let len = usize::try_from(block.data_len).unwrap_or(usize::MAX);
    let start = block.data_start;
    match start.checked_add(len) {
        Some(end) if end <= block.bytes.len() => block.bytes.get(start..end).unwrap_or_default(),
        _ => block.bytes.get(start..).unwrap_or_default(),
    }
    .to_vec()
}

/// Keys of `_keyPathKeyMap` compare as `StringComparer.OrdinalIgnoreCase`:
/// each character upper-cased by its simple mapping.
fn fold(path: &str) -> String {
    path.chars()
        .map(|c| {
            let mut upper = c.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect()
}

/// The offset a [`Recovery`] keys the live key `key` by: notatin's
/// `file_offset_absolute` less the 4096-byte base block, the
/// [`crate::RawCell::offset`] form. `None` for an offset outside that form.
pub fn live_key_offset(key: &CellKeyNode) -> Option<u32> {
    key.file_offset_absolute
        .checked_sub(BASE_BLOCK)
        .and_then(|o| u32::try_from(o).ok())
}

/// The live tree as notatin reads it.
#[derive(Default)]
struct Live {
    /// Live key offset (hive cell-offset form) -> notatin path, in walk
    /// order.
    order: Vec<u32>,
    paths: HashMap<u32, String>,
    /// Folded live paths.
    folded: HashSet<String>,
}

fn live_tree(hive: &mut Hive) -> Live {
    let mut live = Live::default();
    let Some(root) = hive.root() else {
        return live;
    };
    let mut stack = vec![root];
    while let Some(mut key) = stack.pop() {
        let Some(offset) = live_key_offset(&key) else {
            continue;
        };
        if live.paths.contains_key(&offset) {
            continue;
        }
        live.order.push(offset);
        live.folded.insert(fold(&key.path));
        live.paths.insert(offset, key.path.clone());
        let mut subs = hive.sub_keys(&mut key);
        subs.reverse();
        stack.extend(subs);
    }
    live
}

/// The u32 at entry `i` of a value list's data, when all of it is there.
fn entry(data: &[u8], i: usize) -> Option<u32> {
    u32_at(data, i.checked_mul(4)?)
}

/// `GetDataNodeFromOffset(list).Data`: the cell at `list` less its size
/// field; nothing when the size field is missing or under 4.
fn live_list_data(image: &[u8], list: u32) -> &[u8] {
    let Some(size) = u32_at(read_hive(image, list, 4), 0) else {
        return &[];
    };
    let size = abs_size(size);
    if size < 4 {
        return &[];
    }
    read_hive(image, list, u64::try_from(size).unwrap_or(u64::MAX))
        .get(4..)
        .unwrap_or_default()
}

/// A value list's offsets: the first `count` entries (as many as `data`
/// holds, duplicates kept), then Registry's scan past them, from the entry
/// after the last one taken (entry 1 when none was), of offsets that are
/// 8-aligned and at least 8, each kept once. Returns the offsets and how
/// many the count gave, or `None` when `strict` and the scan meets an entry
/// cut short (`BuildDeletedRegistryKeys` loops while `offsetIndex <
/// Data.Length` and throws there; `GetSubKeysAndValues` stops before it).
fn list_offsets(data: &[u8], count: u32, strict: bool) -> Option<(Vec<u32>, usize)> {
    let mut offsets = Vec::new();
    let mut seen = HashSet::new();
    let mut last = 0usize;
    for i in 0..usize::try_from(count).unwrap_or(usize::MAX) {
        let Some(os) = entry(data, i) else {
            break;
        };
        offsets.push(os);
        seen.insert(os);
        last = i;
    }
    let taken = offsets.len();
    let mut i = last.saturating_add(1);
    while i.saturating_mul(4) < data.len() {
        let Some(os) = entry(data, i) else {
            if strict {
                return None;
            }
            break;
        };
        if os < 8 || os % 8 != 0 {
            break;
        }
        if seen.insert(os) {
            offsets.push(os);
        }
        i += 1;
    }
    Some((offsets, taken))
}

/// A deleted key's value offsets, as `BuildDeletedRegistryKeys` phase 1
/// reads them; `None` drops the key (the phase's outer `catch`).
fn deleted_value_offsets(image: &[u8], nk: &NkRecord<'_>) -> Option<Vec<u32>> {
    let list = nk.value_list();
    if list == 0 {
        return Some(Vec::new());
    }
    let size = u32_at(read_hive(image, list, 4), 0)?;
    let count = nk.value_count();
    let size = u64::from(size).min(u64::from(count) * 4 + 4);
    let Some(data) = read_hive(image, list, size).get(4..) else {
        // `new DataNode` throws on fewer than 4 bytes: no list, key kept.
        return Some(Vec::new());
    };
    list_offsets(data, count, true).map(|(offsets, _)| offsets)
}

/// A deleted key node while the tree is built (`BuildDeletedRegistryKeys`).
struct Pending {
    offset: u32,
    name: String,
    last_write_raw: i64,
    parent: u32,
    values: Vec<RecoveredValue>,
    children: Vec<usize>,
}

/// Where a recovered key sits: its live parent, then its index in each
/// `sub_keys` (the first in `deleted_sub_keys(parent)`).
type Location = (u32, Vec<usize>);

/// The recovery overlay: extra values on live keys and deleted subtrees
/// hung under live keys, each keyed by the live key's offset relative to
/// the first hbin (`CellKeyNode::file_offset_absolute - 4096`, the
/// [`crate::RawCell::offset`] form).
#[derive(Debug, Default)]
pub struct Recovery {
    extra: HashMap<u32, Vec<RecoveredValue>>,
    deleted: HashMap<u32, Vec<RecoveredKey>>,
    /// Recovered paths `_keyPathKeyMap` gained, in insertion order.
    paths: Vec<String>,
    by_path: HashMap<String, Location>,
}

impl Recovery {
    /// Recover `hive` as Registry 2026.10.1 does with `RecoverDeleted` on,
    /// over the image notatin parsed (after log replay, as RECmd's
    /// `ProcessTransactionLogs` precedes `ParseHive`).
    pub fn build(hive: &mut Hive) -> Recovery {
        let live = live_tree(hive);
        let image = SharedImage(hive.shared_image());
        let minor_version = hive.minor_version();
        let bytes = Arc::clone(&image.0);
        let cat = catalogue(&bytes, hive.cells());

        let mut out = Recovery::default();
        let mut referenced = HashSet::new();
        for &offset in &live.order {
            let extra =
                live_extra_values(&bytes, &cat, offset, &mut referenced, minor_version, &image);
            if !extra.is_empty() {
                out.extra.insert(offset, extra);
            }
        }

        let mut keys = deleted_keys(&bytes, &cat, &live, &referenced, minor_version, &image);
        let top = build_tree(&mut keys);
        for id in top {
            out.attach(&mut keys, id, &cat, &live);
        }
        out
    }

    /// The values Registry adds to the live key at `live_key_offset` past
    /// its value count.
    pub fn extra_values(&self, live_key_offset: u32) -> &[RecoveredValue] {
        self.extra.get(&live_key_offset).map_or(&[], Vec::as_slice)
    }

    /// The deleted keys hung under the live key at `live_key_offset`.
    pub fn deleted_sub_keys(&self, live_key_offset: u32) -> &[RecoveredKey] {
        self.deleted
            .get(&live_key_offset)
            .map_or(&[], Vec::as_slice)
    }

    /// [`Recovery::extra_values`] of the live key `key`.
    pub fn extra_values_of(&self, key: &CellKeyNode) -> &[RecoveredValue] {
        live_key_offset(key).map_or(&[], |offset| self.extra_values(offset))
    }

    /// [`Recovery::deleted_sub_keys`] of the live key `key`.
    pub fn deleted_sub_keys_of(&self, key: &CellKeyNode) -> &[RecoveredKey] {
        live_key_offset(key).map_or(&[], |offset| self.deleted_sub_keys(offset))
    }

    /// `_keyPathKeyMap` entries for recovered keys: case-insensitive path, only paths no live key has.
    pub fn by_path(&self, path: &str) -> Option<&RecoveredKey> {
        let (parent, indices) = self.by_path.get(&fold(path))?;
        let (first, rest) = indices.split_first()?;
        let mut key = self.deleted.get(parent)?.get(*first)?;
        for &i in rest {
            key = key.sub_keys.get(i)?;
        }
        Some(key)
    }

    /// The paths of [`Recovery::by_path`], in the order Registry added them
    /// (for wildcard expansion).
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.paths.iter().map(String::as_str)
    }

    /// Nothing was recovered that RECmd prints.
    pub fn is_empty(&self) -> bool {
        self.extra.is_empty() && self.deleted.is_empty()
    }

    /// Phase 3 for the top-level key `id`: when its parent is a live,
    /// allocated key node, hang its tree there (`UpdateChildPaths` names
    /// it) and add its paths to `by_path`, descendants first, as Registry
    /// adds them.
    fn attach(&mut self, keys: &mut [Pending], id: usize, cat: &Catalogue<'_>, live: &Live) {
        let Some(top) = keys.get(id) else {
            return;
        };
        let parent = top.parent;
        if !matches!(cat.get(parent), Some(Record::Nk(nk)) if !nk.free()) {
            return;
        }
        let Some(live_path) = live.paths.get(&parent) else {
            return;
        };
        let slot = self.deleted.get(&parent).map_or(0, Vec::len);
        let (key, order) = materialize(keys, id, live_path);
        let (first, rest) = order
            .split_first()
            .map_or((None, &[][..]), |(f, r)| (Some(f), r));
        for (path, indices) in rest.iter().chain(first) {
            let folded = fold(path);
            if live.folded.contains(&folded) || self.by_path.contains_key(&folded) {
                continue;
            }
            let location = std::iter::once(slot)
                .chain(indices.iter().copied())
                .collect();
            self.by_path.insert(folded, (parent, location));
            self.paths.push(path.clone());
        }
        self.deleted.entry(parent).or_default().push(key);
    }
}

/// The key node at `offset`, read from the image as the catalogue reads a
/// record (for a live key notatin found that the catalogue did not keep).
fn nk_at(image: &[u8], offset: u32) -> NkRecord<'_> {
    let size = abs_size(u32_at(read_hive(image, offset, 4), 0).unwrap_or(0));
    NkRecord {
        offset,
        bytes: read_hive(image, offset, u64::try_from(size).unwrap_or(0)),
    }
}

/// `GetSubKeysAndValues`' value scan of the live key at `offset`: every
/// value record it adds is marked referenced, and those that came from
/// past the count are returned.
fn live_extra_values(
    image: &[u8],
    cat: &Catalogue<'_>,
    offset: u32,
    referenced: &mut HashSet<u32>,
    minor_version: u32,
    shared: &SharedImage,
) -> Vec<RecoveredValue> {
    let nk = match cat.get(offset) {
        Some(Record::Nk(nk)) => *nk,
        _ => nk_at(image, offset),
    };
    let list = nk.value_list();
    if list == 0 {
        return Vec::new();
    }
    let count = nk.value_count();
    let data = live_list_data(image, list);
    let Some((offsets, taken)) = list_offsets(data, count, false) else {
        return Vec::new();
    };
    let mut extra = Vec::new();
    let mut index = 0u64;
    for (position, os) in offsets.into_iter().enumerate() {
        match cat.get(os) {
            Some(Record::Vk(vk)) => {
                if index >= u64::from(count) && !vk.free() {
                    continue;
                }
                referenced.insert(os);
                if position >= taken {
                    extra.push(RecoveredValue::new(vk, minor_version, shared));
                }
                index += 1;
            }
            Some(Record::Nk(_)) => {}
            None => index += 1,
        }
    }
    extra
}

/// `BuildDeletedRegistryKeys` phase 1: every catalogued key node no live
/// key is, in catalogue order, with the values its list names (an
/// allocated value some live key references excepted).
fn deleted_keys(
    image: &[u8],
    cat: &Catalogue<'_>,
    live: &Live,
    referenced: &HashSet<u32>,
    minor_version: u32,
    shared: &SharedImage,
) -> Vec<Pending> {
    let mut keys = Vec::new();
    for record in cat.records() {
        let Record::Nk(nk) = record else {
            continue;
        };
        if live.paths.contains_key(&nk.offset) || nk.value_count() > MAX_VALUE_COUNT {
            continue;
        }
        let needed = u64::try_from(NK_NAME).unwrap_or(u64::MAX) + u64::from(nk.name_len());
        if u64::from(nk.size()) < needed {
            continue;
        }
        let Some(offsets) = deleted_value_offsets(image, nk) else {
            continue;
        };
        let values = offsets
            .iter()
            .filter_map(|os| match cat.get(*os) {
                Some(Record::Vk(vk)) if vk.free() || !referenced.contains(os) => {
                    Some(RecoveredValue::new(vk, minor_version, shared))
                }
                _ => None,
            })
            .collect();
        keys.push(Pending {
            offset: nk.offset,
            name: nk.name(),
            last_write_raw: nk.last_write_raw(),
            parent: nk.parent(),
            values,
            children: Vec::new(),
        });
    }
    keys
}

/// `BuildDeletedRegistryKeys` phase 2: each pass moves every top-level key
/// whose parent is a top-level key (as the pass began) under that key,
/// until a pass moves none. Returns the keys left at the top level, in
/// order. A key whose parent offsets loop, or point at itself, is moved
/// under its parent like any other and so never stays at the top level.
fn build_tree(keys: &mut [Pending]) -> Vec<usize> {
    let mut top: Vec<usize> = (0..keys.len()).collect();
    loop {
        let index: HashMap<u32, usize> = top
            .iter()
            .filter_map(|&id| Some((keys.get(id)?.offset, id)))
            .collect();
        let mut moved = HashSet::new();
        for &id in &top {
            let Some(&parent) = keys.get(id).and_then(|k| index.get(&k.parent)) else {
                continue;
            };
            if let Some(p) = keys.get_mut(parent) {
                p.children.push(id);
                moved.insert(id);
            }
        }
        if moved.is_empty() {
            return top;
        }
        top.retain(|id| !moved.contains(id));
    }
}

/// The tree under top-level key `id` as [`RecoveredKey`]s, named from
/// `live_path` down (`UpdateChildPaths`), cut at
/// [`MAX_RECOVERED_DEPTH`]; and every key's path with its child indices
/// below the top, preorder (the top first). Iterative, with a visited set,
/// so neither a deep tree nor a repeated id can run away.
fn materialize(
    keys: &mut [Pending],
    id: usize,
    live_path: &str,
) -> (RecoveredKey, Vec<(String, Vec<usize>)>) {
    // Preorder walk: each key's path, its parent in the walk, and each
    // key's children in their order.
    let mut order: Vec<(usize, String)> = Vec::new();
    let mut parent_of: HashMap<usize, (usize, usize)> = HashMap::new();
    let mut child_ids: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut visited = HashSet::new();
    let name = keys.get(id).map_or_else(String::new, |k| k.name.clone());
    let mut stack = vec![(id, format!("{live_path}\\{name}"), 1usize, None)];
    while let Some((at, path, depth, parent)) = stack.pop() {
        if !visited.insert(at) {
            continue;
        }
        if let Some(p) = parent {
            let siblings = child_ids.entry(p).or_default();
            parent_of.insert(at, (p, siblings.len()));
            siblings.push(at);
        }
        if depth < MAX_RECOVERED_DEPTH {
            let children = keys
                .get(at)
                .map(|k| k.children.as_slice())
                .unwrap_or_default();
            for &child in children.iter().rev() {
                if let Some(c) = keys.get(child) {
                    stack.push((child, format!("{path}\\{}", c.name), depth + 1, Some(at)));
                }
            }
        }
        order.push((at, path));
    }

    // Each key's index in its parent's children (recorded when it was
    // added, so O(1) per level), then up to the top: O(depth) per key.
    let position = |at: usize| -> Vec<usize> {
        let mut indices = Vec::new();
        let mut cur = at;
        while let Some(&(p, i)) = parent_of.get(&cur) {
            indices.push(i);
            cur = p;
        }
        indices.reverse();
        indices
    };
    let paths: Vec<(String, Vec<usize>)> = order
        .iter()
        .map(|(at, path)| (path.clone(), position(*at)))
        .collect();

    // Build bottom-up: reverse preorder sees every child before its parent.
    let mut built: HashMap<usize, RecoveredKey> = HashMap::new();
    for (at, path) in order.into_iter().rev() {
        let Some(k) = keys.get_mut(at) else {
            continue;
        };
        let sub_keys = child_ids
            .get(&at)
            .map(|cs| cs.iter().filter_map(|c| built.remove(c)).collect())
            .unwrap_or_default();
        built.insert(
            at,
            RecoveredKey {
                offset: k.offset,
                name: k.name.clone(),
                path,
                last_write_raw: k.last_write_raw,
                values: std::mem::take(&mut k.values),
                sub_keys,
            },
        );
    }
    let key = built.remove(&id).unwrap_or_else(|| RecoveredKey {
        offset: 0,
        name: String::new(),
        path: String::new(),
        last_write_raw: 0,
        values: Vec::new(),
        sub_keys: Vec::new(),
    });
    (key, paths)
}
