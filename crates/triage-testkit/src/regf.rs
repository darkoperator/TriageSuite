//! A builder for small synthetic `regf` hives, byte by byte.
//!
//! A real hive pins a parser's behaviour only for the bytes it happens to
//! hold. This builds the hive a test needs: a root key named `ROOT` with the
//! values hung directly off it, each value's name, data layout and cell slack
//! spelled out exactly, so a test can state what a parser must make of
//! bytes no capture contains (a short `REG_DWORD`, a non-ASCII name without
//! the compressed-name flag, slack after a value cell). It also writes what
//! deleted-record recovery reads: live subkeys of the root, deleted keys,
//! values listed past a key's value count, and key-node remnants in other
//! cells' slack.
//!
//! Layout (Maxim Suhanov's regf specification): a 4096-byte base block, then
//! one hive bin at file offset 4096. The bin is 4096 bytes and grows in steps
//! of 4096 when the cells do not fit; the space after the last cell is one
//! free cell. Cells are 8-aligned, offsets are relative to the start of the
//! hive bins data, and the root key cell comes first, at 0x20.

/// Offset of the first cell: right after the 32-byte hive bin header.
const FIRST_CELL: usize = 0x20;
/// The root key's cell offset (relative to the hive bins data): it is the
/// first cell.
pub const ROOT_OFFSET: u32 = 0x20;
const BASE_BLOCK_LEN: usize = 4096;
const HBIN_STEP: usize = 4096;
/// The largest segment of a big-data value (minor version > 3).
const BIG_DATA_SEGMENT: usize = 16344;
/// `KEY_HIVE_ENTRY | KEY_NO_DELETE | KEY_COMP_NAME`, as Windows writes a root.
const ROOT_FLAGS: u16 = 0x2C;
/// `KEY_COMP_NAME`: a key name stored one byte per character.
const KEY_COMP_NAME: u16 = 0x0020;
/// `VALUE_COMP_NAME`: the name is stored one byte per character.
const VALUE_COMP_NAME: u16 = 0x0001;
const NONE: u32 = 0xFFFF_FFFF;
/// The last-written time of every key the builder writes but a deleted one.
const KEY_LAST_WRITTEN: i64 = 0x01DC_0000_0000_0000;
/// Where a key node's fields sit, counted from its size field.
const NK_PARENT: usize = 0x14;
const NK_SUBKEYS: usize = 0x18;
const NK_SUBKEY_LIST: usize = 0x20;
const NK_VALUE_LIST: usize = 0x2C;
/// The bytes of a `remnant_past_cell` remnant that stay inside its list
/// cell: size, `nk`, flags and last-written time.
const REMNANT_HEAD: usize = 0x10;
/// The size of the free `lf` cell that holds a `remnant_past_cell` head.
const REMNANT_LIST_CELL: usize = 0x30;

/// A value name, stored verbatim.
#[derive(Debug, Clone)]
pub enum VkName {
    /// One byte per character: the vk flags carry `VALUE_COMP_NAME` (bit 0).
    Latin1(Vec<u8>),
    /// Two bytes per character (UTF-16LE): bit 0 of the flags is clear.
    Utf16(Vec<u8>),
}

/// Where and how a value's data is stored.
#[derive(Debug, Clone)]
pub enum VkData {
    /// Up to four bytes in the vk's data-offset field itself:
    /// `data_size = 0x8000_0000 | len`, `data_offset = field`.
    Resident { len: u32, field: [u8; 4] },
    /// A data cell: a 4-byte size, `data`, then `slack`, padded to 8 with
    /// zeros. `data_size = data.len()`.
    Cell { data: Vec<u8>, slack: Vec<u8> },
    /// A `db` cell, a segment list, and `data` split into 16344-byte segment
    /// cells, the last followed by `last_segment_slack`.
    Big {
        data: Vec<u8>,
        last_segment_slack: Vec<u8>,
    },
    /// The vk's data-size and data-offset fields, written verbatim, with no
    /// data cell: for sweeps and damaged values.
    Raw { data_size: u32, data_offset: u32 },
    /// A data cell holding `data` (padded to 8 with zeros) while the vk
    /// declares `declared_len` bytes: `data_size = declared_len`.
    Short { declared_len: u32, data: Vec<u8> },
}

/// One value under the root key.
#[derive(Debug, Clone)]
pub struct Vk {
    pub name: VkName,
    pub data_type: u32,
    pub data: VkData,
    /// Bytes after the name inside the vk cell, before its 8-byte padding.
    pub cell_slack: Vec<u8>,
}

/// Where a [`DeletedKey`]'s parent offset points.
#[derive(Debug, Clone)]
pub enum Parent {
    /// The root key, [`ROOT_OFFSET`].
    Root,
    /// The key node of the `n`th [`RegfBuilder::deleted_key`] call (from 0);
    /// 0xFFFF_FFFF when there is no such call.
    Deleted(usize),
    /// The key node itself.
    SelfRef,
    /// This offset, verbatim.
    Raw(u32),
}

/// A deleted key: a free key node (laid out as the root's, with the
/// compressed-name flag and the parent at 0x14), a free value list and free
/// vk and data cells.
#[derive(Debug, Clone)]
pub struct DeletedKey {
    /// One byte per character (`KEY_COMP_NAME`).
    pub name: Vec<u8>,
    pub parent: Parent,
    /// The key node's last-written FILETIME, verbatim.
    pub last_written: i64,
    pub values: Vec<Vk>,
    /// The key node's value count; `None` writes `values.len()`.
    pub value_count: Option<u32>,
    /// The value-list cell's size field and payload, verbatim, written after
    /// every other cell (so an odd size cannot misalign the walk) in place of
    /// the list of `values`. The vk cells of `values` are written either way.
    pub raw_value_list: Option<(u32, Vec<u8>)>,
}

impl DeletedKey {
    /// A deleted key named `name` under `parent`, with no values.
    pub fn new(name: &[u8], parent: Parent, last_written: i64) -> Self {
        DeletedKey {
            name: name.to_vec(),
            parent,
            last_written,
            values: Vec::new(),
            value_count: None,
            raw_value_list: None,
        }
    }
}

/// Builds a synthetic hive. See the module documentation for the layout.
#[derive(Debug, Clone)]
pub struct RegfBuilder {
    root_name: Vec<u8>,
    values: Vec<Vk>,
    /// Values listed in the root's value list past its value count, and
    /// whether their cells are allocated.
    extra_values: Vec<(Vk, bool)>,
    sub_keys: Vec<Vec<u8>>,
    deleted_keys: Vec<DeletedKey>,
    remnants_in_data_cells: Vec<DeletedKey>,
    remnants_past_cells: Vec<DeletedKey>,
    free_cells: Vec<Vec<u8>>,
    primary: u32,
    secondary: u32,
    last_written: i64,
}

impl Default for RegfBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl RegfBuilder {
    /// A hive with a root key named `ROOT`, no values, sequence numbers 1/1,
    /// minor version 5 and last written `0x01DC_0000_0000_0000`.
    pub fn new() -> Self {
        RegfBuilder {
            root_name: b"ROOT".to_vec(),
            values: Vec::new(),
            extra_values: Vec::new(),
            sub_keys: Vec::new(),
            deleted_keys: Vec::new(),
            remnants_in_data_cells: Vec::new(),
            remnants_past_cells: Vec::new(),
            free_cells: Vec::new(),
            primary: 1,
            secondary: 1,
            last_written: KEY_LAST_WRITTEN,
        }
    }

    /// The root key's name, stored one byte per character (`KEY_COMP_NAME`).
    pub fn root_name(mut self, latin1: &[u8]) -> Self {
        self.root_name = latin1.to_vec();
        self
    }

    /// Adds a value under the root, after any added before it.
    pub fn value(mut self, vk: Vk) -> Self {
        self.values.push(vk);
        self
    }

    /// A live subkey of the root named `name` (one byte per character), with
    /// no values, listed in the root's `lf` subkey list.
    pub fn sub_key(mut self, name: &[u8]) -> Self {
        self.sub_keys.push(name.to_vec());
        self
    }

    /// A deleted key: a free key node, a free value list (none, value list
    /// 0xFFFF_FFFF, when it has no values) and free vk and data cells.
    pub fn deleted_key(mut self, key: DeletedKey) -> Self {
        self.deleted_keys.push(key);
        self
    }

    /// A free vk (with free data cells) whose offset is written into the
    /// root's value-list cell past the root's value count.
    pub fn free_value(mut self, vk: Vk) -> Self {
        self.extra_values.push((vk, false));
        self
    }

    /// [`RegfBuilder::free_value`] with allocated vk and data cells.
    pub fn allocated_value_past_count(mut self, vk: Vk) -> Self {
        self.extra_values.push((vk, true));
        self
    }

    /// An allocated data cell whose slack holds a whole key-node remnant of
    /// `key` (its free size field included) 8 bytes after the cell's size
    /// field, at cell offset + 12. Its values are written as a deleted key's.
    pub fn remnant_in_data_cell(mut self, key: DeletedKey) -> Self {
        self.remnants_in_data_cells.push(key);
        self
    }

    /// A key-node remnant of `key` whose head (size, `nk`, flags and
    /// last-written time) is the last 0x10 bytes of a free 0x30-byte `lf`
    /// list cell and whose declared size runs past that cell, into the free
    /// cell written right after it, whose size field is the remnant's access
    /// bits (Registry issue #20). Its values are written as a deleted key's.
    pub fn remnant_past_cell(mut self, key: DeletedKey) -> Self {
        self.remnants_past_cells.push(key);
        self
    }

    /// A free cell holding `bytes` (positive size), after the live cells.
    pub fn free_cell(mut self, bytes: &[u8]) -> Self {
        self.free_cells.push(bytes.to_vec());
        self
    }

    /// The base block's primary and secondary sequence numbers.
    pub fn sequence(mut self, primary: u32, secondary: u32) -> Self {
        self.primary = primary;
        self.secondary = secondary;
        self
    }

    /// The base block's last-written timestamp (offset 0x0C), verbatim.
    pub fn last_written_raw(mut self, raw: i64) -> Self {
        self.last_written = raw;
        self
    }

    /// The hive's bytes, with a valid base block checksum.
    ///
    /// Cell order: the root key, its value list, its values, the values past
    /// its count, its subkey list and subkeys, each deleted key (values,
    /// value list, key node), each remnant (values, value list, holding
    /// cell), the free cells, then the raw value lists.
    pub fn build(&self) -> Vec<u8> {
        let mut cells = Cells::default();

        let nk = cells.alloc(&self.nk_body(), true);
        let listed = self.values.len() + self.extra_values.len();
        let list = if listed == 0 {
            NONE
        } else {
            cells.alloc(&vec![0u8; 4 * listed], true)
        };
        cells.patch_u32(nk, NK_VALUE_LIST, list);

        for (i, vk) in self.values.iter().enumerate() {
            let at = cells.vk(vk, true);
            cells.patch_u32(list, 4 + 4 * i, at);
        }
        for (i, (vk, allocated)) in self.extra_values.iter().enumerate() {
            let at = cells.vk(vk, *allocated);
            cells.patch_u32(list, 4 + 4 * (self.values.len() + i), at);
        }

        if !self.sub_keys.is_empty() {
            self.write_sub_keys(&mut cells, nk);
        }

        // Key nodes whose parent (and raw value list) is patched once every
        // deleted key node has an offset: (record offset, key).
        let mut pending: Vec<(u32, &DeletedKey)> = Vec::new();
        let mut deleted_at = Vec::with_capacity(self.deleted_keys.len());
        for key in &self.deleted_keys {
            let list = cells.deleted_values(key);
            let at = cells.alloc(&deleted_nk_body(key, list), false);
            deleted_at.push(at);
            pending.push((at, key));
        }
        for key in &self.remnants_in_data_cells {
            let list = cells.deleted_values(key);
            let body = [&[0u8; 8][..], &deleted_nk_record(key, list)].concat();
            let cell = cells.alloc(&body, true);
            pending.push((cell + 4 + 8, key));
        }
        for key in &self.remnants_past_cells {
            let list = cells.deleted_values(key);
            let record = deleted_nk_record(key, list);
            let mut lf = vec![0u8; REMNANT_LIST_CELL - 4];
            lf[..2].copy_from_slice(b"lf");
            lf[2..4].copy_from_slice(&1u16.to_le_bytes());
            lf[4..8].copy_from_slice(&ROOT_OFFSET.to_le_bytes());
            let head_at = lf.len() - REMNANT_HEAD;
            lf[head_at..].copy_from_slice(&record[..REMNANT_HEAD]);
            let cell = cells.alloc(&lf, false);
            // The next cell's size field is the remnant's access bits and its
            // body the rest of the remnant, so the record runs on unbroken.
            cells.alloc(&record[REMNANT_HEAD + 4..], false);
            pending.push((cell + len_u32(REMNANT_LIST_CELL - REMNANT_HEAD), key));
        }

        for bytes in &self.free_cells {
            cells.alloc(bytes, false);
        }

        for &(at, key) in &pending {
            let parent = match key.parent {
                Parent::Root => ROOT_OFFSET,
                Parent::Deleted(n) => deleted_at.get(n).copied().unwrap_or(NONE),
                Parent::SelfRef => at,
                Parent::Raw(offset) => offset,
            };
            cells.patch_u32(at, NK_PARENT, parent);
            if let Some((size, payload)) = &key.raw_value_list {
                let list = cells.raw(*size, payload);
                cells.patch_u32(at, NK_VALUE_LIST, list);
            }
        }

        let hbin = cells.into_hbin();
        let mut hive = vec![0u8; BASE_BLOCK_LEN];
        hive[0..4].copy_from_slice(b"regf");
        put_u32(&mut hive, 0x04, self.primary);
        put_u32(&mut hive, 0x08, self.secondary);
        hive[0x0C..0x14].copy_from_slice(&self.last_written.to_le_bytes());
        put_u32(&mut hive, 0x14, 1); // major version
        put_u32(&mut hive, 0x18, 5); // minor version
        put_u32(&mut hive, 0x1C, 0); // file type: primary
        put_u32(&mut hive, 0x20, 1); // file format: direct memory load
        put_u32(&mut hive, 0x24, ROOT_OFFSET); // root cell offset
        put_u32(&mut hive, 0x28, len_u32(hbin.len())); // hive bins data size
        put_u32(&mut hive, 0x2C, 1); // clustering factor
        hive.extend_from_slice(&hbin);
        fix_checksum(&mut hive);
        hive
    }

    /// The root's `lf` subkey list and one allocated key node per subkey.
    fn write_sub_keys(&self, cells: &mut Cells, root: u32) {
        let mut lf = Vec::with_capacity(4 + 8 * self.sub_keys.len());
        lf.extend_from_slice(b"lf");
        lf.extend_from_slice(&len_u16(self.sub_keys.len()).to_le_bytes());
        lf.resize(4 + 8 * self.sub_keys.len(), 0);
        let lf_at = cells.alloc(&lf, true);
        for (i, name) in self.sub_keys.iter().enumerate() {
            let body = nk_body(&NkFields {
                name,
                flags: KEY_COMP_NAME,
                last_written: KEY_LAST_WRITTEN,
                parent: ROOT_OFFSET,
                value_count: 0,
                largest_value_name: 0,
            });
            let at = cells.alloc(&body, true);
            cells.patch_u32(lf_at, 4 + 4 + 8 * i, at);
            let hint: Vec<u8> = name.iter().copied().chain([0; 4]).take(4).collect();
            cells.patch_bytes(lf_at, 4 + 8 + 8 * i, &hint);
        }
        cells.patch_u32(root, NK_SUBKEYS, len_u32(self.sub_keys.len()));
        cells.patch_u32(root, NK_SUBKEY_LIST, lf_at);
    }

    fn nk_body(&self) -> Vec<u8> {
        nk_body(&NkFields {
            name: &self.root_name,
            flags: ROOT_FLAGS,
            last_written: KEY_LAST_WRITTEN,
            parent: 0,
            value_count: len_u32(self.values.len()),
            largest_value_name: largest_name(&self.values),
        })
    }
}

fn largest_name(values: &[Vk]) -> u32 {
    let longest = values
        .iter()
        .map(|v| match &v.name {
            VkName::Latin1(n) | VkName::Utf16(n) => n.len(),
        })
        .max()
        .unwrap_or(0);
    len_u32(longest)
}

/// The fields of a key node the builder varies.
struct NkFields<'a> {
    name: &'a [u8],
    flags: u16,
    last_written: i64,
    parent: u32,
    value_count: u32,
    largest_value_name: u32,
}

/// A key node's body (after its size field), with no subkeys and its value
/// list 0xFFFF_FFFF.
fn nk_body(f: &NkFields<'_>) -> Vec<u8> {
    let mut b = Vec::with_capacity(76 + f.name.len());
    b.extend_from_slice(b"nk");
    b.extend_from_slice(&f.flags.to_le_bytes());
    b.extend_from_slice(&f.last_written.to_le_bytes());
    for field in [
        0,                    // access bits
        f.parent,             // parent
        0,                    // subkeys
        0,                    // volatile subkeys
        NONE,                 // subkeys list
        NONE,                 // volatile subkeys list
        f.value_count,        // values
        NONE,                 // values list (patched by build)
        NONE,                 // security
        NONE,                 // class name
        0,                    // largest subkey name
        0,                    // largest subkey class name
        f.largest_value_name, // largest value name
        0,                    // largest value data
        0,                    // work var
    ] {
        b.extend_from_slice(&u32::to_le_bytes(field));
    }
    b.extend_from_slice(&len_u16(f.name.len()).to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes()); // class name length
    b.extend_from_slice(f.name);
    b
}

/// A deleted key's node body with its value list at `list` (`build` patches
/// the parent).
fn deleted_nk_body(key: &DeletedKey, list: u32) -> Vec<u8> {
    let mut b = nk_body(&NkFields {
        name: &key.name,
        flags: KEY_COMP_NAME,
        last_written: key.last_written,
        parent: 0,
        value_count: key.value_count.unwrap_or_else(|| len_u32(key.values.len())),
        largest_value_name: largest_name(&key.values),
    });
    b[NK_VALUE_LIST - 4..NK_VALUE_LIST].copy_from_slice(&list.to_le_bytes());
    b
}

/// A deleted key's node as a free record: a positive, 8-aligned size field,
/// then [`deleted_nk_body`], padded to that size with zeros.
fn deleted_nk_record(key: &DeletedKey, list: u32) -> Vec<u8> {
    let body = deleted_nk_body(key, list);
    let size = (4 + body.len()).next_multiple_of(8);
    let mut record = Vec::with_capacity(size);
    record.extend_from_slice(&len_u32(size).to_le_bytes());
    record.extend_from_slice(&body);
    record.resize(size, 0);
    record
}

fn vk_body(vk: &Vk) -> Vec<u8> {
    let (name, flags) = match &vk.name {
        VkName::Latin1(n) => (n, VALUE_COMP_NAME),
        VkName::Utf16(n) => (n, 0),
    };
    let mut b = Vec::with_capacity(20 + name.len() + vk.cell_slack.len());
    b.extend_from_slice(b"vk");
    b.extend_from_slice(&len_u16(name.len()).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // data size (patched by build)
    b.extend_from_slice(&0u32.to_le_bytes()); // data offset (patched by build)
    b.extend_from_slice(&vk.data_type.to_le_bytes());
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes()); // spare
    b.extend_from_slice(name);
    b.extend_from_slice(&vk.cell_slack);
    b
}

/// The cells of the hive bin, from offset 0x20 on.
#[derive(Default)]
struct Cells {
    bytes: Vec<u8>,
}

impl Cells {
    /// Appends a cell holding `body`, 8-aligned; returns its offset relative
    /// to the hive bins data. An allocated cell has a negative size.
    fn alloc(&mut self, body: &[u8], allocated: bool) -> u32 {
        let at = FIRST_CELL + self.bytes.len();
        let size = (4 + body.len()).next_multiple_of(8);
        let raw = if allocated {
            (size as i32).wrapping_neg()
        } else {
            size as i32
        };
        self.bytes.extend_from_slice(&raw.to_le_bytes());
        self.bytes.extend_from_slice(body);
        self.bytes.resize(at - FIRST_CELL + size, 0);
        len_u32(at)
    }

    /// A cell whose size field is `size`, verbatim, then `payload`, padded
    /// to 8 with zeros.
    fn raw(&mut self, size: u32, payload: &[u8]) -> u32 {
        let at = FIRST_CELL + self.bytes.len();
        self.bytes.extend_from_slice(&size.to_le_bytes());
        self.bytes.extend_from_slice(payload);
        self.bytes.resize(self.bytes.len().next_multiple_of(8), 0);
        len_u32(at)
    }

    /// Writes `v` at byte `field` of the cell (or record) at `cell`.
    fn patch_u32(&mut self, cell: u32, field: usize, v: u32) {
        self.patch_bytes(cell, field, &v.to_le_bytes());
    }

    /// Writes `bytes` at byte `field` of the cell (or record) at `cell`.
    fn patch_bytes(&mut self, cell: u32, field: usize, bytes: &[u8]) {
        let at = cell as usize - FIRST_CELL + field;
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// A vk cell for `vk` and its data cells, all allocated or all free;
    /// returns the vk's offset.
    fn vk(&mut self, vk: &Vk, allocated: bool) -> u32 {
        let at = self.alloc(&vk_body(vk), allocated);
        let (size, offset) = match &vk.data {
            VkData::Resident { len, field } => (0x8000_0000 | len, u32::from_le_bytes(*field)),
            VkData::Cell { data, slack } => {
                let body = [data.as_slice(), slack.as_slice()].concat();
                (len_u32(data.len()), self.alloc(&body, allocated))
            }
            VkData::Big {
                data,
                last_segment_slack,
            } => (
                len_u32(data.len()),
                self.big(data, last_segment_slack, allocated),
            ),
            VkData::Raw {
                data_size,
                data_offset,
            } => (*data_size, *data_offset),
            VkData::Short { declared_len, data } => (*declared_len, self.alloc(data, allocated)),
        };
        self.patch_u32(at, 4 + 4, size);
        self.patch_u32(at, 4 + 8, offset);
        at
    }

    /// A deleted key's free vk and data cells, then its free value list
    /// (unless it has a raw one, which `build` writes last); returns the
    /// list's offset, 0xFFFF_FFFF when there is none (yet).
    fn deleted_values(&mut self, key: &DeletedKey) -> u32 {
        let offsets: Vec<u32> = key.values.iter().map(|vk| self.vk(vk, false)).collect();
        if offsets.is_empty() || key.raw_value_list.is_some() {
            return NONE;
        }
        let list: Vec<u8> = offsets.iter().flat_map(|o| o.to_le_bytes()).collect();
        self.alloc(&list, false)
    }

    /// A big-data value: the `db` cell, its segment list and the segments.
    fn big(&mut self, data: &[u8], last_segment_slack: &[u8], allocated: bool) -> u32 {
        let segments: Vec<&[u8]> = data.chunks(BIG_DATA_SEGMENT).collect();
        let mut db = Vec::with_capacity(8);
        db.extend_from_slice(b"db");
        db.extend_from_slice(&len_u16(segments.len()).to_le_bytes());
        db.extend_from_slice(&0u32.to_le_bytes()); // segment list (patched)
        let at = self.alloc(&db, allocated);
        let list = self.alloc(&vec![0u8; 4 * segments.len()], allocated);
        self.patch_u32(at, 4 + 4, list);
        for (i, segment) in segments.iter().enumerate() {
            let body = if i + 1 == segments.len() {
                [*segment, last_segment_slack].concat()
            } else {
                segment.to_vec()
            };
            let cell = self.alloc(&body, allocated);
            self.patch_u32(list, 4 + 4 * i, cell);
        }
        at
    }

    /// The hive bin: header, cells, and one free cell over the rest of it.
    fn into_hbin(mut self) -> Vec<u8> {
        let used = FIRST_CELL + self.bytes.len();
        let size = used.next_multiple_of(HBIN_STEP).max(HBIN_STEP);
        if size > used {
            let free = (size - used) as i32;
            self.bytes.extend_from_slice(&free.to_le_bytes());
            self.bytes.resize(size - FIRST_CELL, 0);
        }
        let mut hbin = Vec::with_capacity(size);
        hbin.extend_from_slice(b"hbin");
        hbin.extend_from_slice(&0u32.to_le_bytes()); // offset of this bin
        hbin.extend_from_slice(&len_u32(size).to_le_bytes());
        hbin.extend_from_slice(&[0u8; 8]); // reserved
        hbin.extend_from_slice(&KEY_LAST_WRITTEN.to_le_bytes()); // timestamp
        hbin.extend_from_slice(&0u32.to_le_bytes()); // spare
        hbin.extend_from_slice(&self.bytes);
        hbin
    }
}

fn put_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// A test-sized length as the u32 the format stores.
fn len_u32(n: usize) -> u32 {
    u32::try_from(n).expect("a synthetic hive is far below 4 GiB")
}

/// A test-sized name length or count as the u16 the format stores.
fn len_u16(n: usize) -> u16 {
    u16::try_from(n).expect("a synthetic name or list fits a u16 length")
}

/// The base block checksum: the XOR of the first 508 bytes as little-endian
/// dwords, with 0 written as 1 and 0xFFFF_FFFF as 0xFFFF_FFFE.
pub fn regf_checksum(block: &[u8]) -> u32 {
    let head = block.get(..508).unwrap_or(block);
    let (words, _) = head.as_chunks::<4>();
    let sum = words.iter().fold(0u32, |x, w| x ^ u32::from_le_bytes(*w));
    match sum {
        0 => 1,
        0xFFFF_FFFF => 0xFFFF_FFFE,
        x => x,
    }
}

/// Recomputes the checksum of `hive`'s base block and stores it at 508.
pub fn fix_checksum(hive: &mut [u8]) {
    if hive.len() >= 512 {
        let sum = regf_checksum(hive);
        hive[508..512].copy_from_slice(&sum.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dword(name: &str, v: u32) -> Vk {
        Vk {
            name: VkName::Latin1(name.as_bytes().to_vec()),
            data_type: 4,
            data: VkData::Resident {
                len: 4,
                field: v.to_le_bytes(),
            },
            cell_slack: Vec::new(),
        }
    }

    fn i32_at(hive: &[u8], at: usize) -> i32 {
        i32::from_le_bytes(hive[at..at + 4].try_into().unwrap())
    }

    fn u32_at(hive: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(hive[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn the_default_hive_is_one_base_block_and_one_bin() {
        let hive = RegfBuilder::new().value(dword("v", 1)).build();
        assert_eq!(hive.len(), 8192);
        assert_eq!(&hive[0..4], b"regf");
        assert_eq!(&hive[4096..4100], b"hbin");
        assert_eq!(
            u32::from_le_bytes(hive[0x28..0x2C].try_into().unwrap()),
            4096
        );
        assert_eq!(
            u32::from_le_bytes(hive[508..512].try_into().unwrap()),
            regf_checksum(&hive)
        );
        // The root nk is the first cell, allocated, and named ROOT.
        assert_eq!(&hive[4096 + 0x24..4096 + 0x26], b"nk");
        assert!(i32::from_le_bytes(hive[4096 + 0x20..4096 + 0x24].try_into().unwrap()) < 0);
        assert_eq!(&hive[4096 + 0x20 + 80..4096 + 0x20 + 84], b"ROOT");
    }

    #[test]
    fn the_bin_grows_in_4096_steps() {
        let big = Vk {
            name: VkName::Latin1(b"b".to_vec()),
            data_type: 3,
            data: VkData::Big {
                data: vec![0xAB; 20_000],
                last_segment_slack: Vec::new(),
            },
            cell_slack: Vec::new(),
        };
        let hive = RegfBuilder::new().value(big).build();
        let bins = u32::from_le_bytes(hive[0x28..0x2C].try_into().unwrap()) as usize;
        assert_eq!(bins % 4096, 0);
        assert!(bins > 20_000);
        assert_eq!(hive.len(), 4096 + bins);
    }

    #[test]
    fn checksum_maps_zero_and_all_ones() {
        assert_eq!(regf_checksum(&[0u8; 512]), 1);
        let mut b = [0u8; 512];
        b[..4].copy_from_slice(&[0xFF; 4]);
        assert_eq!(regf_checksum(&b), 0xFFFF_FFFE);
    }

    /// The deleted key node is free, named, parented and timestamped as asked;
    /// `Parent::SelfRef` and `Parent::Deleted` resolve to key-node offsets.
    #[test]
    fn deleted_keys_are_free_nodes_with_resolved_parents() {
        let hive = RegfBuilder::new()
            .deleted_key(DeletedKey::new(b"A", Parent::Root, 7))
            .deleted_key(DeletedKey::new(b"B", Parent::Deleted(0), 8))
            .deleted_key(DeletedKey::new(b"C", Parent::SelfRef, 9))
            .build();
        // Root nk (0x58), then the three deleted nks of 0x58 bytes each.
        let nk = |i: usize| 0x20 + 0x58 * (i + 1);
        for (i, name) in b"ABC".iter().copied().enumerate() {
            let at = 4096 + nk(i);
            assert!(i32_at(&hive, at) > 0, "{i}: free");
            assert_eq!(&hive[at + 4..at + 6], b"nk");
            assert_eq!(hive[at + 0x50], name);
            assert_eq!(u32_at(&hive, at + 0x2C), NONE, "{i}: no value list");
            assert_eq!(i64::from(u32_at(&hive, at + 8)), 7 + i as i64);
        }
        assert_eq!(u32_at(&hive, 4096 + nk(0) + 0x14), ROOT_OFFSET);
        assert_eq!(u32_at(&hive, 4096 + nk(1) + 0x14), nk(0) as u32);
        assert_eq!(u32_at(&hive, 4096 + nk(2) + 0x14), nk(2) as u32);
    }

    /// A value past the count is listed in the root's value list but not
    /// counted; a `Short` value declares more than its cell holds.
    #[test]
    fn values_past_the_count_are_listed_but_not_counted() {
        let short = Vk {
            name: VkName::Latin1(b"s".to_vec()),
            data_type: 3,
            data: VkData::Short {
                declared_len: 100,
                data: vec![1, 2],
            },
            cell_slack: Vec::new(),
        };
        let hive = RegfBuilder::new()
            .value(dword("v", 1))
            .free_value(short)
            .build();
        let root = 4096 + 0x20;
        assert_eq!(u32_at(&hive, root + 0x28), 1);
        let list = 4096 + u32_at(&hive, root + 0x2C) as usize;
        assert_eq!(i32_at(&hive, list), -16, "two slots, allocated");
        let free_vk = 4096 + u32_at(&hive, list + 8) as usize;
        assert!(i32_at(&hive, free_vk) > 0);
        assert_eq!(u32_at(&hive, free_vk + 8), 100);
        let data = 4096 + u32_at(&hive, free_vk + 12) as usize;
        assert_eq!(i32_at(&hive, data), 8);
        assert_eq!(hive[data + 4..data + 6], [1, 2]);
    }
}
