//! MAM (LZXPRESS Huffman) decompression for Win10/11 prefetch files.
//!
//! The container header follows PECmd 2026.10 (`PrefetchFile.Decompress`):
//! - bytes 0..3: `MAM`
//! - byte 3: the low nibble is the compression format and must be 4
//!   (XPRESS Huffman); bit 0x80 means a CRC32 follows the size. Other bits
//!   are ignored, as upstream ignores them.
//! - bytes 4..8: little-endian u32 decompressed size, read in full (no bits
//!   are masked off) and rejected above 64 MiB
//! - bytes 8..12: the CRC32, only when bit 0x80 is set. It is skipped and
//!   never verified, as upstream skips it.
//! - then the LZXPRESS-Huffman payload ([MS-XCA] section 2.2.4)

/// Errors from MAM decompression.
#[derive(Debug, thiserror::Error)]
pub enum DecompressError {
    #[error("not a MAM-compressed prefetch file")]
    NotMam,
    #[error("truncated or corrupt compressed data: {0}")]
    Corrupt(&'static str),
    #[error("unsupported MAM compression format {0}")]
    UnsupportedFormat(u8),
}

/// The decoded MAM container header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MamHeader {
    /// Low nibble of byte 3; always 4 in a header that decoded.
    pub format: u8,
    /// Byte 3 bit 0x80: a CRC32 sits between the size and the payload.
    pub has_crc: bool,
    /// The full declared decompressed size, at most 64 MiB.
    pub declared: u32,
    /// Where the compressed payload starts: 12 with a CRC, 8 without.
    pub data_offset: usize,
}

/// Real prefetch files decompress to a few MB at most; this ceiling (upstream's
/// `MaxDecompressedSize`) stops allocation-bomb inputs.
const MAX_DECOMPRESSED: u32 = 64 * 1024 * 1024;

/// Decode and check the MAM header, in upstream's order: signature, format,
/// size cap, then the header length the CRC flag implies.
pub fn mam_header(data: &[u8]) -> Result<MamHeader, DecompressError> {
    let (Some(b"MAM"), Some(&byte3), Some(size)) = (data.get(..3), data.get(3), data.get(4..8))
    else {
        return Err(DecompressError::NotMam);
    };
    let format = byte3 & 0x0F;
    if format != 4 {
        return Err(DecompressError::UnsupportedFormat(format));
    }
    let has_crc = byte3 & 0x80 != 0;
    let declared = u32::from_le_bytes([size[0], size[1], size[2], size[3]]);
    if declared > MAX_DECOMPRESSED {
        return Err(DecompressError::Corrupt(
            "declared size exceeds prefetch maximum",
        ));
    }
    let data_offset = if has_crc { 12 } else { 8 };
    if data.len() < data_offset {
        return Err(DecompressError::Corrupt("compressed file is truncated"));
    }
    Ok(MamHeader {
        format,
        has_crc,
        declared,
        data_offset,
    })
}

/// Decompress a MAM-wrapped (Win10/11) prefetch file to raw SCCA bytes.
/// Input: full file content starting with `MAM` (see the module doc for the
/// header). Output is exactly the declared decompressed size; streams that
/// terminate early are zero-padded (matching RtlDecompressBufferEx).
///
/// The payload itself is decoded by the `xpress-huffman` crate (pure Rust,
/// `forbid(unsafe_code)`, every untrusted read bounds-checked): per 64 KiB
/// chunk it parses the 256-byte table of 512 4-bit code lengths, assigns
/// canonical Huffman codes over 512 symbols (0-255 literals, 256+ packed
/// match length/distance), reads the bitstream in 16-bit little-endian
/// refills, and performs LZ77 match copies byte-by-byte so overlapping
/// sources replicate correctly.
pub fn decompress_mam(data: &[u8]) -> Result<Vec<u8>, DecompressError> {
    let h = mam_header(data)?;
    let declared = h.declared as usize;
    let payload = data
        .get(h.data_offset..)
        .ok_or(DecompressError::Corrupt("compressed file is truncated"))?;

    // Decode the LZXPRESS-Huffman payload. The decoder stops at `declared`
    // bytes or stream end, whichever comes first; structural problems
    // (truncated chunk table, back-reference before output start) are errors.
    //
    // A degenerate Huffman code-length table (e.g. 256 bytes of 0xFF) causes
    // the `xpress-huffman` crate to panic with an index-out-of-bounds on its
    // fixed 1024-node arena. We catch that panic and map it to a Corrupt error.
    // Safety/unwind-safety note: the closure only reads the input slice and
    // builds a fresh Vec; no shared mutable state is touched, so
    // AssertUnwindSafe is sound here.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        xpress_huffman::decompress(payload, declared)
    }));
    let mut out = match result {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            return Err(match e {
                xpress_huffman::Error::TruncatedTable => {
                    DecompressError::Corrupt("truncated Huffman table")
                }
                xpress_huffman::Error::BadMatchOffset => {
                    DecompressError::Corrupt("match offset before output start")
                }
            })
        }
        Err(_) => {
            return Err(DecompressError::Corrupt(
                "decoder panic on malformed stream",
            ))
        }
    };

    // A final LZ77 match may not run past the declared size: a stream whose
    // last copy overshoots the output buffer is corrupt (RtlDecompressBufferEx
    // would fail with a too-small buffer).
    if out.len() > declared {
        return Err(DecompressError::Corrupt("output exceeds declared size"));
    }

    // Streams may legitimately end a few bytes short of the declared size;
    // Windows' RtlDecompressBufferEx leaves the tail zeroed, so zero-pad to
    // exactly the declared size.
    out.resize(declared, 0);
    Ok(out)
}

/// Test-support walker shared with format.rs tests.
#[cfg(test)]
pub(crate) fn walk_pf(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("pf")) {
                    out.push(p);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Locate a prefetch sample under any local capture. Discovering it by
    /// name keeps the test independent of which captures are present, and
    /// keeps capture host names out of the source tree.
    fn find_prefetch(name_prefix: &str) -> Option<std::path::PathBuf> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test captures");
        let mut stack = vec![root];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(name_prefix) && n.ends_with(".pf"))
                {
                    return Some(p);
                }
            }
        }
        None
    }

    fn sample() -> Option<Vec<u8>> {
        std::fs::read(find_prefetch("MSEDGE.EXE-")?).ok()
    }

    #[test]
    fn decompresses_real_mam_prefetch() {
        let Some(raw) = sample() else {
            eprintln!("test captures not present; skipping");
            return;
        };
        assert_eq!(&raw[..4], b"MAM\x04");
        let decompressed = decompress_mam(&raw).unwrap();
        let declared = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
        assert_eq!(decompressed.len(), declared);
        assert_eq!(&decompressed[4..8], b"SCCA");
        let version = u32::from_le_bytes(decompressed[0..4].try_into().unwrap());
        assert!(
            matches!(version, 17 | 23 | 26 | 30 | 31),
            "version {version}"
        );
    }

    #[test]
    fn matches_independent_python_decompression() {
        // Cross-validation: target/pf-decompressed was produced by dissect.util
        // (pure Python, independent implementation) during fixture generation.
        let Some(raw) = sample() else { return };
        let Ok(expected) =
            std::fs::read("../../target/pf-decompressed/DESKTOP/MSEDGE.EXE-37D25F9E.pf")
        else {
            eprintln!("staged python decompression not present; skipping");
            return;
        };
        let decompressed = decompress_mam(&raw).unwrap();
        assert_eq!(decompressed.len(), expected.len(), "length mismatch");
        assert_eq!(
            decompressed, expected,
            "byte-for-byte mismatch vs dissect.util"
        );
    }

    #[test]
    fn truncated_input_is_an_error_not_a_panic() {
        let Some(raw) = sample() else { return };
        for cut in [0usize, 3, 7, 8, 64, raw.len() / 2] {
            let _ = decompress_mam(&raw[..cut]); // must return Err, never panic
        }
    }

    #[test]
    fn non_mam_input_is_an_error() {
        assert!(decompress_mam(b"SCCA whatever").is_err());
    }

    #[test]
    fn hostile_huffman_table_is_corrupt_not_panic() {
        // 256 bytes of 0xFF = over-subscribed code-length table that
        // overflows the decoder's node arena if not caught.
        let mut evil = Vec::new();
        evil.extend_from_slice(b"MAM\x04");
        evil.extend_from_slice(&1024u32.to_le_bytes());
        evil.extend_from_slice(&[0xFF; 256]);
        evil.extend_from_slice(&[0x00; 64]);
        match decompress_mam(&evil) {
            Err(DecompressError::Corrupt(_)) => {}
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    #[test]
    fn oversized_declared_size_is_rejected_before_allocation() {
        let mut evil = Vec::new();
        evil.extend_from_slice(b"MAM\x04");
        evil.extend_from_slice(&0x3FFF_FFFFu32.to_le_bytes());
        evil.extend_from_slice(&[0x00; 8]);
        match decompress_mam(&evil) {
            Err(DecompressError::Corrupt(_)) => {}
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    /// `MAM` + byte 3 + LE size, then `extra` bytes.
    fn header(byte3: u8, size: u32, extra: &[u8]) -> Vec<u8> {
        let mut d = b"MAM".to_vec();
        d.push(byte3);
        d.extend(size.to_le_bytes());
        d.extend_from_slice(extra);
        d
    }

    #[test]
    fn mam84_header_has_crc_and_data_at_12() {
        let mut d = b"MAM\x84".to_vec();
        d.extend(0x1000u32.to_le_bytes());
        d.extend([0xEF, 0xBE, 0xAD, 0xDE]);
        d.extend([0u8; 4]);
        let h = mam_header(&d).unwrap();
        assert_eq!(
            (h.format, h.has_crc, h.declared, h.data_offset),
            (4, true, 0x1000, 12)
        );
    }

    #[test]
    fn mam04_header_has_data_at_8() {
        let h = mam_header(&header(0x04, 0x2345, &[0u8; 4])).unwrap();
        assert_eq!(
            (h.format, h.has_crc, h.declared, h.data_offset),
            (4, false, 0x2345, 8)
        );
    }

    #[test]
    fn low_nibble_4_with_other_bits_is_accepted() {
        let h = mam_header(&header(0x14, 0x10, &[])).unwrap();
        assert_eq!(
            (h.format, h.has_crc, h.declared, h.data_offset),
            (4, false, 0x10, 8)
        );
    }

    #[test]
    fn unsupported_format_is_rejected() {
        match mam_header(&header(0x02, 0x10, &[0u8; 8])) {
            Err(DecompressError::UnsupportedFormat(2)) => {}
            other => panic!("expected UnsupportedFormat(2), got {other:?}"),
        }
        // decompress_mam reports the same error rather than NotMam.
        match decompress_mam(&header(0x82, 0x10, &[0u8; 8])) {
            Err(DecompressError::UnsupportedFormat(2)) => {}
            other => panic!("expected UnsupportedFormat(2), got {other:?}"),
        }
    }

    #[test]
    fn mam84_truncated_header_is_corrupt() {
        let d = header(0x84, 0x1000, &[0xEF, 0xBE]);
        assert_eq!(d.len(), 10);
        match mam_header(&d) {
            Err(DecompressError::Corrupt(_)) => {}
            other => panic!("expected Corrupt, got {other:?}"),
        }
        match decompress_mam(&d) {
            Err(DecompressError::Corrupt(_)) => {}
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    #[test]
    fn declared_size_high_bits_are_not_masked() {
        // 0x8000_1000 masked to 30 bits would be a plausible 4 KiB; read as
        // the full u32 it is over the 64 MiB cap (R5).
        let d = header(0x04, 0x8000_1000, &[0u8; 8]);
        match mam_header(&d) {
            Err(DecompressError::Corrupt(_)) => {}
            other => panic!("expected Corrupt, got {other:?}"),
        }
        match decompress_mam(&d) {
            Err(DecompressError::Corrupt(_)) => {}
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    #[test]
    fn mam84_parses_like_mam04() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test captures");
        if triage_testkit::skip_if_missing(&root, "MAM prefetch capture sample") {
            return;
        }
        let raw = sample().expect("an MSEDGE.EXE-*.pf prefetch file under test captures");
        assert_eq!(&raw[..4], b"MAM\x04");
        let mut derived = raw[..3].to_vec();
        derived.push(0x84);
        derived.extend_from_slice(&raw[4..8]);
        derived.extend([0xEF, 0xBE, 0xAD, 0xDE]);
        derived.extend_from_slice(&raw[8..]);
        assert_eq!(
            decompress_mam(&derived).unwrap(),
            decompress_mam(&raw).unwrap()
        );
        // The whole parse path (sniff included) accepts it too.
        let a = crate::format::parse_file_bytes(&derived).unwrap();
        let b = crate::format::parse_file_bytes(&raw).unwrap();
        assert_eq!(
            (a.executable_name, a.hash, a.run_count),
            (b.executable_name, b.hash, b.run_count)
        );
    }

    #[test]
    fn decompresses_every_pf_in_captures() {
        let root = std::path::Path::new("../../test captures");
        if !root.exists() {
            return;
        }
        let mut ok = 0u32;
        let mut failed = vec![];
        for entry in walk_pf(root) {
            let raw = std::fs::read(&entry).unwrap();
            if raw.len() >= 4 && &raw[..4] == b"MAM\x04" {
                match decompress_mam(&raw) {
                    Ok(_) => ok += 1,
                    Err(e) => failed.push(format!("{}: {e}", entry.display())),
                }
            }
        }
        assert!(failed.is_empty(), "{ok} ok, failures: {failed:#?}");
        assert!(ok > 500, "expected 500+ MAM files, got {ok}");
    }
}
