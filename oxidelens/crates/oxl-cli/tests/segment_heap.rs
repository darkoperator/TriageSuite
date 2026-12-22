//! The CLI binary asks Windows for the Segment Heap (see `build.rs`).

/// An embedded RT_MANIFEST is stored as plain UTF-8 XML, so the element is
/// visible in the binary's bytes.
#[cfg(windows)]
#[test]
fn cli_binary_asks_for_the_segment_heap() {
    let bytes = std::fs::read(env!("CARGO_BIN_EXE_oxidelens")).expect("the binary is built");
    let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    assert!(has(b"<heapType"), "no heapType element in the manifest");
    assert!(
        has(b">SegmentHeap</heapType>"),
        "heapType is not SegmentHeap"
    );
}
