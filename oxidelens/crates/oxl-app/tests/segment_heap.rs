//! The app binary asks Windows for the Segment Heap and keeps Common
//! Controls v6 (see `build.rs`).

/// An embedded RT_MANIFEST is stored as plain UTF-8 XML, so its elements are
/// visible in the binary's bytes.
#[cfg(windows)]
#[test]
fn app_binary_asks_for_the_segment_heap_and_common_controls() {
    let bytes = std::fs::read(env!("CARGO_BIN_EXE_oxl-app")).expect("the binary is built");
    let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    assert!(has(b"<heapType"), "no heapType element in the manifest");
    assert!(
        has(b">SegmentHeap</heapType>"),
        "heapType is not SegmentHeap"
    );
    assert!(
        has(b"Microsoft.Windows.Common-Controls"),
        "Common Controls v6 dependency lost"
    );
}
