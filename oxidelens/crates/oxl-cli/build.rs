//! Embeds an application manifest asking Windows for the Segment Heap.
//!
//! Under DuckDB 2.0's Parquet reader the default NT heap contends badly: a
//! digit-term find measured 22-25 s on it and 4.8 s on the Segment Heap
//! (1.5.5 took 11-12 s). Windows 10 2004 and later honour the element; older
//! Windows ignores it. Other targets are untouched.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets OUT_DIR"));
    let manifest = out.join("segment-heap.manifest");
    std::fs::write(&manifest, SEGMENT_HEAP_MANIFEST).expect("OUT_DIR is writable");
    println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
    println!(
        "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
        manifest.display()
    );
}

const SEGMENT_HEAP_MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <heapType xmlns="http://schemas.microsoft.com/SMI/2020/WindowsSettings">SegmentHeap</heapType>
    </windowsSettings>
  </application>
</assembly>
"#;
