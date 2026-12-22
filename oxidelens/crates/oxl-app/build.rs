//! The app manifest asks Windows for the Segment Heap as well as Common
//! Controls v6.
//!
//! Under DuckDB 2.0's Parquet reader the default NT heap contends badly: a
//! digit-term find measured 22-25 s on it and 4.8 s on the Segment Heap
//! (1.5.5 took 11-12 s). Windows 10 2004 and later honour the element; older
//! Windows ignores it.

use tauri_build::{Attributes, WindowsAttributes};

fn main() {
    // `build()` is `try_build(Attributes::new())` plus this panic; the default
    // manifest is replaced by `app_manifest()`, which extends it.
    let windows = WindowsAttributes::new().app_manifest(app_manifest());
    if let Err(error) = tauri_build::try_build(Attributes::new().windows_attributes(windows)) {
        panic!("error found during tauri-build: {error:#}");
    }
    test_manifest();
}

/// The app binary's manifest: Common Controls v6 and the Segment Heap.
fn app_manifest() -> String {
    format!(
        "{ASSEMBLY_OPEN}{COMMON_CONTROLS_V6_DEPENDENCY}{SEGMENT_HEAP_APPLICATION}{ASSEMBLY_CLOSE}"
    )
}

/// tauri-build embeds the app manifest, which asks Windows for Common
/// Controls v6, in the app's binary only. A test that drives commands
/// through Tauri's IPC (`tests/contract.rs`) links code importing
/// `TaskDialogIndirect`, which only v6 has: without the manifest the test
/// binary cannot even start (`STATUS_ENTRYPOINT_NOT_FOUND`). So the test
/// binaries get the same dependency, through the MSVC linker.
fn test_manifest() {
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if !msvc {
        return;
    }
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets OUT_DIR"));
    let manifest = out.join("test-common-controls.manifest");
    let common_controls = format!("{ASSEMBLY_OPEN}{COMMON_CONTROLS_V6_DEPENDENCY}{ASSEMBLY_CLOSE}");
    std::fs::write(&manifest, common_controls).expect("OUT_DIR is writable");
    println!("cargo:rustc-link-arg-tests=/MANIFEST:EMBED");
    println!(
        "cargo:rustc-link-arg-tests=/MANIFESTINPUT:{}",
        manifest.display()
    );
}

const ASSEMBLY_OPEN: &str =
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n";
const ASSEMBLY_CLOSE: &str = "</assembly>\n";

/// tauri-build's default app manifest (`windows-app-manifest.xml`), less the
/// `<assembly>` wrapper.
const COMMON_CONTROLS_V6_DEPENDENCY: &str = r#"  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>
"#;

const SEGMENT_HEAP_APPLICATION: &str = r#"  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <heapType xmlns="http://schemas.microsoft.com/SMI/2020/WindowsSettings">SegmentHeap</heapType>
    </windowsSettings>
  </application>
"#;
