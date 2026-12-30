//! CIT\System value test data, shared by re-triage's AppCompatFlags unit
//! tests and its boundary sweep.

/// `lznt1_compress` of the `basic` SOFTWARE CIT text, from
/// `scripts/make-synthetic-hives.py` (`basic_software`): 131 bytes that
/// decompress to [`BASIC_TEXT_LEN`] bytes of UTF-16LE.
pub const BASIC_STREAM_HEX: &str = "80b0006a0075006e006b000000005c004400450020560049004300385c00a0480041005200984400440853004b00644f004c00a855004d007433007c57005c2a4e00744f001253001e5300aa59000654003a4d003e320022a243001244002e0022580006000000730068006f00e872007430da54000f0111016916500005035343085d";

/// The decompressed size of [`BASIC_STREAM_HEX`].
pub const BASIC_TEXT_LEN: i32 = 202;

/// The generator's CIT framing (`cit_value`):
/// `<compSize:i32><decompSize:i32><stream>`.
pub fn cit_frame(comp: i32, decomp: i32, stream: &[u8]) -> Vec<u8> {
    let mut v = comp.to_le_bytes().to_vec();
    v.extend_from_slice(&decomp.to_le_bytes());
    v.extend_from_slice(stream);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_is_two_le_i32_then_stream() {
        assert_eq!(
            cit_frame(1, -1, &[9]),
            [1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 9]
        );
        assert_eq!(BASIC_STREAM_HEX.len(), 131 * 2);
    }
}
