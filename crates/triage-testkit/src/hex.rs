//! Hex test vectors.

/// The bytes of an even-length lowercase or uppercase hex string. Panics on
/// malformed input: it only ever reads literals a test author wrote.
pub fn hex_to_bytes(hex: &str) -> Vec<u8> {
    assert!(
        hex.len().is_multiple_of(2),
        "odd-length hex literal: {hex:?}"
    );
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .unwrap_or_else(|e| panic!("bad hex at {i} in {hex:?}: {e}"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_pairs() {
        assert_eq!(hex_to_bytes(""), b"");
        assert_eq!(hex_to_bytes("00ff7aB0"), [0x00, 0xFF, 0x7A, 0xB0]);
    }
}
