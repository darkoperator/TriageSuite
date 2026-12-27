//! Pure decode helpers shared by the table readers. No I/O.

use triage_core::timestamp::WinTimestamp;

/// Decode a 16-byte .NET GUID blob to canonical lowercase text, matching
/// `System.Guid(byte[]).ToString("D")`: the first three fields are
/// little-endian (4, 2, 2 bytes), the last two are byte-order-preserved (2, 6).
/// Returns `None` if the slice is not exactly 16 bytes.
pub fn guid_from_blob(b: &[u8]) -> Option<String> {
    if b.len() != 16 {
        return None;
    }
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    Some(format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

/// Convert a Unix epoch-SECONDS value (as WxTCmd reads these columns) to a
/// `WinTimestamp`. 0 is "no timestamp" (WxTCmd 2026.10 `Row.Time`); a value
/// before 1970 is a time; one out of range is empty.
pub fn epoch_ts(secs: i64) -> WinTimestamp {
    if secs == 0 {
        WinTimestamp::none()
    } else {
        WinTimestamp::from_unix(secs)
    }
}

/// Format a duration (end - start) in .NET `TimeSpan` constant ("c") form:
/// `[-][d.]hh:mm:ss` (the Timeline stores whole seconds, so no fractional
/// part). Empty when either time is absent (0 or out of range), they are
/// equal, or the end's year is <= 1970 — WxTCmd's `Durations.Between`.
pub fn duration_str(start_secs: i64, end_secs: Option<i64>) -> String {
    let Some(end) = end_secs else {
        return String::new();
    };
    if epoch_ts(start_secs).is_none() || epoch_ts(end).is_none() || end == start_secs {
        return String::new();
    }
    // year > 1970 guard: 1971-01-01T00:00:00Z = 31_536_000.
    if end < 31_536_000 {
        return String::new();
    }
    // Both are within 1601..9999, so neither the difference nor its
    // magnitude can overflow.
    let total = end - start_secs;
    let sign = if total < 0 { "-" } else { "" };
    let total = total.abs();
    let days = total / 86_400;
    let rem = total % 86_400;
    let hh = rem / 3_600;
    let mm = (rem % 3_600) / 60;
    let ss = rem % 60;
    if days > 0 {
        format!("{sign}{days}.{hh:02}:{mm:02}:{ss:02}")
    } else {
        format!("{sign}{hh:02}:{mm:02}:{ss:02}")
    }
}

/// Map the integer ActivityType to WxTCmd's enum name; unknown values render
/// as the raw integer. `ActivityTypeOrg` always carries the raw integer.
pub fn activity_type_name(t: i64) -> String {
    match t {
        2 => "ToastNotification".to_string(),
        5 => "ExecuteOpen".to_string(),
        6 => "InFocus".to_string(),
        10 => "CloudClipboard".to_string(),
        16 => "CopyPaste".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_blob_decodes_dotnet_mixed_endian() {
        let bytes = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        assert_eq!(
            guid_from_blob(&bytes).unwrap(),
            "33221100-5544-7766-8899-aabbccddeeff"
        );
    }

    #[test]
    fn guid_blob_wrong_length_is_none() {
        assert_eq!(guid_from_blob(&[0u8; 15]), None);
    }

    #[test]
    fn epoch_zero_is_empty_nonzero_renders_utc() {
        assert_eq!(epoch_ts(0).to_string(), "");
        // 1_681_999_196 Unix seconds = 2023-04-20T13:59:56Z (UTC).
        // WinTimestamp::Display always emits 7 fractional digits.
        assert_eq!(
            epoch_ts(1_681_999_196).to_string(),
            "2023-04-20T13:59:56.0000000Z"
        );
    }

    #[test]
    fn duration_formats_and_guards() {
        // 13 seconds.
        assert_eq!(duration_str(1_681_999_196, Some(1_681_999_209)), "00:00:13");
        // > 1 day: 1 day, 2h, 3m, 4s = 93_784 s.
        assert_eq!(
            duration_str(31_536_000, Some(31_536_000 + 93_784)),
            "1.02:03:04"
        );
        // equal start/end -> empty.
        assert_eq!(duration_str(1_681_999_196, Some(1_681_999_196)), "");
        // missing end -> empty.
        assert_eq!(duration_str(1_681_999_196, None), "");
        // end year <= 1970 -> empty.
        assert_eq!(duration_str(0, Some(100)), "");
        // no start time (0) -> empty.
        assert_eq!(duration_str(0, Some(1_681_999_209)), "");
        // end before start: a negative TimeSpan.
        assert_eq!(
            duration_str(1_681_999_209, Some(1_681_999_204)),
            "-00:00:05"
        );
    }

    #[test]
    fn epoch_times_before_1970_are_times_and_out_of_range_is_empty() {
        assert_eq!(epoch_ts(-1).to_string(), "1969-12-31T23:59:59.0000000Z");
        assert_eq!(epoch_ts(i64::MAX).to_string(), "");
        assert_eq!(epoch_ts(i64::MIN).to_string(), "");
    }

    #[test]
    fn decoders_are_total() {
        use triage_testkit::boundary::{assert_total, assert_total2, EXTREME_I64};
        assert_total("epoch_ts", EXTREME_I64, epoch_ts);
        let ends: Vec<Option<i64>> = EXTREME_I64.iter().map(|&v| Some(v)).collect();
        assert_total2("duration_str", EXTREME_I64, &ends, duration_str);
    }

    #[test]
    fn activity_type_known_and_unknown() {
        assert_eq!(activity_type_name(5), "ExecuteOpen");
        assert_eq!(activity_type_name(6), "InFocus");
        assert_eq!(activity_type_name(99), "99");
    }
}
