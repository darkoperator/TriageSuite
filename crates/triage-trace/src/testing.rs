//! Synthetic events for this crate's unit tests.

use crate::event::{Fields, RawEvent};
use triage_core::timestamp::parse_rfc3339_utc;

/// One live record from `WS01`. `time` is RFC 3339. System 12 gets the
/// Kernel-General provider, so that it counts as a boot; every other record
/// has no provider unless the test sets one.
pub fn ev(channel: &str, id: u32, time: &str, fields: &[(&str, &str)]) -> RawEvent {
    let provider = match (channel, id) {
        ("System", 12) => "Microsoft-Windows-Kernel-General",
        _ => "",
    };
    RawEvent {
        channel: channel.to_owned(),
        provider: provider.to_owned(),
        event_id: id,
        record_id: 1,
        time: parse_rfc3339_utc(time).expect("test time is RFC 3339"),
        computer: "WS01".to_owned(),
        user_sid: String::new(),
        process_id: 0,
        recovered: false,
        file: "test.evtx".into(),
        fields: Fields::from_pairs(fields),
    }
}
