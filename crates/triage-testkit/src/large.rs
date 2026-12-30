//! Whole `.evtx` files of ordinary events at the size the format allows: what
//! a limit on crafted files must still let through.

use crate::evtx::{simple_event, ChunkBuilder, EvtxBuilder};
use crate::hostile::{
    attribute, element, fragment, instance, substitution, text, utf16, Templates, STRING,
};

/// A chunk's size, and what a record of one value needs beside the value.
const CHUNK_SIZE: usize = 0x1_0000;
const RECORD_ROOM: usize = 100;

/// An event's id, channel and provider, and its named string values.
pub struct Event<'a> {
    pub kind: (&'a str, &'a str, &'a str),
    pub fields: &'a [(&'a str, &'a str)],
}

/// `records` of `event`, written as Windows does: one template in each chunk,
/// and the values beside it. Record 1 of each chunk holds the template.
pub fn log(event: &Event, records: usize) -> Vec<u8> {
    let values: Vec<(u8, Vec<u8>)> = event
        .fields
        .iter()
        .map(|(_, value)| (STRING, utf16(value)))
        .collect();
    let size: usize = values.iter().map(|(_, v)| v.len() + 4).sum();
    let mut builder = EvtxBuilder::new();
    let mut number = 0;
    let mut left = records;
    while left > 0 {
        let chunk = builder.chunk();
        let template = template(chunk, &mut number, |t| {
            let data: Vec<u8> = (0u16..)
                .zip(event.fields)
                .flat_map(|(index, (name, _))| field(t, name, &substitution(index, STRING)))
                .collect();
            t.event_of(event.kind, &data)
        });
        let before = left;
        while left > 0 && chunk.position() + size + RECORD_ROOM < CHUNK_SIZE {
            left -= 1;
            write(chunk, &mut number, &instance(template, &values));
        }
        assert!(left < before, "an event does not fit in a chunk");
    }
    builder.build()
}

/// PowerShell 4103 events of a host started with an encoded command of
/// `length` characters.
pub fn powershell_4103(length: usize, records: usize) -> Vec<u8> {
    let command: String = "JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA"
        .chars()
        .cycle()
        .take(length)
        .collect();
    let context = [
        "Severity = Informational",
        "Host Name = ConsoleHost",
        "Host Version = 5.1.17763.1",
        "Host ID = 6c0f4a6e-6c5e-4c4f-b8a1-2f6f1c1f2b11",
        &format!("Host Application = powershell.exe -nop -enc {command}"),
        "Engine Version = 5.1.17763.1",
        "Runspace ID = 0c1f4a6e-6c5e-4c4f-b8a1-2f6f1c1f2b11",
        "Pipeline ID = 1",
        "Command Name = Get-Process",
        "Command Type = Cmdlet",
        "Script Name = ",
        "Command Path = ",
        "Sequence Number = 16",
        r"User = CORP\alice",
        "Connected User = ",
        "Shell ID = Microsoft.PowerShell",
    ]
    .map(|line| format!("        {line}\r\n"))
    .concat();
    let kind = (
        "4103",
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-PowerShell",
    );
    let fields = [
        ("ContextInfo", context.as_str()),
        ("UserData", ""),
        ("Payload", "CommandInvocation(Get-Process): \"Get-Process\""),
    ];
    let event = Event {
        kind,
        fields: &fields,
    };
    log(&event, records)
}

/// Logoffs, among the smallest events that `trace` keeps.
pub fn logoffs(records: usize) -> Vec<u8> {
    let event = Event {
        kind: ("4634", "Security", "Microsoft-Windows-Security-Auditing"),
        fields: &[
            (
                "TargetUserSid",
                "S-1-5-21-1004336348-1177238915-682003330-1104",
            ),
            ("TargetUserName", "alice"),
            ("TargetDomainName", "CORP"),
            ("TargetLogonId", "0x1f3a2b"),
            ("LogonType", "3"),
        ],
    };
    log(&event, records)
}

/// One event whose field `Value` is of type `kind` and as large as a chunk
/// has room for, in whole `item`s.
pub fn largest_value(kind: u8, item: &[u8]) -> Vec<u8> {
    value_between(kind, |room| item.repeat(room / item.len()))
}

/// One event whose field `Value`, of type `kind`, has `size` bytes, between
/// two strings.
pub fn sized_value(kind: u8, size: usize) -> Vec<u8> {
    value_between(kind, |_| vec![1; size])
}

fn value_between(kind: u8, make: impl Fn(usize) -> Vec<u8>) -> Vec<u8> {
    let mut builder = EvtxBuilder::new();
    let chunk = builder.chunk();
    let mut number = 0;
    let template = template(chunk, &mut number, |t| {
        let data = [
            field(t, "Before", &substitution(0, STRING)),
            field(t, "Value", &substitution(1, kind)),
            field(t, "After", &substitution(2, STRING)),
        ]
        .concat();
        t.event_of(("4624", "Security", "Large"), &data)
    });
    let value = make(CHUNK_SIZE - chunk.position() - 2 * RECORD_ROOM);
    let values = [
        (STRING, utf16("before")),
        (kind, value),
        (STRING, utf16("after")),
    ];
    write(chunk, &mut number, &instance(template, &values));
    builder.build()
}

/// `<Data Name="name">content</Data>`.
fn field(templates: &mut Templates, name: &str, content: &[u8]) -> Vec<u8> {
    let data = templates.name("Data");
    let label = templates.name("Name");
    element(data, &attribute(label, &text(name)), content)
}

/// Writes a plain event with the template `make` defines behind it.
fn template(
    chunk: &mut ChunkBuilder,
    number: &mut u64,
    make: impl FnOnce(&mut Templates) -> u32,
) -> u32 {
    *number += 1;
    let id = *number;
    let mut made = 0;
    chunk.record(
        id,
        0,
        |c| {
            simple_event(c, 4624, id, "2026-01-01T00:00:00.0000000Z", "Security");
            // Zeros, so that the definition does not look like a hidden record.
            c.bytes(&[0; 32]);
            made = make(&mut Templates {
                chunk: c,
                name: 0,
                count: 0,
            });
        },
        None,
    );
    made
}

fn write(chunk: &mut ChunkBuilder, number: &mut u64, body: &[u8]) {
    *number += 1;
    chunk.record(
        *number,
        0,
        |c| {
            c.bytes(&fragment(body));
        },
        None,
    );
}
