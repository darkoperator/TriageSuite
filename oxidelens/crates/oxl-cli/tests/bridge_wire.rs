//! The bridge's wire format and discovery file (ruling S1, S2): the request
//! decoder is total over hostile input, frames carry output unchanged, and
//! the discovery file is written whole and removed only by its owner.

use oxl_cli::bridge::{
    new_token, read_discovery, read_frame, read_request, remove_discovery, write_discovery,
    write_frame, write_request, Discovery, FrameWriter, Request, WireError, DISCOVERY_FILE, ERR,
    EXIT, FRAME_CHUNK, MAX_REQUEST_LINE, MAX_TOKEN_LINE, OUT, TOKEN_BYTES, VERSION,
};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use triage_testkit::boundary::assert_total;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn request() -> Request {
    Request {
        version: VERSION.to_string(),
        args: vec![
            "--case".into(),
            "x.duckdb".into(),
            "case".into(),
            "info".into(),
        ],
        cwd: std::env::temp_dir(),
        env: BTreeMap::from([("OXIDELENS_ACTOR".to_string(), "agent:claude".to_string())]),
    }
}

/// A token line and a request line as the client writes them.
fn pair(token: &str, line: &[u8]) -> Vec<u8> {
    let mut bytes = token.as_bytes().to_vec();
    bytes.push(b'\n');
    bytes.extend_from_slice(line);
    bytes.push(b'\n');
    bytes
}

fn json_line(value: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&value).unwrap()
}

#[test]
fn the_constants_are_the_rulings() {
    assert_eq!(TOKEN_BYTES, 32);
    assert_eq!(MAX_TOKEN_LINE, 66);
    assert_eq!(MAX_REQUEST_LINE, 1 << 20);
    assert_eq!((OUT, ERR, EXIT), (1, 2, 3));
    assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
}

#[test]
fn a_token_is_64_lower_hex_and_fresh() {
    let (a, b) = (new_token().unwrap(), new_token().unwrap());
    assert_eq!(a.len(), 2 * TOKEN_BYTES);
    assert!(a.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(a, b);
}

#[test]
fn a_well_formed_pair_round_trips() {
    let req = request();
    let mut wire = Vec::new();
    write_request(&mut wire, TOKEN, &req).unwrap();
    let mut r = &wire[..];
    assert_eq!(read_request(&mut r, TOKEN).unwrap(), req);
    assert!(
        r.is_empty(),
        "the request is read to its end and no further"
    );
    // A token line ended by CRLF is the same token.
    let crlf = [
        TOKEN.as_bytes(),
        b"\r\n",
        &serde_json::to_vec(&req).unwrap(),
        b"\n",
    ]
    .concat();
    assert_eq!(read_request(&mut &crlf[..], TOKEN).unwrap(), req);
}

/// Every hostile input gives a `WireError`, never a panic and never a
/// request (Review Focus 1).
#[test]
fn read_request_is_total_over_hostile_input() {
    let good = serde_json::to_value(request()).unwrap();
    let mut unknown = good.clone();
    unknown["out_is_terminal"] = true.into();
    let mut nul_arg = good.clone();
    nul_arg["args"] = serde_json::json!(["--case", "x\u{0}y", "case", "info"]);
    let mut nul_env = good.clone();
    nul_env["env"] = serde_json::json!({"OXIDELENS_ACTOR": "agent:\u{0}"});
    let mut foreign_env = good.clone();
    foreign_env["env"] = serde_json::json!({"PATH": "/bin"});
    let mut relative_cwd = good.clone();
    relative_cwd["cwd"] = "relative/dir".into();
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("cwd");

    let mut long_request = vec![b'x'; MAX_REQUEST_LINE + 1];
    long_request.push(b'\n');
    let mut token_10mb = vec![b'a'; 10 << 20];
    token_10mb.push(b'\n');

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty stream", Vec::new()),
        ("token line of 10 MB", token_10mb),
        (
            "wrong token",
            pair(&TOKEN.replace('0', "1"), &json_line(good.clone())),
        ),
        (
            "token in upper case",
            pair(&TOKEN.to_uppercase(), &json_line(good.clone())),
        ),
        ("short token", pair(&TOKEN[..62], &json_line(good.clone()))),
        ("token only, no newline", TOKEN.as_bytes().to_vec()),
        (
            "token then end",
            pair(TOKEN, b"")[..TOKEN.len() + 1].to_vec(),
        ),
        (
            "request line of 1 MiB + 1",
            [&pair(TOKEN, b"")[..TOKEN.len() + 1], &long_request].concat(),
        ),
        (
            "request without newline",
            [
                &pair(TOKEN, b"")[..TOKEN.len() + 1],
                &json_line(good.clone())[..],
            ]
            .concat(),
        ),
        ("invalid JSON", pair(TOKEN, b"{\"version\":")),
        ("not UTF-8", pair(TOKEN, b"\xff\xfe{}")),
        ("JSON of the wrong shape", pair(TOKEN, b"[1,2,3]")),
        ("unknown fields", pair(TOKEN, &json_line(unknown))),
        ("missing field", pair(TOKEN, &json_line(missing))),
        ("args holding NUL", pair(TOKEN, &json_line(nul_arg))),
        ("env holding NUL", pair(TOKEN, &json_line(nul_env))),
        ("env not OXIDELENS_", pair(TOKEN, &json_line(foreign_env))),
        ("relative cwd", pair(TOKEN, &json_line(relative_cwd))),
        (
            "NUL token",
            pair(&"\0".repeat(64), &json_line(good.clone())),
        ),
    ];
    let inputs: Vec<&[u8]> = cases.iter().map(|(_, b)| b.as_slice()).collect();
    assert_total("bridge::read_request", &inputs, |bytes: &[u8]| {
        read_request(&mut &bytes[..], TOKEN)
    });
    for (name, bytes) in &cases {
        let got = read_request(&mut &bytes[..], TOKEN);
        assert!(got.is_err(), "{name}: {got:?}");
    }
    // The decoder also refuses when the server's own token is malformed:
    // nothing matches a token that is not one.
    assert!(read_request(&mut &pair(TOKEN, &json_line(good))[..], "").is_err());
}

#[test]
fn a_long_token_line_is_read_no_further_than_its_limit() {
    let bytes = vec![b'a'; 10 << 20];
    let mut r = &bytes[..];
    assert!(matches!(
        read_request(&mut r, TOKEN),
        Err(WireError::TokenLine)
    ));
    assert!(
        bytes.len() - r.len() <= MAX_TOKEN_LINE,
        "read {} bytes of a 10 MB line",
        bytes.len() - r.len()
    );
}

#[test]
fn a_wrong_token_never_reads_the_request() {
    let wire = pair(&TOKEN.replace('a', "b"), b"{}");
    let mut r = &wire[..];
    assert!(matches!(read_request(&mut r, TOKEN), Err(WireError::Token)));
    assert_eq!(r, b"{}\n", "the request line is left unread");
}

#[test]
fn frames_round_trip() {
    let big = vec![b'z'; FRAME_CHUNK + 10];
    let mut wire = Vec::new();
    {
        let mut out = FrameWriter::new(&mut wire, OUT);
        out.write_all(b"first ").unwrap();
        out.write_all(&big).unwrap();
        out.flush().unwrap();
    }
    {
        let mut err = FrameWriter::new(&mut wire, ERR);
        err.write_all(b"a note\n").unwrap();
    }
    write_frame(&mut wire, EXIT, &[4]).unwrap();

    let mut r = &wire[..];
    let (mut out, mut err, mut code) = (Vec::new(), Vec::new(), None);
    while let Some((kind, bytes)) = read_frame(&mut r).unwrap() {
        assert!(bytes.len() <= FRAME_CHUNK, "a frame is at most FRAME_CHUNK");
        match kind {
            OUT => out.extend(bytes),
            ERR => err.extend(bytes),
            EXIT => code = Some(bytes),
            other => panic!("unexpected kind {other}"),
        }
    }
    assert_eq!(out, [b"first ".as_slice(), &big].concat());
    assert_eq!(err, b"a note\n");
    assert_eq!(code, Some(vec![4]));
}

#[test]
fn a_truncated_frame_is_an_error_not_a_frame() {
    let mut wire = Vec::new();
    write_frame(&mut wire, OUT, b"hello").unwrap();
    wire.truncate(wire.len() - 2);
    assert!(read_frame(&mut &wire[..]).is_err());
    // A length past what a client accepts is refused before it is allocated.
    let huge = [OUT, 0xff, 0xff, 0xff, 0xff];
    assert!(read_frame(&mut &huge[..]).is_err());
}

fn discovery(token: &str, port: u16) -> Discovery {
    Discovery {
        port,
        token: token.to_string(),
        case: PathBuf::from(if cfg!(windows) {
            r"C:\cases\a.duckdb"
        } else {
            "/cases/a.duckdb"
        }),
        pid: 4242,
        version: VERSION.to_string(),
        started: "2026-12-06T10:00:00Z".to_string(),
    }
}

#[test]
fn discovery_is_private_and_replaced_atomically() {
    let tmp = oxl_fixtures::tempdir().unwrap();
    let dir = tmp.path().join("OxideLens");
    assert_eq!(read_discovery(&dir).unwrap(), None, "no file, no discovery");

    let first = discovery(TOKEN, 1111);
    write_discovery(&dir, &first).unwrap();
    assert_eq!(read_discovery(&dir).unwrap(), Some(first.clone()));

    let second = discovery(&new_token().unwrap(), 2222);
    write_discovery(&dir, &second).unwrap();
    assert_eq!(read_discovery(&dir).unwrap(), Some(second.clone()));
    // Written by rename: nothing but the file itself is left behind.
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec![DISCOVERY_FILE.to_string()]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.join(DISCOVERY_FILE)), 0o600);
        assert_eq!(mode(&dir), 0o700);
    }

    // Another owner's token: the file stays.
    remove_discovery(&dir, &first).unwrap();
    assert_eq!(read_discovery(&dir).unwrap(), Some(second.clone()));
    remove_discovery(&dir, &second).unwrap();
    assert_eq!(read_discovery(&dir).unwrap(), None);
    // Removing what is already gone is not an error.
    remove_discovery(&dir, &second).unwrap();
}

#[test]
fn a_damaged_discovery_file_is_an_error_not_a_discovery() {
    let tmp = oxl_fixtures::tempdir().unwrap();
    std::fs::write(tmp.path().join(DISCOVERY_FILE), b"{\"port\": 1").unwrap();
    assert!(read_discovery(tmp.path()).is_err());
}

/// A reader that keeps reading while the file is replaced many times sees
/// either no file or one whole discovery that was written, never part of
/// one: the replacement is a rename, not a rewrite in place.
#[test]
fn a_reader_never_sees_a_discovery_half_written() {
    let tmp = oxl_fixtures::tempdir().unwrap();
    let dir = tmp.path().join("OxideLens");
    // Long tokens of distinct values make a half-written file likely to be
    // seen if the write were in place.
    let written: Vec<Discovery> = (0..200u16)
        .map(|i| {
            let mut d = discovery(
                &format!("{:064x}", u128::from(i) * 0x1234_5678_9abc),
                1000 + i,
            );
            d.started = "x".repeat(4096 + usize::from(i));
            d
        })
        .collect();
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = {
        let (dir, done, written) = (dir.clone(), done.clone(), written.clone());
        std::thread::spawn(move || {
            let mut seen = 0usize;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                match read_discovery(&dir) {
                    Ok(None) => {}
                    Ok(Some(d)) => {
                        assert!(
                            written.contains(&d),
                            "a discovery nobody wrote: port {}",
                            d.port
                        );
                        seen += 1;
                    }
                    Err(e) => panic!("a half-written or unreadable file: {e}"),
                }
            }
            seen
        })
    };
    for d in &written {
        write_discovery(&dir, d).unwrap();
    }
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    let seen = reader.join().expect("the reader saw only whole files");
    assert!(seen > 0, "the reader read while the file was replaced");
    assert_eq!(read_discovery(&dir).unwrap().as_ref(), written.last());
}

/// Removing another owner's file puts it back, byte for byte.
#[test]
fn removing_another_owners_file_leaves_it_as_it_was() {
    let tmp = oxl_fixtures::tempdir().unwrap();
    let dir = tmp.path().join("OxideLens");
    let theirs = discovery(TOKEN, 1111);
    write_discovery(&dir, &theirs).unwrap();
    let before = std::fs::read(dir.join(DISCOVERY_FILE)).unwrap();
    remove_discovery(&dir, &discovery(&new_token().unwrap(), 2222)).unwrap();
    assert_eq!(std::fs::read(dir.join(DISCOVERY_FILE)).unwrap(), before);
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        vec![DISCOVERY_FILE.to_string()],
        "nothing set aside is left"
    );
}

#[cfg(unix)]
#[test]
fn an_existing_wide_directory_is_narrowed_to_0700() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = oxl_fixtures::tempdir().unwrap();
    let dir = tmp.path().join("OxideLens");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    write_discovery(&dir, &discovery(TOKEN, 1)).unwrap();
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
}
