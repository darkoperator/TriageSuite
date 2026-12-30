//! What the text of a record's fields says.

use crate::{LogonId, RawEvent};
use std::net::{IpAddr, SocketAddr};

/// `CORP\bob` and `10.0.0.9` from `... (CORP\bob clientIP: 10.0.0.9)`. The
/// text before the bracket is the client's, so this reads from the right.
fn shell_client(text: &str) -> Option<(&str, Option<IpAddr>)> {
    let (before, ip) = text.rsplit_once(" clientIP: ")?;
    let (_, name) = before.rsplit_once('(')?;
    Some((clean(name), address(ip.trim_end().trim_end_matches(')'))))
}

/// The account and address a WinRM 91 gives.
pub(super) fn shell_of(e: &RawEvent) -> (&str, Option<IpAddr>) {
    shell_client(e.fields.get("resourceUri")).unwrap_or_default()
}

#[derive(Clone, Copy)]
pub(crate) struct SshLogin<'a> {
    pub(super) failed: bool,
    pub(super) method: &'a str,
    pub(super) user: &'a str,
    pub(crate) ip: Option<IpAddr>,
    pub(crate) port: u16,
}

/// `Accepted <method> for <user> from <ip> port <n> ssh2`, or `Failed` and
/// perhaps `invalid user`. A key's description may follow `ssh2:`.
pub(crate) fn ssh_login(text: &str) -> Option<SshLogin<'_>> {
    let text = text.trim();
    let (failed, rest) = match text.strip_prefix("Accepted ") {
        Some(rest) => (false, rest),
        None => (true, text.strip_prefix("Failed ")?),
    };
    let (method, rest) = rest.split_once(" for ")?;
    let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
    // The user is the client's text and can hold a false address, so the
    // last one counts.
    let mut origins = rest.match_indices(" from ").filter_map(|(at, from)| {
        let (user, after) = (&rest[..at], &rest[at + from.len()..]);
        let mut words = after.splitn(5, ' ');
        let ip = words.next()?;
        let port = words.next().filter(|&word| word == "port");
        let port = port.and(words.next())?.parse::<u16>().ok()?;
        let shaped = matches!(words.next()?, "ssh2" | "ssh2:");
        let key = words.next().unwrap_or("");
        shaped.then_some((user, (ip, port), key))
    });
    let (user, client) = match (origins.next(), origins.last()) {
        (None, _) => (rest, None),
        // A certificate's description holds text of the client's too, and
        // comes after the address: which of the two is true cannot be told.
        (Some((user, _, key)), Some(_)) if method == "publickey" && key.contains("-CERT ") => {
            (user, None)
        }
        (Some(first), last) => {
            let (user, client, _) = last.unwrap_or(first);
            (user, Some(client))
        }
    };
    Some(SshLogin {
        failed,
        method,
        user: clean(user),
        ip: client.and_then(|(ip, _)| address(ip)),
        port: client.map_or(0, |(_, port)| port),
    })
}

/// The client that gave a user which the host does not have, by the line that
/// OpenSSH writes before it asks for a password or a key. The user is the client's
/// text.
pub(crate) fn ssh_invalid(text: &str) -> Option<(IpAddr, u16)> {
    let rest = text.trim().strip_prefix("Invalid user ")?;
    let mut words = rest.rsplit(' ');
    let port = words.next()?.parse().ok()?;
    let is_port = words.next() == Some("port");
    let ip = words.next()?;
    Some((address(ip).filter(|_| is_port)?, port))
}

/// The user and client of a connection that ended before the user was let in:
/// `Connection reset by authenticating user <user> <ip> port <n> [preauth]`. The
/// user is the client's text, so this reads from the right.
pub(super) fn ssh_not_let_in(text: &str) -> Option<(&str, IpAddr)> {
    let (_, rest) = text.trim().split_once(" authenticating user ")?;
    let mut words = rest.strip_suffix(" [preauth]")?.rsplitn(4, ' ');
    words.next()?.parse::<u16>().ok()?;
    let is_port = words.next() == Some("port");
    let ip = address(words.next()?).filter(|_| is_port)?;
    Some((clean(words.next()?), ip))
}

/// The client whose connection a line says ended. A user's name can come
/// before its address.
pub(super) fn ssh_disconnected(text: &str) -> Option<(IpAddr, u16)> {
    let text = text.trim();
    let rest = [
        "Disconnected from ",
        "Connection closed by ",
        "Connection reset by ",
    ]
    .iter()
    .find_map(|start| text.strip_prefix(start))?;
    let mut words = rest.rsplit(' ');
    let port = words.next()?.parse().ok()?;
    let ip = words.nth(1)?;
    Some((address(ip)?, port))
}

/// A field's value; Windows writes `-` for none.
pub(crate) fn clean(text: &str) -> &str {
    let text = text.trim();
    if text == "-" {
        ""
    } else {
        text
    }
}

pub(crate) fn account(domain: &str, user: &str) -> String {
    if domain.is_empty() {
        user.to_owned()
    } else {
        format!(r"{domain}\{user}")
    }
}

/// The domain, "" when there is none, and the user of `CORP\bob`,
/// `bob@corp.test` or `bob`. OpenSSH doubles the backslash.
pub(crate) fn split_account(text: &str) -> (&str, &str) {
    if let Some((domain, user)) = text.rsplit_once('\\') {
        (domain.trim_end_matches('\\'), user)
    } else if let Some((user, domain)) = text.rsplit_once('@') {
        (domain, user)
    } else {
        ("", text)
    }
}

/// The logon ID in a field. Zero stands for none.
pub(crate) fn logon_id(e: &RawEvent, field: &str) -> Option<LogonId> {
    LogonId::parse(clean(e.fields.get(field))).filter(|&id| id != LogonId(0))
}

/// An address, perhaps with brackets, a zone or a port. An IPv4-mapped one is
/// its IPv4 address, and the unspecified one is none.
pub(crate) fn address(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    let ip = match text.parse::<SocketAddr>() {
        Ok(with_port) => with_port.ip(),
        Err(_) => {
            let bare = text.trim_start_matches('[').trim_end_matches(']');
            bare.split('%').next().unwrap_or(bare).parse().ok()?
        }
    };
    Some(ip.to_canonical()).filter(|ip| !ip.is_unspecified())
}

/// A GUID in lower case without braces. All zeros stands for none.
pub(crate) fn guid(text: &str) -> Option<String> {
    let text = text.trim_start_matches('{').trim_end_matches('}');
    let shaped = text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    let some = text.bytes().any(|b| b != b'0' && b != b'-');
    (shaped && some).then(|| text.to_ascii_lowercase())
}
