//! Failed logons of Remote Desktop. The user is checked before there is a
//! desktop, so the Security log has no more than a failed network logon, with
//! the address and no port. Only the connection that the server logged just
//! before it, from the same address, says that it was Remote Desktop.

use super::text::{address, clean};
use super::{Method, Session, SourceRef};
use crate::{Host, RawEvent, SameBoot};
use chrono::TimeDelta;
use std::collections::HashMap;
use std::net::IpAddr;

const SERVER: &str = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational";

/// How long somebody can take to give a password after the connection. One that
/// takes longer stays a network logon.
const PROMPT: TimeDelta = TimeDelta::seconds(60);

/// The address and the port in a `ClientIP` of RdpCoreTS, as `10.0.0.5:50123`
/// or `[fe80::1]:50123`.
pub(crate) fn desktop_client(text: &str) -> Option<(IpAddr, u16)> {
    let (ip, port) = clean(text).rsplit_once(':')?;
    let port = port.parse().ok().filter(|&port| port != 0)?;
    Some((address(ip.trim_matches(['[', ']']))?, port))
}

/// The address of a network logon with no port. That of a share has one.
fn without_port(e: &RawEvent) -> Option<IpAddr> {
    let is_network = clean(e.fields.get("LogonType")) == "3";
    let has_port = !matches!(clean(e.fields.get("IpPort")), "" | "0");
    let ip = address(e.fields.get("IpAddress"));
    ip.filter(|_| is_network && !has_port)
}

/// Marks the failed logons that a connection of Remote Desktop can have made, by
/// the time alone. Each connection makes one logon, so one that was let in, or a
/// connection that another failure had, tells of no more.
pub(super) fn find(host: &Host, sessions: &mut [Session]) {
    let mut by_ip: HashMap<IpAddr, Vec<&RawEvent>> = HashMap::new();
    // By the record of the failure, that of its connection.
    let mut found: HashMap<String, &RawEvent> = HashMap::new();
    for e in host.events.iter().filter(|e| !e.recovered) {
        let on = |channel: &str| e.channel.eq_ignore_ascii_case(channel);
        match e.event_id {
            131 if on(SERVER) => {
                // One over UDP is a second one, of a user who was let in.
                let is_udp = clean(e.fields.get("ConnType")).eq_ignore_ascii_case("UDP");
                let client = desktop_client(e.fields.get("ClientIP")).filter(|_| !is_udp);
                if let Some((ip, _)) = client {
                    by_ip.entry(ip).or_default().push(e);
                }
            }
            4624 | 4625 if on("Security") => {
                let Some(open) = without_port(e).and_then(|ip| by_ip.get_mut(&ip)) else {
                    continue;
                };
                let is_near = |of: &&RawEvent| {
                    e.time.signed_duration_since(of.time) <= PROMPT
                        && host.boots.same_boot(of.time, e.time) != SameBoot::No
                };
                let connection = open.pop().filter(is_near);
                if connection.is_none() {
                    // Those before it are older still.
                    open.clear();
                }
                if let Some(connection) = connection.filter(|_| e.event_id == 4625) {
                    found.insert(super::record_id(e), connection);
                }
            }
            _ => {}
        }
    }
    let is_plain = |s: &&mut Session| s.failed && s.methods.iter().eq([&Method::Network]);
    for s in sessions.iter_mut().filter(is_plain) {
        if let Some(connection) = found.get(&s.id) {
            s.connected(Method::Rdp, None, SourceRef::of(host, connection));
        }
    }
}
