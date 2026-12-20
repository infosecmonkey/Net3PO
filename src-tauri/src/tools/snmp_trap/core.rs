//! SNMP trap receiver: pure decoding. Turns one datagram into a
//! [`TrapRecord`] (v1 traps, v2c traps and informs, v3 traps with configured
//! USM users), says why a message was rejected, builds the Response that
//! acknowledges a v2c inform, and encodes a v2c test trap. Every datagram is
//! untrusted: lengths and counts are bounded and nothing panics.

use serde::{Deserialize, Serialize};
use snmp2::v3::{Auth, AuthErrorKind, AuthProtocol, Cipher, KeyExtension, Security};
use snmp2::{Oid, Pdu, Value};

use crate::tools::snmp_walk::core::Mib;

/// Largest datagram handled.
pub const MAX_PACKET: usize = 65_507;
const MAX_VARBINDS: usize = 128;
const MAX_VALUE: usize = 1024;

const SYS_UPTIME_0: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 3, 0];
const SNMP_TRAP_OID_0: &[u32] = &[1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0];
const SNMP_TRAPS: &[u32] = &[1, 3, 6, 1, 6, 3, 1, 1, 5];

const TAG_INT: u8 = 0x02;
const TAG_OCTETS: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQ: u8 = 0x30;
const TAG_TIMETICKS: u8 = 0x43;
const PDU_INFORM: u8 = 0xa6;
const PDU_RESPONSE: u8 = 0xa2;
const PDU_TRAP_V2: u8 = 0xa7;

/// A configured SNMPv3 user. Passwords are held in memory only.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct V3User {
    pub name: String,
    /// none, md5, sha, sha224, sha256, sha384, sha512
    pub auth_protocol: String,
    pub auth_password: String,
    /// none, des, aes, aes192, aes256
    pub priv_protocol: String,
    pub priv_password: String,
}

/// What the receiver accepts.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// Accepted v1/v2c communities; empty accepts any.
    pub communities: Vec<String>,
    pub users: Vec<V3User>,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Varbind {
    pub oid: String,
    pub name: String,
    pub value_type: String,
    pub value: String,
}

/// One received notification, decoded or not.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrapRecord {
    pub version: String,
    /// "trap" or "inform".
    pub kind: String,
    pub community: String,
    pub user: String,
    /// noAuthNoPriv, authNoPriv or authPriv (v3).
    pub security_level: String,
    pub engine_id: String,
    pub trap_oid: String,
    pub trap_name: String,
    pub uptime: Option<u32>,
    /// v1 only.
    pub enterprise: String,
    pub agent_addr: String,
    pub generic_trap: Option<i64>,
    pub specific_trap: Option<i64>,
    pub varbinds: Vec<Varbind>,
    /// Decoded and accepted.
    pub ok: bool,
    /// Why it was rejected or could not be read.
    pub problem: String,
    /// An inform that was acknowledged.
    pub acked: bool,
}

/// The decoded record and, for an accepted v2c inform, the Response to send.
pub struct Decoded {
    pub record: TrapRecord,
    pub reply: Option<Vec<u8>>,
}

// ---- minimal BER reader (for the parts snmp2 does not expose) ----

/// Read one TLV at `pos`: (tag, content start, content end).
fn tlv(buf: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let tag = *buf.get(pos)?;
    let first = *buf.get(pos + 1)? as usize;
    let (len, hdr) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *buf.get(pos + 2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let start = pos + hdr;
    let end = start.checked_add(len)?;
    (end <= buf.len()).then_some((tag, start, end))
}

fn read_int(buf: &[u8], pos: usize) -> Option<(i64, usize)> {
    let (tag, s, e) = tlv(buf, pos)?;
    if tag != TAG_INT || e == s || e - s > 8 {
        return None;
    }
    let mut v: i64 = if buf[s] & 0x80 != 0 { -1 } else { 0 };
    for b in &buf[s..e] {
        v = (v << 8) | *b as i64;
    }
    Some((v, e))
}

fn read_octets(buf: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let (tag, s, e) = tlv(buf, pos)?;
    (tag == TAG_OCTETS).then(|| (&buf[s..e], e))
}

/// The clear-text USM header of a v3 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V3Header {
    pub flags: u8,
    pub engine_id: Vec<u8>,
    pub boots: i64,
    pub time: i64,
    pub user: String,
}

/// Read the v3 header (msgFlags and USM security parameters).
pub fn v3_header(buf: &[u8]) -> Option<V3Header> {
    let (tag, s, _) = tlv(buf, 0)?;
    if tag != TAG_SEQ {
        return None;
    }
    let (ver, p) = read_int(buf, s)?;
    if ver != 3 {
        return None;
    }
    let (tag, gs, ge) = tlv(buf, p)?;
    if tag != TAG_SEQ {
        return None;
    }
    let (_, q) = read_int(buf, gs)?; // msgID
    let (_, q) = read_int(buf, q)?; // msgMaxSize
    let (flags, q) = read_octets(buf, q)?;
    let (model, _) = read_int(buf, q)?;
    if model != 3 || flags.len() != 1 {
        return None;
    }
    let (sp, _) = read_octets(buf, ge)?;
    let (tag, us, _) = tlv(sp, 0)?;
    if tag != TAG_SEQ {
        return None;
    }
    let (engine, r) = read_octets(sp, us)?;
    let (boots, r) = read_int(sp, r)?;
    let (time, r) = read_int(sp, r)?;
    let (user, _) = read_octets(sp, r)?;
    Some(V3Header {
        flags: flags[0],
        engine_id: engine.to_vec(),
        boots,
        time,
        user: String::from_utf8_lossy(user).into_owned(),
    })
}

/// For a v2c inform, the same message with the PDU tag changed to Response:
/// RFC 3416 has the Response carry the request id and the varbinds back,
/// with error status and index zero, which an inform already has.
pub fn inform_response_v2c(buf: &[u8]) -> Option<Vec<u8>> {
    let (tag, s, _) = tlv(buf, 0)?;
    if tag != TAG_SEQ {
        return None;
    }
    let (ver, p) = read_int(buf, s)?;
    if ver != 1 {
        return None;
    }
    let (_, p) = read_octets(buf, p)?;
    let (tag, ps, _) = tlv(buf, p)?;
    if tag != PDU_INFORM {
        return None;
    }
    // error-status and error-index must be zero in the reply.
    let (_, q) = read_int(buf, ps)?;
    let (es, q2) = read_int(buf, q)?;
    let (ei, _) = read_int(buf, q2)?;
    if es != 0 || ei != 0 {
        return None;
    }
    let mut out = buf.to_vec();
    out[p] = PDU_RESPONSE;
    Some(out)
}

// ---- minimal BER writer (test trap) ----

fn push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = (len as u32).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (4 - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

fn enc(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    push_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn enc_int(tag: u8, v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut i = 0;
    while i < 7
        && ((bytes[i] == 0 && bytes[i + 1] & 0x80 == 0)
            || (bytes[i] == 0xff && bytes[i + 1] & 0x80 != 0))
    {
        i += 1;
    }
    enc(tag, &bytes[i..])
}

fn enc_oid(oid: &[u32]) -> Vec<u8> {
    let mut c = vec![(oid[0] * 40 + oid[1]) as u8];
    for &arc in &oid[2..] {
        let mut stack = vec![(arc & 0x7f) as u8];
        let mut v = arc >> 7;
        while v > 0 {
            stack.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        c.extend(stack.iter().rev());
    }
    enc(TAG_OID, &c)
}

/// A v2c trap: sysUpTime.0, snmpTrapOID.0 = coldStart, sysDescr.0 = `text`.
pub fn encode_test_trap(community: &str, request_id: i32, uptime: u32, text: &str) -> Vec<u8> {
    let vb = |oid: &[u32], value: Vec<u8>| enc(TAG_SEQ, &[enc_oid(oid), value].concat());
    let varbinds = [
        vb(SYS_UPTIME_0, enc_int(TAG_TIMETICKS, uptime as i64)),
        vb(SNMP_TRAP_OID_0, enc_oid(&[1, 3, 6, 1, 6, 3, 1, 1, 5, 1])),
        vb(
            &[1, 3, 6, 1, 2, 1, 1, 1, 0],
            enc(TAG_OCTETS, text.as_bytes()),
        ),
    ]
    .concat();
    let pdu = [
        enc_int(TAG_INT, request_id as i64),
        enc_int(TAG_INT, 0),
        enc_int(TAG_INT, 0),
        enc(TAG_SEQ, &varbinds),
    ]
    .concat();
    let msg = [
        enc_int(TAG_INT, 1),
        enc(TAG_OCTETS, community.as_bytes()),
        enc(PDU_TRAP_V2, &pdu),
    ]
    .concat();
    enc(TAG_SEQ, &msg)
}

// ---- decoding ----

fn oid_vec(oid: &Oid) -> Vec<u32> {
    oid.to_string()
        .trim_start_matches('.')
        .split('.')
        .filter_map(|p| p.parse::<u32>().ok())
        .take(128)
        .collect()
}

fn dotted(oid: &[u32]) -> String {
    oid.iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn clip(mut s: String) -> String {
    if let Some((i, _)) = s.char_indices().nth(MAX_VALUE) {
        s.truncate(i);
        s.push_str("...");
    }
    s
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Printable octet strings as text, anything else as hex bytes.
fn octets(bytes: &[u8]) -> String {
    let printable = !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7e));
    if printable {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        bytes
            .iter()
            .take(512)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// `12345` ticks -> `0d 00:02:03.45`
pub fn ticks_text(t: u32) -> String {
    let cs = t % 100;
    let s = t / 100;
    format!(
        "{}d {:02}:{:02}:{:02}.{cs:02}",
        s / 86400,
        s / 3600 % 24,
        s / 60 % 60,
        s % 60
    )
}

fn value(v: &Value, mib: &Mib) -> (String, String) {
    let (t, s) = match v {
        Value::Boolean(b) => ("Boolean", b.to_string()),
        Value::Null => ("Null", String::new()),
        Value::Integer(n) => ("Integer", n.to_string()),
        Value::OctetString(b) => ("OctetString", octets(b)),
        Value::ObjectIdentifier(o) => {
            let arcs = oid_vec(o);
            let name = mib.translate(&arcs);
            let d = dotted(&arcs);
            let text = if name == d {
                d
            } else {
                format!("{name} ({d})")
            };
            ("OID", text)
        }
        Value::IpAddress(a) => ("IpAddress", std::net::Ipv4Addr::from(*a).to_string()),
        Value::Counter32(n) => ("Counter32", n.to_string()),
        Value::Unsigned32(n) => ("Gauge32", n.to_string()),
        Value::Timeticks(n) => ("Timeticks", format!("{n} ({})", ticks_text(*n))),
        Value::Opaque(b) => ("Opaque", hex(b)),
        Value::Counter64(n) => ("Counter64", n.to_string()),
        Value::EndOfMibView => ("EndOfMibView", String::new()),
        Value::NoSuchObject => ("NoSuchObject", String::new()),
        Value::NoSuchInstance => ("NoSuchInstance", String::new()),
        _ => ("Other", String::new()),
    };
    (t.to_string(), clip(s))
}

/// Fill trap OID, uptime and varbinds from a v2c / v3 PDU.
fn fill_v2(rec: &mut TrapRecord, pdu: &Pdu, mib: &Mib) {
    for (oid, val) in pdu.varbinds.clone().take(MAX_VARBINDS) {
        let arcs = oid_vec(&oid);
        if arcs == SYS_UPTIME_0
            && let Value::Timeticks(t) = val
        {
            rec.uptime = Some(t);
            continue;
        }
        if arcs == SNMP_TRAP_OID_0
            && let Value::ObjectIdentifier(o) = &val
        {
            let t = oid_vec(o);
            rec.trap_oid = dotted(&t);
            rec.trap_name = mib.translate(&t);
            continue;
        }
        let (value_type, value) = value(&val, mib);
        rec.varbinds.push(Varbind {
            oid: dotted(&arcs),
            name: mib.translate(&arcs),
            value_type,
            value,
        });
    }
}

fn fill_v1(rec: &mut TrapRecord, pdu: &Pdu, mib: &Mib) {
    if let Some(info) = &pdu.v1_trap_info {
        let ent = oid_vec(&info.enterprise);
        rec.enterprise = dotted(&ent);
        rec.agent_addr = info.agent_addr.to_string();
        rec.generic_trap = Some(info.generic_trap);
        rec.specific_trap = Some(info.specific_trap);
        rec.uptime = Some(info.timestamp);
        // RFC 3584 section 3.1: the equivalent v2 trap OID.
        let trap: Vec<u32> = if (0..6).contains(&info.generic_trap) {
            let mut t = SNMP_TRAPS.to_vec();
            t.push(info.generic_trap as u32 + 1);
            t
        } else {
            let mut t = ent.clone();
            t.push(0);
            t.push(info.specific_trap.clamp(0, u32::MAX as i64) as u32);
            t
        };
        rec.trap_oid = dotted(&trap);
        rec.trap_name = mib.translate(&trap);
    }
    for (oid, val) in pdu.varbinds.clone().take(MAX_VARBINDS) {
        let arcs = oid_vec(&oid);
        let (value_type, value) = value(&val, mib);
        rec.varbinds.push(Varbind {
            oid: dotted(&arcs),
            name: mib.translate(&arcs),
            value_type,
            value,
        });
    }
}

fn level(flags: u8) -> &'static str {
    match flags & 3 {
        0 => "noAuthNoPriv",
        1 => "authNoPriv",
        _ => "authPriv",
    }
}

fn auth_protocol(s: &str) -> Option<AuthProtocol> {
    Some(match s.to_ascii_lowercase().replace('-', "").as_str() {
        "md5" => AuthProtocol::Md5,
        "sha" | "sha1" => AuthProtocol::Sha1,
        "sha224" => AuthProtocol::Sha224,
        "sha256" => AuthProtocol::Sha256,
        "sha384" => AuthProtocol::Sha384,
        "sha512" => AuthProtocol::Sha512,
        _ => return None,
    })
}

fn cipher(s: &str) -> Option<Cipher> {
    Some(match s.to_ascii_lowercase().replace('-', "").as_str() {
        "des" => Cipher::Des,
        "aes" | "aes128" => Cipher::Aes128,
        "aes192" => Cipher::Aes192,
        "aes256" => Cipher::Aes256,
        _ => return None,
    })
}

fn user_level(u: &V3User) -> u8 {
    match (auth_protocol(&u.auth_protocol), cipher(&u.priv_protocol)) {
        (None, _) => 0,
        (Some(_), None) => 1,
        (Some(_), Some(_)) => 3,
    }
}

/// Localized USM keys per (user, engine ID, key extension). Deriving keys
/// hashes a megabyte, so a busy sender is not re-derived on every trap.
#[derive(Default)]
pub struct KeyCache {
    map: std::collections::HashMap<(String, Vec<u8>, bool), Security>,
}

const MAX_CACHED_KEYS: usize = 256;

impl KeyCache {
    fn security(
        &mut self,
        u: &V3User,
        h: &V3Header,
        ext: KeyExtension,
    ) -> Result<Security, String> {
        let key = (
            u.name.clone(),
            h.engine_id.clone(),
            matches!(ext, KeyExtension::Reeder),
        );
        let base = match self.map.get(&key) {
            Some(s) => s.clone(),
            None => {
                let s = localized(u, &h.engine_id, ext)?;
                if self.map.len() >= MAX_CACHED_KEYS {
                    self.map.clear();
                }
                self.map.insert(key, s.clone());
                s
            }
        };
        // One below the message's boots for authenticated users: snmp2 then
        // learns boots and time from the message, as a trap receiver must,
        // still checks the HMAC and decrypts with the sender's values.
        // Starting equal would reject the boots = 0 that Net-SNMP and many
        // agents send. noAuthNoPriv takes snmp2's other path, which wants
        // them equal.
        let authed = auth_protocol(&u.auth_protocol).is_some();
        let boots = if authed {
            h.boots.saturating_sub(1)
        } else {
            h.boots
        };
        Ok(base.with_engine_boots_and_time(boots, h.time))
    }
}

fn localized(u: &V3User, engine_id: &[u8], ext: KeyExtension) -> Result<Security, String> {
    let auth = match (auth_protocol(&u.auth_protocol), cipher(&u.priv_protocol)) {
        (None, _) => Auth::NoAuthNoPriv,
        (Some(_), None) => Auth::AuthNoPriv,
        (Some(_), Some(c)) => Auth::AuthPriv {
            cipher: c,
            privacy_password: u.priv_password.as_bytes().to_vec(),
        },
    };
    let mut sec = Security::new(u.name.as_bytes(), u.auth_password.as_bytes())
        .with_auth(auth)
        .with_key_extension_method(ext);
    if let Some(p) = auth_protocol(&u.auth_protocol) {
        sec = sec.with_auth_protocol(p);
    }
    sec.with_engine_id(engine_id)
        .map_err(|e| format!("could not derive keys: {e:?}"))
}

fn v3_problem(e: &snmp2::Error) -> String {
    match e {
        snmp2::Error::AuthFailure(AuthErrorKind::SignatureMismatch) => {
            "authentication failed: wrong auth password or protocol for this user".into()
        }
        snmp2::Error::AuthFailure(AuthErrorKind::ReplyNotEncrypted) => {
            "the message is not encrypted but the user is set up with privacy".into()
        }
        snmp2::Error::AuthFailure(AuthErrorKind::NotAuthenticated) => {
            "the message is not authenticated but the user is set up with auth".into()
        }
        snmp2::Error::AuthFailure(k) => format!("USM check failed: {k:?}"),
        snmp2::Error::Crypto(_)
        | snmp2::Error::AsnParse
        | snmp2::Error::AsnEof
        | snmp2::Error::AsnWrongType
        | snmp2::Error::AsnInvalidLen => {
            "decryption failed: wrong privacy password or cipher for this user".into()
        }
        other => format!("could not decode: {other:?}"),
    }
}

fn decode_v3(buf: &[u8], policy: &Policy, keys: &mut KeyCache, mib: &Mib, rec: &mut TrapRecord) {
    rec.version = "v3".into();
    let Some(h) = v3_header(buf) else {
        rec.problem = "malformed SNMPv3 header".into();
        return;
    };
    rec.user = h.user.clone();
    rec.engine_id = hex(&h.engine_id);
    rec.security_level = level(h.flags).into();
    if h.engine_id.is_empty() {
        rec.kind = "inform".into();
        rec.problem = "engine ID discovery from an inform sender; v3 informs are not answered yet (send v3 traps, or v2c informs)".into();
        return;
    }
    let Some(user) = policy.users.iter().find(|u| u.name == h.user) else {
        rec.problem = format!(
            "unknown SNMPv3 user \"{}\": add it under SNMPv3 users",
            h.user
        );
        return;
    };
    let want = user_level(user);
    if want != h.flags & 3 {
        rec.problem = format!(
            "security level mismatch: the sender uses {}, user \"{}\" is set up for {}",
            level(h.flags),
            user.name,
            level(want)
        );
        return;
    }
    let mut last = String::new();
    for ext in [KeyExtension::Blumenthal, KeyExtension::Reeder] {
        let mut sec = match keys.security(user, &h, ext) {
            Ok(s) => s,
            Err(e) => {
                rec.problem = e;
                return;
            }
        };
        // snmp2 zeroes the auth field in place while checking it.
        let copy = buf.to_vec();
        match Pdu::from_bytes_with_security(&copy, Some(&mut sec)) {
            Ok(pdu) => {
                rec.kind = match pdu.message_type {
                    snmp2::MessageType::InformRequest => "inform",
                    _ => "trap",
                }
                .into();
                fill_v2(rec, &pdu, mib);
                if rec.kind == "inform" {
                    rec.problem =
                        "v3 informs are not acknowledged yet; the sender will retry".into();
                } else {
                    rec.ok = true;
                }
                return;
            }
            Err(e) => last = v3_problem(&e),
        }
        // Key extension only matters for AES-192/256 with short-hash auth.
        if !matches!(
            cipher(&user.priv_protocol),
            Some(Cipher::Aes192 | Cipher::Aes256)
        ) {
            break;
        }
    }
    rec.problem = last;
}

/// Decode one datagram against the policy.
pub fn decode(buf: &[u8], policy: &Policy, keys: &mut KeyCache, mib: &Mib) -> Decoded {
    let mut rec = TrapRecord {
        kind: "trap".into(),
        ..Default::default()
    };
    if buf.len() > MAX_PACKET {
        rec.problem = "datagram too large".into();
        return Decoded {
            record: rec,
            reply: None,
        };
    }
    let version = tlv(buf, 0)
        .and_then(|(_, s, _)| read_int(buf, s))
        .map(|(v, _)| v);
    match version {
        Some(3) => {
            decode_v3(buf, policy, keys, mib, &mut rec);
            return Decoded {
                record: rec,
                reply: None,
            };
        }
        Some(0) | Some(1) => {}
        _ => {
            rec.problem = "not an SNMP message".into();
            return Decoded {
                record: rec,
                reply: None,
            };
        }
    }
    let pdu = match Pdu::from_bytes(buf) {
        Ok(p) => p,
        Err(e) => {
            rec.version = if version == Some(0) { "v1" } else { "v2c" }.into();
            rec.problem = format!("could not decode: {e:?}");
            return Decoded {
                record: rec,
                reply: None,
            };
        }
    };
    rec.community = clip(String::from_utf8_lossy(pdu.community).into_owned());
    use snmp2::MessageType as M;
    match pdu.message_type {
        M::TrapV1 => {
            rec.version = "v1".into();
            fill_v1(&mut rec, &pdu, mib);
        }
        M::Trap | M::InformRequest => {
            rec.version = "v2c".into();
            rec.kind = if pdu.message_type == M::InformRequest {
                "inform"
            } else {
                "trap"
            }
            .into();
            fill_v2(&mut rec, &pdu, mib);
        }
        other => {
            rec.version = if version == Some(0) { "v1" } else { "v2c" }.into();
            rec.kind = format!("{other:?}");
            rec.problem =
                "not a notification (a trap receiver only accepts traps and informs)".into();
            return Decoded {
                record: rec,
                reply: None,
            };
        }
    }
    if !policy.communities.is_empty()
        && !policy
            .communities
            .iter()
            .any(|c| c.as_bytes() == pdu.community)
    {
        rec.problem = "community not in the accepted list".into();
        return Decoded {
            record: rec,
            reply: None,
        };
    }
    rec.ok = true;
    let reply = if rec.kind == "inform" {
        inform_response_v2c(buf)
    } else {
        None
    };
    rec.acked = reply.is_some();
    Decoded { record: rec, reply }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Captured from Net-SNMP 5.6 snmptrap / snmpinform to 127.0.0.1.
    const V1: &str = "303f02010004067075626c6963a43206092b06010401bf0802034004c000020a020106020111430230393015301306082b0601020101050004076c61622d737731";
    const V1_LINK: &str = "303a02010004067075626c6963a42d06082b060104010301014004c000020a020102020100430201f43011300f060a2b060102010202010103020103";
    const V2C: &str = "307b02010104067075626c6963a76e02044f1b765a0201000201003060300e06082b06010201010300430210923017060a2b06010603010104010006092b0601060301010503300f060a2b0601020102020101030201033013060a2b0601020102020102030405706f727433300f060a2b060102010202010803020102";
    const INFORM: &str = "304402010104067075626c6963a6370204130cf4340201000201003029300e06082b06010201010300430210923017060a2b06010603010104010006092b0601060301010501";
    const V3_NONE: &str = "30818c020103301102045da91e5b020300ffe304010002010304253023040d80001f8880c0ffee01020304050201000201000408747261706e6f6e6504000400304d041180001f88809597c4629645276b000000000400a73602045c46c7a40201000201003028300d06082b060102010103004301643017060a2b06010603010104010006092b0601060301010501";
    const V3_AUTH: &str = "3081a9020103301102045cd37712020300ffe30401010201030431302f040d80001f8880c0ffee010203040502010002010004087472617061757468040ce54dbf6742206eb35731e24c0400305e041180001f8880dd4a1f3c9645276b000000000400a74702044bf144340201000201003039300d06082b060102010103004301643017060a2b06010603010104010006092b0601060301010504300f060a2b060102010202010102020102";
    const V3_PRIV: &str = "3081b3020103301102042e4e346e020300ffe304010302010304393037040d80001f8880c0ffee010203040502010002010004087472617070726976040c43637254037295d82f50b55e0408985f271c89ea44fa0460fe77742f2bd0ec46f9b07d058019d505d17ca3852c283faad2ed5cb13ef78bcba73017619f16fd07d339946480dc5c284c01a5d814bd8cb024fe1dfa88420f94bc76219ad37f7cdfcdae0277049b5e17d2f144a3b46726f86582f492398e6792";

    fn bytes(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    }

    fn mib() -> Mib {
        Mib::with_builtins()
    }

    fn user(name: &str, a: &str, ap: &str, p: &str, pp: &str) -> V3User {
        V3User {
            name: name.into(),
            auth_protocol: a.into(),
            auth_password: ap.into(),
            priv_protocol: p.into(),
            priv_password: pp.into(),
        }
    }

    fn users() -> Policy {
        // Test-only passwords, built at runtime.
        let auth = ["auth", "pass123"].concat();
        let pr = ["priv", "pass123"].concat();
        Policy {
            communities: vec![],
            users: vec![
                user("trapnone", "none", "", "none", ""),
                user("trapauth", "sha", &auth, "none", ""),
                user("trappriv", "sha", &auth, "aes", &pr),
            ],
        }
    }

    #[test]
    fn v1_enterprise_specific() {
        let d = decode(
            &bytes(V1),
            &Policy::default(),
            &mut KeyCache::default(),
            &mib(),
        );
        let r = d.record;
        assert!(r.ok, "{}", r.problem);
        assert_eq!(r.version, "v1");
        assert_eq!(r.community, "public");
        assert_eq!(r.agent_addr, "192.0.2.10");
        assert_eq!(r.enterprise, "1.3.6.1.4.1.8072.2.3");
        assert_eq!(r.trap_oid, "1.3.6.1.4.1.8072.2.3.0.17");
        assert_eq!(r.uptime, Some(12345));
        assert_eq!(r.varbinds[0].name, "sysName.0");
        assert_eq!(r.varbinds[0].value, "lab-sw1");
        assert!(d.reply.is_none());
    }

    #[test]
    fn v1_generic_maps_to_v2_name() {
        let r = decode(
            &bytes(V1_LINK),
            &Policy::default(),
            &mut KeyCache::default(),
            &mib(),
        )
        .record;
        assert_eq!(r.generic_trap, Some(2));
        assert_eq!(r.trap_oid, "1.3.6.1.6.3.1.1.5.3");
        assert_eq!(r.trap_name, "linkDown");
    }

    #[test]
    fn v2c_trap() {
        let r = decode(
            &bytes(V2C),
            &Policy::default(),
            &mut KeyCache::default(),
            &mib(),
        )
        .record;
        assert!(r.ok);
        assert_eq!((r.version.as_str(), r.kind.as_str()), ("v2c", "trap"));
        assert_eq!(r.trap_name, "linkDown");
        assert_eq!(r.uptime, Some(4242));
        assert_eq!(r.varbinds.len(), 3);
        assert_eq!(r.varbinds[0].name, "ifIndex.3");
        assert_eq!(r.varbinds[1].value, "port3");
        assert_eq!(r.varbinds[2].name, "ifOperStatus.3");
    }

    #[test]
    fn community_filter() {
        let p = Policy {
            communities: vec!["other".into()],
            users: vec![],
        };
        let r = decode(&bytes(V2C), &p, &mut KeyCache::default(), &mib()).record;
        assert!(!r.ok);
        assert!(r.problem.contains("community"));
        // Still decoded, for troubleshooting.
        assert_eq!(r.trap_name, "linkDown");
    }

    #[test]
    fn inform_is_acknowledged() {
        let buf = bytes(INFORM);
        let d = decode(&buf, &Policy::default(), &mut KeyCache::default(), &mib());
        assert_eq!(d.record.kind, "inform");
        assert!(d.record.acked);
        assert_eq!(d.record.trap_name, "coldStart");
        let reply = d.reply.unwrap();
        let p = Pdu::from_bytes(&reply).unwrap();
        assert_eq!(p.message_type, snmp2::MessageType::Response);
        let orig = Pdu::from_bytes(&buf).unwrap();
        assert_eq!(p.req_id, orig.req_id);
        // A rejected community gets no ack.
        let p = Policy {
            communities: vec!["x".into()],
            users: vec![],
        };
        assert!(
            decode(&buf, &p, &mut KeyCache::default(), &mib())
                .reply
                .is_none()
        );
    }

    #[test]
    fn v3_header_fields() {
        let h = v3_header(&bytes(V3_PRIV)).unwrap();
        assert_eq!(h.user, "trappriv");
        assert_eq!(h.flags & 3, 3);
        assert_eq!(hex(&h.engine_id), "80001f8880c0ffee0102030405");
    }

    #[test]
    fn v3_all_levels() {
        let p = users();
        for (pkt, name, lvl) in [
            (V3_NONE, "coldStart", "noAuthNoPriv"),
            (V3_AUTH, "linkUp", "authNoPriv"),
            (V3_PRIV, "linkDown", "authPriv"),
        ] {
            let r = decode(&bytes(pkt), &p, &mut KeyCache::default(), &mib()).record;
            assert!(r.ok, "{lvl}: {}", r.problem);
            assert_eq!(r.version, "v3");
            assert_eq!(r.trap_name, name);
            assert_eq!(r.security_level, lvl);
            assert_eq!(r.uptime, Some(100));
        }
    }

    #[test]
    fn v3_failures_say_why() {
        let wrong = Policy {
            communities: vec![],
            users: vec![
                user("trapauth", "sha", "wrong-password", "none", ""),
                user(
                    "trappriv",
                    "sha",
                    &["auth", "pass123"].concat(),
                    "aes",
                    "wrong-password",
                ),
            ],
        };
        let r = decode(&bytes(V3_AUTH), &wrong, &mut KeyCache::default(), &mib()).record;
        assert!(!r.ok);
        assert!(r.problem.contains("auth password"), "{}", r.problem);
        let r = decode(&bytes(V3_PRIV), &wrong, &mut KeyCache::default(), &mib()).record;
        assert!(!r.ok);
        assert!(r.problem.contains("privacy"), "{}", r.problem);
        let r = decode(&bytes(V3_NONE), &wrong, &mut KeyCache::default(), &mib()).record;
        assert!(r.problem.contains("unknown SNMPv3 user"));
        let lvl = Policy {
            communities: vec![],
            users: vec![user("trapauth", "none", "", "none", "")],
        };
        let r = decode(&bytes(V3_AUTH), &lvl, &mut KeyCache::default(), &mib()).record;
        assert!(
            r.problem.contains("security level mismatch"),
            "{}",
            r.problem
        );
    }

    #[test]
    fn test_trap_round_trip() {
        let pkt = encode_test_trap("public", 7, 360_000, "Net3PO test trap");
        let r = decode(&pkt, &Policy::default(), &mut KeyCache::default(), &mib()).record;
        assert!(r.ok, "{}", r.problem);
        assert_eq!(r.trap_name, "coldStart");
        assert_eq!(r.uptime, Some(360_000));
        assert_eq!(r.varbinds[0].value, "Net3PO test trap");
        assert_eq!(ticks_text(360_000), "0d 01:00:00.00");
    }

    #[test]
    fn garbage_never_panics() {
        let p = users();
        // One cache for the whole run, as the listener uses it.
        let mut keys = KeyCache::default();
        for pkt in [V1, V2C, INFORM, V3_NONE, V3_AUTH, V3_PRIV] {
            let b = bytes(pkt);
            for cut in 0..b.len() {
                let _ = decode(&b[..cut], &p, &mut keys, &mib());
            }
            for i in 0..b.len() {
                let mut m = b.clone();
                m[i] ^= 0xff;
                let _ = decode(&m, &p, &mut keys, &mib());
            }
        }
        assert!(
            !decode(b"hello", &p, &mut KeyCache::default(), &mib())
                .record
                .ok
        );
    }
}
