//! Pure SNMP-walk support: OID parsing, a name<->OID registry seeded with
//! common MIB-II names, and a pragmatic MIB-file parser that extracts OID
//! assignments for display translation. No network here; the live SNMP I/O is
//! in `commands.rs`.

use std::collections::HashMap;

/// A name <-> OID registry. Seeded with MIB-II; extend by loading MIB files.
#[derive(Debug, Clone, Default)]
pub struct Mib {
    by_name: HashMap<String, Vec<u32>>,
    by_oid: HashMap<Vec<u32>, String>,
    /// Named INTEGER values per object OID, from loaded MIBs.
    enums: HashMap<Vec<u32>, Vec<(i64, String)>>,
}

/// Common OID names so typical walks read sensibly out of the box.
const BUILTIN: &[(&str, &[u32])] = &[
    ("iso", &[1]),
    ("org", &[1, 3]),
    ("dod", &[1, 3, 6]),
    ("internet", &[1, 3, 6, 1]),
    ("directory", &[1, 3, 6, 1, 1]),
    ("mgmt", &[1, 3, 6, 1, 2]),
    ("mib-2", &[1, 3, 6, 1, 2, 1]),
    ("private", &[1, 3, 6, 1, 4]),
    ("enterprises", &[1, 3, 6, 1, 4, 1]),
    ("system", &[1, 3, 6, 1, 2, 1, 1]),
    ("sysDescr", &[1, 3, 6, 1, 2, 1, 1, 1]),
    ("sysObjectID", &[1, 3, 6, 1, 2, 1, 1, 2]),
    ("sysUpTime", &[1, 3, 6, 1, 2, 1, 1, 3]),
    ("sysContact", &[1, 3, 6, 1, 2, 1, 1, 4]),
    ("sysName", &[1, 3, 6, 1, 2, 1, 1, 5]),
    ("sysLocation", &[1, 3, 6, 1, 2, 1, 1, 6]),
    ("sysServices", &[1, 3, 6, 1, 2, 1, 1, 7]),
    ("interfaces", &[1, 3, 6, 1, 2, 1, 2]),
    ("ifNumber", &[1, 3, 6, 1, 2, 1, 2, 1]),
    ("ifTable", &[1, 3, 6, 1, 2, 1, 2, 2]),
    ("ifEntry", &[1, 3, 6, 1, 2, 1, 2, 2, 1]),
    ("ifIndex", &[1, 3, 6, 1, 2, 1, 2, 2, 1, 1]),
    ("ifDescr", &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2]),
    ("ifType", &[1, 3, 6, 1, 2, 1, 2, 2, 1, 3]),
    ("ifMtu", &[1, 3, 6, 1, 2, 1, 2, 2, 1, 4]),
    ("ifSpeed", &[1, 3, 6, 1, 2, 1, 2, 2, 1, 5]),
    ("ifPhysAddress", &[1, 3, 6, 1, 2, 1, 2, 2, 1, 6]),
    ("ifAdminStatus", &[1, 3, 6, 1, 2, 1, 2, 2, 1, 7]),
    ("ifOperStatus", &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8]),
    ("ifInOctets", &[1, 3, 6, 1, 2, 1, 2, 2, 1, 10]),
    ("ifInErrors", &[1, 3, 6, 1, 2, 1, 2, 2, 1, 14]),
    ("ifOutOctets", &[1, 3, 6, 1, 2, 1, 2, 2, 1, 16]),
    ("ifOutErrors", &[1, 3, 6, 1, 2, 1, 2, 2, 1, 20]),
    ("ip", &[1, 3, 6, 1, 2, 1, 4]),
    ("tcp", &[1, 3, 6, 1, 2, 1, 6]),
    ("udp", &[1, 3, 6, 1, 2, 1, 7]),
    ("snmp", &[1, 3, 6, 1, 2, 1, 11]),
    ("host", &[1, 3, 6, 1, 2, 1, 25]),
    ("ifXTable", &[1, 3, 6, 1, 2, 1, 31, 1, 1]),
    ("ifName", &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1]),
    ("ifAlias", &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18]),
    ("entPhysicalTable", &[1, 3, 6, 1, 2, 1, 47, 1, 1, 1]),
    // SNMPv2-MIB notifications (RFC 3418), for the trap receiver.
    ("snmpModules", &[1, 3, 6, 1, 6, 3]),
    ("snmpMIB", &[1, 3, 6, 1, 6, 3, 1]),
    ("snmpMIBObjects", &[1, 3, 6, 1, 6, 3, 1, 1]),
    ("snmpTrap", &[1, 3, 6, 1, 6, 3, 1, 1, 4]),
    ("snmpTrapOID", &[1, 3, 6, 1, 6, 3, 1, 1, 4, 1]),
    ("snmpTrapEnterprise", &[1, 3, 6, 1, 6, 3, 1, 1, 4, 3]),
    ("snmpTraps", &[1, 3, 6, 1, 6, 3, 1, 1, 5]),
    ("coldStart", &[1, 3, 6, 1, 6, 3, 1, 1, 5, 1]),
    ("warmStart", &[1, 3, 6, 1, 6, 3, 1, 1, 5, 2]),
    ("linkDown", &[1, 3, 6, 1, 6, 3, 1, 1, 5, 3]),
    ("linkUp", &[1, 3, 6, 1, 6, 3, 1, 1, 5, 4]),
    ("authenticationFailure", &[1, 3, 6, 1, 6, 3, 1, 1, 5, 5]),
    ("egpNeighborLoss", &[1, 3, 6, 1, 6, 3, 1, 1, 5, 6]),
];

impl Mib {
    /// A registry seeded with the built-in common names.
    pub fn with_builtins() -> Self {
        let mut mib = Mib::default();
        for (name, oid) in BUILTIN {
            mib.insert(name, oid.to_vec());
        }
        mib
    }

    /// Add a name. The first name for an OID is the one shown.
    pub(crate) fn insert(&mut self, name: &str, oid: Vec<u32>) {
        self.by_name.insert(name.to_string(), oid.clone());
        // Keep the first (usually canonical) name for a given OID.
        self.by_oid.entry(oid).or_insert_with(|| name.to_string());
    }

    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// Replace the named-value table (from the MIB library).
    pub(crate) fn set_enums(&mut self, enums: HashMap<Vec<u32>, Vec<(i64, String)>>) {
        self.enums = enums;
    }

    /// The name of INTEGER value `v` for an instance OID (`ifOperStatus.3`).
    pub fn enum_label(&self, oid: &[u32], v: i64) -> Option<&str> {
        (1..=oid.len()).rev().find_map(|n| {
            self.enums.get(&oid[..n]).and_then(|list| {
                list.iter()
                    .find(|(x, _)| *x == v)
                    .map(|(_, name)| name.as_str())
            })
        })
    }

    #[allow(dead_code)] // paired with len() to satisfy clippy::len_without_is_empty
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// Render an OID using the longest known name prefix, e.g.
    /// `[1,3,6,1,2,1,1,1,0]` -> "sysDescr.0". Falls back to dotted numeric.
    pub fn translate(&self, oid: &[u32]) -> String {
        for len in (1..=oid.len()).rev() {
            if let Some(name) = self.by_oid.get(&oid[..len]) {
                if len == oid.len() {
                    return name.clone();
                }
                let suffix = oid[len..]
                    .iter()
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .join(".");
                return format!("{name}.{suffix}");
            }
        }
        dotted(oid)
    }

    /// Resolve user input (dotted numeric, a name, or `name.suffix`) to an OID.
    pub fn resolve(&self, input: &str) -> Option<Vec<u32>> {
        let s = input.trim().trim_start_matches('.');
        if s.is_empty() {
            return None;
        }
        // All-numeric dotted form.
        if s.split('.').all(|p| p.parse::<u32>().is_ok()) {
            return s.split('.').map(|p| p.parse().ok()).collect();
        }
        // name, or name.<numeric suffix>.
        let mut parts = s.splitn(2, '.');
        let name = parts.next()?;
        let base = self.by_name.get(name)?.clone();
        match parts.next() {
            None => Some(base),
            Some(rest) => {
                let mut oid = base;
                for p in rest.split('.') {
                    oid.push(p.parse().ok()?);
                }
                Some(oid)
            }
        }
    }
}

/// Printable octet strings as text, anything else as hex bytes.
pub fn render_octets(bytes: &[u8]) -> String {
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

/// Dotted arcs of an snmp2 OID.
pub fn oid_arcs(oid: &snmp2::Oid) -> Vec<u32> {
    oid.to_string()
        .trim_start_matches('.')
        .split('.')
        .filter_map(|p| p.parse::<u32>().ok())
        .take(128)
        .collect()
}

/// (type, display value) for a varbind of `oid`. INTEGERs with a named
/// value in a loaded MIB show as `up(1)`; OID values get their name.
pub fn format_value(val: &snmp2::Value, oid: &[u32], mib: &Mib) -> (String, String) {
    use snmp2::Value;
    let (t, s) = match val {
        Value::Boolean(b) => ("Boolean", b.to_string()),
        Value::Null => ("Null", String::new()),
        Value::Integer(n) => (
            "Integer",
            match mib.enum_label(oid, *n) {
                Some(name) => format!("{name}({n})"),
                None => n.to_string(),
            },
        ),
        Value::OctetString(b) => ("OctetString", render_octets(b)),
        Value::ObjectIdentifier(o) => {
            let arcs = oid_arcs(o);
            let name = mib.translate(&arcs);
            let d = dotted(&arcs);
            (
                "OID",
                if name == d {
                    d
                } else {
                    format!("{name} ({d})")
                },
            )
        }
        Value::IpAddress(a) => ("IpAddress", std::net::Ipv4Addr::from(*a).to_string()),
        Value::Counter32(n) => ("Counter32", n.to_string()),
        Value::Unsigned32(n) => ("Gauge32", n.to_string()),
        Value::Timeticks(n) => ("Timeticks", format!("{n} ({})", ticks_text(*n))),
        Value::Opaque(b) => (
            "Opaque",
            b.iter().take(512).map(|x| format!("{x:02x}")).collect(),
        ),
        Value::Counter64(n) => ("Counter64", n.to_string()),
        Value::EndOfMibView => ("EndOfMibView", String::new()),
        Value::NoSuchObject => ("NoSuchObject", String::new()),
        Value::NoSuchInstance => ("NoSuchInstance", String::new()),
        _ => ("Other", String::new()),
    };
    let mut s = s;
    if let Some((i, _)) = s.char_indices().nth(1024) {
        s.truncate(i);
        s.push_str("...");
    }
    (t.to_string(), s)
}

fn dotted(oid: &[u32]) -> String {
    oid.iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translate_builtins() {
        let mib = Mib::with_builtins();
        assert_eq!(mib.translate(&[1, 3, 6, 1, 2, 1, 1, 1, 0]), "sysDescr.0");
        assert_eq!(
            mib.translate(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 3]),
            "ifDescr.3"
        );
        assert_eq!(mib.translate(&[1, 3, 6, 1, 2, 1, 1]), "system");
        // Unknown subtree falls back to numeric.
        assert_eq!(
            mib.translate(&[1, 3, 6, 1, 4, 1, 9999, 1]),
            "enterprises.9999.1"
        );
    }

    #[test]
    fn resolve_input_forms() {
        let mib = Mib::with_builtins();
        assert_eq!(
            mib.resolve("1.3.6.1.2.1.1"),
            Some(vec![1, 3, 6, 1, 2, 1, 1])
        );
        assert_eq!(mib.resolve(".1.3.6.1"), Some(vec![1, 3, 6, 1]));
        assert_eq!(mib.resolve("system"), Some(vec![1, 3, 6, 1, 2, 1, 1]));
        assert_eq!(
            mib.resolve("sysDescr.0"),
            Some(vec![1, 3, 6, 1, 2, 1, 1, 1, 0])
        );
        assert_eq!(mib.resolve("nosuchname"), None);
    }

    #[test]
    fn enum_labels_by_prefix() {
        let mut mib = Mib::with_builtins();
        let mut e = HashMap::new();
        e.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 8],
            vec![(1, "up".to_string()), (2, "down".to_string())],
        );
        mib.set_enums(e);
        assert_eq!(
            mib.enum_label(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 3], 2),
            Some("down")
        );
        assert_eq!(mib.enum_label(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 3], 9), None);
        assert_eq!(mib.enum_label(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 3], 1), None);
    }
}
