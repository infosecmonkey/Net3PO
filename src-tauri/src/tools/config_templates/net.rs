//! Network filters for templates: masks, wildcards, networks and hosts from
//! an address with a prefix, plus the common Ansible `ipaddr` queries so
//! existing templates paste in.

use minijinja::value::Value;
use minijinja::{Environment, Error, ErrorKind};

use super::core::{bits, from_int, mask_int, parse_net, to_int};

fn bad(what: &str, v: &str) -> Error {
    Error::new(
        ErrorKind::InvalidOperation,
        format!(
            "{what}: \"{}\" is not an address or network",
            v.chars().take(60).collect::<String>()
        ),
    )
}

struct Net {
    ip: u128,
    prefix: u8,
    total: u8,
    v4: bool,
}

impl Net {
    fn parse(what: &str, v: &str) -> Result<Net, Error> {
        let (ip, prefix) = parse_net(v).ok_or_else(|| bad(what, v))?;
        Ok(Net {
            ip: to_int(ip),
            prefix,
            total: bits(ip),
            v4: ip.is_ipv4(),
        })
    }
    fn mask(&self) -> u128 {
        mask_int(self.prefix, self.total)
    }
    fn host_bits(&self) -> u128 {
        mask_int(self.total, self.total) & !self.mask()
    }
    fn network(&self) -> u128 {
        self.ip & self.mask()
    }
    fn last(&self) -> u128 {
        self.network() | self.host_bits()
    }
    fn addr(&self, v: u128) -> String {
        from_int(v, self.v4).to_string()
    }
    fn size(&self) -> u128 {
        if self.total - self.prefix >= 128 {
            u128::MAX
        } else {
            1u128 << (self.total - self.prefix)
        }
    }
    /// The nth address in the network; negative counts back from the end.
    fn nth(&self, n: i64) -> Option<u128> {
        let size = self.size();
        let off = if n >= 0 {
            n as u128
        } else {
            size.checked_sub(n.unsigned_abs() as u128)?
        };
        (off < size).then(|| self.network() + off)
    }
    fn is_private(&self) -> bool {
        match from_int(self.ip, self.v4) {
            std::net::IpAddr::V4(a) => {
                a.is_private()
                    || a.is_loopback()
                    || a.is_link_local()
                    || (a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64)
            }
            std::net::IpAddr::V6(a) => {
                (a.segments()[0] & 0xfe00) == 0xfc00
                    || (a.segments()[0] & 0xffc0) == 0xfe80
                    || a.is_loopback()
            }
        }
    }
}

fn s(v: &Value) -> String {
    v.as_str()
        .map(str::to_string)
        .unwrap_or_else(|| v.to_string())
}

/// `ipaddr` with an Ansible-style query. Returns false when the value does
/// not match the query, as Ansible does.
fn ipaddr(v: Value, query: Option<Value>) -> Result<Value, Error> {
    let text = s(&v);
    let Some((_, _)) = parse_net(&text) else {
        return Ok(Value::from(false));
    };
    let n = Net::parse("ipaddr", &text)?;
    let Some(q) = query else {
        return Ok(Value::from(text));
    };
    if let Some(i) = q.as_i64() {
        return Ok(match n.nth(i) {
            Some(a) => Value::from(format!("{}/{}", n.addr(a), n.prefix)),
            None => Value::from(false),
        });
    }
    let q = s(&q);
    if let Ok(i) = q.trim().parse::<i64>() {
        return ipaddr(v, Some(Value::from(i)));
    }
    Ok(match q.trim() {
        "address" => Value::from(n.addr(n.ip)),
        "network" => Value::from(n.addr(n.network())),
        "netmask" => Value::from(n.addr(n.mask())),
        "hostmask" | "wildcard" => Value::from(n.addr(n.host_bits())),
        "broadcast" => Value::from(n.addr(n.last())),
        "prefix" => Value::from(n.prefix),
        "size" => Value::from(n.size()),
        "network/prefix" | "subnet" | "net" | "cidr" => {
            Value::from(format!("{}/{}", n.addr(n.network()), n.prefix))
        }
        "host" | "host/prefix" | "address/prefix" => {
            Value::from(format!("{}/{}", n.addr(n.ip), n.prefix))
        }
        "network netmask" => Value::from(format!("{} {}", n.addr(n.network()), n.addr(n.mask()))),
        "network wildcard" => {
            Value::from(format!("{} {}", n.addr(n.network()), n.addr(n.host_bits())))
        }
        "private" => {
            if n.is_private() {
                Value::from(text)
            } else {
                Value::from(false)
            }
        }
        "public" => {
            if n.is_private() {
                Value::from(false)
            } else {
                Value::from(text)
            }
        }
        "ipv4" | "4" => {
            if n.v4 {
                Value::from(text)
            } else {
                Value::from(false)
            }
        }
        "ipv6" | "6" => {
            if n.v4 {
                Value::from(false)
            } else {
                Value::from(text)
            }
        }
        other => {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                format!(
                    "ipaddr: unknown query '{}'",
                    other.chars().take(40).collect::<String>()
                ),
            ));
        }
    })
}

/// Register the filters and a test on an environment.
pub fn register(env: &mut Environment<'static>) {
    env.add_filter("netmask", |v: Value| -> Result<String, Error> {
        let n = Net::parse("netmask", &s(&v))?;
        Ok(n.addr(n.mask()))
    });
    env.add_filter("wildcard", |v: Value| -> Result<String, Error> {
        let n = Net::parse("wildcard", &s(&v))?;
        Ok(n.addr(n.host_bits()))
    });
    env.add_filter("hostmask", |v: Value| -> Result<String, Error> {
        let n = Net::parse("hostmask", &s(&v))?;
        Ok(n.addr(n.host_bits()))
    });
    env.add_filter("network", |v: Value| -> Result<String, Error> {
        let n = Net::parse("network", &s(&v))?;
        Ok(n.addr(n.network()))
    });
    env.add_filter("broadcast", |v: Value| -> Result<String, Error> {
        let n = Net::parse("broadcast", &s(&v))?;
        Ok(n.addr(n.last()))
    });
    env.add_filter("prefixlen", |v: Value| -> Result<u8, Error> {
        Ok(Net::parse("prefixlen", &s(&v))?.prefix)
    });
    env.add_filter("address", |v: Value| -> Result<String, Error> {
        let n = Net::parse("address", &s(&v))?;
        Ok(n.addr(n.ip))
    });
    env.add_filter("cidr", |v: Value| -> Result<String, Error> {
        let n = Net::parse("cidr", &s(&v))?;
        Ok(format!("{}/{}", n.addr(n.network()), n.prefix))
    });
    env.add_filter("nthhost", |v: Value, i: i64| -> Result<String, Error> {
        let n = Net::parse("nthhost", &s(&v))?;
        n.nth(i).map(|a| n.addr(a)).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidOperation,
                format!("nthhost: {i} is outside {}", s(&v)),
            )
        })
    });
    env.add_filter("ipaddr", ipaddr);
    env.add_test("ip", |v: Value| parse_net(&s(&v)).is_some());
}

#[cfg(test)]
mod tests {
    use minijinja::Environment;

    fn r(t: &str) -> String {
        let mut env = Environment::new();
        super::register(&mut env);
        env.render_str(t, ())
            .unwrap_or_else(|e| format!("ERR {}", e.detail().unwrap_or("")))
    }

    #[test]
    fn simple_filters() {
        assert_eq!(r("{{ '10.1.1.5/24' | netmask }}"), "255.255.255.0");
        assert_eq!(r("{{ '10.1.1.5/24' | wildcard }}"), "0.0.0.255");
        assert_eq!(r("{{ '10.1.1.5/24' | network }}"), "10.1.1.0");
        assert_eq!(r("{{ '10.1.1.5/24' | broadcast }}"), "10.1.1.255");
        assert_eq!(r("{{ '10.1.1.5/24' | prefixlen }}"), "24");
        assert_eq!(r("{{ '10.1.1.5/24' | address }}"), "10.1.1.5");
        assert_eq!(r("{{ '10.1.1.5/24' | cidr }}"), "10.1.1.0/24");
        assert_eq!(r("{{ '10.1.1.0/24' | nthhost(1) }}"), "10.1.1.1");
        assert_eq!(r("{{ '10.1.1.0/24' | nthhost(-2) }}"), "10.1.1.254");
        assert_eq!(r("{{ '10.1.1.5 255.255.0.0' | cidr }}"), "10.1.0.0/16");
        assert_eq!(r("{{ '2001:db8:1::9/48' | network }}"), "2001:db8:1::");
        assert_eq!(r("{{ '2001:db8::/64' | nthhost(1) }}"), "2001:db8::1");
        assert!(r("{{ 'nope' | netmask }}").starts_with("ERR netmask"));
        assert!(r("{{ '10.0.0.0/30' | nthhost(9) }}").starts_with("ERR nthhost"));
        assert_eq!(r("{{ '0.0.0.0/0' | netmask }}"), "0.0.0.0");
        assert_eq!(
            r("{{ '::/0' | broadcast }}"),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        );
    }

    #[test]
    fn ansible_ipaddr() {
        assert_eq!(r("{{ '192.0.2.10/24' | ipaddr('address') }}"), "192.0.2.10");
        assert_eq!(
            r("{{ '192.0.2.10/24' | ipaddr('netmask') }}"),
            "255.255.255.0"
        );
        assert_eq!(r("{{ '192.0.2.10/24' | ipaddr('hostmask') }}"), "0.0.0.255");
        assert_eq!(
            r("{{ '192.0.2.10/24' | ipaddr('network/prefix') }}"),
            "192.0.2.0/24"
        );
        assert_eq!(r("{{ '192.0.2.10/24' | ipaddr('prefix') }}"), "24");
        assert_eq!(r("{{ '192.0.2.0/24' | ipaddr(1) }}"), "192.0.2.1/24");
        assert_eq!(r("{{ '192.0.2.0/24' | ipaddr('-1') }}"), "192.0.2.255/24");
        assert_eq!(r("{{ 'junk' | ipaddr }}"), "False");
        assert_eq!(r("{{ '192.0.2.1' | ipaddr }}"), "192.0.2.1");
        assert_eq!(r("{{ '10.0.0.1/8' | ipaddr('private') }}"), "10.0.0.1/8");
        assert_eq!(r("{{ '192.0.2.1' | ipaddr('public') }}"), "192.0.2.1");
        assert_eq!(r("{{ '2001:db8::1' | ipaddr('ipv4') }}"), "False");
        assert_eq!(
            r("{{ '192.0.2.10/24' | ipaddr('network wildcard') }}"),
            "192.0.2.0 0.0.0.255"
        );
        assert!(r("{{ '192.0.2.10/24' | ipaddr('bogus') }}").contains("unknown query"));
        assert_eq!(r("{{ '192.0.2.1' is ip }} {{ 'x' is ip }}"), "True False");
    }
}
