//! Cloud VPC / VNet CIDR planner. Carves a VPC range into subnets per tier
//! and zone, sized for the hosts each needs after the addresses the cloud
//! provider reserves in every subnet. Ranges already in use elsewhere (on
//! premises, other VPCs, VPN peers) are planned around and flagged.
//!
//! Subnets are placed in power-of-two blocks, largest first, at the lowest
//! aligned free address, so a tier (or a zone) always summarizes into one
//! CIDR. Everything is IPv4 and works on integer ranges.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Most zones (or regions) in one plan.
pub const MAX_ZONES: usize = 32;
/// Most tiers in one plan.
pub const MAX_TIERS: usize = 64;
/// Most subnets one plan may produce.
pub const MAX_SUBNETS: usize = 2048;
/// Largest "ranges in use" text accepted.
pub const MAX_IN_USE_TEXT: usize = 256 * 1024;
/// Most "ranges in use" entries.
pub const MAX_IN_USE: usize = 4096;
/// Longest name, tier, zone or pattern.
pub const MAX_NAME: usize = 128;
/// Largest headroom, in percent.
pub const MAX_HEADROOM: u32 = 1000;
/// Most free blocks listed.
pub const MAX_FREE: usize = 512;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PlanError {
    #[error("Enter the VPC range as a CIDR, for example 10.0.0.0/16.")]
    NoVpc,
    #[error("\"{0}\" is not an IPv4 CIDR such as 10.0.0.0/16.")]
    BadCidr(String),
    #[error("Add at least one tier.")]
    NoTiers,
    #[error("Too many {0}: the most is {1}.")]
    TooMany(&'static str, usize),
    #[error("{0} is longer than {1} characters.")]
    TooLong(&'static str, usize),
    #[error("The ranges in use list is too large.")]
    InUseTooLarge,
    #[error("{0} already covers the whole VPC range {1}.")]
    VpcTaken(String, String),
    #[error("This plan would make more than {0} subnets.")]
    TooManySubnets(usize),
}

/// Cloud provider; decides which addresses each subnet loses and the size limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Aws,
    Azure,
    Gcp,
    Oci,
    Generic,
}

impl Provider {
    /// Display name.
    pub fn label(self) -> &'static str {
        match self {
            Provider::Aws => "AWS",
            Provider::Azure => "Azure",
            Provider::Gcp => "Google Cloud",
            Provider::Oci => "Oracle Cloud",
            Provider::Generic => "Generic",
        }
    }

    /// Addresses the provider keeps in a subnet, as (offset, role). Offsets
    /// below zero count back from the end (-1 is the last address).
    fn reserved_offsets(self, prefix: u8) -> &'static [(i64, &'static str)] {
        if prefix >= 31 {
            return &[];
        }
        match self {
            Provider::Aws => &[
                (0, "Network address"),
                (1, "VPC router"),
                (2, "Amazon DNS"),
                (3, "Reserved by AWS"),
                (-1, "Broadcast (reserved by AWS)"),
            ],
            Provider::Azure => &[
                (0, "Network address"),
                (1, "Default gateway"),
                (2, "Azure DNS"),
                (3, "Azure DNS"),
                (-1, "Broadcast"),
            ],
            Provider::Gcp => &[
                (0, "Network address"),
                (1, "Default gateway"),
                (-2, "Reserved by Google Cloud"),
                (-1, "Broadcast"),
            ],
            Provider::Oci => &[
                (0, "Network address"),
                (1, "Default gateway"),
                (-1, "Broadcast"),
            ],
            Provider::Generic => &[(0, "Network address"), (-1, "Broadcast")],
        }
    }

    /// Smallest subnet the provider allows, as a prefix length.
    pub fn smallest_subnet(self) -> u8 {
        match self {
            Provider::Aws => 28,
            Provider::Azure | Provider::Gcp => 29,
            Provider::Oci | Provider::Generic => 30,
        }
    }

    /// Largest subnet the provider allows, as a prefix length.
    fn largest_subnet(self) -> u8 {
        match self {
            Provider::Aws | Provider::Oci => 16,
            Provider::Gcp => 8,
            Provider::Azure => 2,
            Provider::Generic => 0,
        }
    }

    /// Allowed VPC prefix range, when the provider has one.
    fn vpc_limits(self) -> Option<(u8, u8)> {
        match self {
            Provider::Aws => Some((16, 28)),
            Provider::Oci => Some((16, 30)),
            _ => None,
        }
    }
}

/// How subnets are grouped in the address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Order {
    /// Each tier gets one block holding its subnet in every zone.
    #[default]
    Tier,
    /// Each zone gets one block holding all its tiers.
    Zone,
}

/// One tier (public, private, data...) or one single subnet.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct TierReq {
    pub name: String,
    /// Hosts each subnet must hold. Ignored when `prefix` is set.
    pub hosts: u32,
    /// Fixed prefix length for each subnet.
    pub prefix: Option<u8>,
    /// One subnet per zone, or a single subnet named exactly `name`.
    pub per_zone: bool,
    /// Exact CIDR for a single subnet.
    pub fixed: Option<String>,
    /// Size each subnet for this much more than `hosts`, in percent.
    pub headroom_pct: u32,
}

/// A change to one planned subnet, found by its name.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Override {
    pub name: String,
    pub prefix: Option<u8>,
    pub fixed: Option<String>,
}

/// What the user asked for.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanRequest {
    pub provider: Provider,
    pub vpc: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub zones: Vec<String>,
    pub tiers: Vec<TierReq>,
    #[serde(default)]
    pub order: Order,
    #[serde(default)]
    pub spare_zones: u32,
    #[serde(default)]
    pub overrides: Vec<Override>,
    #[serde(default)]
    pub in_use: String,
    #[serde(default)]
    pub pattern: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReservedIp {
    pub ip: String,
    pub role: String,
}

/// One planned subnet.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Subnet {
    pub name: String,
    pub tier: String,
    pub zone: String,
    pub cidr: String,
    pub prefix: u8,
    pub netmask: String,
    pub first_usable: String,
    pub last_usable: String,
    pub size: u64,
    pub usable: u64,
    pub hosts_asked: u32,
    pub reserved: Vec<ReservedIp>,
    pub fixed: bool,
    /// Changed from the tier's size or place by an override.
    pub overridden: bool,
    #[serde(skip)]
    start: u32,
}

/// A summary block: a whole tier, a whole zone, or room kept for later.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Block {
    pub label: String,
    pub cidr: String,
    /// "tier", "zone" or "spare".
    pub kind: String,
}

/// A "ranges in use" entry that overlaps the VPC.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Conflict {
    pub entry: String,
    pub overlap: String,
}

/// The finished plan.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub provider: Provider,
    pub provider_label: String,
    pub vpc: String,
    pub vpc_size: u64,
    pub subnets: Vec<Subnet>,
    pub blocks: Vec<Block>,
    pub free: Vec<String>,
    pub free_truncated: bool,
    pub free_size: u64,
    pub allocated: u64,
    pub conflicts: Vec<Conflict>,
    pub warnings: Vec<String>,
    pub ignored: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Range {
    start: u64,
    end: u64,
}

/// Parse "a.b.c.d/n" (or a bare address, as /32). Returns the network start
/// and prefix, and whether host bits were set.
fn parse_cidr(s: &str) -> Option<(u32, u8, bool)> {
    let s = s.trim();
    let (ip, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, p.trim().parse::<u8>().ok()?),
        None => (s, 32),
    };
    if prefix > 32 {
        return None;
    }
    let ip: Ipv4Addr = ip.trim().parse().ok()?;
    let ip = u32::from(ip);
    let net = ip & mask(prefix);
    Some((net, prefix, net != ip))
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn size_of(prefix: u8) -> u64 {
    1u64 << (32 - prefix)
}

fn cidr(start: u32, prefix: u8) -> String {
    format!("{}/{}", Ipv4Addr::from(start), prefix)
}

/// Prefix length of a power-of-two block size.
fn prefix_of(size: u64) -> u8 {
    (32 - size.trailing_zeros()) as u8
}

/// Smallest subnet prefix that holds `need` usable addresses, or None.
fn prefix_for(provider: Provider, need: u64) -> Option<u8> {
    (0..=32u8).rev().find(|&p| {
        let reserved = provider.reserved_offsets(p).len() as u64;
        size_of(p) >= reserved && size_of(p) - reserved >= need
    })
}

fn usable(provider: Provider, prefix: u8) -> u64 {
    size_of(prefix).saturating_sub(provider.reserved_offsets(prefix).len() as u64)
}

/// Free space inside the VPC, as sorted, non-overlapping ranges.
struct Free(Vec<Range>);

impl Free {
    fn remove(&mut self, r: Range) {
        let mut out = Vec::with_capacity(self.0.len() + 1);
        for f in &self.0 {
            if r.end < f.start || r.start > f.end {
                out.push(*f);
                continue;
            }
            if f.start < r.start {
                out.push(Range {
                    start: f.start,
                    end: r.start - 1,
                });
            }
            if f.end > r.end {
                out.push(Range {
                    start: r.end + 1,
                    end: f.end,
                });
            }
        }
        self.0 = out;
    }

    fn contains(&self, r: Range) -> bool {
        self.0.iter().any(|f| f.start <= r.start && r.end <= f.end)
    }

    /// Lowest aligned block of `size` that is entirely free.
    fn take(&mut self, size: u64) -> Option<u64> {
        let found = self.0.iter().find_map(|f| {
            let start = f.start.div_ceil(size) * size;
            (start + size - 1 <= f.end).then_some(start)
        })?;
        self.remove(Range {
            start: found,
            end: found + size - 1,
        });
        Some(found)
    }
}

/// Split a range into the fewest CIDR blocks.
fn range_to_cidrs(mut start: u64, end: u64, out: &mut Vec<String>, limit: usize) -> bool {
    while start <= end {
        if out.len() >= limit {
            return false;
        }
        let mut size = if start == 0 {
            1u64 << 32
        } else {
            1u64 << start.trailing_zeros().min(32)
        };
        while start + size - 1 > end {
            size >>= 1;
        }
        out.push(cidr(start as u32, prefix_of(size)));
        start += size;
    }
    true
}

/// Apply the name pattern. Tokens: {vpc}, {tier}, {zone} (also {az}), {n}.
fn subnet_name(pattern: &str, vpc: &str, tier: &str, zone: &str, n: usize) -> String {
    let pattern = if pattern.trim().is_empty() {
        "{vpc}-{tier}-{zone}"
    } else {
        pattern
    };
    let s = pattern
        .replace("{vpc}", vpc)
        .replace("{tier}", tier)
        .replace("{zone}", zone)
        .replace("{az}", zone)
        .replace("{n}", &n.to_string());
    // Drop separators left over by empty tokens.
    let parts: Vec<&str> = s.split('-').filter(|p| !p.is_empty()).collect();
    parts.join("-").trim().to_string()
}

fn check_len(what: &'static str, s: &str) -> Result<(), PlanError> {
    if s.chars().count() > MAX_NAME {
        return Err(PlanError::TooLong(what, MAX_NAME));
    }
    Ok(())
}

/// Parse the "ranges in use" text. Returns (entries, ignored tokens).
/// A parsed "ranges in use" entry: its text, network start and prefix.
type InUse = (String, u32, u8);

fn parse_in_use(text: &str) -> Result<(Vec<InUse>, Vec<String>), PlanError> {
    if text.len() > MAX_IN_USE_TEXT {
        return Err(PlanError::InUseTooLarge);
    }
    let mut out = Vec::new();
    let mut ignored = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        for tok in line.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            if out.len() >= MAX_IN_USE {
                return Err(PlanError::InUseTooLarge);
            }
            match parse_cidr(tok) {
                Some((net, p, _)) => out.push((tok.to_string(), net, p)),
                None if ignored.len() < 50 => ignored.push(tok.chars().take(60).collect()),
                None => {}
            }
        }
    }
    Ok((out, ignored))
}

/// A group placed as one block: subnets at fixed offsets inside it.
struct Group {
    label: String,
    kind: &'static str,
    size: u64,
    /// (tier index, zone index or None, offset, prefix)
    members: Vec<(usize, Option<usize>, u64, u8)>,
    order: usize,
}

/// Build the plan.
pub fn plan(req: &PlanRequest) -> Result<Plan, PlanError> {
    let provider = req.provider;
    if req.vpc.trim().is_empty() {
        return Err(PlanError::NoVpc);
    }
    let (vpc_start, vpc_prefix, host_bits) = parse_cidr(&req.vpc)
        .ok_or_else(|| PlanError::BadCidr(req.vpc.trim().chars().take(60).collect()))?;
    if req.tiers.is_empty() {
        return Err(PlanError::NoTiers);
    }
    if req.tiers.len() > MAX_TIERS {
        return Err(PlanError::TooMany("tiers", MAX_TIERS));
    }
    if req.zones.len() > MAX_ZONES || req.spare_zones as usize > MAX_ZONES {
        return Err(PlanError::TooMany("zones", MAX_ZONES));
    }
    check_len("The VPC name", &req.name)?;
    check_len("The name pattern", &req.pattern)?;
    for z in &req.zones {
        check_len("A zone name", z)?;
    }
    for t in &req.tiers {
        check_len("A tier name", &t.name)?;
    }

    let vpc = cidr(vpc_start, vpc_prefix);
    let vpc_size = size_of(vpc_prefix);
    let vpc_range = Range {
        start: vpc_start as u64,
        end: vpc_start as u64 + vpc_size - 1,
    };
    let mut warnings = Vec::new();
    if host_bits {
        warnings.push(format!(
            "{} has host bits set; planning {vpc}.",
            req.vpc.trim()
        ));
    }
    if let Some((lo, hi)) = provider.vpc_limits()
        && (vpc_prefix < lo || vpc_prefix > hi)
    {
        warnings.push(format!(
            "{} VPC ranges must be /{lo} to /{hi}; {vpc} is not.",
            provider.label()
        ));
    }
    let private = [
        (0x0a00_0000u32, 8u8),
        (0xac10_0000, 12),
        (0xc0a8_0000, 16),
        (0x6440_0000, 10),
    ];
    if !private
        .iter()
        .any(|&(n, p)| vpc_prefix >= p && vpc_start & mask(p) == n)
    {
        warnings.push(format!(
            "{vpc} is not in RFC 1918 or 100.64.0.0/10 space. Public ranges in a VPC can make those addresses unreachable from it."
        ));
    }

    let zones: Vec<String> = req
        .zones
        .iter()
        .map(|z| z.trim().to_string())
        .filter(|z| !z.is_empty())
        .collect();
    let zone_count = zones.len().max(1);
    let zone_name = |i: usize| zones.get(i).cloned().unwrap_or_default();

    // Ranges in use.
    let (in_use, ignored) = parse_in_use(&req.in_use)?;
    let mut free = Free(vec![vpc_range]);
    let mut conflicts = Vec::new();
    for (text, net, p) in &in_use {
        let r = Range {
            start: *net as u64,
            end: *net as u64 + size_of(*p) - 1,
        };
        if r.start <= vpc_range.start && r.end >= vpc_range.end {
            return Err(PlanError::VpcTaken(text.clone(), vpc));
        }
        if r.end < vpc_range.start || r.start > vpc_range.end {
            continue;
        }
        let ov = Range {
            start: r.start.max(vpc_range.start),
            end: r.end.min(vpc_range.end),
        };
        let mut parts = Vec::new();
        range_to_cidrs(ov.start, ov.end, &mut parts, 4);
        conflicts.push(Conflict {
            entry: text.clone(),
            overlap: parts.join(", "),
        });
        free.remove(ov);
    }

    // Size every tier.
    let mut prefixes: Vec<Option<u8>> = Vec::with_capacity(req.tiers.len());
    for t in &req.tiers {
        let name = if t.name.trim().is_empty() {
            "(unnamed)"
        } else {
            t.name.trim()
        };
        let p = match t.prefix {
            Some(p) if p <= 32 => Some(p),
            Some(p) => {
                warnings.push(format!("{name}: /{p} is not a valid prefix."));
                None
            }
            None if t.fixed.as_deref().is_some_and(|f| !f.trim().is_empty()) && !t.per_zone => None,
            None if t.hosts == 0 => {
                warnings.push(format!("{name}: enter the hosts it needs or a prefix."));
                None
            }
            None => {
                let headroom = t.headroom_pct.min(MAX_HEADROOM) as u64;
                let need = (t.hosts as u64 * (100 + headroom)).div_ceil(100);
                match prefix_for(provider, need) {
                    Some(p) => Some(p.min(provider.smallest_subnet())),
                    None => {
                        warnings.push(format!(
                            "{name}: {need} hosts do not fit in any IPv4 subnet."
                        ));
                        None
                    }
                }
            }
        };
        if let Some(p) = p {
            if p > provider.smallest_subnet() {
                warnings.push(format!(
                    "{name}: /{p} is smaller than the /{} {} allows.",
                    provider.smallest_subnet(),
                    provider.label()
                ));
            }
            if p < provider.largest_subnet() {
                warnings.push(format!(
                    "{name}: /{p} is larger than the /{} {} allows.",
                    provider.largest_subnet(),
                    provider.label()
                ));
            }
            if p < vpc_prefix {
                warnings.push(format!("{name}: /{p} is larger than the VPC ({vpc})."));
            }
        }
        prefixes.push(p);
    }

    let total: usize = req
        .tiers
        .iter()
        .zip(&prefixes)
        .map(|(t, p)| {
            if t.per_zone && p.is_some() {
                zone_count
            } else {
                1
            }
        })
        .sum();
    if total > MAX_SUBNETS {
        return Err(PlanError::TooManySubnets(MAX_SUBNETS));
    }

    let mut subnets: Vec<Subnet> = Vec::new();
    let tier_name = |i: usize| req.tiers[i].name.trim().to_string();
    let name_of = |ti: usize, zi: Option<usize>| -> String {
        let t = &req.tiers[ti];
        if t.per_zone {
            let zone = zi.map(zone_name).unwrap_or_default();
            subnet_name(
                &req.pattern,
                req.name.trim(),
                t.name.trim(),
                &zone,
                zi.map_or(1, |z| z + 1),
            )
        } else {
            t.name.trim().to_string()
        }
    };
    let make = |ti: usize,
                zi: Option<usize>,
                start: u32,
                prefix: u8,
                fixed: bool,
                overridden: bool|
     -> Subnet {
        let t = &req.tiers[ti];
        let zone = zi.map(zone_name).unwrap_or_default();
        let name = name_of(ti, zi);
        let size = size_of(prefix);
        let last = start as u64 + size - 1;
        let reserved: Vec<ReservedIp> = provider
            .reserved_offsets(prefix)
            .iter()
            .map(|&(off, role)| {
                let at = if off >= 0 {
                    start as u64 + off as u64
                } else {
                    (last as i64 + 1 + off) as u64
                };
                ReservedIp {
                    ip: Ipv4Addr::from(at as u32).to_string(),
                    role: role.to_string(),
                }
            })
            .collect();
        let front = provider
            .reserved_offsets(prefix)
            .iter()
            .filter(|(o, _)| *o >= 0)
            .count() as u64;
        let back = provider
            .reserved_offsets(prefix)
            .iter()
            .filter(|(o, _)| *o < 0)
            .count() as u64;
        let (first, lastu) = if size > front + back {
            (start as u64 + front, last - back)
        } else {
            (start as u64, last)
        };
        Subnet {
            name,
            tier: t.name.trim().to_string(),
            zone,
            cidr: cidr(start, prefix),
            prefix,
            netmask: Ipv4Addr::from(mask(prefix)).to_string(),
            first_usable: Ipv4Addr::from(first as u32).to_string(),
            last_usable: Ipv4Addr::from(lastu as u32).to_string(),
            size,
            usable: usable(provider, prefix),
            hosts_asked: if t.prefix.is_some() { 0 } else { t.hosts },
            reserved,
            fixed,
            overridden,
            start,
        }
    };

    // Fixed single subnets first.
    for (ti, t) in req.tiers.iter().enumerate() {
        let Some(f) = t
            .fixed
            .as_deref()
            .map(str::trim)
            .filter(|f| !f.is_empty() && !t.per_zone)
        else {
            continue;
        };
        let Some((net, p, hb)) = parse_cidr(f) else {
            warnings.push(format!(
                "{}: \"{}\" is not a CIDR.",
                tier_name(ti),
                f.chars().take(40).collect::<String>()
            ));
            continue;
        };
        if hb {
            warnings.push(format!(
                "{}: {f} has host bits set; using {}.",
                tier_name(ti),
                cidr(net, p)
            ));
        }
        let r = Range {
            start: net as u64,
            end: net as u64 + size_of(p) - 1,
        };
        if r.start < vpc_range.start || r.end > vpc_range.end {
            warnings.push(format!(
                "{}: {} is outside {vpc}.",
                tier_name(ti),
                cidr(net, p)
            ));
            continue;
        }
        if !free.contains(r) {
            warnings.push(format!(
                "{}: {} overlaps a range in use or another subnet.",
                tier_name(ti),
                cidr(net, p)
            ));
            continue;
        }
        free.remove(r);
        subnets.push(make(ti, None, net, p, true, false));
    }

    // Overrides for single subnets of per-zone tiers.
    if req.overrides.len() > MAX_SUBNETS {
        return Err(PlanError::TooMany("subnet changes", MAX_SUBNETS));
    }
    let mut moved: Vec<(usize, usize)> = Vec::new();
    let mut extra: Vec<Group> = Vec::new();
    for (ti, t) in req.tiers.iter().enumerate() {
        if !t.per_zone || prefixes[ti].is_none() {
            continue;
        }
        for z in 0..zone_count {
            let name = name_of(ti, Some(z));
            let Some(o) = req.overrides.iter().find(|o| o.name.trim() == name) else {
                continue;
            };
            if let Some(f) = o.fixed.as_deref().map(str::trim).filter(|f| !f.is_empty()) {
                let Some((net, p, _)) = parse_cidr(f) else {
                    warnings.push(format!(
                        "{name}: \"{}\" is not a CIDR.",
                        f.chars().take(40).collect::<String>()
                    ));
                    continue;
                };
                let r = Range {
                    start: net as u64,
                    end: net as u64 + size_of(p) - 1,
                };
                if r.start < vpc_range.start || r.end > vpc_range.end || !free.contains(r) {
                    warnings.push(format!(
                        "{name}: {} is outside {vpc} or overlaps a range in use or another subnet.",
                        cidr(net, p)
                    ));
                    continue;
                }
                free.remove(r);
                subnets.push(make(ti, Some(z), net, p, true, true));
                moved.push((ti, z));
            } else if let Some(p) = o.prefix.filter(|p| *p <= 32) {
                if p > provider.smallest_subnet() {
                    warnings.push(format!(
                        "{name}: /{p} is smaller than the /{} {} allows.",
                        provider.smallest_subnet(),
                        provider.label()
                    ));
                }
                extra.push(Group {
                    label: name,
                    kind: "single",
                    size: size_of(p),
                    members: vec![(ti, Some(z), 0, p)],
                    order: 20_000 + ti * MAX_ZONES + z,
                });
                moved.push((ti, z));
            }
        }
    }
    let kept = |ti: usize, z: usize| !moved.contains(&(ti, z));

    // Groups to place.
    let slots = zone_count + req.spare_zones as usize;
    let mut groups: Vec<Group> = Vec::new();
    let per_zone: Vec<usize> = (0..req.tiers.len())
        .filter(|&i| req.tiers[i].per_zone && prefixes[i].is_some())
        .collect();
    match req.order {
        Order::Tier => {
            for &ti in &per_zone {
                let p = prefixes[ti].unwrap_or(32);
                let each = size_of(p);
                let n = slots.next_power_of_two() as u64;
                groups.push(Group {
                    label: tier_name(ti),
                    kind: "tier",
                    size: each.saturating_mul(n),
                    members: (0..zone_count)
                        .filter(|&z| kept(ti, z))
                        .map(|z| (ti, Some(z), z as u64 * each, p))
                        .collect(),
                    order: ti,
                });
            }
        }
        Order::Zone => {
            // Largest tiers first so every subnet stays aligned inside the zone block.
            let mut sorted = per_zone.clone();
            sorted.sort_by_key(|&ti| (prefixes[ti], ti));
            let sum: u64 = sorted
                .iter()
                .map(|&ti| size_of(prefixes[ti].unwrap_or(32)))
                .sum();
            if sum > 0 {
                let block = sum.next_power_of_two();
                for z in 0..slots {
                    let mut off = 0;
                    let mut members = Vec::new();
                    if z < zone_count {
                        for &ti in &sorted {
                            let p = prefixes[ti].unwrap_or(32);
                            if kept(ti, z) {
                                members.push((ti, Some(z), off, p));
                            }
                            off += size_of(p);
                        }
                    }
                    let label = if z < zone_count {
                        let n = zone_name(z);
                        if n.is_empty() {
                            format!("Zone {}", z + 1)
                        } else {
                            n
                        }
                    } else {
                        format!("Spare zone {}", z - zone_count + 1)
                    };
                    groups.push(Group {
                        label,
                        kind: if z < zone_count { "zone" } else { "spare" },
                        size: block,
                        members,
                        order: z,
                    });
                }
            }
        }
    }
    for (ti, t) in req.tiers.iter().enumerate() {
        if t.per_zone || t.fixed.as_deref().is_some_and(|f| !f.trim().is_empty()) {
            continue;
        }
        if let Some(p) = prefixes[ti] {
            groups.push(Group {
                label: tier_name(ti),
                kind: "single",
                size: size_of(p),
                members: vec![(ti, None, 0, p)],
                order: 10_000 + ti,
            });
        }
    }

    groups.extend(extra);

    // Largest first, then in the order asked for.
    groups.sort_by(|a, b| b.size.cmp(&a.size).then(a.order.cmp(&b.order)));
    let mut blocks = Vec::new();
    for g in &groups {
        match free.take(g.size) {
            Some(start) => {
                for &(ti, zi, off, p) in &g.members {
                    let moved = zi.is_some_and(|z| !kept(ti, z));
                    subnets.push(make(ti, zi, (start + off) as u32, p, false, moved));
                }
                if g.kind != "single" {
                    blocks.push(Block {
                        label: g.label.clone(),
                        cidr: cidr(start as u32, prefix_of(g.size)),
                        kind: g.kind.to_string(),
                    });
                }
                if g.kind == "tier" || g.kind == "zone" {
                    // Room in the block that no subnet uses: spare slots and moved subnets.
                    let mut gaps = Vec::new();
                    let mut at = start;
                    let mut spans: Vec<(u64, u64)> = g
                        .members
                        .iter()
                        .map(|&(_, _, off, p)| (start + off, size_of(p)))
                        .collect();
                    spans.sort_unstable();
                    for (s0, sz) in spans {
                        if s0 > at {
                            range_to_cidrs(at, s0 - 1, &mut gaps, 16);
                        }
                        at = s0 + sz;
                    }
                    if at < start + g.size {
                        range_to_cidrs(at, start + g.size - 1, &mut gaps, 16);
                    }
                    if !gaps.is_empty() {
                        blocks.push(Block {
                            label: format!("{} spare", g.label),
                            cidr: gaps.join(", "),
                            kind: "spare".into(),
                        });
                    }
                }
            }
            None => warnings.push(format!(
                "Not enough room in {vpc} for {} (needs a free /{}).",
                g.label,
                prefix_of(g.size)
            )),
        }
    }

    subnets.sort_by_key(|s| s.start);
    let allocated = vpc_size - free.0.iter().map(|r| r.end - r.start + 1).sum::<u64>();
    let free_size = free.0.iter().map(|r| r.end - r.start + 1).sum();
    let mut free_list = Vec::new();
    let mut complete = true;
    for r in &free.0 {
        if !range_to_cidrs(r.start, r.end, &mut free_list, MAX_FREE) {
            complete = false;
            break;
        }
    }

    // Provider naming rules.
    for s in &subnets {
        match provider {
            Provider::Gcp if !gcp_name_ok(&s.name) => warnings.push(format!(
                "{}: Google Cloud names must be lowercase letters, digits and hyphens, start with a letter and be at most 63 characters.",
                s.name
            )),
            Provider::Azure if s.name.chars().count() > 80 => {
                warnings.push(format!("{}: Azure subnet names are at most 80 characters.", s.name))
            }
            _ => {}
        }
    }

    Ok(Plan {
        provider,
        provider_label: provider.label().into(),
        vpc,
        vpc_size,
        subnets,
        blocks,
        free: free_list,
        free_truncated: !complete,
        free_size,
        allocated,
        conflicts,
        warnings,
        ignored,
    })
}

fn gcp_name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && !s.ends_with('-')
}

/// Terraform resource label: lowercase letters, digits and underscores.
fn tf_label(name: &str, used: &mut Vec<String>) -> String {
    let mut s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() || s.starts_with(|c: char| c.is_ascii_digit()) {
        s.insert_str(0, "subnet_");
    }
    let base = s.clone();
    let mut n = 2;
    while used.contains(&s) {
        s = format!("{base}_{n}");
        n += 1;
    }
    used.push(s.clone());
    s
}

/// Quote a string for HCL.
fn hcl(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '$' => out.push_str("$$"),
            '%' => out.push_str("%%"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Terraform for the plan's subnets.
pub fn terraform(plan: &Plan) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "# {} subnets for {}, from the Net3PO CIDR Planner.",
        plan.provider_label, plan.vpc
    );
    let mut used = Vec::new();
    match plan.provider {
        Provider::Aws => {
            o.push_str("\nvariable \"vpc_id\" {\n  type = string\n}\n");
            for s in &plan.subnets {
                let _ = write!(
                    o,
                    "\nresource \"aws_subnet\" \"{}\" {{\n  vpc_id     = var.vpc_id\n  cidr_block = {}\n",
                    tf_label(&s.name, &mut used),
                    hcl(&s.cidr)
                );
                if !s.zone.is_empty() {
                    let _ = writeln!(o, "  availability_zone = {}", hcl(&s.zone));
                }
                let _ = write!(
                    o,
                    "\n  tags = {{\n    Name = {}\n    Tier = {}\n  }}\n}}\n",
                    hcl(&s.name),
                    hcl(&s.tier)
                );
            }
        }
        Provider::Azure => {
            o.push_str("\nvariable \"resource_group_name\" {\n  type = string\n}\n\nvariable \"virtual_network_name\" {\n  type = string\n}\n");
            for s in &plan.subnets {
                let _ = write!(
                    o,
                    "\nresource \"azurerm_subnet\" \"{}\" {{\n  name                 = {}\n  resource_group_name  = var.resource_group_name\n  virtual_network_name = var.virtual_network_name\n  address_prefixes     = [{}]\n}}\n",
                    tf_label(&s.name, &mut used),
                    hcl(&s.name),
                    hcl(&s.cidr)
                );
            }
        }
        Provider::Gcp => {
            o.push_str("\nvariable \"network\" {\n  type = string\n}\n\nvariable \"region\" {\n  type = string\n}\n");
            for s in &plan.subnets {
                let region = if s.zone.is_empty() {
                    "var.region".to_string()
                } else {
                    hcl(&s.zone)
                };
                let _ = write!(
                    o,
                    "\nresource \"google_compute_subnetwork\" \"{}\" {{\n  name          = {}\n  ip_cidr_range = {}\n  region        = {region}\n  network       = var.network\n}}\n",
                    tf_label(&s.name, &mut used),
                    hcl(&s.name),
                    hcl(&s.cidr)
                );
            }
        }
        Provider::Oci => {
            o.push_str("\nvariable \"compartment_id\" {\n  type = string\n}\n\nvariable \"vcn_id\" {\n  type = string\n}\n");
            for s in &plan.subnets {
                let _ = write!(
                    o,
                    "\nresource \"oci_core_subnet\" \"{}\" {{\n  compartment_id = var.compartment_id\n  vcn_id         = var.vcn_id\n  cidr_block     = {}\n  display_name   = {}\n",
                    tf_label(&s.name, &mut used),
                    hcl(&s.cidr),
                    hcl(&s.name)
                );
                if !s.zone.is_empty() {
                    let _ = writeln!(o, "  availability_domain = {}", hcl(&s.zone));
                }
                o.push_str("}\n");
            }
        }
        Provider::Generic => {
            o.push_str("\n# Pick a cloud provider to get Terraform resources.\n");
        }
    }
    o
}

/// FortiOS object name: printable, no quotes, at most 79 characters.
fn fos_name(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != '\\')
        .take(79)
        .collect()
}

/// FortiGate address objects for every subnet, and an address group per tier.
pub fn fortigate(plan: &Plan, vpc_name: &str) -> String {
    let mut o = String::from("config firewall address\n");
    for s in &plan.subnets {
        let comment: String = format!(
            "{} {}{}",
            plan.provider_label,
            s.tier,
            if s.zone.is_empty() {
                String::new()
            } else {
                format!(", {}", s.zone)
            }
        )
        .chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != '\\')
        .take(255)
        .collect();
        let start: Ipv4Addr = s
            .cidr
            .split('/')
            .next()
            .and_then(|a| a.parse().ok())
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let _ = write!(
            o,
            "    edit \"{}\"\n        set subnet {} {}\n        set comment \"{}\"\n    next\n",
            fos_name(&s.name),
            start,
            s.netmask,
            comment
        );
    }
    o.push_str("end\n");
    // One group per tier with more than one subnet.
    let mut tiers: Vec<&str> = Vec::new();
    for s in &plan.subnets {
        if !tiers.contains(&s.tier.as_str()) {
            tiers.push(&s.tier);
        }
    }
    let mut groups = String::new();
    for t in tiers {
        let members: Vec<String> = plan
            .subnets
            .iter()
            .filter(|s| s.tier == t)
            .map(|s| format!("\"{}\"", fos_name(&s.name)))
            .collect();
        if members.len() < 2 {
            continue;
        }
        let gname = if vpc_name.trim().is_empty() {
            t.to_string()
        } else {
            format!("{}-{t}", vpc_name.trim())
        };
        let _ = write!(
            groups,
            "    edit \"{}\"\n        set member {}\n    next\n",
            fos_name(&gname),
            members.join(" ")
        );
    }
    if !groups.is_empty() {
        o.push_str("config firewall addrgrp\n");
        o.push_str(&groups);
        o.push_str("end\n");
    }
    o
}

/// CSV of the plan's subnets.
pub fn csv(plan: &Plan) -> String {
    fn q(s: &str) -> String {
        let s = if s.starts_with(['=', '+', '-', '@']) {
            format!("'{s}")
        } else {
            s.to_string()
        };
        if s.contains([',', '"', '\n']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s
        }
    }
    let mut o = String::from(
        "name,tier,zone,cidr,netmask,first_usable,last_usable,addresses,usable,hosts_asked,reserved\n",
    );
    for s in &plan.subnets {
        let reserved: Vec<String> = s
            .reserved
            .iter()
            .map(|r| format!("{} {}", r.ip, r.role))
            .collect();
        let _ = writeln!(
            o,
            "{},{},{},{},{},{},{},{},{},{},{}",
            q(&s.name),
            q(&s.tier),
            q(&s.zone),
            s.cidr,
            s.netmask,
            s.first_usable,
            s.last_usable,
            s.size,
            s.usable,
            s.hosts_asked,
            q(&reserved.join("; "))
        );
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tier(name: &str, hosts: u32) -> TierReq {
        TierReq {
            name: name.into(),
            hosts,
            per_zone: true,
            ..Default::default()
        }
    }

    fn req(provider: Provider, vpc: &str, zones: &[&str], tiers: Vec<TierReq>) -> PlanRequest {
        PlanRequest {
            provider,
            vpc: vpc.into(),
            name: "prod".into(),
            zones: zones.iter().map(|z| z.to_string()).collect(),
            tiers,
            order: Order::Tier,
            spare_zones: 0,
            overrides: Vec::new(),
            in_use: String::new(),
            pattern: String::new(),
        }
    }

    fn cidrs(p: &Plan) -> Vec<(&str, &str)> {
        p.subnets
            .iter()
            .map(|s| (s.name.as_str(), s.cidr.as_str()))
            .collect()
    }

    #[test]
    fn sizes_account_for_reserved_addresses() {
        // 251 usable in a /24 on AWS; 252 hosts needs a /23.
        assert_eq!(prefix_for(Provider::Aws, 251), Some(24));
        assert_eq!(prefix_for(Provider::Aws, 252), Some(23));
        assert_eq!(prefix_for(Provider::Gcp, 252), Some(24));
        assert_eq!(prefix_for(Provider::Oci, 253), Some(24));
        assert_eq!(prefix_for(Provider::Generic, 254), Some(24));
        assert_eq!(usable(Provider::Azure, 29), 3);
    }

    #[test]
    fn tiers_summarize_per_block() {
        let r = req(
            Provider::Aws,
            "10.0.0.0/16",
            &["us-east-1a", "us-east-1b", "us-east-1c"],
            vec![tier("public", 200), tier("private", 1000)],
        );
        let p = plan(&r).unwrap();
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        // Private (/22 x 4 slots = /20) goes first as the larger block.
        assert_eq!(
            cidrs(&p),
            vec![
                ("prod-private-us-east-1a", "10.0.0.0/22"),
                ("prod-private-us-east-1b", "10.0.4.0/22"),
                ("prod-private-us-east-1c", "10.0.8.0/22"),
                ("prod-public-us-east-1a", "10.0.16.0/24"),
                ("prod-public-us-east-1b", "10.0.17.0/24"),
                ("prod-public-us-east-1c", "10.0.18.0/24"),
            ]
        );
        let tiers: Vec<_> = p
            .blocks
            .iter()
            .filter(|b| b.kind == "tier")
            .map(|b| (b.label.as_str(), b.cidr.as_str()))
            .collect();
        assert_eq!(
            tiers,
            vec![("private", "10.0.0.0/20"), ("public", "10.0.16.0/22")]
        );
        assert!(
            p.blocks
                .iter()
                .any(|b| b.kind == "spare" && b.cidr == "10.0.12.0/22")
        );
        let s = &p.subnets[3];
        assert_eq!(s.first_usable, "10.0.16.4");
        assert_eq!(s.last_usable, "10.0.16.254");
        assert_eq!(
            s.reserved[1],
            ReservedIp {
                ip: "10.0.16.1".into(),
                role: "VPC router".into()
            }
        );
        assert_eq!(s.reserved[4].ip, "10.0.16.255");
    }

    #[test]
    fn zone_order_and_spare_zones() {
        let mut r = req(
            Provider::Azure,
            "10.1.0.0/20",
            &["1", "2"],
            vec![tier("web", 100), tier("app", 250)],
        );
        r.order = Order::Zone;
        r.spare_zones = 1;
        r.pattern = "{tier}-z{zone}".into();
        let p = plan(&r).unwrap();
        assert_eq!(
            cidrs(&p),
            vec![
                ("app-z1", "10.1.0.0/24"),
                ("web-z1", "10.1.1.0/25"),
                ("app-z2", "10.1.2.0/24"),
                ("web-z2", "10.1.3.0/25")
            ]
        );
        let spare: Vec<_> = p
            .blocks
            .iter()
            .filter(|b| b.kind == "spare")
            .map(|b| b.cidr.as_str())
            .collect();
        assert_eq!(spare, vec!["10.1.1.128/25", "10.1.3.128/25", "10.1.4.0/23"]);
    }

    #[test]
    fn plans_around_ranges_in_use() {
        let mut r = req(Provider::Aws, "10.0.0.0/16", &["a"], vec![tier("app", 500)]);
        r.in_use = "10.0.0.0/23 # on-prem\n192.0.2.0/24, bogus".into();
        let p = plan(&r).unwrap();
        assert_eq!(
            p.conflicts,
            vec![Conflict {
                entry: "10.0.0.0/23".into(),
                overlap: "10.0.0.0/23".into()
            }]
        );
        assert_eq!(p.ignored, vec!["bogus".to_string()]);
        assert_eq!(cidrs(&p), vec![("prod-app-a", "10.0.2.0/23")]);

        r.in_use = "10.0.0.0/8".into();
        assert!(matches!(plan(&r), Err(PlanError::VpcTaken(..))));
    }

    #[test]
    fn single_and_fixed_subnets() {
        let mut gw = TierReq {
            name: "GatewaySubnet".into(),
            prefix: Some(27),
            ..Default::default()
        };
        gw.per_zone = false;
        let fw = TierReq {
            name: "AzureFirewallSubnet".into(),
            fixed: Some("10.2.0.64/26".into()),
            ..Default::default()
        };
        let r = req(
            Provider::Azure,
            "10.2.0.0/24",
            &[],
            vec![gw, fw, tier("app", 50)],
        );
        let p = plan(&r).unwrap();
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        assert_eq!(
            cidrs(&p),
            vec![
                ("prod-app", "10.2.0.0/26"),
                ("AzureFirewallSubnet", "10.2.0.64/26"),
                ("GatewaySubnet", "10.2.0.128/27")
            ]
        );
        assert_eq!(p.free, vec!["10.2.0.160/27", "10.2.0.192/26"]);
        assert_eq!(p.free_size, 96);
    }

    #[test]
    fn warns_when_it_does_not_fit() {
        let r = req(
            Provider::Aws,
            "10.0.0.0/24",
            &["a", "b"],
            vec![tier("big", 200)],
        );
        let p = plan(&r).unwrap();
        assert!(p.subnets.is_empty());
        assert!(p.warnings.iter().any(|w| w.contains("Not enough room")));
        let r = req(Provider::Aws, "8.8.0.0/16", &["a"], vec![tier("x", 10)]);
        assert!(
            plan(&r)
                .unwrap()
                .warnings
                .iter()
                .any(|w| w.contains("RFC 1918"))
        );
        let r = req(Provider::Aws, "10.0.0.0/8", &["a"], vec![tier("x", 10)]);
        assert!(
            plan(&r)
                .unwrap()
                .warnings
                .iter()
                .any(|w| w.contains("/16 to /28"))
        );
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(
            plan(&req(Provider::Aws, "", &[], vec![tier("a", 1)])).unwrap_err(),
            PlanError::NoVpc
        );
        assert!(matches!(
            plan(&req(Provider::Aws, "10.0.0/16", &[], vec![tier("a", 1)])),
            Err(PlanError::BadCidr(_))
        ));
        assert_eq!(
            plan(&req(Provider::Aws, "10.0.0.0/16", &[], vec![])).unwrap_err(),
            PlanError::NoTiers
        );
        let many: Vec<String> = (0..40).map(|i| format!("z{i}")).collect();
        let zones: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(matches!(
            plan(&req(
                Provider::Aws,
                "10.0.0.0/16",
                &zones,
                vec![tier("a", 1)]
            )),
            Err(PlanError::TooMany(..))
        ));
        let mut r = req(Provider::Aws, "10.0.0.0/16", &["a"], vec![tier("a", 1)]);
        r.in_use = "x".repeat(MAX_IN_USE_TEXT + 1);
        assert_eq!(plan(&r).unwrap_err(), PlanError::InUseTooLarge);
        // A huge host count is reported, not a panic.
        let r = req(
            Provider::Aws,
            "10.0.0.0/16",
            &["a"],
            vec![tier("a", u32::MAX)],
        );
        assert!(
            plan(&r)
                .unwrap()
                .warnings
                .iter()
                .any(|w| w.contains("do not fit"))
        );
    }

    #[test]
    fn headroom_grows_subnets() {
        let mut r = req(Provider::Aws, "10.0.0.0/16", &["a"], vec![tier("app", 200)]);
        assert_eq!(plan(&r).unwrap().subnets[0].prefix, 24);
        r.tiers[0].headroom_pct = 50;
        assert_eq!(plan(&r).unwrap().subnets[0].prefix, 23);
    }

    #[test]
    fn overrides_move_one_subnet() {
        let mut r = req(
            Provider::Aws,
            "10.0.0.0/16",
            &["a", "b"],
            vec![tier("app", 200)],
        );
        r.overrides = vec![Override {
            name: "prod-app-b".into(),
            prefix: Some(22),
            fixed: None,
        }];
        let p = plan(&r).unwrap();
        assert_eq!(
            cidrs(&p),
            vec![("prod-app-b", "10.0.0.0/22"), ("prod-app-a", "10.0.4.0/24")]
        );
        assert!(p.subnets[0].overridden && !p.subnets[1].overridden);
        // The moved subnet's slot stays free in the tier block.
        assert!(
            p.blocks
                .iter()
                .any(|b| b.kind == "spare" && b.cidr == "10.0.5.0/24")
        );

        r.overrides = vec![Override {
            name: "prod-app-a".into(),
            prefix: None,
            fixed: Some("10.0.200.0/24".into()),
        }];
        let p = plan(&r).unwrap();
        assert_eq!(
            cidrs(&p),
            vec![
                ("prod-app-b", "10.0.1.0/24"),
                ("prod-app-a", "10.0.200.0/24")
            ]
        );
        assert!(p.subnets[1].fixed);
    }

    #[test]
    fn exports() {
        let r = req(
            Provider::Aws,
            "10.0.0.0/16",
            &["us-east-1a", "us-east-1b"],
            vec![tier("app", 100), tier("db", 20)],
        );
        let p = plan(&r).unwrap();
        let tf = terraform(&p);
        assert!(tf.contains("resource \"aws_subnet\" \"prod_app_us_east_1a\""));
        assert!(tf.contains("availability_zone = \"us-east-1b\""));
        let fgt = fortigate(&p, "prod");
        assert!(
            fgt.contains(
                "edit \"prod-app-us-east-1a\"\n        set subnet 10.0.0.0 255.255.255.128"
            )
        );
        assert!(fgt.contains(
            "edit \"prod-db\"\n        set member \"prod-db-us-east-1a\" \"prod-db-us-east-1b\""
        ));
        let c = csv(&p);
        assert_eq!(c.lines().count(), 5);
        assert!(
            c.lines()
                .nth(1)
                .unwrap()
                .starts_with("prod-app-us-east-1a,app,us-east-1a,10.0.0.0/25")
        );

        let mut used = Vec::new();
        assert_eq!(tf_label("1-a", &mut used), "subnet_1_a");
        assert_eq!(tf_label("1-a", &mut used), "subnet_1_a_2");
        assert_eq!(hcl("a\"${x}"), "\"a\\\"$${x}\"");
    }

    #[test]
    fn gcp_names_checked() {
        let mut r = req(
            Provider::Gcp,
            "10.0.0.0/16",
            &["us-central1"],
            vec![tier("App", 10)],
        );
        r.name = String::new();
        let p = plan(&r).unwrap();
        assert!(p.warnings.iter().any(|w| w.contains("lowercase")));
        assert!(terraform(&p).contains("region        = \"us-central1\""));
    }
}
