use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use crate::domain::{DomainError, DomainResult};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostRole {
    Unknown,
    Server,
    Workstation,
    Gateway,
    Firewall,
    Dc,
    Other,
}

impl HostRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Server => "server",
            Self::Workstation => "workstation",
            Self::Gateway => "gateway",
            Self::Firewall => "firewall",
            Self::Dc => "dc",
            Self::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "unknown" => Some(Self::Unknown),
            "server" => Some(Self::Server),
            "workstation" => Some(Self::Workstation),
            "gateway" => Some(Self::Gateway),
            "firewall" => Some(Self::Firewall),
            "dc" => Some(Self::Dc),
            "other" => Some(Self::Other),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostStatus {
    Unknown,
    Observed,
    Compromised,
    Denied,
}

impl HostStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Observed => "observed",
            Self::Compromised => "compromised",
            Self::Denied => "denied",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "unknown" => Some(Self::Unknown),
            "observed" => Some(Self::Observed),
            "compromised" => Some(Self::Compromised),
            "denied" => Some(Self::Denied),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AddressKind {
    Ipv4,
    Ipv6,
    Hostname,
    Dns,
}

impl AddressKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Hostname => "hostname",
            Self::Dns => "dns",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ipv4" => Some(Self::Ipv4),
            "ipv6" => Some(Self::Ipv6),
            "hostname" => Some(Self::Hostname),
            "dns" => Some(Self::Dns),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EndpointType {
    Segment,
    Host,
}

impl EndpointType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Segment => "segment",
            Self::Host => "host",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "segment" => Some(Self::Segment),
            "host" => Some(Self::Host),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Route,
    L2,
    Vpn,
    Firewall,
    Observed,
    Trust,
}

impl LinkKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Route => "route",
            Self::L2 => "l2",
            Self::Vpn => "vpn",
            Self::Firewall => "firewall",
            Self::Observed => "observed",
            Self::Trust => "trust",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "route" => Some(Self::Route),
            "l2" => Some(Self::L2),
            "vpn" => Some(Self::Vpn),
            "firewall" => Some(Self::Firewall),
            "observed" => Some(Self::Observed),
            "trust" => Some(Self::Trust),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PresenceKind {
    Foothold,
    Target,
    Pivot,
}

impl PresenceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Foothold => "foothold",
            Self::Target => "target",
            Self::Pivot => "pivot",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "foothold" => Some(Self::Foothold),
            "target" => Some(Self::Target),
            "pivot" => Some(Self::Pivot),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Segment {
    pub id: i64,
    pub engagement_id: i64,
    pub name: String,
    pub cidrs: Vec<String>,
    pub vlan: Option<String>,
    pub notes: Option<String>,
    pub source: Option<String>,
    pub created_at: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateSegment {
    pub name: String,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub vlan: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PatchSegment {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub cidrs: Option<Vec<String>>,
    #[serde(default)]
    pub vlan: Option<Option<String>>,
    #[serde(default)]
    pub notes: Option<Option<String>>,
    #[serde(default)]
    pub source: Option<Option<String>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Host {
    pub id: i64,
    pub engagement_id: i64,
    pub segment_id: Option<i64>,
    pub hostname: Option<String>,
    pub role: String,
    pub status: String,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub source: Option<String>,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_hint: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateHost {
    #[serde(default)]
    pub segment_id: Option<i64>,
    /// Agents often send `name`; persist as hostname (gap R5).
    #[serde(default, alias = "name")]
    pub hostname: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub external_key: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    /// Optional primary addresses to create with the host.
    #[serde(default)]
    pub addresses: Vec<CreateAddress>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PatchHost {
    #[serde(default)]
    pub segment_id: Option<Option<i64>>,
    #[serde(default)]
    pub hostname: Option<Option<String>>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub source: Option<Option<String>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Address {
    pub id: i64,
    pub engagement_id: i64,
    pub host_id: i64,
    pub kind: String,
    pub value: String,
    pub mac: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub source: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateAddress {
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Port {
    pub id: i64,
    pub host_id: i64,
    pub proto: String,
    pub port: i64,
    pub state: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub banner: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub source: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreatePort {
    pub proto: String,
    pub port: i64,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub banner: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Link {
    pub id: i64,
    pub engagement_id: i64,
    pub endpoint_a_type: String,
    pub endpoint_a_id: i64,
    pub endpoint_b_type: String,
    pub endpoint_b_id: i64,
    pub kind: String,
    pub directed: bool,
    pub notes: Option<String>,
    pub source: Option<String>,
    pub created_at: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateLink {
    pub endpoint_a_type: String,
    pub endpoint_a_id: i64,
    pub endpoint_b_type: String,
    pub endpoint_b_id: i64,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub directed: bool,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct HostPresence {
    pub id: i64,
    pub vector_id: i64,
    pub host_id: i64,
    pub kind: String,
    pub notes: Option<String>,
    pub created_at: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateHostPresence {
    pub host_id: i64,
    pub kind: String,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct IngestBatch {
    pub id: i64,
    pub engagement_id: i64,
    pub format: String,
    pub summary: String,
    pub ledger_action_id: Option<i64>,
    pub created_at: String,
    pub hosts_upserted: i64,
    pub ports_upserted: i64,
    pub addresses_upserted: i64,
}

#[derive(Clone, Debug, Deserialize, Default)]
pub struct TopologyUpsert {
    #[serde(default)]
    pub segments: Vec<UpsertSegment>,
    #[serde(default)]
    pub hosts: Vec<UpsertHost>,
    #[serde(default)]
    pub links: Vec<CreateLink>,
    #[serde(default)]
    pub ledger_action_id: Option<i64>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpsertSegment {
    pub name: String,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub vlan: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpsertHost {
    #[serde(default)]
    pub external_key: Option<String>,
    #[serde(default)]
    pub segment_name: Option<String>,
    #[serde(default)]
    pub segment_id: Option<i64>,
    #[serde(default, alias = "name")]
    pub hostname: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub addresses: Vec<CreateAddress>,
    #[serde(default)]
    pub ports: Vec<CreatePort>,
}

#[derive(Clone, Debug, Serialize)]
pub struct HostComponent {
    pub id: i64,
    pub host_id: i64,
    pub kind: String,
    pub name: String,
    pub version: Option<String>,
    pub source: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateHostComponent {
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct HostAggregate {
    pub host: Host,
    pub addresses: Vec<Address>,
    pub ports: Vec<Port>,
    pub components: Vec<HostComponent>,
    pub open_findings: Vec<crate::domain::ledger::Finding>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TopologySnapshot {
    pub engagement_id: i64,
    pub segments: Vec<Segment>,
    pub hosts: Vec<Host>,
    pub addresses: Vec<Address>,
    pub ports: Vec<Port>,
    pub links: Vec<Link>,
    #[serde(default)]
    pub components: Vec<HostComponent>,
}

#[derive(Clone, Debug, Serialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Serialize)]
pub struct GraphEdge {
    pub id: String,
    pub from: String,
    pub to: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TopologyGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TopologySummary {
    pub hosts_observed: i64,
    pub hosts_compromised: i64,
    pub ports_open: i64,
    pub footholds: Vec<HostPresence>,
    pub targets: Vec<HostPresence>,
    pub open_findings_unbound: Vec<i64>,
    pub scope_warnings: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PatchFindingAsset {
    #[serde(default)]
    pub host_id: Option<Option<i64>>,
    #[serde(default)]
    pub port_id: Option<Option<i64>>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct NmapIngestRequest {
    pub xml: String,
    #[serde(default)]
    pub ledger_action_id: Option<i64>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub segment_id: Option<i64>,
}

/// Flat network endpoints (host/ip + port) for agent-friendly bulk ingest.
#[derive(Clone, Debug, Deserialize)]
pub struct EndpointsIngestRequest {
    #[serde(default)]
    pub endpoints: Vec<EndpointItem>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub segment_name: Option<String>,
    #[serde(default)]
    pub segment_id: Option<i64>,
    #[serde(default)]
    pub default_proto: Option<String>,
    #[serde(default)]
    pub ledger_action_id: Option<i64>,
}

pub const SEGMENTS_INGEST_MAX: usize = 2_000;

/// Bulk segments (name + cidrs) → TopologyUpsert.
#[derive(Clone, Debug, Deserialize)]
pub struct SegmentsIngestRequest {
    #[serde(default)]
    pub segments: Vec<UpsertSegment>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub ledger_action_id: Option<i64>,
}

pub fn segments_to_upsert(req: &SegmentsIngestRequest) -> DomainResult<TopologyUpsert> {
    if req.segments.len() > SEGMENTS_INGEST_MAX {
        return Err(DomainError::bad_request(format!(
            "segments length {} exceeds max {SEGMENTS_INGEST_MAX}",
            req.segments.len()
        )));
    }
    let src = req
        .source
        .as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut segments = Vec::with_capacity(req.segments.len());
    for s in &req.segments {
        let name = s.name.trim();
        if name.is_empty() {
            return Err(DomainError::bad_request("segment name required"));
        }
        for c in &s.cidrs {
            let c = c.trim();
            if c.is_empty() {
                return Err(DomainError::bad_request("empty cidr in segment"));
            }
        }
        let mut seg = s.clone();
        seg.name = name.to_string();
        if seg.source.is_none() {
            if let Some(ref src) = src {
                seg.source = Some(src.clone());
            }
        }
        segments.push(seg);
    }
    Ok(TopologyUpsert {
        segments,
        ledger_action_id: req.ledger_action_id,
        source: src,
        ..Default::default()
    })
}

pub const DNS_INGEST_MAX: usize = 20_000;

/// AXFR / DNS dump rows → segments by aggregate prefix + hosts (no ports).
#[derive(Clone, Debug, Deserialize)]
pub struct DnsIngestRequest {
    #[serde(default)]
    pub records: Vec<DnsRecord>,
    /// IPv4 aggregate prefix (default 24). IPv6 uses /64 when prefix omitted or ≤64.
    #[serde(default)]
    pub aggregate_prefix: Option<u8>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub ledger_action_id: Option<i64>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DnsRecord {
    /// DNS name stored as host hostname.
    #[serde(alias = "hostname")]
    pub name: String,
    pub ip: String,
}

fn ipv4_cidr(ip: Ipv4Addr, prefix: u8) -> DomainResult<String> {
    if prefix > 32 {
        return Err(DomainError::bad_request(format!(
            "aggregate_prefix {prefix} invalid for ipv4"
        )));
    }
    let ip_u = u32::from(ip);
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    let net = Ipv4Addr::from(ip_u & mask);
    Ok(format!("{net}/{prefix}"))
}

fn ipv6_cidr(ip: std::net::Ipv6Addr, prefix: u8) -> DomainResult<String> {
    if prefix > 128 {
        return Err(DomainError::bad_request(format!(
            "aggregate_prefix {prefix} invalid for ipv6"
        )));
    }
    let segs = ip.segments();
    let mut out = [0u16; 8];
    let mut bits_left = prefix as i32;
    for i in 0..8 {
        if bits_left <= 0 {
            out[i] = 0;
        } else if bits_left >= 16 {
            out[i] = segs[i];
            bits_left -= 16;
        } else {
            let shift = 16 - bits_left;
            out[i] = segs[i] & (u16::MAX << shift);
            bits_left = 0;
        }
    }
    let net = std::net::Ipv6Addr::from(out);
    Ok(format!("{net}/{prefix}"))
}

/// Map DNS A/AAAA-style records → TopologyUpsert (segments by CIDR, hosts with address only).
pub fn dns_records_to_upsert(req: &DnsIngestRequest) -> DomainResult<TopologyUpsert> {
    if req.records.len() > DNS_INGEST_MAX {
        return Err(DomainError::bad_request(format!(
            "records length {} exceeds max {DNS_INGEST_MAX}",
            req.records.len()
        )));
    }
    let v4_prefix = req.aggregate_prefix.unwrap_or(24);
    let src = req
        .source
        .as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "dns".into());

    let mut segments: BTreeMap<String, UpsertSegment> = BTreeMap::new();
    let mut hosts: BTreeMap<String, UpsertHost> = BTreeMap::new();

    for rec in &req.records {
        let name = rec.name.trim().trim_end_matches('.').to_string();
        let ip_raw = rec.ip.trim();
        if name.is_empty() {
            return Err(DomainError::bad_request("dns record name required"));
        }
        if ip_raw.is_empty() {
            return Err(DomainError::bad_request("dns record ip required"));
        }
        let ip: IpAddr = ip_raw
            .parse()
            .map_err(|_| DomainError::bad_request(format!("invalid dns ip '{ip_raw}'")))?;
        let (cidr, kind, addr_value) = match ip {
            IpAddr::V4(v4) => (
                ipv4_cidr(v4, v4_prefix)?,
                "ipv4".to_string(),
                v4.to_string(),
            ),
            IpAddr::V6(v6) => {
                let p = req.aggregate_prefix.unwrap_or(64).min(128);
                (
                    ipv6_cidr(v6, p)?,
                    "ipv6".to_string(),
                    v6.to_string(),
                )
            }
        };
        let seg_name = format!("net-{cidr}");
        segments.entry(seg_name.clone()).or_insert_with(|| UpsertSegment {
            name: seg_name.clone(),
            cidrs: vec![cidr],
            vlan: None,
            notes: None,
            source: Some(src.clone()),
        });
        let ext = format!("dns:{addr_value}");
        hosts.entry(ext.clone()).or_insert_with(|| UpsertHost {
            external_key: Some(ext),
            segment_name: Some(seg_name),
            segment_id: None,
            hostname: Some(name.to_ascii_lowercase()),
            role: None,
            status: Some("observed".into()),
            tags: vec![],
            source: Some(src.clone()),
            addresses: vec![CreateAddress {
                kind,
                value: addr_value,
                mac: None,
                source: Some(src.clone()),
            }],
            ports: vec![],
        });
    }

    Ok(TopologyUpsert {
        segments: segments.into_values().collect(),
        hosts: hosts.into_values().collect(),
        links: vec![],
        ledger_action_id: req.ledger_action_id,
        source: Some(src),
    })
}

#[derive(Clone, Debug, Deserialize)]
pub struct EndpointItem {
    pub host: String,
    pub port: i64,
    #[serde(default)]
    pub proto: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub banner: Option<String>,
    /// Optional display hostname on the Host row (independent of address value).
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub segment_name: Option<String>,
    #[serde(default)]
    pub segment_id: Option<i64>,
    #[serde(default)]
    pub external_key: Option<String>,
}

pub const ENDPOINTS_INGEST_MAX: usize = 10_000;

fn infer_address_kind(host: &str) -> DomainResult<AddressKind> {
    let v = host.trim();
    if v.is_empty() {
        return Err(DomainError::bad_request("endpoint host required"));
    }
    if let Ok(IpAddr::V4(_)) = v.parse::<IpAddr>() {
        return Ok(AddressKind::Ipv4);
    }
    if let Ok(IpAddr::V6(_)) = v.parse::<IpAddr>() {
        return Ok(AddressKind::Ipv6);
    }
    // bracketed ipv6 like [::1]
    if v.starts_with('[') && v.ends_with(']') {
        let inner = &v[1..v.len() - 1];
        if let Ok(IpAddr::V6(_)) = inner.parse::<IpAddr>() {
            return Ok(AddressKind::Ipv6);
        }
    }
    validate_address("hostname", v)?;
    Ok(AddressKind::Hostname)
}

/// Map flat endpoints JSON → TopologyUpsert (group by host address).
pub fn endpoints_to_upsert(req: &EndpointsIngestRequest) -> DomainResult<TopologyUpsert> {
    if req.endpoints.len() > ENDPOINTS_INGEST_MAX {
        return Err(DomainError::bad_request(format!(
            "endpoints length {} exceeds max {ENDPOINTS_INGEST_MAX}",
            req.endpoints.len()
        )));
    }
    let default_proto = req
        .default_proto
        .as_deref()
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase();
    if default_proto != "tcp" && default_proto != "udp" {
        return Err(DomainError::bad_request(format!(
            "invalid default_proto '{default_proto}'"
        )));
    }
    let src = req
        .source
        .as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "endpoints".into());

    // key = normalized address value (lowercase hostnames)
    let mut by_host: std::collections::BTreeMap<String, UpsertHost> =
        std::collections::BTreeMap::new();

    for item in &req.endpoints {
        let host_raw = item.host.trim();
        if host_raw.is_empty() {
            return Err(DomainError::bad_request("endpoint host required"));
        }
        let kind = infer_address_kind(host_raw)?;
        let addr_value = if kind == AddressKind::Hostname {
            host_raw.to_ascii_lowercase()
        } else if host_raw.starts_with('[') && host_raw.ends_with(']') {
            host_raw[1..host_raw.len() - 1].to_string()
        } else {
            host_raw.to_string()
        };
        validate_address(kind.as_str(), &addr_value)?;
        validate_port_proto(
            item.proto
                .as_deref()
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .unwrap_or(default_proto.as_str()),
            item.port,
        )?;
        let proto = item
            .proto
            .as_deref()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| default_proto.clone());

        let key = format!("{}:{}", kind.as_str(), addr_value);
        let entry = by_host.entry(key).or_insert_with(|| {
            let external_key = item
                .external_key
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("ep:{addr_value}"));
            let segment_id = item.segment_id.or(req.segment_id);
            let segment_name = item
                .segment_name
                .clone()
                .or_else(|| req.segment_name.clone());
            let hostname = item
                .hostname
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    if kind == AddressKind::Hostname {
                        Some(addr_value.clone())
                    } else {
                        None
                    }
                });
            UpsertHost {
                external_key: Some(external_key),
                segment_name,
                segment_id,
                hostname,
                role: item.role.clone().or_else(|| Some("unknown".into())),
                status: Some("observed".into()),
                tags: vec![],
                source: Some(src.clone()),
                addresses: vec![CreateAddress {
                    kind: kind.as_str().into(),
                    value: addr_value.clone(),
                    mac: None,
                    source: Some(src.clone()),
                }],
                ports: vec![],
            }
        });

        // Prefer first non-empty hostname/role/segment/external_key from later rows only if unset
        if entry.hostname.is_none() {
            if let Some(h) = item
                .hostname
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                entry.hostname = Some(h);
            }
        }
        if let Some(ref r) = item.role {
            if entry.role.as_deref() == Some("unknown") {
                entry.role = Some(r.clone());
            }
        }
        if entry.segment_id.is_none() {
            entry.segment_id = item.segment_id.or(req.segment_id);
        }
        if entry.segment_name.is_none() {
            entry.segment_name = item
                .segment_name
                .clone()
                .or_else(|| req.segment_name.clone());
        }

        let port = CreatePort {
            proto,
            port: item.port,
            state: item.state.clone().or_else(|| Some("open".into())),
            product: item.product.clone(),
            version: item.version.clone(),
            banner: item.banner.clone(),
            source: Some(src.clone()),
        };
        // dedupe identical proto+port
        if !entry
            .ports
            .iter()
            .any(|p| p.proto == port.proto && p.port == port.port)
        {
            entry.ports.push(port);
        }
    }

    Ok(TopologyUpsert {
        segments: vec![],
        hosts: by_host.into_values().collect(),
        links: vec![],
        ledger_action_id: req.ledger_action_id,
        source: Some(src),
    })
}

pub fn validate_address(kind: &str, value: &str) -> DomainResult<AddressKind> {
    let k = AddressKind::parse(kind)
        .ok_or_else(|| DomainError::bad_request(format!("invalid address kind '{kind}'")))?;
    let v = value.trim();
    if v.is_empty() {
        return Err(DomainError::bad_request("address value required"));
    }
    match k {
        AddressKind::Ipv4 => {
            match v.parse::<IpAddr>() {
                Ok(IpAddr::V4(_)) => {}
                _ => return Err(DomainError::bad_request(format!("invalid ipv4 '{v}'"))),
            }
        }
        AddressKind::Ipv6 => {
            match v.parse::<IpAddr>() {
                Ok(IpAddr::V6(_)) => {}
                _ => return Err(DomainError::bad_request(format!("invalid ipv6 '{v}'"))),
            }
        }
        AddressKind::Hostname | AddressKind::Dns => {
            if v.contains(' ') || v.len() > 253 {
                return Err(DomainError::bad_request(format!("invalid hostname '{v}'")));
            }
        }
    }
    Ok(k)
}

pub fn validate_port_proto(proto: &str, port: i64) -> DomainResult<()> {
    if proto != "tcp" && proto != "udp" {
        return Err(DomainError::bad_request(format!("invalid proto '{proto}'")));
    }
    if !(1..=65535).contains(&port) {
        return Err(DomainError::bad_request(format!("invalid port {port}")));
    }
    Ok(())
}

pub fn validate_host_role(role: &str) -> DomainResult<()> {
    HostRole::parse(role)
        .ok_or_else(|| DomainError::bad_request(format!("invalid host role '{role}'")))?;
    Ok(())
}

pub fn validate_host_status(status: &str) -> DomainResult<()> {
    HostStatus::parse(status)
        .ok_or_else(|| DomainError::bad_request(format!("invalid host status '{status}'")))?;
    Ok(())
}

pub fn validate_link_kind(kind: &str) -> DomainResult<()> {
    LinkKind::parse(kind)
        .ok_or_else(|| DomainError::bad_request(format!("invalid link kind '{kind}'")))?;
    Ok(())
}

pub fn validate_endpoint_type(t: &str) -> DomainResult<EndpointType> {
    EndpointType::parse(t)
        .ok_or_else(|| DomainError::bad_request(format!("invalid endpoint type '{t}'")))
}

pub fn validate_presence_kind(kind: &str) -> DomainResult<()> {
    PresenceKind::parse(kind)
        .ok_or_else(|| DomainError::bad_request(format!("invalid presence kind '{kind}'")))?;
    Ok(())
}

pub fn validate_component_kind(kind: &str) -> DomainResult<()> {
    match kind {
        "os" | "package" | "service" | "cert" | "other" => Ok(()),
        _ => Err(DomainError::bad_request(format!(
            "invalid component kind '{kind}'"
        ))),
    }
}

/// Optional overlay when graph is filtered to a vector.
#[derive(Clone, Debug)]
pub struct VectorNodeInfo {
    pub id: i64,
    pub name: String,
    pub objective: String,
    pub status: String,
    pub plan: Vec<String>,
    pub current_phase_index: i64,
}

/// Pure projection: inventory → graph nodes/edges.
/// `open_issue_counts`: host_id → count of open findings.
pub fn project_graph(
    snap: &TopologySnapshot,
    ports_collapsed: bool,
    presences: &[HostPresence],
    open_issue_counts: &std::collections::HashMap<i64, i64>,
    vector: Option<&VectorNodeInfo>,
) -> TopologyGraph {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();

    for s in &snap.segments {
        nodes.push(GraphNode {
            id: format!("segment:{}", s.id),
            kind: "segment".into(),
            label: s.name.clone(),
            meta: Some(serde_json::json!({ "cidrs": s.cidrs, "vlan": s.vlan })),
        });
    }
    for h in &snap.hosts {
        let label = h
            .hostname
            .clone()
            .unwrap_or_else(|| format!("host-{}", h.id));
        let open_issue_count = open_issue_counts.get(&h.id).copied().unwrap_or(0);
        nodes.push(GraphNode {
            id: format!("host:{}", h.id),
            kind: "host".into(),
            label,
            meta: Some(serde_json::json!({
                "role": h.role,
                "status": h.status,
                "segment_id": h.segment_id,
                "open_issue_count": open_issue_count,
            })),
        });
        if let Some(sid) = h.segment_id {
            edges.push(GraphEdge {
                id: format!("contains:{}:{}", sid, h.id),
                from: format!("segment:{sid}"),
                to: format!("host:{}", h.id),
                kind: "contains".into(),
                label: None,
            });
        }
    }
    for a in &snap.addresses {
        edges.push(GraphEdge {
            id: format!("addr:{}", a.id),
            from: format!("host:{}", a.host_id),
            to: format!("host:{}", a.host_id),
            kind: "addressed".into(),
            label: Some(format!("{}:{}", a.kind, a.value)),
        });
    }
    if !ports_collapsed {
        for p in &snap.ports {
            let nid = format!("port:{}", p.id);
            nodes.push(GraphNode {
                id: nid.clone(),
                kind: "port".into(),
                label: format!("{}/{}", p.port, p.proto),
                meta: Some(serde_json::json!({
                    "state": p.state,
                    "product": p.product,
                    "version": p.version,
                })),
            });
            edges.push(GraphEdge {
                id: format!("listens:{}", p.id),
                from: format!("host:{}", p.host_id),
                to: nid,
                kind: "listens".into(),
                label: p.product.clone(),
            });
        }
    }
    for l in &snap.links {
        edges.push(GraphEdge {
            id: format!("link:{}", l.id),
            from: format!("{}:{}", l.endpoint_a_type, l.endpoint_a_id),
            to: format!("{}:{}", l.endpoint_b_type, l.endpoint_b_id),
            kind: "link".into(),
            label: Some(l.kind.clone()),
        });
    }
    for p in presences {
        edges.push(GraphEdge {
            id: format!("presence:{}", p.id),
            from: format!("vector:{}", p.vector_id),
            to: format!("host:{}", p.host_id),
            kind: p.kind.clone(),
            label: Some(p.kind.clone()),
        });
        let vid = format!("vector:{}", p.vector_id);
        if !nodes.iter().any(|n| n.id == vid) {
            let (label, meta) = match vector.filter(|v| v.id == p.vector_id) {
                Some(v) => (
                    v.name.clone(),
                    Some(serde_json::json!({
                        "id": v.id,
                        "name": v.name,
                        "objective": v.objective,
                        "status": v.status,
                        "plan": v.plan,
                        "current_phase_index": v.current_phase_index,
                    })),
                ),
                None => (format!("vector-{}", p.vector_id), None),
            };
            nodes.push(GraphNode {
                id: vid,
                kind: "vector".into(),
                label,
                meta,
            });
        }
    }
    TopologyGraph { nodes, edges }
}

pub fn graph_to_mermaid(g: &TopologyGraph) -> String {
    let mut out = String::from("flowchart LR\n");
    for n in &g.nodes {
        let safe_id = n.id.replace(':', "_");
        let label = n.label.replace('"', "'");
        out.push_str(&format!("  {safe_id}[\"{label}\"]\n"));
    }
    for e in &g.edges {
        if e.kind == "addressed" {
            continue;
        }
        let from = e.from.replace(':', "_");
        let to = e.to.replace(':', "_");
        let label = e.label.as_deref().unwrap_or(&e.kind).replace('"', "'");
        out.push_str(&format!("  {from} -->|{label}| {to}\n"));
    }
    out
}

/// Minimal nmap XML → upsert payload (host / address / port).
pub fn nmap_xml_to_upsert(
    xml: &str,
    source: Option<String>,
    segment_id: Option<i64>,
    ledger_action_id: Option<i64>,
) -> DomainResult<TopologyUpsert> {
    let src = source.unwrap_or_else(|| "nmap".into());
    let mut hosts = Vec::new();
    for host_block in split_tags(xml, "host") {
        let status_up = host_block.contains("state=\"up\"")
            || host_block.contains("<status state=\"up\"");
        if !status_up && host_block.contains("<status ") {
            // skip explicitly down hosts
            if host_block.contains("state=\"down\"") {
                continue;
            }
        }
        let mut addresses = Vec::new();
        let mut hostname = None;
        for chunk in host_block.split('<').skip(1) {
            let t = format!("<{chunk}");
            let head = t.split('>').next().unwrap_or(&t);
            if head.starts_with("<address ") {
                let addrtype = attr(head, "addrtype").unwrap_or_default();
                let addr = attr(head, "addr").unwrap_or_default();
                if addrtype == "ipv4" && !addr.is_empty() {
                    addresses.push(CreateAddress {
                        kind: "ipv4".into(),
                        value: addr,
                        mac: None,
                        source: Some(src.clone()),
                    });
                } else if addrtype == "ipv6" && !addr.is_empty() {
                    addresses.push(CreateAddress {
                        kind: "ipv6".into(),
                        value: addr,
                        mac: None,
                        source: Some(src.clone()),
                    });
                } else if addrtype == "mac" && !addr.is_empty() {
                    if let Some(a) = addresses.last_mut() {
                        a.mac = Some(addr);
                    }
                }
            }
            if head.starts_with("<hostname ") {
                if let Some(name) = attr(head, "name") {
                    hostname = Some(name);
                }
            }
        }
        // mac on separate address line after ipv4 — re-scan
        if let Some(mac_line) = host_block.lines().find(|l| {
            let t = l.trim();
            t.starts_with("<address ") && attr(t, "addrtype").as_deref() == Some("mac")
        }) {
            if let Some(mac) = attr(mac_line.trim(), "addr") {
                if let Some(a) = addresses.first_mut() {
                    a.mac = Some(mac);
                }
            }
        }

        let mut ports = Vec::new();
        for port_block in split_tags(&host_block, "port") {
            let proto = attr(port_block.trim_start(), "protocol").unwrap_or_else(|| "tcp".into());
            let port_s = attr(port_block.trim_start(), "portid").unwrap_or_default();
            let Ok(port_n) = port_s.parse::<i64>() else {
                continue;
            };
            let mut state = None;
            let mut product = None;
            let mut version = None;
            let mut banner = None;
            for line in port_block.lines() {
                let t = line.trim();
                if t.starts_with("<state ") {
                    state = attr(t, "state");
                }
                if t.starts_with("<service ") {
                    product = attr(t, "product").or_else(|| attr(t, "name"));
                    version = attr(t, "version");
                    banner = attr(t, "extrainfo");
                }
            }
            if state.as_deref() == Some("closed") {
                continue;
            }
            ports.push(CreatePort {
                proto,
                port: port_n,
                state,
                product,
                version,
                banner,
                source: Some(src.clone()),
            });
        }

        if addresses.is_empty() && hostname.is_none() {
            continue;
        }
        let external_key = addresses
            .iter()
            .find(|a| a.kind == "ipv4" || a.kind == "ipv6")
            .map(|a| format!("{}:{}", a.kind, a.value));
        hosts.push(UpsertHost {
            external_key,
            segment_name: None,
            segment_id,
            hostname,
            role: Some("unknown".into()),
            status: Some("observed".into()),
            tags: vec![],
            source: Some(src.clone()),
            addresses,
            ports,
        });
    }
    Ok(TopologyUpsert {
        segments: vec![],
        hosts,
        links: vec![],
        ledger_action_id,
        source: Some(src),
    })
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let key = format!("{name}=\"");
    let idx = tag.find(&key)?;
    let rest = &tag[idx + key.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn split_tags(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut search = xml;
    while let Some(start) = search.find(&open) {
        let from = &search[start..];
        if let Some(end) = from.find(&close) {
            out.push(from[..end + close.len()].to_string());
            search = &from[end + close.len()..];
        } else {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ipv4() {
        assert!(validate_address("ipv4", "10.0.0.1").is_ok());
        assert!(validate_address("ipv4", "not-an-ip").is_err());
    }

    #[test]
    fn dns_records_to_upsert_groups_by_slash24() {
        let req = DnsIngestRequest {
            records: vec![
                DnsRecord {
                    name: "a.lab.".into(),
                    ip: "10.1.2.10".into(),
                },
                DnsRecord {
                    name: "b.lab".into(),
                    ip: "10.1.2.11".into(),
                },
                DnsRecord {
                    name: "c.lab".into(),
                    ip: "10.1.3.5".into(),
                },
            ],
            aggregate_prefix: None,
            source: Some("axfr".into()),
            ledger_action_id: None,
        };
        let up = dns_records_to_upsert(&req).unwrap();
        assert_eq!(up.segments.len(), 2);
        assert_eq!(up.hosts.len(), 3);
        assert!(up.hosts.iter().all(|h| h.ports.is_empty()));
        assert!(
            up.hosts
                .iter()
                .any(|h| h.hostname.as_deref() == Some("a.lab")
                    && h.external_key.as_deref() == Some("dns:10.1.2.10"))
        );
        assert!(
            up.segments
                .iter()
                .any(|s| s.cidrs == vec!["10.1.2.0/24".to_string()])
        );
    }

    #[test]
    fn segments_to_upsert_maps() {
        let req = SegmentsIngestRequest {
            segments: vec![UpsertSegment {
                name: " dmz ".into(),
                cidrs: vec!["10.0.0.0/24".into()],
                vlan: None,
                notes: None,
                source: None,
            }],
            source: Some("bulk".into()),
            ledger_action_id: None,
        };
        let up = segments_to_upsert(&req).unwrap();
        assert_eq!(up.segments.len(), 1);
        assert_eq!(up.segments[0].name, "dmz");
        assert_eq!(up.segments[0].source.as_deref(), Some("bulk"));
    }

    #[test]
    fn create_host_accepts_name_alias() {
        let h: CreateHost = serde_json::from_str(r#"{"name":"web","role":"server"}"#).unwrap();
        assert_eq!(h.hostname.as_deref(), Some("web"));
        let h2: CreateHost = serde_json::from_str(r#"{"hostname":"db"}"#).unwrap();
        assert_eq!(h2.hostname.as_deref(), Some("db"));
        let u: UpsertHost = serde_json::from_str(r#"{"name":"edge","addresses":[]}"#).unwrap();
        assert_eq!(u.hostname.as_deref(), Some("edge"));
    }

    #[test]
    fn parses_nmap_fixture() {
        let xml = r#"<?xml version="1.0"?>
<nmaprun>
<host><status state="up"/>
<address addr="10.0.0.5" addrtype="ipv4"/>
<address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
<hostnames><hostname name="web01" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.24"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
</ports>
</host>
</nmaprun>"#;
        let up = nmap_xml_to_upsert(xml, None, None, None).unwrap();
        assert_eq!(up.hosts.len(), 1);
        assert_eq!(up.hosts[0].hostname.as_deref(), Some("web01"));
        assert_eq!(up.hosts[0].ports.len(), 2);
        assert_eq!(up.hosts[0].addresses[0].value, "10.0.0.5");
        assert_eq!(
            up.hosts[0].addresses[0].mac.as_deref(),
            Some("AA:BB:CC:DD:EE:FF")
        );
    }

    #[test]
    fn mermaid_smoke() {
        let g = TopologyGraph {
            nodes: vec![GraphNode {
                id: "host:1".into(),
                kind: "host".into(),
                label: "a".into(),
                meta: None,
            }],
            edges: vec![],
        };
        assert!(graph_to_mermaid(&g).contains("host_1"));
    }

    #[test]
    fn endpoints_group_merge_and_kinds() {
        let req = EndpointsIngestRequest {
            endpoints: vec![
                EndpointItem {
                    host: "10.0.0.12".into(),
                    port: 445,
                    proto: None,
                    state: Some("open".into()),
                    product: Some("smb".into()),
                    version: None,
                    banner: None,
                    hostname: None,
                    role: None,
                    segment_name: None,
                    segment_id: None,
                    external_key: None,
                },
                EndpointItem {
                    host: "10.0.0.12".into(),
                    port: 3389,
                    proto: Some("tcp".into()),
                    state: None,
                    product: None,
                    version: None,
                    banner: None,
                    hostname: None,
                    role: None,
                    segment_name: None,
                    segment_id: None,
                    external_key: None,
                },
                EndpointItem {
                    host: "Web.Acme.Local".into(),
                    port: 443,
                    proto: None,
                    state: None,
                    product: None,
                    version: None,
                    banner: None,
                    hostname: Some("web.acme.local".into()),
                    role: Some("server".into()),
                    segment_name: Some("dmz".into()),
                    segment_id: None,
                    external_key: None,
                },
            ],
            source: Some("masscan".into()),
            segment_name: None,
            segment_id: None,
            default_proto: None,
            ledger_action_id: None,
        };
        let up = endpoints_to_upsert(&req).unwrap();
        assert_eq!(up.hosts.len(), 2);
        let ip_host = up
            .hosts
            .iter()
            .find(|h| h.addresses.iter().any(|a| a.value == "10.0.0.12"))
            .expect("ip host");
        assert_eq!(ip_host.ports.len(), 2);
        assert_eq!(ip_host.external_key.as_deref(), Some("ep:10.0.0.12"));
        assert_eq!(ip_host.addresses[0].kind, "ipv4");
        let name_host = up
            .hosts
            .iter()
            .find(|h| h.addresses.iter().any(|a| a.value == "web.acme.local"))
            .expect("hostname host");
        assert_eq!(name_host.addresses[0].kind, "hostname");
        assert_eq!(name_host.segment_name.as_deref(), Some("dmz"));
        assert_eq!(name_host.role.as_deref(), Some("server"));
    }

    #[test]
    fn endpoints_cap_and_bad_port() {
        let too_many = EndpointsIngestRequest {
            endpoints: (0..ENDPOINTS_INGEST_MAX + 1)
                .map(|i| EndpointItem {
                    host: format!("10.0.0.{}", i % 250 + 1),
                    port: 80,
                    proto: None,
                    state: None,
                    product: None,
                    version: None,
                    banner: None,
                    hostname: None,
                    role: None,
                    segment_name: None,
                    segment_id: None,
                    external_key: Some(format!("k{i}")),
                })
                .collect(),
            source: None,
            segment_name: None,
            segment_id: None,
            default_proto: None,
            ledger_action_id: None,
        };
        assert!(endpoints_to_upsert(&too_many).is_err());

        let bad = EndpointsIngestRequest {
            endpoints: vec![EndpointItem {
                host: "10.0.0.1".into(),
                port: 0,
                proto: None,
                state: None,
                product: None,
                version: None,
                banner: None,
                hostname: None,
                role: None,
                segment_name: None,
                segment_id: None,
                external_key: None,
            }],
            source: None,
            segment_name: None,
            segment_id: None,
            default_proto: None,
            ledger_action_id: None,
        };
        assert!(endpoints_to_upsert(&bad).is_err());
    }
}
