//! Zero-copy enrichment & lookup subsystem (`#![forbid(unsafe_code)]`, zero extra crates):
//!
//! 1. **Flat-Arena CSV Lookup Tables (`CsvLookupTable`)**: O(1) open-addressed FNV-1a index
//!    over a single contiguous byte slab with 0 heap allocations per lookup.
//! 2. **Native Pure-Rust `MaxMind` MMDB v2 Reader (`MmdbReader`)**: Binary search tree +
//!    data-section decoder supporting 24/28/32-bit records, IPv4 & IPv6, `GeoIP2` City/Country
//!    & ASN metadata with 0 heap allocations per IP lookup.
//! 3. **Threat-Intel IOC Matcher (`IocTable`)**: Longest-prefix IPv4/IPv6 CIDR matching and
//!    exact/subdomain suffix domain matching with 0 heap allocations.
//! 4. **Bounded TTL Enrichment Cache (`BoundedTtlCache`)**: Fixed-cap in-memory TTL cache
//!    for external enrichment metadata without unbounded RSS growth.

use crate::async_enrich::{AsyncEnrichRegistry, HttpEnrichConfig, RedisEnrichConfig};
use crate::k8s_enrich::{
    CloudMetaConfig, CloudMetadata, K8sEnrichConfig, K8sPodIndex, fetch_cloud_metadata_once,
    spawn_k8s_pod_poller,
};
use crate::tape::{ByteRange, EventTape, FieldValue};
use memchr::memchr;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::watch;

/// Declarative CSV lookup table configuration (`[[lookups.csv]]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CsvLookupConfig {
    pub name: String,
    pub path: String,
    pub key_column: String,
    #[serde(default = "default_csv_delimiter")]
    pub delimiter: char,
}

fn default_csv_delimiter() -> char {
    ','
}

/// Declarative Threat-Intel IOC feed configuration (`[[lookups.ioc]]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IocLookupConfig {
    pub name: String,
    pub path: String,
}

/// Top-level `[lookups]` configuration block (live-reloadable).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LookupsConfig {
    /// Optional path to a `MaxMind` `GeoIP2` / `GeoLite2` City or Country `.mmdb` file.
    pub geoip_city_mmdb: String,
    /// Optional path to a `MaxMind` `GeoIP2` / `GeoLite2` ASN `.mmdb` file.
    pub geoip_asn_mmdb: String,
    /// Named CSV enrichment tables loaded into flat zero-copy arenas.
    pub csv: Vec<CsvLookupConfig>,
    /// Named Threat-Intel IOC feeds (IPv4/IPv6 CIDRs + domains).
    pub ioc: Vec<IocLookupConfig>,
    /// Kubernetes Pod & Namespace metadata enrichment (`[lookups.k8s]`).
    pub k8s: K8sEnrichConfig,
    /// Cloud instance metadata enrichment (`[lookups.cloud_meta]`).
    pub cloud_meta: CloudMetaConfig,
    /// Named async Redis (`RESP2`/`RESP3`) external enrichment connectors (`[[lookups.redis]]`).
    pub redis: Vec<RedisEnrichConfig>,
    /// Named async HTTP JSON external enrichment connectors (`[[lookups.http]]`).
    pub http: Vec<HttpEnrichConfig>,
}

/// Errors encountered while loading or validating lookup tables and MMDB files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupError {
    Io { path: String, message: String },
    InvalidCsv { name: String, message: String },
    InvalidMmdb(String),
    InvalidAsyncEnrich(String),
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => write!(f, "failed to load lookup '{path}': {message}"),
            Self::InvalidCsv { name, message } => {
                write!(f, "invalid CSV lookup '{name}': {message}")
            }
            Self::InvalidMmdb(msg) => write!(f, "invalid MMDB database: {msg}"),
            Self::InvalidAsyncEnrich(msg) => {
                write!(f, "invalid async enrichment config: {msg}")
            }
        }
    }
}

impl std::error::Error for LookupError {}

/// Lock-free runtime lookup metrics exported via `/metrics`.
#[derive(Debug, Default)]
pub struct LookupMetrics {
    pub csv_hits: AtomicU64,
    pub csv_misses: AtomicU64,
    pub geoip_hits: AtomicU64,
    pub geoip_misses: AtomicU64,
    pub ioc_hits: AtomicU64,
    pub k8s_hits: AtomicU64,
    pub k8s_misses: AtomicU64,
    pub cloud_meta_hits: AtomicU64,
}

impl LookupMetrics {
    /// Render lookup counters in Prometheus exposition format.
    pub fn render_prometheus(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "hallow_lookup_csv_hits_total {}",
            self.csv_hits.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_lookup_csv_misses_total {}",
            self.csv_misses.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_lookup_geoip_hits_total {}",
            self.geoip_hits.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_lookup_geoip_misses_total {}",
            self.geoip_misses.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_lookup_ioc_hits_total {}",
            self.ioc_hits.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_lookup_k8s_hits_total {}",
            self.k8s_hits.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_lookup_k8s_misses_total {}",
            self.k8s_misses.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_lookup_cloud_meta_hits_total {}",
            self.cloud_meta_hits.load(Ordering::Relaxed)
        );
    }
}

// ============================================================================
// 1. Flat-Arena O(1) CSV Lookup Table (Zero-Alloc Hot Path)
// ============================================================================

const EMPTY_SLOT: u32 = u32::MAX;

#[derive(Debug, Clone)]
pub struct CsvLookupTable {
    arena: Vec<u8>,
    headers: Vec<ByteRange>,
    key_col: usize,
    row_count: usize,
    /// Flat row-major matrix of `row_count * headers.len()` cell ranges.
    cells: Vec<ByteRange>,
    /// Open-addressed power-of-2 hash table mapping FNV-1a(key) -> `row_idx`.
    index: Vec<u32>,
    mask: usize,
}

impl CsvLookupTable {
    /// Load and index a CSV lookup table from disk.
    ///
    /// # Errors
    /// Returns [`LookupError`] on I/O failure or missing `key_column`.
    pub fn from_file(
        name: &str,
        path: &Path,
        key_column: &str,
        delimiter: u8,
    ) -> Result<Self, LookupError> {
        let raw = fs::read(path).map_err(|err| LookupError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        })?;
        Self::from_csv_bytes(name, &raw, key_column, delimiter)
    }

    /// Parse and index an in-memory CSV table into a flat contiguous arena.
    ///
    /// # Errors
    /// Returns [`LookupError::InvalidCsv`] if header row is empty or `key_column` is absent.
    pub fn from_csv_bytes(
        name: &str,
        raw: &[u8],
        key_column: &str,
        delimiter: u8,
    ) -> Result<Self, LookupError> {
        let mut lines = raw
            .split(|&b| b == b'\n')
            .map(trim_cr)
            .filter(|l| !l.is_empty());
        let header_line = lines.next().ok_or_else(|| LookupError::InvalidCsv {
            name: name.to_owned(),
            message: "CSV file has no header row".to_owned(),
        })?;

        let mut arena = Vec::with_capacity(raw.len());
        let mut headers = Vec::new();
        parse_csv_line_into_arena(header_line, delimiter, &mut arena, &mut headers);
        if headers.is_empty() {
            return Err(LookupError::InvalidCsv {
                name: name.to_owned(),
                message: "CSV header row is empty".to_owned(),
            });
        }

        let key_col = headers
            .iter()
            .position(|h| h.as_slice(&arena) == key_column.as_bytes())
            .ok_or_else(|| LookupError::InvalidCsv {
                name: name.to_owned(),
                message: format!("key_column '{key_column}' not found in CSV headers"),
            })?;

        let col_count = headers.len();
        let mut cells = Vec::new();
        let mut row_buf = Vec::with_capacity(col_count);
        let mut row_count = 0usize;

        for line in lines {
            row_buf.clear();
            parse_csv_line_into_arena(line, delimiter, &mut arena, &mut row_buf);
            if row_buf.len() <= key_col || row_buf[key_col].is_empty() {
                continue;
            }
            for c in 0..col_count {
                cells.push(row_buf.get(c).copied().unwrap_or(ByteRange::EMPTY));
            }
            row_count += 1;
        }

        let cap = (row_count.saturating_mul(2).max(16)).next_power_of_two();
        let mask = cap - 1;
        let mut index = vec![EMPTY_SLOT; cap];
        for r in 0..row_count {
            let key = cells[r * col_count + key_col].as_slice(&arena);
            let mut slot = fnv1a_slot(key, mask);
            loop {
                if index[slot] == EMPTY_SLOT {
                    index[slot] = u32::try_from(r).unwrap_or(EMPTY_SLOT);
                    break;
                }
                let existing = index[slot] as usize;
                if cells[existing * col_count + key_col].as_slice(&arena) == key {
                    index[slot] = u32::try_from(r).unwrap_or(EMPTY_SLOT);
                    break;
                }
                slot = (slot + 1) & mask;
            }
        }

        Ok(Self {
            arena,
            headers,
            key_col,
            row_count,
            cells,
            index,
            mask,
        })
    }

    /// Number of indexed data rows.
    #[inline]
    pub const fn row_count(&self) -> usize {
        self.row_count
    }

    /// O(1) zero-allocation key lookup returning the matched row index.
    #[inline]
    pub fn find_row(&self, key: &[u8]) -> Option<usize> {
        if self.row_count == 0 || key.is_empty() {
            return None;
        }
        let col_count = self.headers.len();
        let mut slot = fnv1a_slot(key, self.mask);
        loop {
            let idx = self.index[slot];
            if idx == EMPTY_SLOT {
                return None;
            }
            let r = idx as usize;
            if self.cells[r * col_count + self.key_col].as_slice(&self.arena) == key {
                return Some(r);
            }
            slot = (slot + 1) & self.mask;
        }
    }

    /// Iterate `(column_name, cell_value)` slices for a matched row index (0 allocations).
    pub fn row_fields(&self, row_idx: usize) -> impl Iterator<Item = (&[u8], &[u8])> {
        let col_count = self.headers.len();
        let base = row_idx.saturating_mul(col_count);
        let arena = &self.arena;
        self.headers
            .iter()
            .enumerate()
            .filter(move |(c, _)| *c != self.key_col)
            .map(move |(c, hdr)| {
                let val = self
                    .cells
                    .get(base + c)
                    .copied()
                    .unwrap_or(ByteRange::EMPTY)
                    .as_slice(arena);
                (hdr.as_slice(arena), val)
            })
    }

    /// Enrich `event_idx` on `tape` by looking up `match_field` and writing non-empty columns
    /// with optional `prefix` (e.g. `"asset."`), performing zero heap allocations.
    pub fn enrich_event(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        match_field: &[u8],
        prefix: &[u8],
    ) -> bool {
        let Some(row_idx) = tape
            .text_of(event_idx, match_field)
            .and_then(|k| self.find_row(&k))
        else {
            return false;
        };
        let mut key_buf = [0u8; 256];
        let p_len = prefix.len().min(200);
        key_buf[..p_len].copy_from_slice(&prefix[..p_len]);

        let col_count = self.headers.len();
        let base = row_idx * col_count;
        for c in 0..col_count {
            if c == self.key_col {
                continue;
            }
            let val = self.cells[base + c].as_slice(&self.arena);
            if val.is_empty() {
                continue;
            }
            let col_name = self.headers[c].as_slice(&self.arena);
            if p_len + col_name.len() > key_buf.len() {
                continue;
            }
            key_buf[p_len..p_len + col_name.len()].copy_from_slice(col_name);
            let _ = tape.set_str(event_idx, &key_buf[..p_len + col_name.len()], val);
        }
        true
    }
}

fn parse_csv_line_into_arena(
    line: &[u8],
    delimiter: u8,
    arena: &mut Vec<u8>,
    out: &mut Vec<ByteRange>,
) {
    let n = line.len();
    let mut pos = 0usize;
    while pos <= n {
        let range = if pos < n && line[pos] == b'"' {
            pos += 1;
            let start = u32::try_from(arena.len()).unwrap_or(u32::MAX);
            while pos < n {
                if let Some(hit) = memchr(b'"', &line[pos..]) {
                    arena.extend_from_slice(&line[pos..pos + hit]);
                    pos += hit + 1;
                    if pos < n && line[pos] == b'"' {
                        arena.push(b'"');
                        pos += 1;
                    } else {
                        break;
                    }
                } else {
                    arena.extend_from_slice(&line[pos..]);
                    pos = n;
                    break;
                }
            }
            if pos < n && line[pos] == delimiter {
                pos += 1;
            } else {
                pos = n + 1;
            }
            let end = u32::try_from(arena.len()).unwrap_or(u32::MAX);
            ByteRange {
                start,
                len: end.saturating_sub(start),
            }
        } else {
            let start = pos;
            let end = if let Some(off) = memchr(delimiter, &line[pos..]) {
                pos = start + off + 1;
                start + off
            } else {
                pos = n + 1;
                n
            };
            let cell = &line[start..end];
            if cell.is_empty() {
                ByteRange::EMPTY
            } else {
                let s = u32::try_from(arena.len()).unwrap_or(u32::MAX);
                arena.extend_from_slice(cell);
                ByteRange {
                    start: s,
                    len: u32::try_from(cell.len()).unwrap_or(0),
                }
            }
        };
        out.push(range);
    }
}

// ============================================================================
// 2. Native Pure-Rust MaxMind MMDB v2 GeoIP2 / GeoLite2 Reader (0-Alloc)
// ============================================================================

const MMDB_METADATA_MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";
const MMDB_DATA_SEPARATOR_LEN: usize = 16;
const MMDB_MAX_DEPTH: usize = 16;

/// Zero-copy `GeoIP2` / `GeoLite2` lookup result referencing bytes directly inside the loaded MMDB.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct GeoIpRecord<'a> {
    pub country_iso: Option<&'a [u8]>,
    pub country_name: Option<&'a [u8]>,
    pub city: Option<&'a [u8]>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub asn: Option<u32>,
    pub as_org: Option<&'a [u8]>,
}

/// Pure-safe (`#![forbid(unsafe_code)]`) `MaxMind` MMDB v2 reader supporting 24/28/32-bit
/// binary trees and IPv4/IPv6 `GeoIP2` City, Country, and ASN databases.
#[derive(Debug, Clone)]
pub struct MmdbReader {
    data: Vec<u8>,
    node_count: u32,
    record_size: u16,
    ip_version: u16,
    data_start: usize,
    ipv4_start_node: u32,
}

impl MmdbReader {
    /// Load a `.mmdb` file from disk.
    ///
    /// # Errors
    /// Returns [`LookupError`] on I/O or malformed MMDB metadata.
    pub fn from_file(path: &Path) -> Result<Self, LookupError> {
        let bytes = fs::read(path).map_err(|err| LookupError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        })?;
        Self::from_bytes(bytes)
    }

    /// Parse an in-memory `MaxMind` MMDB v2 byte buffer.
    ///
    /// # Errors
    /// Returns [`LookupError::InvalidMmdb`] if metadata marker, record size, or tree bounds fail.
    pub fn from_bytes(data: Vec<u8>) -> Result<Self, LookupError> {
        let meta_offset = find_last_subslice(&data, MMDB_METADATA_MARKER).ok_or_else(|| {
            LookupError::InvalidMmdb("missing MaxMind.com metadata marker".to_owned())
        })? + MMDB_METADATA_MARKER.len();

        let mut node_count = 0u32;
        let mut record_size = 0u16;
        let mut ip_version = 4u16;

        let mut pos = meta_offset;
        let (kind, map_len) = decode_mmdb_ctrl(&data, &mut pos)?;
        if kind != 7 {
            return Err(LookupError::InvalidMmdb(
                "MMDB metadata root is not a map".to_owned(),
            ));
        }
        for _ in 0..map_len {
            let key = decode_mmdb_utf8(&data, meta_offset, &mut pos)?;
            match key {
                b"node_count" => {
                    node_count = u32::try_from(decode_mmdb_uint(&data, meta_offset, &mut pos)?)
                        .map_err(|_| LookupError::InvalidMmdb("node_count overflow".to_owned()))?;
                }
                b"record_size" => {
                    record_size = u16::try_from(decode_mmdb_uint(&data, meta_offset, &mut pos)?)
                        .map_err(|_| LookupError::InvalidMmdb("record_size overflow".to_owned()))?;
                }
                b"ip_version" => {
                    ip_version = u16::try_from(decode_mmdb_uint(&data, meta_offset, &mut pos)?)
                        .map_err(|_| LookupError::InvalidMmdb("ip_version overflow".to_owned()))?;
                }
                _ => skip_mmdb_value(&data, &mut pos, 0)?,
            }
        }

        if !matches!(record_size, 24 | 28 | 32) || node_count == 0 {
            return Err(LookupError::InvalidMmdb(format!(
                "unsupported record_size={record_size} or node_count={node_count}"
            )));
        }
        let node_bytes = usize::from(record_size) / 4; // 24->6, 28->7, 32->8 bytes per node
        let tree_size = (node_count as usize).saturating_mul(node_bytes);
        let data_start = tree_size.saturating_add(MMDB_DATA_SEPARATOR_LEN);
        if data_start >= data.len() {
            return Err(LookupError::InvalidMmdb(
                "MMDB search tree exceeds file size".to_owned(),
            ));
        }

        let mut reader = Self {
            data,
            node_count,
            record_size,
            ip_version,
            data_start,
            ipv4_start_node: 0,
        };
        // Pre-compute IPv4 start node inside IPv6 databases (96 leading zero bits per MMDB spec).
        if reader.ip_version == 6 {
            let mut node = 0u32;
            for _ in 0..96 {
                if node >= reader.node_count {
                    break;
                }
                node = reader.read_node_record(node, false);
            }
            reader.ipv4_start_node = node;
        }
        Ok(reader)
    }

    /// Look up an `IpAddr` (IPv4 or IPv6) with **zero heap allocations**.
    pub fn lookup(&self, ip: IpAddr) -> Option<GeoIpRecord<'_>> {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let start = if self.ip_version == 6 {
                    self.ipv4_start_node
                } else {
                    0
                };
                self.walk_tree(start, &v4.octets())
            }
            IpAddr::V6(v6) => {
                if self.ip_version != 6 {
                    let v4 = v6.to_ipv4_mapped()?;
                    return self.walk_tree(0, &v4.octets());
                }
                self.walk_tree(0, &v6.octets())
            }
        }
    }

    /// Parse an ASCII IP address string and look it up in the MMDB.
    pub fn lookup_str(&self, ip_bytes: &[u8]) -> Option<GeoIpRecord<'_>> {
        let s = std::str::from_utf8(ip_bytes).ok()?;
        let ip: IpAddr = s.trim().parse().ok()?;
        self.lookup(ip)
    }

    fn walk_tree(&self, mut node: u32, addr_bytes: &[u8]) -> Option<GeoIpRecord<'_>> {
        for &byte in addr_bytes {
            for bit in (0..8).rev() {
                if node >= self.node_count {
                    break;
                }
                let right = ((byte >> bit) & 1) == 1;
                node = self.read_node_record(node, right);
            }
        }
        if node <= self.node_count {
            return None;
        }
        let offset = (node - self.node_count) as usize;
        let offset = offset.checked_sub(MMDB_DATA_SEPARATOR_LEN)?;
        let abs = self.data_start.checked_add(offset)?;
        if abs >= self.data.len() {
            return None;
        }
        let mut rec = GeoIpRecord::default();
        let mut pos = abs;
        self.decode_geo_root(&mut pos, &mut rec, 0).ok()?;
        Some(rec)
    }

    #[inline]
    fn read_node_record(&self, node: u32, right: bool) -> u32 {
        let base = (node as usize) * (usize::from(self.record_size) / 4);
        match self.record_size {
            24 => {
                let off = if right { base + 3 } else { base };
                u32::from_be_bytes([0, self.data[off], self.data[off + 1], self.data[off + 2]])
            }
            28 => {
                let mid = self.data[base + 3];
                if right {
                    let hi = u32::from(mid & 0x0F);
                    (hi << 24)
                        | u32::from_be_bytes([
                            0,
                            self.data[base + 4],
                            self.data[base + 5],
                            self.data[base + 6],
                        ])
                } else {
                    let hi = u32::from(mid >> 4);
                    (hi << 24)
                        | u32::from_be_bytes([
                            0,
                            self.data[base],
                            self.data[base + 1],
                            self.data[base + 2],
                        ])
                }
            }
            32 => {
                let off = if right { base + 4 } else { base };
                u32::from_be_bytes([
                    self.data[off],
                    self.data[off + 1],
                    self.data[off + 2],
                    self.data[off + 3],
                ])
            }
            _ => self.node_count,
        }
    }

    fn resolve_mmdb_map(
        &self,
        pos: &mut usize,
        depth: usize,
    ) -> Result<Option<(usize, usize)>, LookupError> {
        let mut d = depth;
        let mut cur = *pos;
        let mut followed_ptr = false;
        loop {
            if d > MMDB_MAX_DEPTH {
                return Err(LookupError::InvalidMmdb(
                    "pointer depth exceeded".to_owned(),
                ));
            }
            let (kind, size) = decode_mmdb_ctrl(&self.data, &mut cur)?;
            if kind == 1 {
                if !followed_ptr {
                    *pos = cur;
                    followed_ptr = true;
                }
                cur = self.data_start.saturating_add(size);
                d += 1;
                continue;
            }
            if !followed_ptr {
                *pos = cur;
            }
            if kind != 7 {
                return Ok(None);
            }
            return Ok(Some((cur, size)));
        }
    }

    fn decode_geo_root<'a>(
        &'a self,
        pos: &mut usize,
        rec: &mut GeoIpRecord<'a>,
        depth: usize,
    ) -> Result<(), LookupError> {
        let Some((mut cur, size)) = self.resolve_mmdb_map(pos, depth)? else {
            return Ok(());
        };
        let in_place = cur == *pos;
        for _ in 0..size {
            let key = decode_mmdb_utf8(&self.data, self.data_start, &mut cur)?;
            match key {
                b"country" => self.decode_country_map(&mut cur, rec, depth + 1)?,
                b"city" => self.decode_city_map(&mut cur, rec, depth + 1)?,
                b"location" => self.decode_location_map(&mut cur, rec, depth + 1)?,
                b"autonomous_system_number" => {
                    if let Ok(n) = decode_mmdb_uint(&self.data, self.data_start, &mut cur) {
                        rec.asn = u32::try_from(n).ok();
                    }
                }
                b"autonomous_system_organization" => {
                    if let Ok(org) = decode_mmdb_utf8(&self.data, self.data_start, &mut cur) {
                        rec.as_org = Some(org);
                    }
                }
                _ => skip_mmdb_value(&self.data, &mut cur, depth + 1)?,
            }
        }
        if in_place {
            *pos = cur;
        }
        Ok(())
    }

    fn decode_country_map<'a>(
        &'a self,
        pos: &mut usize,
        rec: &mut GeoIpRecord<'a>,
        depth: usize,
    ) -> Result<(), LookupError> {
        let Some((mut cur, size)) = self.resolve_mmdb_map(pos, depth)? else {
            return Ok(());
        };
        let in_place = cur == *pos;
        for _ in 0..size {
            let key = decode_mmdb_utf8(&self.data, self.data_start, &mut cur)?;
            match key {
                b"iso_code" => {
                    rec.country_iso = decode_mmdb_utf8(&self.data, self.data_start, &mut cur).ok();
                }
                b"names" => {
                    rec.country_name = self.decode_en_name_map(&mut cur, depth + 1)?;
                }
                _ => skip_mmdb_value(&self.data, &mut cur, depth + 1)?,
            }
        }
        if in_place {
            *pos = cur;
        }
        Ok(())
    }

    fn decode_city_map<'a>(
        &'a self,
        pos: &mut usize,
        rec: &mut GeoIpRecord<'a>,
        depth: usize,
    ) -> Result<(), LookupError> {
        let Some((mut cur, size)) = self.resolve_mmdb_map(pos, depth)? else {
            return Ok(());
        };
        let in_place = cur == *pos;
        for _ in 0..size {
            let key = decode_mmdb_utf8(&self.data, self.data_start, &mut cur)?;
            if key == b"names" {
                rec.city = self.decode_en_name_map(&mut cur, depth + 1)?;
            } else {
                skip_mmdb_value(&self.data, &mut cur, depth + 1)?;
            }
        }
        if in_place {
            *pos = cur;
        }
        Ok(())
    }

    fn decode_en_name_map<'a>(
        &'a self,
        pos: &mut usize,
        depth: usize,
    ) -> Result<Option<&'a [u8]>, LookupError> {
        let Some((mut cur, size)) = self.resolve_mmdb_map(pos, depth)? else {
            return Ok(None);
        };
        let in_place = cur == *pos;
        let mut en = None;
        for _ in 0..size {
            let lang = decode_mmdb_utf8(&self.data, self.data_start, &mut cur)?;
            if lang == b"en" {
                en = decode_mmdb_utf8(&self.data, self.data_start, &mut cur).ok();
            } else {
                skip_mmdb_value(&self.data, &mut cur, depth + 1)?;
            }
        }
        if in_place {
            *pos = cur;
        }
        Ok(en)
    }

    fn decode_location_map(
        &self,
        pos: &mut usize,
        rec: &mut GeoIpRecord<'_>,
        depth: usize,
    ) -> Result<(), LookupError> {
        let Some((mut cur, size)) = self.resolve_mmdb_map(pos, depth)? else {
            return Ok(());
        };
        let in_place = cur == *pos;
        for _ in 0..size {
            let key = decode_mmdb_utf8(&self.data, self.data_start, &mut cur)?;
            match key {
                b"latitude" => {
                    rec.latitude = decode_mmdb_f64(&self.data, self.data_start, &mut cur).ok();
                }
                b"longitude" => {
                    rec.longitude = decode_mmdb_f64(&self.data, self.data_start, &mut cur).ok();
                }
                _ => skip_mmdb_value(&self.data, &mut cur, depth + 1)?,
            }
        }
        if in_place {
            *pos = cur;
        }
        Ok(())
    }
}

fn decode_mmdb_ctrl(buf: &[u8], pos: &mut usize) -> Result<(u8, usize), LookupError> {
    let ctrl = *buf
        .get(*pos)
        .ok_or_else(|| LookupError::InvalidMmdb("unexpected EOF in control byte".to_owned()))?;
    *pos += 1;
    let mut kind = ctrl >> 5;
    if kind == 1 {
        // Pointer: bits 3..4 encode pointer size (0..=3), bits 0..2 are top bits for sizes 0..=2.
        let psize = (ctrl >> 3) & 0x03;
        let low3 = usize::from(ctrl & 0x07);
        let ptr = match psize {
            0 => {
                let b0 = usize::from(*buf.get(*pos).ok_or_else(|| {
                    LookupError::InvalidMmdb("truncated 2-byte pointer".to_owned())
                })?);
                *pos += 1;
                (low3 << 8) | b0
            }
            1 => {
                let s = buf.get(*pos..*pos + 2).ok_or_else(|| {
                    LookupError::InvalidMmdb("truncated 3-byte pointer".to_owned())
                })?;
                *pos += 2;
                ((low3 << 16) | (usize::from(s[0]) << 8) | usize::from(s[1])) + 2048
            }
            2 => {
                let s = buf.get(*pos..*pos + 3).ok_or_else(|| {
                    LookupError::InvalidMmdb("truncated 4-byte pointer".to_owned())
                })?;
                *pos += 3;
                ((low3 << 24)
                    | (usize::from(s[0]) << 16)
                    | (usize::from(s[1]) << 8)
                    | usize::from(s[2]))
                    + 526_336
            }
            _ => {
                let s = buf.get(*pos..*pos + 4).ok_or_else(|| {
                    LookupError::InvalidMmdb("truncated 5-byte pointer".to_owned())
                })?;
                *pos += 4;
                u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as usize
            }
        };
        return Ok((1, ptr));
    }

    if kind == 0 {
        let ext = *buf
            .get(*pos)
            .ok_or_else(|| LookupError::InvalidMmdb("truncated extended type".to_owned()))?;
        *pos += 1;
        kind = ext.saturating_add(7);
    }

    let raw_size = usize::from(ctrl & 0x1F);
    let size = match raw_size {
        0..=28 => raw_size,
        29 => {
            let b0 = usize::from(
                *buf.get(*pos)
                    .ok_or_else(|| LookupError::InvalidMmdb("truncated size 29".to_owned()))?,
            );
            *pos += 1;
            29 + b0
        }
        30 => {
            let s = buf
                .get(*pos..*pos + 2)
                .ok_or_else(|| LookupError::InvalidMmdb("truncated size 30".to_owned()))?;
            *pos += 2;
            285 + ((usize::from(s[0]) << 8) | usize::from(s[1]))
        }
        _ => {
            let s = buf
                .get(*pos..*pos + 3)
                .ok_or_else(|| LookupError::InvalidMmdb("truncated size 31".to_owned()))?;
            *pos += 3;
            65_821 + ((usize::from(s[0]) << 16) | (usize::from(s[1]) << 8) | usize::from(s[2]))
        }
    };
    Ok((kind, size))
}

/// The kind and the bytes of a text or a number at `pos`, or of the one that it points to.
fn decode_mmdb_scalar<'a>(
    buf: &'a [u8],
    data_start: usize,
    pos: &mut usize,
) -> Result<(u8, &'a [u8]), LookupError> {
    let (mut kind, mut size) = decode_mmdb_ctrl(buf, pos)?;
    let mut at = *pos;
    let is_pointer = kind == 1;
    if is_pointer {
        // (what a pointer points to is never one, so a damaged file cannot go in circles)
        at = data_start.saturating_add(size);
        (kind, size) = decode_mmdb_ctrl(buf, &mut at)?;
    }
    if !matches!(kind, 2 | 3 | 5 | 6 | 9 | 15) {
        let message = format!("expected a text or a number, got type {kind}");
        return Err(LookupError::InvalidMmdb(message));
    }
    let bytes = at.checked_add(size).and_then(|end| buf.get(at..end));
    let bytes = bytes.ok_or_else(|| LookupError::InvalidMmdb("truncated value".to_owned()))?;
    if !is_pointer {
        *pos = at + size;
    }
    Ok((kind, bytes))
}

fn decode_mmdb_utf8<'a>(
    buf: &'a [u8],
    data_start: usize,
    pos: &mut usize,
) -> Result<&'a [u8], LookupError> {
    match decode_mmdb_scalar(buf, data_start, pos)? {
        (2, text) => Ok(text),
        (kind, _) => Err(LookupError::InvalidMmdb(format!(
            "expected utf8, got {kind}"
        ))),
    }
}

fn decode_mmdb_uint(buf: &[u8], data_start: usize, pos: &mut usize) -> Result<u64, LookupError> {
    match decode_mmdb_scalar(buf, data_start, pos)? {
        (5 | 6 | 9, bytes) if bytes.len() <= 8 => {
            Ok(bytes.iter().fold(0, |v, b| (v << 8) | u64::from(*b)))
        }
        (kind, bytes) => Err(LookupError::InvalidMmdb(format!(
            "expected uint, got type {kind} size {}",
            bytes.len()
        ))),
    }
}

fn decode_mmdb_f64(buf: &[u8], data_start: usize, pos: &mut usize) -> Result<f64, LookupError> {
    let (kind, bytes) = decode_mmdb_scalar(buf, data_start, pos)?;
    let number = match kind {
        3 => bytes.try_into().ok().map(f64::from_be_bytes),
        15 => bytes.try_into().ok().map(f32::from_be_bytes).map(f64::from),
        _ => None,
    };
    number.ok_or_else(|| LookupError::InvalidMmdb(format!("expected float/double, got {kind}")))
}

fn skip_mmdb_value(buf: &[u8], pos: &mut usize, depth: usize) -> Result<(), LookupError> {
    if depth > MMDB_MAX_DEPTH {
        return Err(LookupError::InvalidMmdb("skip depth exceeded".to_owned()));
    }
    let (kind, size) = decode_mmdb_ctrl(buf, pos)?;
    match kind {
        1 | 14 => Ok(()), // pointer payload already consumed; boolean size holds value 0/1
        7 => {
            for _ in 0..size {
                skip_mmdb_value(buf, pos, depth + 1)?;
                skip_mmdb_value(buf, pos, depth + 1)?;
            }
            Ok(())
        }
        11 => {
            for _ in 0..size {
                skip_mmdb_value(buf, pos, depth + 1)?;
            }
            Ok(())
        }
        _ => {
            let next = pos.saturating_add(size);
            if next > buf.len() {
                return Err(LookupError::InvalidMmdb(
                    "truncated scalar payload".to_owned(),
                ));
            }
            *pos = next;
            Ok(())
        }
    }
}

// ============================================================================
// 3. Threat-Intel IOC CIDR Prefix & Domain Suffix Matcher (0-Alloc)
// ============================================================================

/// Matched threat-intelligence IOC metadata referencing flat arena slices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IocMatch<'a> {
    pub indicator: &'a [u8],
    pub severity: &'a [u8],
    pub category: &'a [u8],
}

#[derive(Debug, Clone, Copy)]
struct IocMeta {
    indicator: ByteRange,
    severity: ByteRange,
    category: ByteRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct V4CidrEntry {
    prefix_len: u8,
    network: u32,
    meta_idx: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct V6CidrEntry {
    prefix_len: u8,
    network: u128,
    meta_idx: u32,
}

/// Lock-free Threat-Intel IOC matcher supporting IPv4/IPv6 longest-prefix CIDRs and
/// exact/subdomain domain suffix matching with zero heap allocations on hot lookup.
#[derive(Debug, Clone, Default)]
pub struct IocTable {
    arena: Vec<u8>,
    metas: Vec<IocMeta>,
    v4_cidrs: Vec<V4CidrEntry>,
    v4_prefix_mask: u64, // bit p set => at least one IPv4 entry has prefix_len == p (0..=32)
    v6_cidrs: Vec<V6CidrEntry>,
    v6_prefixes: Vec<u8>, // distinct present IPv6 prefix lengths sorted descending
    domain_slots: Vec<u32>,
    domain_mask: usize,
    domain_count: usize,
}

impl IocTable {
    /// Load an IOC feed (`indicator,severity,category` CSV lines) from disk.
    ///
    /// # Errors
    /// Returns [`LookupError::Io`] on read failure.
    pub fn from_file(path: &Path) -> Result<Self, LookupError> {
        let raw = fs::read(path).map_err(|err| LookupError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        })?;
        Ok(Self::from_feed_bytes(&raw))
    }

    /// Parse an IOC feed (`indicator[,severity[,category]]`, ignoring `#` comments & header).
    pub fn from_feed_bytes(raw: &[u8]) -> Self {
        let mut arena = Vec::with_capacity(raw.len());
        let mut metas = Vec::new();
        let mut v4_cidrs = Vec::new();
        let mut v4_prefix_mask = 0u64;
        let mut v6_cidrs = Vec::new();
        let mut domain_entries: Vec<(ByteRange, u32)> = Vec::new();

        for line in raw.split(|&b| b == b'\n').map(trim_cr) {
            let trimmed = trim_ws(line);
            if trimmed.is_empty() || trimmed.starts_with(b"#") {
                continue;
            }
            let mut parts = trimmed.splitn(3, |&b| b == b',');
            let ind_raw = trim_ws(parts.next().unwrap_or(b""));
            if ind_raw.is_empty() || ind_raw.eq_ignore_ascii_case(b"indicator") {
                continue;
            }
            let sev_raw = trim_ws(parts.next().unwrap_or(b"high"));
            let cat_raw = trim_ws(parts.next().unwrap_or(b"ioc"));

            let meta_idx = u32::try_from(metas.len()).unwrap_or(u32::MAX);
            let ind_r = push_arena(&mut arena, ind_raw);
            let sev_r = push_arena(
                &mut arena,
                if sev_raw.is_empty() { b"high" } else { sev_raw },
            );
            let cat_r = push_arena(
                &mut arena,
                if cat_raw.is_empty() { b"ioc" } else { cat_raw },
            );
            metas.push(IocMeta {
                indicator: ind_r,
                severity: sev_r,
                category: cat_r,
            });

            if let Ok(ind_str) = std::str::from_utf8(ind_raw) {
                if let Some((net, pfx)) = parse_v4_cidr(ind_str) {
                    v4_cidrs.push(V4CidrEntry {
                        prefix_len: pfx,
                        network: net,
                        meta_idx,
                    });
                    v4_prefix_mask |= 1u64 << u32::from(pfx);
                    continue;
                }
                if let Some((net, pfx)) = parse_v6_cidr(ind_str) {
                    v6_cidrs.push(V6CidrEntry {
                        prefix_len: pfx,
                        network: net,
                        meta_idx,
                    });
                    continue;
                }
            }

            // Otherwise treat as lowercase domain indicator.
            let dom_start = u32::try_from(arena.len()).unwrap_or(u32::MAX);
            for &b in ind_raw.strip_prefix(b".").unwrap_or(ind_raw) {
                arena.push(b.to_ascii_lowercase());
            }
            let dom_end = u32::try_from(arena.len()).unwrap_or(u32::MAX);
            let dom_r = ByteRange {
                start: dom_start,
                len: dom_end.saturating_sub(dom_start),
            };
            if !dom_r.is_empty() {
                domain_entries.push((dom_r, meta_idx));
            }
        }

        v4_cidrs.sort_unstable_by_key(|e| (e.prefix_len, e.network));
        v6_cidrs.sort_unstable_by_key(|e| (e.prefix_len, e.network));

        let mut v6_prefixes: Vec<u8> = v6_cidrs.iter().map(|e| e.prefix_len).collect();
        v6_prefixes.sort_unstable_by(|a, b| b.cmp(a));
        v6_prefixes.dedup();

        let (domain_slots, domain_mask, domain_count) =
            build_domain_index(&arena, &mut metas, domain_entries);

        Self {
            arena,
            metas,
            v4_cidrs,
            v4_prefix_mask,
            v6_cidrs,
            v6_prefixes,
            domain_slots,
            domain_mask,
            domain_count,
        }
    }

    /// Longest-prefix IPv4/IPv6 CIDR match with **zero heap allocations**.
    pub fn match_ip(&self, ip: IpAddr) -> Option<IocMatch<'_>> {
        // (`::ffff:192.0.2.1` is the address 192.0.2.1)
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                if self.v4_cidrs.is_empty() {
                    return None;
                }
                let addr = u32::from(v4);
                for pfx in (0u8..=32).rev() {
                    if (self.v4_prefix_mask & (1u64 << u32::from(pfx))) == 0 {
                        continue;
                    }
                    let mask = v4_mask(pfx);
                    let net = addr & mask;
                    if let Ok(pos) = self
                        .v4_cidrs
                        .binary_search_by_key(&(pfx, net), |e| (e.prefix_len, e.network))
                    {
                        return Some(self.meta_view(self.v4_cidrs[pos].meta_idx));
                    }
                }
                None
            }
            IpAddr::V6(v6) => {
                if self.v6_cidrs.is_empty() {
                    return None;
                }
                let addr = u128::from(v6);
                for &pfx in &self.v6_prefixes {
                    let mask = v6_mask(pfx);
                    let net = addr & mask;
                    if let Ok(pos) = self
                        .v6_cidrs
                        .binary_search_by_key(&(pfx, net), |e| (e.prefix_len, e.network))
                    {
                        return Some(self.meta_view(self.v6_cidrs[pos].meta_idx));
                    }
                }
                None
            }
        }
    }

    /// Exact or parent-suffix domain match (e.g. `c2.evil.com` matches `evil.com`), **0 allocs**.
    pub fn match_domain(&self, raw_domain: &[u8]) -> Option<IocMatch<'_>> {
        if self.domain_count == 0 || raw_domain.is_empty() || raw_domain.len() > 255 {
            return None;
        }
        let mut lower = [0u8; 256];
        let trimmed = raw_domain.strip_suffix(b".").unwrap_or(raw_domain);
        let len = trimmed.len();
        for (dst, &b) in lower[..len].iter_mut().zip(trimmed) {
            *dst = b.to_ascii_lowercase();
        }
        let mut candidate = &lower[..len];
        loop {
            if let Some(m) = self.find_domain_exact(candidate) {
                return Some(m);
            }
            let dot = memchr(b'.', candidate)?;
            candidate = &candidate[dot + 1..];
            if candidate.is_empty() {
                return None;
            }
        }
    }

    /// Match either an ASCII IP address or domain indicator with zero allocations.
    pub fn match_indicator(&self, raw: &[u8]) -> Option<IocMatch<'_>> {
        if let Ok(s) = std::str::from_utf8(raw)
            && let Ok(ip) = s.trim().parse::<IpAddr>()
        {
            return self.match_ip(ip);
        }
        self.match_domain(raw)
    }

    fn find_domain_exact(&self, key: &[u8]) -> Option<IocMatch<'_>> {
        let mut slot = fnv1a_slot(key, self.domain_mask);
        loop {
            let m_idx = self.domain_slots[slot];
            if m_idx == EMPTY_SLOT {
                return None;
            }
            let meta = self.metas[m_idx as usize];
            if meta.indicator.as_slice(&self.arena) == key {
                return Some(self.meta_view(m_idx));
            }
            slot = (slot + 1) & self.domain_mask;
        }
    }

    #[inline]
    fn meta_view(&self, idx: u32) -> IocMatch<'_> {
        let m = self.metas[idx as usize];
        IocMatch {
            indicator: m.indicator.as_slice(&self.arena),
            severity: m.severity.as_slice(&self.arena),
            category: m.category.as_slice(&self.arena),
        }
    }
}

// ============================================================================
// 4. Bounded In-Memory TTL Cache (Fixed Memory Ceiling)
// ============================================================================

#[derive(Debug, Clone)]
struct CacheEntry {
    key: Vec<u8>,
    value: Vec<u8>,
    expires_at_ns: u64,
}

/// Fixed-capacity TTL cache for optional external enrichment metadata (never grows past `cap`).
#[derive(Debug, Clone)]
pub struct BoundedTtlCache {
    cap: usize,
    ttl_ns: u64,
    entries: Vec<CacheEntry>,
    next_evict: usize,
}

impl BoundedTtlCache {
    /// Create a bounded TTL cache holding at most `cap` entries (`cap >= 1`).
    pub fn new(cap: usize, ttl_ns: u64) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            ttl_ns,
            entries: Vec::with_capacity(cap.min(1024)),
            next_evict: 0,
        }
    }

    /// Look up `key` if present and not expired at `now_ns`.
    pub fn get(&self, key: &[u8], now_ns: u64) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|e| e.key.as_slice() == key && now_ns < e.expires_at_ns)
            .map(|e| e.value.as_slice())
    }

    /// Insert or refresh `key -> value`, evicting deterministically if at capacity.
    pub fn put(&mut self, key: &[u8], value: &[u8], now_ns: u64) {
        let exp = now_ns.saturating_add(self.ttl_ns);
        if let Some(existing) = self.entries.iter_mut().find(|e| e.key.as_slice() == key) {
            existing.value.clear();
            existing.value.extend_from_slice(value);
            existing.expires_at_ns = exp;
            return;
        }
        if self.entries.len() < self.cap {
            self.entries.push(CacheEntry {
                key: key.to_vec(),
                value: value.to_vec(),
                expires_at_ns: exp,
            });
        } else {
            let slot = self.next_evict % self.cap;
            self.next_evict = self.next_evict.wrapping_add(1);
            let e = &mut self.entries[slot];
            e.key.clear();
            e.key.extend_from_slice(key);
            e.value.clear();
            e.value.extend_from_slice(value);
            e.expires_at_ns = exp;
        }
    }

    /// Current entry count (`<= cap`).
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when cache holds zero entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ============================================================================
// 5. Unified Lookup Registry (Hot-Reloadable Snapshot)
// ============================================================================

/// Immutable compiled registry of CSV tables, `GeoIP2` MMDB readers, IOC feeds,
/// Kubernetes pod index snapshots, and cloud instance metadata.
#[derive(Debug, Default)]
pub struct LookupRegistry {
    pub geoip_city: Option<MmdbReader>,
    pub geoip_asn: Option<MmdbReader>,
    pub csv_tables: BTreeMap<String, CsvLookupTable>,
    pub ioc_tables: BTreeMap<String, IocTable>,
    pub k8s_pods: Option<Arc<K8sPodIndex>>,
    k8s_pods_rx: Option<watch::Receiver<Arc<K8sPodIndex>>>,
    _k8s_shutdown_tx: Option<watch::Sender<bool>>,
    pub cloud_meta: Option<CloudMetadata>,
    cloud_meta_rx: Option<watch::Receiver<Option<CloudMetadata>>>,
    pub async_enrich: Option<AsyncEnrichRegistry>,
    metrics: LookupMetrics,
}

impl LookupRegistry {
    /// Load all configured CSV tables, `MaxMind` MMDB databases, IOC feeds,
    /// Kubernetes pod metadata, and cloud instance metadata.
    ///
    /// # Errors
    /// Returns [`LookupError`] if any configured file is unreadable or malformed.
    pub fn load(cfg: &LookupsConfig) -> Result<Self, LookupError> {
        let geoip_city = if cfg.geoip_city_mmdb.trim().is_empty() {
            None
        } else {
            Some(MmdbReader::from_file(Path::new(
                cfg.geoip_city_mmdb.trim(),
            ))?)
        };
        let geoip_asn = if cfg.geoip_asn_mmdb.trim().is_empty() {
            None
        } else {
            Some(MmdbReader::from_file(Path::new(cfg.geoip_asn_mmdb.trim()))?)
        };
        let mut csv_tables = BTreeMap::new();
        for c in &cfg.csv {
            let delim = u8::try_from(c.delimiter).unwrap_or(b',');
            let tbl = CsvLookupTable::from_file(&c.name, Path::new(&c.path), &c.key_column, delim)?;
            csv_tables.insert(c.name.clone(), tbl);
        }
        let mut ioc_tables = BTreeMap::new();
        for i in &cfg.ioc {
            let tbl = IocTable::from_file(Path::new(&i.path))?;
            ioc_tables.insert(i.name.clone(), tbl);
        }

        let mut k8s_pods = None;
        let mut k8s_pods_rx = None;
        let mut k8s_shutdown_tx = None;
        if cfg.k8s.enabled {
            let initial = if cfg.k8s.static_pods_path.trim().is_empty() {
                Arc::new(K8sPodIndex::empty())
            } else {
                let p = Path::new(cfg.k8s.static_pods_path.trim());
                Arc::new(
                    K8sPodIndex::from_file(p).map_err(|message| LookupError::Io {
                        path: p.display().to_string(),
                        message,
                    })?,
                )
            };
            k8s_pods = Some(Arc::clone(&initial));
            if cfg.k8s.static_pods_path.trim().is_empty()
                && tokio::runtime::Handle::try_current().is_ok()
            {
                let (stx, srx) = watch::channel(false);
                let (rx, _handle) = spawn_k8s_pod_poller(cfg.k8s.clone(), initial, srx);
                k8s_pods_rx = Some(rx);
                k8s_shutdown_tx = Some(stx);
            }
        }

        let mut cloud_meta = None;
        let mut cloud_meta_rx = None;
        if cfg.cloud_meta.enabled {
            let static_meta = CloudMetadata::from_config_static(&cfg.cloud_meta);
            let is_static_only = cfg
                .cloud_meta
                .provider
                .trim()
                .eq_ignore_ascii_case("static");
            if static_meta.is_populated() || is_static_only {
                cloud_meta = Some(static_meta);
            } else if tokio::runtime::Handle::try_current().is_ok() {
                let (tx, rx) = watch::channel(None);
                let meta_cfg = cfg.cloud_meta.clone();
                tokio::spawn(async move {
                    if let Ok(discovered) = fetch_cloud_metadata_once(&meta_cfg).await {
                        let _ = tx.send(Some(discovered));
                    }
                });
                cloud_meta_rx = Some(rx);
            }
        }

        let async_enrich = if cfg.redis.is_empty() && cfg.http.is_empty() {
            None
        } else {
            Some(
                AsyncEnrichRegistry::new(&cfg.redis, &cfg.http)
                    .map_err(LookupError::InvalidAsyncEnrich)?,
            )
        };

        Ok(Self {
            geoip_city,
            geoip_asn,
            csv_tables,
            ioc_tables,
            k8s_pods,
            k8s_pods_rx,
            _k8s_shutdown_tx: k8s_shutdown_tx,
            cloud_meta,
            cloud_meta_rx,
            async_enrich,
            metrics: LookupMetrics::default(),
        })
    }

    /// Access lock-free lookup metrics.
    #[inline]
    pub const fn metrics(&self) -> &LookupMetrics {
        &self.metrics
    }

    /// Snapshot currently indexed Kubernetes pod records (live poller or static snapshot).
    pub fn k8s_pod_records(&self) -> Vec<crate::k8s_enrich::K8sPodRecord> {
        if let Some(ref rx) = self.k8s_pods_rx {
            return rx.borrow().records().to_vec();
        }
        if let Some(ref idx) = self.k8s_pods {
            return idx.records().to_vec();
        }
        Vec::new()
    }

    /// Render both static lookup and async Redis/HTTP enrichment metrics in Prometheus format.
    pub fn render_prometheus(&self, out: &mut String) {
        self.metrics.render_prometheus(out);
        if let Some(ref ae) = self.async_enrich {
            ae.metrics().render_prometheus(out);
        }
    }

    /// Enrich `event_idx` from a named CSV table (0 allocs).
    pub fn enrich_csv(
        &self,
        table_name: &str,
        tape: &mut EventTape,
        event_idx: usize,
        match_field: &[u8],
        prefix: &[u8],
    ) -> bool {
        let Some(tbl) = self.csv_tables.get(table_name) else {
            return false;
        };
        if tbl.enrich_event(tape, event_idx, match_field, prefix) {
            self.metrics.csv_hits.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            self.metrics.csv_misses.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Enrich `event_idx` with `GeoIP2` city/country/coordinates & ASN fields from `ip_field`.
    pub fn enrich_geoip(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        ip_field: &[u8],
        prefix: &[u8],
    ) -> bool {
        if self.geoip_city.is_none() && self.geoip_asn.is_none() {
            return false;
        }
        let Some(ip) = tape
            .get_str(event_idx, ip_field)
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        else {
            self.metrics.geoip_misses.fetch_add(1, Ordering::Relaxed);
            return false;
        };

        let mut matched = false;
        if let Some(ref city_db) = self.geoip_city
            && let Some(rec) = city_db.lookup(ip)
        {
            apply_geoip_record(tape, event_idx, prefix, &rec);
            matched = true;
        }
        if let Some(ref asn_db) = self.geoip_asn
            && let Some(rec) = asn_db.lookup(ip)
        {
            apply_geoip_record(tape, event_idx, prefix, &rec);
            matched = true;
        }
        if matched {
            self.metrics.geoip_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.metrics.geoip_misses.fetch_add(1, Ordering::Relaxed);
        }
        matched
    }

    /// Enrich `event_idx` with Threat-Intel IOC match metadata from `table_name`.
    pub fn enrich_ioc(
        &self,
        table_name: &str,
        tape: &mut EventTape,
        event_idx: usize,
        field: &[u8],
    ) -> bool {
        let Some(tbl) = self.ioc_tables.get(table_name) else {
            return false;
        };
        let Some(hit) = tape
            .get_str(event_idx, field)
            .and_then(|v| tbl.match_indicator(v))
        else {
            return false;
        };
        let _ = tape.set_field(event_idx, b"threat.matched", FieldValue::Bool(true));
        let _ = tape.set_str(event_idx, b"threat.indicator", hit.indicator);
        let _ = tape.set_str(event_idx, b"threat.severity", hit.severity);
        let _ = tape.set_str(event_idx, b"threat.category", hit.category);
        self.metrics.ioc_hits.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Enrich `event_idx` with Kubernetes Pod & Namespace metadata from the active snapshot.
    #[allow(clippy::too_many_arguments)]
    pub fn enrich_k8s(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        ip_field: &str,
        pod_field: &str,
        ns_field: &str,
        prefix: &str,
        include_labels: &[String],
    ) -> bool {
        let matched = if let Some(ref rx) = self.k8s_pods_rx {
            let snap = rx.borrow().clone();
            snap.enrich_event(
                tape,
                event_idx,
                ip_field,
                pod_field,
                ns_field,
                prefix,
                include_labels,
            )
        } else if let Some(ref pods) = self.k8s_pods {
            pods.enrich_event(
                tape,
                event_idx,
                ip_field,
                pod_field,
                ns_field,
                prefix,
                include_labels,
            )
        } else {
            return false;
        };
        if matched {
            self.metrics.k8s_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.metrics.k8s_misses.fetch_add(1, Ordering::Relaxed);
        }
        matched
    }

    /// Enrich `event_idx` with cached cloud instance metadata (`AWS` / `GCP` / `Azure` / static).
    pub fn enrich_cloud_meta(&self, tape: &mut EventTape, event_idx: usize, prefix: &str) -> bool {
        let matched = if let Some(ref meta) = self.cloud_meta {
            meta.enrich_event(tape, event_idx, prefix)
        } else if let Some(ref rx) = self.cloud_meta_rx {
            let guard = rx.borrow();
            guard
                .as_ref()
                .is_some_and(|meta| meta.enrich_event(tape, event_idx, prefix))
        } else {
            false
        };
        if matched {
            self.metrics.cloud_meta_hits.fetch_add(1, Ordering::Relaxed);
        }
        matched
    }

    /// Non-blocking hot-path Redis enrichment lookup backed by bounded TTL cache & circuit breaker.
    pub fn enrich_redis(
        &self,
        conn: &str,
        tape: &mut EventTape,
        event_idx: usize,
        key_field: &[u8],
        prefix: &str,
        now_ms: u64,
    ) -> bool {
        let Some(ref ae) = self.async_enrich else {
            return false;
        };
        let Some(key) = tape
            .text_of(event_idx, key_field)
            .and_then(|key| String::from_utf8(key.into_owned()).ok())
        else {
            return false;
        };
        ae.enrich_redis_cached(conn, tape, event_idx, &key, prefix, now_ms) > 0
    }

    /// Non-blocking hot-path HTTP JSON enrichment lookup backed by bounded TTL cache & circuit breaker.
    pub fn enrich_http(
        &self,
        conn: &str,
        tape: &mut EventTape,
        event_idx: usize,
        key_field: &[u8],
        prefix: &str,
        now_ms: u64,
    ) -> bool {
        let Some(ref ae) = self.async_enrich else {
            return false;
        };
        let Some(key) = tape
            .text_of(event_idx, key_field)
            .and_then(|key| String::from_utf8(key.into_owned()).ok())
        else {
            return false;
        };
        ae.enrich_http_cached(conn, tape, event_idx, &key, prefix, now_ms) > 0
    }
}

fn apply_geoip_record(
    tape: &mut EventTape,
    event_idx: usize,
    prefix: &[u8],
    rec: &GeoIpRecord<'_>,
) {
    let mut kbuf = [0u8; 128];
    let p_len = prefix.len().min(64);
    kbuf[..p_len].copy_from_slice(&prefix[..p_len]);

    let mut set_s = |suffix: &[u8], val: &[u8]| {
        let total = p_len + suffix.len();
        if total <= kbuf.len() {
            kbuf[p_len..total].copy_from_slice(suffix);
            let _ = tape.set_str(event_idx, &kbuf[..total], val);
        }
    };
    if let Some(iso) = rec.country_iso {
        set_s(b"country_iso", iso);
    }
    if let Some(name) = rec.country_name {
        set_s(b"country_name", name);
    }
    if let Some(city) = rec.city {
        set_s(b"city", city);
    }
    if let Some(org) = rec.as_org {
        set_s(b"as_org", org);
    }
    if let Some(lat) = rec.latitude {
        let total = p_len + b"latitude".len();
        if total <= kbuf.len() {
            kbuf[p_len..total].copy_from_slice(b"latitude");
            let _ = tape.set_field(event_idx, &kbuf[..total], FieldValue::Float(lat));
        }
    }
    if let Some(lon) = rec.longitude {
        let total = p_len + b"longitude".len();
        if total <= kbuf.len() {
            kbuf[p_len..total].copy_from_slice(b"longitude");
            let _ = tape.set_field(event_idx, &kbuf[..total], FieldValue::Float(lon));
        }
    }
    if let Some(asn) = rec.asn {
        let total = p_len + b"asn".len();
        if total <= kbuf.len() {
            kbuf[p_len..total].copy_from_slice(b"asn");
            let _ = tape.set_field(event_idx, &kbuf[..total], FieldValue::Int(i64::from(asn)));
        }
    }
}

// ============================================================================
// Internal Helpers (Hash, CIDR, Byte Slices)
// ============================================================================

#[inline]
fn fnv1a_hash(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn fnv1a_slot(bytes: &[u8], mask: usize) -> usize {
    (fnv1a_hash(bytes) as usize) & mask
}

fn build_domain_index(
    arena: &[u8],
    metas: &mut [IocMeta],
    domain_entries: Vec<(ByteRange, u32)>,
) -> (Vec<u32>, usize, usize) {
    let dom_cap = (domain_entries.len().saturating_mul(2).max(16)).next_power_of_two();
    let dom_mask = dom_cap - 1;
    let mut dedup_slots = vec![EMPTY_SLOT; dom_cap];
    let mut domain_keys: Vec<(ByteRange, u32)> = Vec::with_capacity(domain_entries.len());
    for (dom_r, m_idx) in domain_entries {
        let key = dom_r.as_slice(arena);
        let mut slot = fnv1a_slot(key, dom_mask);
        loop {
            if dedup_slots[slot] == EMPTY_SLOT {
                let k_idx = u32::try_from(domain_keys.len()).unwrap_or(EMPTY_SLOT);
                domain_keys.push((dom_r, m_idx));
                dedup_slots[slot] = k_idx;
                break;
            }
            let prev = dedup_slots[slot] as usize;
            if domain_keys[prev].0.as_slice(arena) == key {
                domain_keys[prev].1 = m_idx;
                break;
            }
            slot = (slot + 1) & dom_mask;
        }
    }

    let mut final_slots = vec![EMPTY_SLOT; dom_cap];
    for (dom_r, m_idx) in &domain_keys {
        if let Some(m) = metas.get_mut(*m_idx as usize) {
            m.indicator = *dom_r;
        }
        let key = dom_r.as_slice(arena);
        let mut slot = fnv1a_slot(key, dom_mask);
        while final_slots[slot] != EMPTY_SLOT {
            slot = (slot + 1) & dom_mask;
        }
        final_slots[slot] = *m_idx;
    }
    (final_slots, dom_mask, domain_keys.len())
}

#[inline]
fn v4_mask(pfx: u8) -> u32 {
    if pfx == 0 {
        0
    } else {
        !0u32 << (32 - u32::from(pfx))
    }
}

#[inline]
fn v6_mask(pfx: u8) -> u128 {
    if pfx == 0 {
        0
    } else {
        !0u128 << (128 - u32::from(pfx))
    }
}

fn parse_v4_cidr(s: &str) -> Option<(u32, u8)> {
    let (ip, pfx) = match s.split_once('/') {
        Some((ip, pfx)) => (ip, Some(pfx.parse::<u8>().ok()?)),
        None => (s, None),
    };
    let ip = ip.parse::<IpAddr>().ok()?;
    let IpAddr::V4(v4) = ip.to_canonical() else {
        return None;
    };
    // (`::ffff:192.0.2.0/120` is the same as 192.0.2.0/24)
    let most = if ip.is_ipv6() { 128 } else { 32u8 };
    let pfx = 32u8.checked_sub(most.checked_sub(pfx.unwrap_or(most))?)?;
    Some((u32::from(v4) & v4_mask(pfx), pfx))
}

fn parse_v6_cidr(s: &str) -> Option<(u128, u8)> {
    if let Some((ip_part, pfx_part)) = s.split_once('/') {
        let ip: Ipv6Addr = ip_part.parse().ok()?;
        let pfx: u8 = pfx_part.parse().ok()?;
        if pfx > 128 {
            return None;
        }
        Some((u128::from(ip) & v6_mask(pfx), pfx))
    } else {
        let ip: Ipv6Addr = s.parse().ok()?;
        Some((u128::from(ip), 128))
    }
}

fn push_arena(arena: &mut Vec<u8>, data: &[u8]) -> ByteRange {
    if data.is_empty() {
        return ByteRange::EMPTY;
    }
    let start = u32::try_from(arena.len()).unwrap_or(u32::MAX);
    arena.extend_from_slice(data);
    ByteRange {
        start,
        len: u32::try_from(data.len()).unwrap_or(0),
    }
}

fn trim_cr(s: &[u8]) -> &[u8] {
    s.strip_suffix(b"\r").unwrap_or(s)
}

fn trim_ws(s: &[u8]) -> &[u8] {
    let mut a = 0;
    while a < s.len() && s[a].is_ascii_whitespace() {
        a += 1;
    }
    let mut b = s.len();
    while b > a && s[b - 1].is_ascii_whitespace() {
        b -= 1;
    }
    &s[a..b]
}

fn find_last_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let mut idx = haystack.len() - needle.len();
    loop {
        if &haystack[idx..idx + needle.len()] == needle {
            return Some(idx);
        }
        if idx == 0 {
            return None;
        }
        idx -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tape::EventKind;

    // Minimal spec-compliant MaxMind MMDB v2 binary encoder for deterministic testing across
    // 24-bit, 28-bit, and 32-bit record sizes without checking a huge GeoLite2 binary into Git.
    fn encode_mmdb_ctrl(kind: u8, size: usize, out: &mut Vec<u8>) {
        let base_kind = if kind >= 8 { 0 } else { kind };
        if size <= 28 {
            out.push((base_kind << 5) | u8::try_from(size).unwrap());
            if kind >= 8 {
                out.push(kind - 7);
            }
        } else {
            assert!(size < 29 + 256);
            out.push((base_kind << 5) | 0x1D);
            if kind >= 8 {
                out.push(kind - 7);
            }
            out.push(u8::try_from(size - 29).unwrap());
        }
    }

    fn encode_mmdb_str(s: &[u8], out: &mut Vec<u8>) {
        encode_mmdb_ctrl(2, s.len(), out);
        out.extend_from_slice(s);
    }

    fn encode_mmdb_u32(v: u32, out: &mut Vec<u8>) {
        encode_mmdb_ctrl(6, 4, out);
        out.extend_from_slice(&v.to_be_bytes());
    }

    fn encode_mmdb_f64(v: f64, out: &mut Vec<u8>) {
        encode_mmdb_ctrl(3, 8, out);
        out.extend_from_slice(&v.to_be_bytes());
    }

    fn encode_mmdb_ptr(offset: usize, out: &mut Vec<u8>) {
        out.push(0x20 | u8::try_from((offset >> 8) & 0x07).unwrap());
        out.push(u8::try_from(offset & 0xFF).unwrap());
    }

    /// Build a valid MMDB v2 binary containing one IPv4 entry (`198.51.100.0/24` -> US / Ashburn / AS16509).
    fn build_synthetic_mmdb(record_size: u16, ip_version: u16) -> Vec<u8> {
        let prefix_bits: usize = if ip_version == 6 { 96 + 24 } else { 24 };
        let target_v4 = [198u8, 51, 100, 0];
        let mut bits = Vec::with_capacity(prefix_bits);
        if ip_version == 6 {
            bits.extend(std::iter::repeat_n(false, 96));
        }
        for &byte in &target_v4[..3] {
            for b in (0..8).rev() {
                bits.push(((byte >> b) & 1) == 1);
            }
        }
        let node_count = u32::try_from(bits.len()).unwrap();

        // Build data section: string "US" at offset 0, shared location map at loc_ptr, then root map.
        let mut data_sec = Vec::new();
        let us_ptr = data_sec.len();
        encode_mmdb_str(b"US", &mut data_sec);
        let loc_ptr = data_sec.len();
        encode_mmdb_ctrl(7, 3, &mut data_sec);
        encode_mmdb_str(b"latitude", &mut data_sec);
        encode_mmdb_f64(39.0438, &mut data_sec);
        encode_mmdb_str(b"longitude", &mut data_sec);
        encode_mmdb_f64(-77.4874, &mut data_sec);
        encode_mmdb_str(b"time_zone", &mut data_sec);
        encode_mmdb_str(b"America/New_York", &mut data_sec);
        let root_offset = data_sec.len();

        encode_mmdb_ctrl(7, 6, &mut data_sec);
        // 1. country -> { iso_code: ptr(US), names: { en: "United States" }, geoname_id: 1 }
        encode_mmdb_str(b"country", &mut data_sec);
        encode_mmdb_ctrl(7, 3, &mut data_sec);
        encode_mmdb_str(b"iso_code", &mut data_sec);
        encode_mmdb_ptr(us_ptr, &mut data_sec);
        encode_mmdb_str(b"names", &mut data_sec);
        encode_mmdb_ctrl(7, 1, &mut data_sec);
        encode_mmdb_str(b"en", &mut data_sec);
        encode_mmdb_str(b"United States", &mut data_sec);
        encode_mmdb_str(b"geoname_id", &mut data_sec);
        encode_mmdb_u32(6_252_001, &mut data_sec);

        // 2. city -> { names: { en: "Ashburn", de: "AshburnDE" }, geoname_id: 2 }
        encode_mmdb_str(b"city", &mut data_sec);
        encode_mmdb_ctrl(7, 2, &mut data_sec);
        encode_mmdb_str(b"names", &mut data_sec);
        encode_mmdb_ctrl(7, 2, &mut data_sec);
        encode_mmdb_str(b"de", &mut data_sec);
        encode_mmdb_str(b"AshburnDE", &mut data_sec);
        encode_mmdb_str(b"en", &mut data_sec);
        encode_mmdb_str(b"Ashburn", &mut data_sec);
        encode_mmdb_str(b"geoname_id", &mut data_sec);
        encode_mmdb_u32(4_744_870, &mut data_sec);

        // 3. location -> pointer to shared location map
        encode_mmdb_str(b"location", &mut data_sec);
        encode_mmdb_ptr(loc_ptr, &mut data_sec);

        // 4. autonomous_system_number & organization + extra unknown key
        encode_mmdb_str(b"autonomous_system_number", &mut data_sec);
        encode_mmdb_u32(16509, &mut data_sec);
        encode_mmdb_str(b"autonomous_system_organization", &mut data_sec);
        encode_mmdb_str(b"AMAZON-02", &mut data_sec);
        encode_mmdb_str(b"postal", &mut data_sec);
        encode_mmdb_str(b"20147", &mut data_sec);

        let leaf_record =
            node_count + u32::try_from(MMDB_DATA_SEPARATOR_LEN + root_offset).unwrap();

        // Encode binary tree nodes
        let mut out = Vec::new();
        for (i, &go_right) in bits.iter().enumerate() {
            let next_val = if i + 1 == bits.len() {
                leaf_record
            } else {
                u32::try_from(i + 1).unwrap()
            };
            let (left, right) = if go_right {
                (node_count, next_val)
            } else {
                (next_val, node_count)
            };
            match record_size {
                24 => {
                    out.extend_from_slice(&left.to_be_bytes()[1..4]);
                    out.extend_from_slice(&right.to_be_bytes()[1..4]);
                }
                28 => {
                    let lb = left.to_be_bytes();
                    let rb = right.to_be_bytes();
                    let mid = ((lb[0] & 0x0F) << 4) | (rb[0] & 0x0F);
                    out.extend_from_slice(&lb[1..4]);
                    out.push(mid);
                    out.extend_from_slice(&rb[1..4]);
                }
                32 => {
                    out.extend_from_slice(&left.to_be_bytes());
                    out.extend_from_slice(&right.to_be_bytes());
                }
                _ => unreachable!(),
            }
        }

        // 16-byte separator + data section + metadata marker + metadata map
        out.extend_from_slice(&[0u8; MMDB_DATA_SEPARATOR_LEN]);
        out.extend_from_slice(&data_sec);
        out.extend_from_slice(MMDB_METADATA_MARKER);
        encode_mmdb_ctrl(7, 4, &mut out);
        encode_mmdb_str(b"node_count", &mut out);
        encode_mmdb_u32(node_count, &mut out);
        encode_mmdb_str(b"record_size", &mut out);
        encode_mmdb_u32(u32::from(record_size), &mut out);
        encode_mmdb_str(b"ip_version", &mut out);
        encode_mmdb_u32(u32::from(ip_version), &mut out);
        encode_mmdb_str(b"database_type", &mut out);
        encode_mmdb_str(b"GeoLite2-City", &mut out);
        out
    }

    #[test]
    fn csv_lookup_table_handles_quotes_updates_and_zero_copy_enrichment() {
        let csv = b"host,env,owner,notes\r\nweb-01,prod,checkout,\"tier-1, \"\"critical\"\"\"\r\nweb-02,staging,billing,\r\n";
        let tbl = CsvLookupTable::from_csv_bytes("hosts", csv, "host", b',').unwrap();
        assert_eq!(tbl.row_count(), 2);
        let r0 = tbl.find_row(b"web-01").unwrap();
        let fields: Vec<_> = tbl.row_fields(r0).collect();
        assert_eq!(fields[0], (b"env".as_slice(), b"prod".as_slice()));
        assert_eq!(
            fields[2],
            (b"notes".as_slice(), b"tier-1, \"critical\"".as_slice())
        );
        assert!(tbl.find_row(b"missing").is_none());

        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 9, b"api", b"ok");
        tape.set_str(ev, b"host", b"web-01");
        assert!(tbl.enrich_event(&mut tape, ev, b"host", b"asset."));
        assert_eq!(tape.get_str(ev, b"asset.env"), Some(b"prod".as_slice()));
        assert_eq!(
            tape.get_str(ev, b"asset.owner"),
            Some(b"checkout".as_slice())
        );

        let codes = CsvLookupTable::from_csv_bytes("codes", b"code,text\n404,gone\n", "code", b',');
        let codes = codes.unwrap();
        tape.set_field(ev, b"status", FieldValue::Int(404));
        assert!(codes.enrich_event(&mut tape, ev, b"status", b"http."));
        assert_eq!(tape.get_str(ev, b"http.text"), Some(b"gone".as_slice()));
        let owners =
            CsvLookupTable::from_csv_bytes("owners", b"name,team\napi,core\n", "name", b',');
        assert!(owners.unwrap().enrich_event(&mut tape, ev, b"service", b""));
        assert_eq!(tape.get_str(ev, b"team"), Some(b"core".as_slice()));

        assert!(CsvLookupTable::from_csv_bytes("bad", b"", "host", b',').is_err());
        assert!(CsvLookupTable::from_csv_bytes("bad", b"a,b\n1,2\n", "missing", b',').is_err());
    }

    #[test]
    fn pure_rust_mmdb_reader_decodes_24_28_32_bit_trees_v4_and_v6() {
        for (rec_sz, ip_ver) in [(24u16, 4u16), (28, 6), (32, 6)] {
            let bytes = build_synthetic_mmdb(rec_sz, ip_ver);
            let reader = MmdbReader::from_bytes(bytes).unwrap();
            let hit = reader.lookup_str(b"198.51.100.42").unwrap();
            assert_eq!(hit.country_iso, Some(b"US".as_slice()));
            assert_eq!(hit.country_name, Some(b"United States".as_slice()));
            assert_eq!(hit.city, Some(b"Ashburn".as_slice()));
            assert!((hit.latitude.unwrap() - 39.0438).abs() < 1e-6);
            assert!((hit.longitude.unwrap() - (-77.4874)).abs() < 1e-6);
            assert_eq!(hit.asn, Some(16509));
            assert_eq!(hit.as_org, Some(b"AMAZON-02".as_slice()));
            assert!(reader.lookup_str(b"10.0.0.1").is_none());
            assert!(reader.lookup_str(b"not-an-ip").is_none());
        }
        assert!(MmdbReader::from_bytes(b"garbage".to_vec()).is_err());
    }

    #[test]
    fn ioc_table_matches_longest_prefix_v4_v6_cidrs_and_domain_suffixes() {
        let feed = b"# comment\nindicator,severity,category\n198.51.100.0/24,medium,scanner\n198.51.100.7/32,critical,c2\n2001:db8:abcd::/48,high,botnet\nevil.example.com,critical,phishing\n";
        let ioc = IocTable::from_feed_bytes(feed);

        let exact = ioc.match_indicator(b"198.51.100.7").unwrap();
        assert_eq!(exact.severity, b"critical");
        assert_eq!(exact.category, b"c2");

        let net = ioc.match_indicator(b"198.51.100.99").unwrap();
        assert_eq!(net.severity, b"medium");
        assert_eq!(net.category, b"scanner");

        let v6 = ioc.match_indicator(b"2001:db8:abcd::1234").unwrap();
        assert_eq!(v6.category, b"botnet");

        let dom = ioc.match_indicator(b"sub.EVIL.example.com.").unwrap();
        assert_eq!(dom.category, b"phishing");
        assert!(ioc.match_indicator(b"safe.example.org").is_none());
        assert!(ioc.match_indicator(b"10.0.0.1").is_none());
    }

    #[test]
    fn bounded_ttl_cache_and_lookup_registry_roundtrip_from_disk_and_metrics() {
        let mut cache = BoundedTtlCache::new(2, 1_000);
        assert!(cache.is_empty());
        cache.put(b"k1", b"v1", 100);
        cache.put(b"k2", b"v2", 100);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(b"k1", 500), Some(b"v1".as_slice()));
        assert_eq!(cache.get(b"k1", 1_100), None); // expired
        cache.put(b"k3", b"v3", 500); // evicts k1 deterministically
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(b"k3", 600), Some(b"v3".as_slice()));
        cache.put(b"k3", b"v3b", 600); // refresh in place
        assert_eq!(cache.get(b"k3", 700), Some(b"v3b".as_slice()));

        // End-to-end LookupRegistry loading real CSV + MMDB + IOC files from temp dir
        let dir = std::env::temp_dir().join(format!("hallow-lookup-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let csv_p = dir.join("assets.csv");
        let mmdb_p = dir.join("geo.mmdb");
        let ioc_p = dir.join("ioc.csv");
        let pods_p = dir.join("pods.json");
        fs::write(&csv_p, b"host,team\nweb-01,payments\n").unwrap();
        fs::write(&mmdb_p, build_synthetic_mmdb(28, 6)).unwrap();
        fs::write(&ioc_p, b"198.51.100.0/24,high,c2\n").unwrap();
        fs::write(
            &pods_p,
            br#"{"items":[{"metadata":{"name":"checkout-7b9","namespace":"prod","uid":"u-1","labels":{"app":"checkout"}},"spec":{"nodeName":"ip-10-0-1-9"},"status":{"podIP":"10.244.1.12"}}]}"#,
        )
        .unwrap();

        let reg = LookupRegistry::load(&LookupsConfig {
            geoip_city_mmdb: mmdb_p.display().to_string(),
            geoip_asn_mmdb: String::new(),
            csv: vec![CsvLookupConfig {
                name: "assets".to_owned(),
                path: csv_p.display().to_string(),
                key_column: "host".to_owned(),
                delimiter: ',',
            }],
            ioc: vec![IocLookupConfig {
                name: "threat".to_owned(),
                path: ioc_p.display().to_string(),
            }],
            k8s: K8sEnrichConfig {
                enabled: true,
                static_pods_path: pods_p.display().to_string(),
                ..K8sEnrichConfig::default()
            },
            cloud_meta: CloudMetaConfig {
                enabled: true,
                provider: "aws".to_owned(),
                static_region: "us-east-1".to_owned(),
                static_zone: "us-east-1a".to_owned(),
                static_instance_id: "i-0abc123".to_owned(),
                ..CloudMetaConfig::default()
            },
            ..LookupsConfig::default()
        })
        .unwrap();

        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 9, b"edge", b"req");
        tape.set_str(ev, b"host", b"web-01");
        tape.set_str(ev, b"client_ip", b"198.51.100.7");
        tape.set_str(ev, b"pod_ip", b"10.244.1.12");

        assert!(reg.enrich_csv("assets", &mut tape, ev, b"host", b"asset."));
        assert!(reg.enrich_geoip(&mut tape, ev, b"client_ip", b"geo."));
        assert!(reg.enrich_ioc("threat", &mut tape, ev, b"client_ip"));
        assert!(reg.enrich_k8s(&mut tape, ev, "pod_ip", "", "", "k8s.", &["app".to_owned()],));
        assert!(!reg.enrich_k8s(&mut tape, ev, "missing_ip", "", "", "k8s.", &[]));
        assert!(reg.enrich_cloud_meta(&mut tape, ev, "cloud."));
        assert_eq!(
            tape.get_str(ev, b"asset.team"),
            Some(b"payments".as_slice())
        );
        assert_eq!(tape.get_str(ev, b"geo.country_iso"), Some(b"US".as_slice()));
        assert_eq!(tape.get_str(ev, b"geo.city"), Some(b"Ashburn".as_slice()));
        assert_eq!(
            tape.get_field(ev, b"threat.matched"),
            Some(FieldValue::Bool(true))
        );
        assert_eq!(tape.get_str(ev, b"threat.category"), Some(b"c2".as_slice()));
        assert_eq!(tape.get_str(ev, b"k8s.namespace"), Some(b"prod".as_slice()));
        assert_eq!(
            tape.get_str(ev, b"k8s.label.app"),
            Some(b"checkout".as_slice())
        );
        assert_eq!(
            tape.get_str(ev, b"cloud.region"),
            Some(b"us-east-1".as_slice())
        );

        let mut prom = String::new();
        reg.metrics().render_prometheus(&mut prom);
        assert!(prom.contains("hallow_lookup_csv_hits_total 1"));
        assert!(prom.contains("hallow_lookup_geoip_hits_total 1"));
        assert!(prom.contains("hallow_lookup_ioc_hits_total 1"));
        assert!(prom.contains("hallow_lookup_k8s_hits_total 1"));
        assert!(prom.contains("hallow_lookup_k8s_misses_total 1"));
        assert!(prom.contains("hallow_lookup_cloud_meta_hits_total 1"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lookup_edge_cases_error_paths_and_extended_mmdb_types() {
        // Error Display + serde defaults
        let e1 = LookupError::Io {
            path: "/no/such".to_owned(),
            message: "enoent".to_owned(),
        };
        let e2 = LookupError::InvalidCsv {
            name: "t".to_owned(),
            message: "bad".to_owned(),
        };
        let e3 = LookupError::InvalidMmdb("corrupt".to_owned());
        assert!(e1.to_string().contains("/no/such"));
        assert!(e2.to_string().contains("invalid CSV"));
        assert!(e3.to_string().contains("corrupt"));

        let parsed_cfg: LookupsConfig = toml::from_str(
            r#"
            [[csv]]
            name = "hosts"
            path = "/tmp/x.csv"
            key_column = "host"
            "#,
        )
        .unwrap();
        assert_eq!(parsed_cfg.csv[0].delimiter, ',');

        // File IO error paths
        assert!(
            CsvLookupTable::from_file("x", Path::new("/nonexistent/a.csv"), "k", b',').is_err()
        );
        assert!(MmdbReader::from_file(Path::new("/nonexistent/a.mmdb")).is_err());
        assert!(IocTable::from_file(Path::new("/nonexistent/a.ioc")).is_err());

        // CSV duplicate key overwrite, blank key skip, empty rows, enrich misses
        let csv_dup = b"k,v\na,1\na,2\n,empty_key\n\"q\",val\n";
        let tbl = CsvLookupTable::from_csv_bytes("dup", csv_dup, "k", b',').unwrap();
        let row = tbl.find_row(b"a").unwrap();
        assert_eq!(
            tbl.row_fields(row).next(),
            Some((b"v".as_slice(), b"2".as_slice()))
        );
        assert!(tbl.find_row(b"").is_none());

        let empty_csv = CsvLookupTable::from_csv_bytes("e", b"k,v\n", "k", b',').unwrap();
        assert!(empty_csv.find_row(b"k").is_none());

        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 9, b"svc", b"msg");
        assert!(!tbl.enrich_event(&mut tape, ev, b"missing_field", b"p."));
        tape.set_str(ev, b"k", b"no_match");
        assert!(!tbl.enrich_event(&mut tape, ev, b"k", b"p."));

        // MMDB IPv4-mapped IPv6 on IPv4 DB + pure IPv6 miss + pure IPv6 lookup on IPv6 DB
        let v4_db = MmdbReader::from_bytes(build_synthetic_mmdb(24, 4)).unwrap();
        let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        assert_eq!(
            v4_db.lookup(mapped).unwrap().country_iso,
            Some(b"US".as_slice())
        );
        let pure_v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(v4_db.lookup(pure_v6).is_none());
        let v6_db = MmdbReader::from_bytes(build_synthetic_mmdb(32, 6)).unwrap();
        let v6_compat: IpAddr = "::198.51.100.7".parse().unwrap();
        assert_eq!(v6_db.lookup(v6_compat).unwrap().asn, Some(16509));
    }

    #[test]
    fn ioc_and_registry_edge_cases() {
        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 9, b"svc", b"msg");
        // IOC edge cases: empty table, duplicate domains, /0, single IPs without CIDR, invalid CIDRs
        let empty_ioc = IocTable::from_feed_bytes(b"");
        assert!(empty_ioc.match_ip("1.2.3.4".parse().unwrap()).is_none());
        assert!(empty_ioc.match_ip("2001:db8::1".parse().unwrap()).is_none());
        assert!(empty_ioc.match_domain(b"example.com").is_none());

        let edge_ioc = IocTable::from_feed_bytes(
            b"0.0.0.0/0,low,any\n2001:db8::1,high,single6\n::/0,low,any6\n192.0.2.9,high,single4\n10.0.0.1/33,bad,bad\n2001:db8::1/129,bad,bad\nDup.Example.com,low,d1\ndup.example.com,high,d2\n",
        );
        assert_eq!(
            edge_ioc
                .match_indicator(b"::ffff:192.0.2.9")
                .unwrap()
                .category,
            edge_ioc.match_indicator(b"192.0.2.9").unwrap().category
        );
        assert_eq!(
            edge_ioc.match_indicator(b"192.0.2.9").unwrap().category,
            b"single4"
        );
        assert_eq!(
            edge_ioc.match_indicator(b"8.8.8.8").unwrap().category,
            b"any"
        );
        // A list can also write IPv4 addresses as IPv6.
        let mapped = IocTable::from_feed_bytes(
            b"::ffff:192.0.2.0/120,high,net\n::ffff:198.51.100.7/128,high,one\n",
        );
        for (ip, wanted) in [
            (&b"192.0.2.9"[..], Some(&b"net"[..])),
            (b"::ffff:192.0.2.9", Some(b"net")),
            (b"198.51.100.7", Some(b"one")),
            (b"198.51.100.8", None),
        ] {
            assert_eq!(mapped.match_indicator(ip).map(|hit| hit.category), wanted);
        }
        assert_eq!(
            edge_ioc.match_indicator(b"2001:db8::1").unwrap().category,
            b"single6"
        );
        assert_eq!(
            edge_ioc.match_indicator(b"2001:db9::1").unwrap().category,
            b"any6"
        );
        assert_eq!(
            edge_ioc.match_domain(b"dup.example.com").unwrap().category,
            b"d2"
        );
        assert!(edge_ioc.match_domain(b"singlelabel").is_none());

        // LookupRegistry empty & ASN + miss counters
        let empty_reg = LookupRegistry::load(&LookupsConfig::default()).unwrap();
        assert!(!empty_reg.enrich_csv("nope", &mut tape, ev, b"k", b""));
        assert!(!empty_reg.enrich_geoip(&mut tape, ev, b"ip", b""));
        assert!(!empty_reg.enrich_ioc("nope", &mut tape, ev, b"ip"));
        assert!(!empty_reg.enrich_k8s(&mut tape, ev, "pod_ip", "", "", "k8s.", &[]));
        assert!(!empty_reg.enrich_cloud_meta(&mut tape, ev, "cloud."));

        let dir = std::env::temp_dir().join(format!("hallow-lookup-edge-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let asn_p = dir.join("asn.mmdb");
        fs::write(&asn_p, build_synthetic_mmdb(24, 4)).unwrap();
        let asn_reg = LookupRegistry::load(&LookupsConfig {
            geoip_asn_mmdb: asn_p.display().to_string(),
            ..LookupsConfig::default()
        })
        .unwrap();
        assert!(!asn_reg.enrich_geoip(&mut tape, ev, b"no_ip", b"geo."));
        tape.set_str(ev, b"ip", b"10.0.0.1");
        assert!(!asn_reg.enrich_geoip(&mut tape, ev, b"ip", b"geo."));
        tape.set_str(ev, b"ip", b"198.51.100.5");
        assert!(asn_reg.enrich_geoip(&mut tape, ev, b"ip", b"geo."));
        assert_eq!(tape.get_field(ev, b"geo.asn"), Some(FieldValue::Int(16509)));
        let _ = fs::remove_dir_all(&dir);

        // BoundedTtlCache zero-cap clamp
        let mut c0 = BoundedTtlCache::new(0, 100);
        c0.put(b"a", b"b", 1);
        assert_eq!(c0.len(), 1);
        assert_eq!(c0.get(b"a", 50), Some(b"b".as_slice()));
    }

    #[test]
    fn mmdb_extended_control_pointers_float32_and_malformed_inputs() {
        let mut bad_meta = Vec::new();
        bad_meta.extend_from_slice(MMDB_METADATA_MARKER);
        encode_mmdb_str(b"not-a-map", &mut bad_meta);
        assert!(MmdbReader::from_bytes(bad_meta).is_err());

        let mut bad_rec = Vec::new();
        bad_rec.extend_from_slice(MMDB_METADATA_MARKER);
        encode_mmdb_ctrl(7, 2, &mut bad_rec);
        encode_mmdb_str(b"node_count", &mut bad_rec);
        encode_mmdb_u32(10, &mut bad_rec);
        encode_mmdb_str(b"record_size", &mut bad_rec);
        encode_mmdb_u32(16, &mut bad_rec);
        assert!(MmdbReader::from_bytes(bad_rec).is_err());

        let mut huge_tree = Vec::new();
        huge_tree.extend_from_slice(MMDB_METADATA_MARKER);
        encode_mmdb_ctrl(7, 2, &mut huge_tree);
        encode_mmdb_str(b"node_count", &mut huge_tree);
        encode_mmdb_u32(9999, &mut huge_tree);
        encode_mmdb_str(b"record_size", &mut huge_tree);
        encode_mmdb_u32(24, &mut huge_tree);
        assert!(MmdbReader::from_bytes(huge_tree).is_err());

        let mut p = 0;
        let (k, ptr1) = decode_mmdb_ctrl(&[0x28, 0x00, 0x05], &mut p).unwrap();
        assert_eq!((k, ptr1), (1, 2053));
        p = 0;
        let (k, ptr2) = decode_mmdb_ctrl(&[0x30, 0x00, 0x00, 0x02], &mut p).unwrap();
        assert_eq!((k, ptr2), (1, 526_338));
        p = 0;
        let (k, ptr3) = decode_mmdb_ctrl(&[0x38, 0x00, 0x00, 0x00, 0x09], &mut p).unwrap();
        assert_eq!((k, ptr3), (1, 9));
        p = 0;
        let (_, sz30) = decode_mmdb_ctrl(&[(2 << 5) | 0x1E, 0x00, 0x02], &mut p).unwrap();
        assert_eq!(sz30, 287);
        p = 0;
        let (_, sz31) = decode_mmdb_ctrl(&[(2 << 5) | 0x1F, 0x00, 0x00, 0x01], &mut p).unwrap();
        assert_eq!(sz31, 65_822);

        let mut fbuf = Vec::new();
        encode_mmdb_u32(42, &mut fbuf);
        let float_val_offset = fbuf.len();
        encode_mmdb_ctrl(15, 4, &mut fbuf);
        fbuf.extend_from_slice(&12.5_f32.to_be_bytes());
        let uint_ptr_offset = fbuf.len();
        fbuf.extend_from_slice(&[0x20, 0x00]);
        let float_ptr_offset = fbuf.len();
        fbuf.extend_from_slice(&[0x20, u8::try_from(float_val_offset).unwrap()]);
        let mut up = uint_ptr_offset;
        assert_eq!(decode_mmdb_uint(&fbuf, 0, &mut up).unwrap(), 42);
        let mut fp = float_ptr_offset;
        assert!((decode_mmdb_f64(&fbuf, 0, &mut fp).unwrap() - 12.5).abs() < 1e-6);

        let mut sbuf = Vec::new();
        encode_mmdb_ctrl(11, 3, &mut sbuf);
        encode_mmdb_ctrl(14, 1, &mut sbuf);
        sbuf.extend_from_slice(&[0x20, 0x00]);
        encode_mmdb_ctrl(7, 1, &mut sbuf);
        encode_mmdb_str(b"x", &mut sbuf);
        encode_mmdb_u32(1, &mut sbuf);
        let mut sp = 0;
        skip_mmdb_value(&sbuf, &mut sp, 0).unwrap();
        assert_eq!(sp, sbuf.len());
        assert!(skip_mmdb_value(&sbuf, &mut 0, MMDB_MAX_DEPTH + 1).is_err());
        assert!(skip_mmdb_value(&[0x45, 0x00], &mut 0, 0).is_err());
        // Two pointers to each other, and one to itself.
        for circle in [&[0x20, 0x02, 0x20, 0x00][..], &[0x20, 0x00]] {
            assert!(decode_mmdb_uint(circle, 0, &mut 0).is_err());
            assert!(decode_mmdb_f64(circle, 0, &mut 0).is_err());
            assert!(decode_mmdb_utf8(circle, 0, &mut 0).is_err());
        }
        assert!(decode_mmdb_utf8(&[0xC4, 0, 0, 0, 1], 0, &mut 0).is_err());
        assert!(decode_mmdb_uint(&[0x41, b'a'], 0, &mut 0).is_err());
        assert!(decode_mmdb_f64(&[0x41, b'a'], 0, &mut 0).is_err());
    }

    #[tokio::test]
    async fn lookup_registry_live_background_k8s_and_cloud_meta_watch_enrichment() {
        use bytes::Bytes;
        use http::{Request, Response, StatusCode};
        use http_body_util::Full;
        use hyper::body::Incoming;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
        use std::convert::Infallible;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let path = req.uri().path().to_owned();
                        let body: &'static [u8] = if path == "/api/v1/pods" {
                            br#"{"items":[{"metadata":{"name":"api-1","namespace":"prod","uid":"u1"},"spec":{"nodeName":"n1"},"status":{"podIP":"10.9.0.5"}}]}"#
                        } else if path == "/latest/api/token" {
                            b"imds-tok"
                        } else {
                            br#"{"region":"us-east-2","availabilityZone":"us-east-2a","instanceId":"i-live1","accountId":"123","instanceType":"c7g.2xlarge"}"#
                        };
                        let mut r = Response::new(Full::new(Bytes::from_static(body)));
                        *r.status_mut() = StatusCode::OK;
                        Ok::<_, Infallible>(r)
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let reg = LookupRegistry::load(&LookupsConfig {
            k8s: K8sEnrichConfig {
                enabled: true,
                api_server: format!("http://{addr}"),
                token_path: String::new(),
                poll_interval_ms: 20,
                ..K8sEnrichConfig::default()
            },
            cloud_meta: CloudMetaConfig {
                enabled: true,
                provider: "aws".to_owned(),
                endpoint: format!("http://{addr}"),
                ..CloudMetaConfig::default()
            },
            ..LookupsConfig::default()
        })
        .unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 9, b"svc", b"msg");
        tape.set_str(ev, b"pod_ip", b"10.9.0.5");
        assert!(reg.enrich_k8s(&mut tape, ev, "pod_ip", "", "", "k8s.", &[]));
        assert!(reg.enrich_cloud_meta(&mut tape, ev, "cloud."));
        assert_eq!(tape.get_str(ev, b"k8s.pod.name"), Some(b"api-1".as_slice()));
        assert_eq!(
            tape.get_str(ev, b"cloud.region"),
            Some(b"us-east-2".as_slice())
        );

        // Missing static pod snapshot returns LookupError::Io
        assert!(
            LookupRegistry::load(&LookupsConfig {
                k8s: K8sEnrichConfig {
                    enabled: true,
                    static_pods_path: "/nonexistent/pods.json".to_owned(),
                    ..K8sEnrichConfig::default()
                },
                ..LookupsConfig::default()
            })
            .is_err()
        );

        srv.abort();
    }
}
