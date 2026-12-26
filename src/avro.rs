//! Native Rust Apache Avro binary decoder and bounded Confluent Schema Registry client.
//!
//! Supports Avro primitive and complex schemas (records, enums, arrays, maps, unions,
//! fixed, and intra-schema named type references), Confluent 5-byte wire framing,
//! direct decoding into Hallow's zero-copy [`EventTape`], and HTTP/HTTPS schema caching.

#![forbid(unsafe_code)]

use crate::destinations::push_json_str;
use crate::sources::mini_json;
use crate::tape::{EventTape, FieldValue};
use crate::tls::HallowHttpClient;
use bytes::Bytes;
use http::{Method, Request, header};
use http_body_util::{BodyExt, Full, Limited};
use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

const MAX_SCHEMA_DEPTH: usize = 32;
const MAX_DECODE_DEPTH: usize = 32;
const MAX_FIXED_BYTES: usize = 16 * 1024 * 1024;
const MAX_COLLECTION_ITEMS: usize = 1_000_000;
const MAX_SCHEMA_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const REGISTRY_TIMEOUT: Duration = Duration::from_secs(10);

/// One named field inside an [`AvroSchema::Record`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvroField {
    pub name: String,
    pub schema: AvroSchema,
}

/// Parsed Apache Avro schema representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvroSchema {
    Null,
    Boolean,
    Int,
    Long,
    Float,
    Double,
    Bytes,
    String,
    Fixed(usize),
    Enum(Vec<String>),
    Array(Box<AvroSchema>),
    Map(Box<AvroSchema>),
    Union(Vec<AvroSchema>),
    Record(Vec<AvroField>),
}

impl AvroSchema {
    /// Parse an Apache Avro schema from raw JSON bytes.
    ///
    /// Supports primitive string schemas, object-wrapped primitives, records,
    /// enums, arrays, maps, fixed byte strings, unions, and intra-schema named
    /// type references (including `namespace` qualification).
    ///
    /// # Errors
    /// Returns an error string if the JSON is invalid, exceeds recursion limits,
    /// or describes an unsupported or malformed Avro schema.
    pub fn parse_json(raw: &[u8]) -> Result<Self, String> {
        let trimmed = raw.trim_ascii();
        if trimmed.is_empty() {
            return Err("empty Avro schema JSON".to_owned());
        }
        let mut pos = 0;
        let (start, end) = mini_json::skip_value(trimmed, &mut pos, 0)
            .ok_or_else(|| "malformed Avro schema JSON".to_owned())?;
        mini_json::skip_ws(trimmed, &mut pos);
        if pos != trimmed.len() {
            return Err("unexpected trailing data after Avro schema JSON".to_owned());
        }
        let mut named = HashMap::new();
        parse_schema_node(&trimmed[start..end], None, &mut named, 0)
    }

    /// Decode an Avro binary value into a compact RFC 8259 JSON string.
    ///
    /// # Errors
    /// Returns an error string if the binary payload is truncated, malformed,
    /// exceeds nesting/collection caps, or contains trailing unread bytes.
    pub fn decode_to_json(&self, bytes: &[u8]) -> Result<String, String> {
        let mut cursor = AvroCursor::new(bytes);
        let mut out = String::with_capacity(bytes.len().saturating_mul(2).max(16));
        decode_value_json(self, &mut cursor, &mut out, 0)?;
        if cursor.pos != cursor.buf.len() {
            return Err(format!(
                "Avro binary has {} trailing unread bytes",
                cursor.buf.len() - cursor.pos
            ));
        }
        Ok(out)
    }

    /// Decode an Avro binary record directly into an existing event on `tape`.
    ///
    /// Primitive and union-of-primitive fields are stored as native [`FieldValue`]
    /// variants; nested arrays, maps, and records are serialized as compact JSON strings.
    ///
    /// # Errors
    /// Returns an error string if `self` is not [`AvroSchema::Record`], `event_idx`
    /// is out of bounds, or the Avro binary payload is truncated or malformed.
    pub fn decode_into_tape(
        &self,
        bytes: &[u8],
        tape: &mut EventTape,
        event_idx: usize,
    ) -> Result<(), String> {
        let Self::Record(fields) = self else {
            return Err("decode_into_tape requires an Avro record schema".to_owned());
        };
        if event_idx >= tape.len() {
            return Err(format!("event_idx {event_idx} out of bounds"));
        }
        let mut cursor = AvroCursor::new(bytes);
        for field in fields {
            let fv = decode_field_value(&field.schema, &mut cursor, tape, 0)?;
            let _ = tape.set_field(event_idx, field.name.as_bytes(), fv);
        }
        if cursor.pos != cursor.buf.len() {
            return Err(format!(
                "Avro record has {} trailing unread bytes",
                cursor.buf.len() - cursor.pos
            ));
        }
        Ok(())
    }
}

/// Parse the 5-byte Confluent Schema Registry wire header (`0x00` + big-endian `u32` ID).
///
/// Returns `Some((schema_id, avro_payload))` if `payload` starts with the Confluent
/// magic byte and has at least 5 bytes.
#[inline]
pub fn parse_confluent_wire_header(payload: &[u8]) -> Option<(u32, &[u8])> {
    if payload.len() < 5 || payload[0] != 0x00 {
        return None;
    }
    let id = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    Some((id, &payload[5..]))
}

#[derive(Debug)]
struct BoundedSchemaMap {
    map: HashMap<u32, Arc<AvroSchema>>,
    order: VecDeque<u32>,
}

/// Bounded thread-safe Confluent Schema Registry HTTP client and schema cache.
#[derive(Debug)]
pub struct SchemaRegistryCache {
    base_url: String,
    client: HallowHttpClient,
    max_schemas: usize,
    auth_header: Option<String>,
    cache: RwLock<BoundedSchemaMap>,
}

impl SchemaRegistryCache {
    /// Construct a new Schema Registry cache targeting `base_url` with bounded FIFO capacity.
    pub fn new(
        base_url: &str,
        client: HallowHttpClient,
        max_schemas: usize,
        auth_header: Option<String>,
    ) -> Self {
        let trimmed = base_url.trim().trim_end_matches('/').to_owned();
        Self {
            base_url: trimmed,
            client,
            max_schemas,
            auth_header: auth_header.filter(|h| !h.trim().is_empty()),
            cache: RwLock::new(BoundedSchemaMap {
                map: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    /// Insert a pre-parsed schema under `id`, evicting the oldest entry if at capacity.
    pub fn insert(&self, id: u32, schema: AvroSchema) {
        self.insert_arc(id, Arc::new(schema));
    }

    /// Look up a cached schema by Confluent schema ID without network I/O.
    pub fn get_cached(&self, id: u32) -> Option<Arc<AvroSchema>> {
        self.cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .map
            .get(&id)
            .cloned()
    }

    /// Return a cached schema or fetch `GET {base_url}/schemas/ids/{id}` and cache it.
    ///
    /// # Errors
    /// Returns an error string on network failure, timeout, non-2xx HTTP status,
    /// oversized response, missing `"schema"` field, or invalid Avro schema JSON.
    pub async fn fetch_schema(&self, id: u32) -> Result<Arc<AvroSchema>, String> {
        if let Some(hit) = self.get_cached(id) {
            return Ok(hit);
        }
        let url = format!("{}/schemas/ids/{id}", self.base_url);
        let mut builder = Request::builder().method(Method::GET).uri(&url).header(
            header::ACCEPT,
            "application/vnd.schemaregistry.v1+json, application/json",
        );
        if let Some(auth) = &self.auth_header {
            builder = builder.header(header::AUTHORIZATION, auth.as_str());
        }
        let req = builder
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("failed to build schema registry request: {e}"))?;

        let resp = tokio::time::timeout(REGISTRY_TIMEOUT, self.client.request(req))
            .await
            .map_err(|_| format!("schema registry timeout fetching id {id}"))?
            .map_err(|e| format!("schema registry request failed for id {id}: {e}"))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(format!(
                "schema registry returned HTTP {status} for id {id}"
            ));
        }

        let body = Limited::new(resp.into_body(), MAX_SCHEMA_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|e| format!("failed reading schema registry response for id {id}: {e}"))?
            .to_bytes();

        let schema_json = extract_schema_string(&body)?;
        let parsed = AvroSchema::parse_json(schema_json.as_bytes())?;
        let arc = Arc::new(parsed);
        self.insert_arc(id, Arc::clone(&arc));
        Ok(arc)
    }

    fn insert_arc(&self, id: u32, schema: Arc<AvroSchema>) {
        if self.max_schemas == 0 {
            return;
        }
        let mut guard = self.cache.write().unwrap_or_else(PoisonError::into_inner);
        if let std::collections::hash_map::Entry::Occupied(mut entry) = guard.map.entry(id) {
            entry.insert(schema);
            return;
        }
        while guard.map.len() >= self.max_schemas {
            if let Some(oldest) = guard.order.pop_front() {
                guard.map.remove(&oldest);
            } else {
                break;
            }
        }
        guard.map.insert(id, schema);
        guard.order.push_back(id);
    }
}

fn extract_schema_string(body: &[u8]) -> Result<String, String> {
    let trimmed = body.trim_ascii();
    if !trimmed.starts_with(b"{") {
        return Err("schema registry response is not a JSON object".to_owned());
    }
    let mut found: Option<String> = None;
    let mut bad_field = false;
    let ok = mini_json::for_each_object_field(trimmed, |k, v| {
        if k == "schema" {
            if let Ok(s) = parse_json_str_strict(v, "schema") {
                found = Some(s);
            } else {
                bad_field = true;
            }
        }
    });
    if !ok {
        return Err("malformed JSON in schema registry response".to_owned());
    }
    if bad_field {
        return Err("schema registry 'schema' field must be a JSON string".to_owned());
    }
    found.ok_or_else(|| "schema registry response missing 'schema' field".to_owned())
}

// ============================================================================
// Schema JSON Parser
// ============================================================================

fn parse_schema_node(
    raw: &[u8],
    enclosing_ns: Option<&str>,
    named: &mut HashMap<String, AvroSchema>,
    depth: usize,
) -> Result<AvroSchema, String> {
    if depth >= MAX_SCHEMA_DEPTH {
        return Err(format!("Avro schema exceeded max depth {MAX_SCHEMA_DEPTH}"));
    }
    let t = raw.trim_ascii();
    match t.first() {
        Some(b'"') => {
            let name = parse_json_str_strict(t, "schema type")?;
            parse_named_or_primitive(&name, enclosing_ns, named)
        }
        Some(b'[') => parse_union_schema(t, enclosing_ns, named, depth + 1),
        Some(b'{') => parse_object_schema(t, enclosing_ns, named, depth + 1),
        _ => Err("Avro schema node must be string, array, or object".to_owned()),
    }
}

fn parse_named_or_primitive(
    name: &str,
    enclosing_ns: Option<&str>,
    named: &HashMap<String, AvroSchema>,
) -> Result<AvroSchema, String> {
    if let Some(prim) = primitive_from_name(name) {
        return Ok(prim);
    }
    if let Some(s) = named.get(name) {
        return Ok(s.clone());
    }
    if !name.contains('.')
        && let Some(ns) = enclosing_ns
    {
        let full = format!("{ns}.{name}");
        if let Some(s) = named.get(&full) {
            return Ok(s.clone());
        }
    }
    Err(format!("unknown Avro schema type '{name}'"))
}

fn primitive_from_name(name: &str) -> Option<AvroSchema> {
    match name {
        "null" => Some(AvroSchema::Null),
        "boolean" => Some(AvroSchema::Boolean),
        "int" => Some(AvroSchema::Int),
        "long" => Some(AvroSchema::Long),
        "float" => Some(AvroSchema::Float),
        "double" => Some(AvroSchema::Double),
        "bytes" => Some(AvroSchema::Bytes),
        "string" => Some(AvroSchema::String),
        _ => None,
    }
}

fn parse_union_schema(
    raw: &[u8],
    enclosing_ns: Option<&str>,
    named: &mut HashMap<String, AvroSchema>,
    depth: usize,
) -> Result<AvroSchema, String> {
    let mut branches = Vec::new();
    let mut err: Option<String> = None;
    let ok = mini_json::for_each_array_item(raw, |item| {
        if err.is_some() {
            return;
        }
        match parse_schema_node(item, enclosing_ns, named, depth) {
            Ok(AvroSchema::Union(_)) => {
                err = Some("nested Avro unions are not permitted".to_owned());
            }
            Ok(s) => branches.push(s),
            Err(e) => err = Some(e),
        }
    });
    if let Some(e) = err {
        return Err(e);
    }
    if !ok {
        return Err("malformed Avro union array".to_owned());
    }
    if branches.is_empty() {
        return Err("Avro union must contain at least one branch".to_owned());
    }
    Ok(AvroSchema::Union(branches))
}

#[derive(Default)]
struct ObjectSchemaFields<'a> {
    type_raw: Option<&'a [u8]>,
    name: Option<String>,
    namespace: Option<String>,
    fields_raw: Option<&'a [u8]>,
    symbols_raw: Option<&'a [u8]>,
    items_raw: Option<&'a [u8]>,
    values_raw: Option<&'a [u8]>,
    size_raw: Option<&'a [u8]>,
}

fn parse_object_schema(
    raw: &[u8],
    enclosing_ns: Option<&str>,
    named: &mut HashMap<String, AvroSchema>,
    depth: usize,
) -> Result<AvroSchema, String> {
    let mut obj = ObjectSchemaFields::default();
    let mut err: Option<String> = None;
    let ok = mini_json::for_each_object_field(raw, |k, v| {
        if err.is_some() {
            return;
        }
        match k {
            "type" => obj.type_raw = Some(v),
            "name" => match parse_json_str_strict(v, "schema.name") {
                Ok(s) => obj.name = Some(s),
                Err(e) => err = Some(e),
            },
            "namespace" => match parse_json_str_strict(v, "schema.namespace") {
                Ok(s) => obj.namespace = Some(s),
                Err(e) => err = Some(e),
            },
            "fields" => obj.fields_raw = Some(v),
            "symbols" => obj.symbols_raw = Some(v),
            "items" => obj.items_raw = Some(v),
            "values" => obj.values_raw = Some(v),
            "size" => obj.size_raw = Some(v),
            _ => {}
        }
    });
    if let Some(e) = err {
        return Err(e);
    }
    if !ok {
        return Err("malformed Avro schema object".to_owned());
    }
    let type_raw = obj
        .type_raw
        .ok_or_else(|| "Avro schema object missing 'type' field".to_owned())?;
    let type_trimmed = type_raw.trim_ascii();
    if !type_trimmed.starts_with(b"\"") {
        return parse_schema_node(type_trimmed, enclosing_ns, named, depth);
    }
    let type_name = parse_json_str_strict(type_trimmed, "schema.type")?;
    build_typed_schema(&type_name, &obj, enclosing_ns, named, depth)
}

fn build_typed_schema(
    type_name: &str,
    obj: &ObjectSchemaFields<'_>,
    enclosing_ns: Option<&str>,
    named: &mut HashMap<String, AvroSchema>,
    depth: usize,
) -> Result<AvroSchema, String> {
    if let Some(prim) = primitive_from_name(type_name) {
        return Ok(prim);
    }
    match type_name {
        "record" | "error" => {
            let fields_raw = obj
                .fields_raw
                .ok_or_else(|| "Avro record schema missing 'fields'".to_owned())?;
            let (fullname, child_ns) =
                resolve_fullname(obj.name.as_deref(), obj.namespace.as_deref(), enclosing_ns);
            let fields = parse_record_fields(fields_raw, child_ns.as_deref(), named, depth)?;
            let schema = AvroSchema::Record(fields);
            if let Some(fn_str) = fullname {
                named.insert(fn_str, schema.clone());
            }
            Ok(schema)
        }
        "enum" => {
            let sym_raw = obj
                .symbols_raw
                .ok_or_else(|| "Avro enum schema missing 'symbols'".to_owned())?;
            let symbols = parse_enum_symbols(sym_raw)?;
            let (fullname, _) =
                resolve_fullname(obj.name.as_deref(), obj.namespace.as_deref(), enclosing_ns);
            let schema = AvroSchema::Enum(symbols);
            if let Some(fn_str) = fullname {
                named.insert(fn_str, schema.clone());
            }
            Ok(schema)
        }
        "array" => {
            let items_raw = obj
                .items_raw
                .ok_or_else(|| "Avro array schema missing 'items'".to_owned())?;
            let items = parse_schema_node(items_raw, enclosing_ns, named, depth)?;
            Ok(AvroSchema::Array(Box::new(items)))
        }
        "map" => {
            let values_raw = obj
                .values_raw
                .ok_or_else(|| "Avro map schema missing 'values'".to_owned())?;
            let values = parse_schema_node(values_raw, enclosing_ns, named, depth)?;
            Ok(AvroSchema::Map(Box::new(values)))
        }
        "fixed" => {
            let size_raw = obj
                .size_raw
                .ok_or_else(|| "Avro fixed schema missing 'size'".to_owned())?;
            let size_str = std::str::from_utf8(size_raw.trim_ascii())
                .map_err(|_| "Avro fixed 'size' is not valid UTF-8".to_owned())?;
            let size = size_str
                .parse::<usize>()
                .map_err(|_| format!("invalid Avro fixed size '{size_str}'"))?;
            if size > MAX_FIXED_BYTES {
                return Err(format!(
                    "Avro fixed size {size} exceeds cap {MAX_FIXED_BYTES}"
                ));
            }
            let (fullname, _) =
                resolve_fullname(obj.name.as_deref(), obj.namespace.as_deref(), enclosing_ns);
            let schema = AvroSchema::Fixed(size);
            if let Some(fn_str) = fullname {
                named.insert(fn_str, schema.clone());
            }
            Ok(schema)
        }
        other => parse_named_or_primitive(other, enclosing_ns, named),
    }
}

fn resolve_fullname(
    name: Option<&str>,
    explicit_ns: Option<&str>,
    enclosing_ns: Option<&str>,
) -> (Option<String>, Option<String>) {
    let ns = explicit_ns.or(enclosing_ns);
    let Some(n) = name.filter(|s| !s.is_empty()) else {
        return (None, ns.map(str::to_owned));
    };
    if let Some((prefix, _)) = n.rsplit_once('.') {
        (Some(n.to_owned()), Some(prefix.to_owned()))
    } else if let Some(ns_val) = ns.filter(|s| !s.is_empty()) {
        (Some(format!("{ns_val}.{n}")), Some(ns_val.to_owned()))
    } else {
        (Some(n.to_owned()), None)
    }
}

fn parse_record_fields(
    raw: &[u8],
    enclosing_ns: Option<&str>,
    named: &mut HashMap<String, AvroSchema>,
    depth: usize,
) -> Result<Vec<AvroField>, String> {
    let mut fields = Vec::new();
    let mut err: Option<String> = None;
    let ok = mini_json::for_each_array_item(raw, |item| {
        if err.is_some() {
            return;
        }
        let mut fname: Option<String> = None;
        let mut ftype_raw: Option<&[u8]> = None;
        let obj_ok = mini_json::for_each_object_field(item, |k, v| match k {
            "name" => match parse_json_str_strict(v, "field.name") {
                Ok(s) => fname = Some(s),
                Err(e) => err = Some(e),
            },
            "type" => ftype_raw = Some(v),
            _ => {}
        });
        if err.is_some() {
            return;
        }
        if !obj_ok {
            err = Some("malformed Avro record field object".to_owned());
            return;
        }
        let Some(name) = fname.filter(|s| !s.is_empty()) else {
            err = Some("Avro record field missing non-empty 'name'".to_owned());
            return;
        };
        let Some(type_raw) = ftype_raw else {
            err = Some(format!("Avro record field '{name}' missing 'type'"));
            return;
        };
        match parse_schema_node(type_raw, enclosing_ns, named, depth) {
            Ok(schema) => fields.push(AvroField { name, schema }),
            Err(e) => err = Some(e),
        }
    });
    if let Some(e) = err {
        return Err(e);
    }
    if !ok {
        return Err("Avro record 'fields' must be a JSON array".to_owned());
    }
    Ok(fields)
}

fn parse_enum_symbols(raw: &[u8]) -> Result<Vec<String>, String> {
    let mut symbols = Vec::new();
    let mut err: Option<String> = None;
    let ok = mini_json::for_each_array_item(raw, |item| {
        if err.is_some() {
            return;
        }
        match parse_json_str_strict(item, "enum symbol") {
            Ok(s) => symbols.push(s),
            Err(e) => err = Some(e),
        }
    });
    if let Some(e) = err {
        return Err(e);
    }
    if !ok {
        return Err("Avro enum 'symbols' must be a JSON array".to_owned());
    }
    if symbols.is_empty() {
        return Err("Avro enum must contain at least one symbol".to_owned());
    }
    Ok(symbols)
}

fn parse_json_str_strict(raw: &[u8], ctx: &str) -> Result<String, String> {
    let t = raw.trim_ascii();
    if !t.starts_with(b"\"") {
        return Err(format!("{ctx}: expected JSON string"));
    }
    let mut pos = 0;
    let s = mini_json::parse_string(t, &mut pos)
        .ok_or_else(|| format!("{ctx}: invalid JSON string"))?;
    mini_json::skip_ws(t, &mut pos);
    if pos != t.len() {
        return Err(format!("{ctx}: trailing bytes after JSON string"));
    }
    Ok(s)
}

// ============================================================================
// Binary Cursor & Decoders
// ============================================================================

struct AvroCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> AvroCursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err("unexpected EOF in Avro binary".to_owned());
        };
        self.pos += 1;
        Ok(b)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "Avro slice length overflow".to_owned())?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| "unexpected EOF in Avro binary".to_owned())?;
        self.pos = end;
        Ok(slice)
    }

    fn read_long(&mut self) -> Result<i64, String> {
        let mut raw = 0u64;
        let mut shift = 0u32;
        for i in 0..10 {
            let b = self.read_u8()?;
            if i == 9 && b > 0x01 {
                return Err("Avro varint overflowed 64 bits".to_owned());
            }
            raw |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                #[allow(clippy::cast_possible_wrap)]
                let signed = ((raw >> 1) as i64) ^ -((raw & 1) as i64);
                return Ok(signed);
            }
            shift += 7;
        }
        Err("Avro varint exceeded 10 bytes".to_owned())
    }

    fn read_int(&mut self) -> Result<i32, String> {
        let v = self.read_long()?;
        i32::try_from(v).map_err(|_| format!("Avro int {v} out of i32 range"))
    }

    fn read_bool(&mut self) -> Result<bool, String> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("invalid Avro boolean byte 0x{other:02x}")),
        }
    }

    fn read_f32(&mut self) -> Result<f32, String> {
        let s = self.read_slice(4)?;
        let mut arr = [0u8; 4];
        arr.copy_from_slice(s);
        Ok(f32::from_le_bytes(arr))
    }

    fn read_f64(&mut self) -> Result<f64, String> {
        let s = self.read_slice(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(s);
        Ok(f64::from_le_bytes(arr))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], String> {
        let len_i64 = self.read_long()?;
        let len =
            usize::try_from(len_i64).map_err(|_| format!("invalid Avro byte length {len_i64}"))?;
        self.read_slice(len)
    }

    fn read_str(&mut self) -> Result<&'a str, String> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8 in Avro string".to_owned())
    }

    fn read_index(&mut self, len: usize, kind: &str) -> Result<usize, String> {
        let idx_i64 = self.read_long()?;
        let idx = usize::try_from(idx_i64)
            .map_err(|_| format!("negative Avro {kind} index {idx_i64}"))?;
        if idx >= len {
            return Err(format!("Avro {kind} index {idx} out of bounds (len {len})"));
        }
        Ok(idx)
    }

    fn read_block_header(&mut self) -> Result<Option<(usize, Option<usize>)>, String> {
        let raw_count = self.read_long()?;
        if raw_count == 0 {
            return Ok(None);
        }
        if raw_count < 0 {
            let abs = raw_count
                .checked_neg()
                .ok_or_else(|| "Avro block count overflow".to_owned())?;
            let count = usize::try_from(abs).map_err(|_| "Avro block count overflow".to_owned())?;
            let size_i64 = self.read_long()?;
            let size = usize::try_from(size_i64)
                .map_err(|_| format!("invalid Avro block byte size {size_i64}"))?;
            let block_end = self
                .pos
                .checked_add(size)
                .ok_or_else(|| "Avro block end overflow".to_owned())?;
            if block_end > self.buf.len() {
                return Err("Avro block byte size exceeds remaining input".to_owned());
            }
            Ok(Some((count, Some(block_end))))
        } else {
            let count =
                usize::try_from(raw_count).map_err(|_| "Avro block count overflow".to_owned())?;
            Ok(Some((count, None)))
        }
    }
}

fn decode_value_json(
    schema: &AvroSchema,
    cursor: &mut AvroCursor<'_>,
    out: &mut String,
    depth: usize,
) -> Result<(), String> {
    if depth >= MAX_DECODE_DEPTH {
        return Err(format!("Avro value exceeded max depth {MAX_DECODE_DEPTH}"));
    }
    match schema {
        AvroSchema::Null => out.push_str("null"),
        AvroSchema::Boolean => out.push_str(if cursor.read_bool()? { "true" } else { "false" }),
        AvroSchema::Int => {
            let _ = write!(out, "{}", cursor.read_int()?);
        }
        AvroSchema::Long => {
            let _ = write!(out, "{}", cursor.read_long()?);
        }
        AvroSchema::Float => {
            let v = cursor.read_f32()?;
            if v.is_finite() {
                let _ = write!(out, "{v}");
            } else {
                out.push_str("null");
            }
        }
        AvroSchema::Double => {
            let v = cursor.read_f64()?;
            if v.is_finite() {
                let _ = write!(out, "{v}");
            } else {
                out.push_str("null");
            }
        }
        AvroSchema::Bytes => push_avro_bytes_json(out, cursor.read_bytes()?),
        AvroSchema::String => push_json_str(out, cursor.read_str()?),
        AvroSchema::Fixed(size) => push_avro_bytes_json(out, cursor.read_slice(*size)?),
        AvroSchema::Enum(symbols) => {
            let idx = cursor.read_index(symbols.len(), "enum")?;
            push_json_str(out, &symbols[idx]);
        }
        AvroSchema::Array(item_schema) => decode_array_json(item_schema, cursor, out, depth + 1)?,
        AvroSchema::Map(val_schema) => decode_map_json(val_schema, cursor, out, depth + 1)?,
        AvroSchema::Union(branches) => {
            let idx = cursor.read_index(branches.len(), "union")?;
            decode_value_json(&branches[idx], cursor, out, depth + 1)?;
        }
        AvroSchema::Record(fields) => decode_record_json(fields, cursor, out, depth + 1)?,
    }
    Ok(())
}

fn decode_array_json(
    item_schema: &AvroSchema,
    cursor: &mut AvroCursor<'_>,
    out: &mut String,
    depth: usize,
) -> Result<(), String> {
    out.push('[');
    let mut total = 0usize;
    while let Some((count, block_end)) = cursor.read_block_header()? {
        for _ in 0..count {
            if total >= MAX_COLLECTION_ITEMS {
                return Err(format!("Avro array exceeded {MAX_COLLECTION_ITEMS} items"));
            }
            if total > 0 {
                out.push(',');
            }
            decode_value_json(item_schema, cursor, out, depth)?;
            total += 1;
        }
        if let Some(end) = block_end
            && cursor.pos != end
        {
            return Err("Avro array block byte size mismatch".to_owned());
        }
    }
    out.push(']');
    Ok(())
}

fn decode_map_json(
    val_schema: &AvroSchema,
    cursor: &mut AvroCursor<'_>,
    out: &mut String,
    depth: usize,
) -> Result<(), String> {
    out.push('{');
    let mut total = 0usize;
    while let Some((count, block_end)) = cursor.read_block_header()? {
        for _ in 0..count {
            if total >= MAX_COLLECTION_ITEMS {
                return Err(format!("Avro map exceeded {MAX_COLLECTION_ITEMS} entries"));
            }
            if total > 0 {
                out.push(',');
            }
            let key = cursor.read_str()?;
            push_json_str(out, key);
            out.push(':');
            decode_value_json(val_schema, cursor, out, depth)?;
            total += 1;
        }
        if let Some(end) = block_end
            && cursor.pos != end
        {
            return Err("Avro map block byte size mismatch".to_owned());
        }
    }
    out.push('}');
    Ok(())
}

fn decode_record_json(
    fields: &[AvroField],
    cursor: &mut AvroCursor<'_>,
    out: &mut String,
    depth: usize,
) -> Result<(), String> {
    out.push('{');
    for (i, field) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, &field.name);
        out.push(':');
        decode_value_json(&field.schema, cursor, out, depth)?;
    }
    out.push('}');
    Ok(())
}

fn decode_field_value(
    schema: &AvroSchema,
    cursor: &mut AvroCursor<'_>,
    tape: &mut EventTape,
    depth: usize,
) -> Result<FieldValue, String> {
    if depth >= MAX_DECODE_DEPTH {
        return Err(format!("Avro value exceeded max depth {MAX_DECODE_DEPTH}"));
    }
    match schema {
        AvroSchema::Null => Ok(FieldValue::Null),
        AvroSchema::Boolean => Ok(FieldValue::Bool(cursor.read_bool()?)),
        AvroSchema::Int => Ok(FieldValue::Int(i64::from(cursor.read_int()?))),
        AvroSchema::Long => Ok(FieldValue::Int(cursor.read_long()?)),
        AvroSchema::Float => Ok(FieldValue::Float(f64::from(cursor.read_f32()?))),
        AvroSchema::Double => Ok(FieldValue::Float(cursor.read_f64()?)),
        AvroSchema::Bytes => Ok(FieldValue::Str(tape.push_bytes(cursor.read_bytes()?))),
        AvroSchema::String => Ok(FieldValue::Str(
            tape.push_bytes(cursor.read_str()?.as_bytes()),
        )),
        AvroSchema::Fixed(size) => Ok(FieldValue::Str(tape.push_bytes(cursor.read_slice(*size)?))),
        AvroSchema::Enum(symbols) => {
            let idx = cursor.read_index(symbols.len(), "enum")?;
            Ok(FieldValue::Str(tape.push_bytes(symbols[idx].as_bytes())))
        }
        AvroSchema::Union(branches) => {
            let idx = cursor.read_index(branches.len(), "union")?;
            decode_field_value(&branches[idx], cursor, tape, depth + 1)
        }
        complex @ (AvroSchema::Array(_) | AvroSchema::Map(_) | AvroSchema::Record(_)) => {
            let mut json = String::new();
            decode_value_json(complex, cursor, &mut json, depth + 1)?;
            Ok(FieldValue::Str(tape.push_bytes(json.as_bytes())))
        }
    }
}

fn push_avro_bytes_json(out: &mut String, bytes: &[u8]) {
    out.push('"');
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7E => out.push(b as char),
            _ => {
                let _ = write!(out, "\\u00{b:02x}");
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ClientTlsConfig;
    use crate::tape::EventKind;
    use crate::tls::build_http_client;
    use http::{Response, StatusCode};
    use hyper::body::Incoming;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    fn encode_zigzag_long(v: i64, out: &mut Vec<u8>) {
        #[allow(clippy::cast_sign_loss)]
        let mut zz = ((v << 1) ^ (v >> 63)) as u64;
        while (zz & !0x7F) != 0 {
            #[allow(clippy::cast_possible_truncation)]
            out.push(((zz as u8) & 0x7F) | 0x80);
            zz >>= 7;
        }
        #[allow(clippy::cast_possible_truncation)]
        out.push(zz as u8);
    }

    fn encode_avro_str(s: &str, out: &mut Vec<u8>) {
        encode_zigzag_long(i64::try_from(s.len()).unwrap_or(0), out);
        out.extend_from_slice(s.as_bytes());
    }

    #[test]
    fn parse_and_decode_all_primitives() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(AvroSchema::parse_json(br#""null""#)?, AvroSchema::Null);
        assert_eq!(
            AvroSchema::parse_json(br#"{"type":"string"}"#)?,
            AvroSchema::String
        );

        assert_eq!(AvroSchema::Null.decode_to_json(&[])?, "null");
        assert_eq!(AvroSchema::Boolean.decode_to_json(&[1])?, "true");
        assert_eq!(AvroSchema::Boolean.decode_to_json(&[0])?, "false");

        let mut buf = Vec::new();
        encode_zigzag_long(-42, &mut buf);
        assert_eq!(AvroSchema::Int.decode_to_json(&buf)?, "-42");

        buf.clear();
        encode_zigzag_long(i64::MIN, &mut buf);
        assert_eq!(AvroSchema::Long.decode_to_json(&buf)?, i64::MIN.to_string());

        let f: f32 = 2.5;
        assert_eq!(AvroSchema::Float.decode_to_json(&f.to_le_bytes())?, "2.5");
        assert_eq!(
            AvroSchema::Float.decode_to_json(&f32::NAN.to_le_bytes())?,
            "null"
        );

        let d: f64 = -12.25;
        assert_eq!(
            AvroSchema::Double.decode_to_json(&d.to_le_bytes())?,
            "-12.25"
        );

        buf.clear();
        encode_zigzag_long(3, &mut buf);
        buf.extend_from_slice(&[b'A', 0x00, 0xFF]);
        assert_eq!(
            AvroSchema::Bytes.decode_to_json(&buf)?,
            r#""A\u0000\u00ff""#
        );

        buf.clear();
        encode_avro_str("hi \"avro\"", &mut buf);
        assert_eq!(AvroSchema::String.decode_to_json(&buf)?, r#""hi \"avro\"""#);

        assert_eq!(
            AvroSchema::Fixed(2).decode_to_json(&[b'x', 0x0A])?,
            r#""x\n""#
        );
        Ok(())
    }

    #[test]
    fn complex_record_named_types_blocks_and_tape() -> Result<(), Box<dyn std::error::Error>> {
        let schema_json = r#"{
          "type": "record",
          "name": "Telemetry",
          "namespace": "io.hallow",
          "fields": [
            {"name": "level", "type": {"type": "enum", "name": "Level", "symbols": ["INFO", "ERROR"]}},
            {"name": "prev_level", "type": "Level"},
            {"name": "msg", "type": ["null", "string"]},
            {"name": "empty_opt", "type": ["null", "int"]},
            {"name": "tags", "type": {"type": "array", "items": "string"}},
            {"name": "meta", "type": {"type": "map", "values": "int"}},
            {"name": "digest", "type": {"type": "fixed", "name": "Digest2", "size": 2}}
          ]
        }"#;
        let schema = AvroSchema::parse_json(schema_json.as_bytes())?;

        let mut bin = Vec::new();
        encode_zigzag_long(1, &mut bin); // level = ERROR
        encode_zigzag_long(0, &mut bin); // prev_level = INFO
        encode_zigzag_long(1, &mut bin); // msg union branch 1 (string)
        encode_avro_str("timeout", &mut bin);
        encode_zigzag_long(0, &mut bin); // empty_opt union branch 0 (null)

        // tags array encoded with negative count + byte-size block
        let mut arr_items = Vec::new();
        encode_avro_str("a", &mut arr_items);
        encode_avro_str("b", &mut arr_items);
        encode_zigzag_long(-2, &mut bin);
        encode_zigzag_long(i64::try_from(arr_items.len())?, &mut bin);
        bin.extend_from_slice(&arr_items);
        encode_zigzag_long(0, &mut bin);

        // meta map encoded with positive count block
        encode_zigzag_long(1, &mut bin);
        encode_avro_str("code", &mut bin);
        encode_zigzag_long(504, &mut bin);
        encode_zigzag_long(0, &mut bin);

        // digest fixed(2)
        bin.extend_from_slice(b"ok");

        let json = schema.decode_to_json(&bin)?;
        assert_eq!(
            json,
            r#"{"level":"ERROR","prev_level":"INFO","msg":"timeout","empty_opt":null,"tags":["a","b"],"meta":{"code":504},"digest":"ok"}"#
        );

        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 1, 9, b"svc", b"");
        schema.decode_into_tape(&bin, &mut tape, ev)?;
        assert_eq!(tape.get_str(ev, b"level"), Some(b"ERROR".as_slice()));
        assert_eq!(tape.get_str(ev, b"prev_level"), Some(b"INFO".as_slice()));
        assert_eq!(tape.get_str(ev, b"msg"), Some(b"timeout".as_slice()));
        assert_eq!(tape.get_field(ev, b"empty_opt"), Some(FieldValue::Null));
        assert_eq!(tape.get_str(ev, b"tags"), Some(br#"["a","b"]"#.as_slice()));
        assert_eq!(
            tape.get_str(ev, b"meta"),
            Some(br#"{"code":504}"#.as_slice())
        );
        assert_eq!(tape.get_str(ev, b"digest"), Some(b"ok".as_slice()));
        Ok(())
    }

    #[test]
    fn confluent_wire_header_parsing() {
        assert_eq!(parse_confluent_wire_header(&[]), None);
        assert_eq!(parse_confluent_wire_header(&[0x00, 0, 0, 0]), None);
        assert_eq!(parse_confluent_wire_header(&[0x01, 0, 0, 0, 1]), None);
        assert_eq!(
            parse_confluent_wire_header(&[0x00, 0x00, 0x00, 0x01, 0x2A, 0xAA, 0xBB]),
            Some((298, &[0xAA, 0xBB][..]))
        );
    }

    #[test]
    fn malformed_schemas_and_binaries_error() {
        assert!(AvroSchema::parse_json(b"").is_err());
        assert!(AvroSchema::parse_json(b"[]").is_err());
        assert!(AvroSchema::parse_json(br#"[["null"]]"#).is_err());
        assert!(AvroSchema::parse_json(br#"{"type":"unknown"}"#).is_err());
        assert!(AvroSchema::parse_json(br#"{"type":"enum","name":"E","symbols":[]}"#).is_err());
        assert!(AvroSchema::parse_json(br#"{"type":"fixed","name":"F","size":-1}"#).is_err());
        assert!(AvroSchema::parse_json(br#"{"type":"string"} extra"#).is_err());

        assert!(AvroSchema::Boolean.decode_to_json(&[]).is_err());
        assert!(AvroSchema::Boolean.decode_to_json(&[2]).is_err());
        assert!(AvroSchema::String.decode_to_json(&[0x04, b'a']).is_err());
        assert!(AvroSchema::String.decode_to_json(&[0x02, 0xFF]).is_err());
        assert!(AvroSchema::Int.decode_to_json(&[0x80]).is_err());
        assert!(AvroSchema::Fixed(4).decode_to_json(&[1, 2]).is_err());
        assert!(AvroSchema::Null.decode_to_json(&[1]).is_err());

        // Block byte-size mismatch
        let arr = AvroSchema::Array(Box::new(AvroSchema::Boolean));
        let mut bad_block = Vec::new();
        encode_zigzag_long(-1, &mut bad_block);
        encode_zigzag_long(3, &mut bad_block);
        bad_block.extend_from_slice(&[1, 0, 0]);
        assert!(arr.decode_to_json(&bad_block).is_err());

        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 0, b"", b"");
        assert!(
            AvroSchema::String
                .decode_into_tape(&[0], &mut tape, ev)
                .is_err()
        );
        let rec = AvroSchema::Record(vec![]);
        assert!(rec.decode_into_tape(&[], &mut tape, 99).is_err());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn schema_registry_fetch_auth_cache_and_eviction()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let hits = Arc::new(AtomicUsize::new(0));
        let server_hits = Arc::clone(&hits);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let hits_c = Arc::clone(&server_hits);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        hits_c.fetch_add(1, Ordering::Relaxed);
                        let auth_ok = req
                            .headers()
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            == Some("Bearer secret");
                        let path = req.uri().path().to_owned();
                        async move {
                            if !auth_ok {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::UNAUTHORIZED)
                                        .body(Full::new(Bytes::from_static(b"unauthorized")))
                                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                );
                            }
                            let resp_body = match path.as_str() {
                                "/schemas/ids/7" => {
                                    r#"{"schema":"{\"type\":\"record\",\"name\":\"Ev\",\"fields\":[{\"name\":\"ok\",\"type\":\"boolean\"}]}"}"#
                                }
                                "/schemas/ids/8" => r#"{"schema":"\"string\""}"#,
                                "/schemas/ids/9" => r#"{"schema":"\"int\""}"#,
                                _ => {
                                    return Ok(Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from_static(b"not found")))
                                        .unwrap_or_else(|_| {
                                            Response::new(Full::new(Bytes::new()))
                                        }));
                                }
                            };
                            Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from_static(resp_body.as_bytes())))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        let client = build_http_client(&ClientTlsConfig::default(), false)?;
        let cache = SchemaRegistryCache::new(
            &format!("http://{addr}/"),
            client,
            2,
            Some("Bearer secret".to_owned()),
        );

        let s7 = cache.fetch_schema(7).await?;
        let s7_cached = cache.fetch_schema(7).await?;
        assert_eq!(s7, s7_cached);
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        assert_eq!(s7.decode_to_json(&[1])?, r#"{"ok":true}"#);

        let _ = cache.fetch_schema(8).await?;
        let _ = cache.fetch_schema(9).await?;
        // Bounded cap = 2 evicted id 7.
        assert!(cache.get_cached(7).is_none());
        assert!(cache.get_cached(8).is_some());
        assert!(cache.get_cached(9).is_some());
        assert!(cache.fetch_schema(404).await.is_err());

        // Direct insert, overwrite existing id, and zero-capacity cache paths
        cache.insert(9, AvroSchema::Boolean);
        assert_eq!(cache.get_cached(9), Some(Arc::new(AvroSchema::Boolean)));
        let zero_cache = SchemaRegistryCache::new(
            &format!("http://{addr}/"),
            build_http_client(&ClientTlsConfig::default(), false)?,
            0,
            None,
        );
        zero_cache.insert(1, AvroSchema::Null);
        assert!(zero_cache.get_cached(1).is_none());

        // decode_into_tape across all primitive + complex types and error branches
        let full_schema = AvroSchema::parse_json(
            br#"{
              "type": "record",
              "name": "All",
              "namespace": "com.acme",
              "fields": [
                {"name": "b", "type": "boolean"},
                {"name": "l", "type": "long"},
                {"name": "f", "type": "float"},
                {"name": "d", "type": "double"},
                {"name": "raw", "type": "bytes"},
                {"name": "u", "type": ["null", "string"]},
                {"name": "m", "type": {"type": "map", "values": "int"}}
              ]
            }"#,
        )?;
        let mut payload = Vec::new();
        payload.push(1); // bool true
        payload.push(20); // long 10
        payload.extend_from_slice(&1.5f32.to_le_bytes());
        payload.extend_from_slice(&2.25f64.to_le_bytes());
        payload.push(4); // bytes len 2
        payload.extend_from_slice(b"hi");
        payload.push(2); // union branch 1 (string)
        payload.push(4); // string len 2
        payload.extend_from_slice(b"ok");
        payload.push(4); // map 2 entries
        payload.push(2); // key len 1
        payload.push(b'a');
        payload.push(2); // val 1
        payload.push(2); // key len 1
        payload.push(b'b');
        payload.push(4); // val 2
        payload.push(0); // end of map

        let mut tape = EventTape::default();
        let ev = tape.push_event(crate::tape::EventKind::Log, 0, 9, b"svc", b"");
        full_schema.decode_into_tape(&payload, &mut tape, ev)?;
        assert_eq!(tape.get_field(ev, b"b"), Some(FieldValue::Bool(true)));
        assert_eq!(tape.get_field(ev, b"l"), Some(FieldValue::Int(10)));
        assert_eq!(tape.get_str(ev, b"raw"), Some(b"hi".as_slice()));
        assert_eq!(tape.get_str(ev, b"u"), Some(b"ok".as_slice()));
        assert!(full_schema.decode_to_json(&payload)?.contains("\"b\":true"));

        // Trailing unread bytes & error paths
        let mut with_extra = payload.clone();
        with_extra.push(0x99);
        assert!(
            full_schema
                .decode_into_tape(&with_extra, &mut tape, ev)
                .is_err()
        );
        assert!(AvroSchema::parse_json(br#"{"type":"fixed","name":"F","size":99999999}"#).is_err());
        assert!(AvroSchema::parse_json(br#"{"type":"record","name":"R","fields":"bad"}"#).is_err());
        assert!(
            AvroSchema::parse_json(br#"{"type":"record","name":"R","fields":[{"name":""}]}"#)
                .is_err()
        );
        assert!(
            AvroSchema::parse_json(br#"{"type":"record","name":"R","fields":[{"name":"x"}]}"#)
                .is_err()
        );
        assert!(AvroSchema::parse_json(br#"{"type":"enum","name":"E","symbols":"bad"}"#).is_err());
        assert!(AvroSchema::parse_json(br#"{"type":{"type":"string"}}"#).is_ok());

        srv.abort();
        Ok(())
    }
}
