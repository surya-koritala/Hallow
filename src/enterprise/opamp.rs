// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! Pure-Rust OpenTelemetry `OpAMP` (Open Agent Management Protocol) HTTP Server Bridge.
//!
//! Implements zero-dependency Protobuf wire decoding for `AgentToServer` and encoding
//! for `ServerToAgent` per the official OpenTelemetry `opamp/v1/opamp.proto` specification,
//! along with a bounded, thread-safe [`OpAmpRegistry`] and Prometheus-exported [`OpAmpMetrics`].

#![forbid(unsafe_code)]

use crate::control::hex_encode;
use crate::destinations::push_json_str;
use crate::wire::{
    WireError, append_len_field, encode_varint, read_fixed64, read_len_delimited, read_tag,
    read_varint, skip_field,
};
use ring::digest;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const WIRE_LEN: u8 = 2;

/// Default maximum number of `OpAMP` agents tracked in [`OpAmpRegistry`].
pub const DEFAULT_MAX_AGENTS: usize = 10_000;

/// Maximum permitted length in bytes of `AgentToServer.instance_uid`.
pub const MAX_INSTANCE_UID_BYTES: usize = 64;

// ----------------------------------------------------------------------------
// OpAMP AgentCapabilities bitmask (`opamp/v1/opamp.proto`)
// ----------------------------------------------------------------------------

/// Unspecified agent capability.
pub const AGENT_CAP_UNSPECIFIED: u64 = 0;
/// Agent can report status (`0x0001`).
pub const AGENT_CAP_REPORTS_STATUS: u64 = 1 << 0;
/// Agent can accept remote configuration (`0x0002`).
pub const AGENT_CAP_ACCEPTS_REMOTE_CONFIG: u64 = 1 << 1;
/// Agent reports its effective configuration (`0x0004`).
pub const AGENT_CAP_REPORTS_EFFECTIVE_CONFIG: u64 = 1 << 2;
/// Agent accepts packages (`0x0008`).
pub const AGENT_CAP_ACCEPTS_PACKAGES: u64 = 1 << 3;
/// Agent reports package statuses (`0x0010`).
pub const AGENT_CAP_REPORTS_PACKAGE_STATUSES: u64 = 1 << 4;
/// Agent reports own traces (`0x0020`).
pub const AGENT_CAP_REPORTS_OWN_TRACES: u64 = 1 << 5;
/// Agent reports own metrics (`0x0040`).
pub const AGENT_CAP_REPORTS_OWN_METRICS: u64 = 1 << 6;
/// Agent reports own logs (`0x0080`).
pub const AGENT_CAP_REPORTS_OWN_LOGS: u64 = 1 << 7;
/// Agent accepts `OpAMP` connection settings (`0x0100`).
pub const AGENT_CAP_ACCEPTS_OPAMP_CONNECTION_SETTINGS: u64 = 1 << 8;
/// Agent accepts other connection settings (`0x0200`).
pub const AGENT_CAP_ACCEPTS_OTHER_CONNECTION_SETTINGS: u64 = 1 << 9;
/// Agent accepts restart command (`0x0400`).
pub const AGENT_CAP_ACCEPTS_RESTART_COMMAND: u64 = 1 << 10;
/// Agent reports component health (`0x0800`).
pub const AGENT_CAP_REPORTS_HEALTH: u64 = 1 << 11;
/// Agent reports remote config status (`0x1000`).
pub const AGENT_CAP_REPORTS_REMOTE_CONFIG: u64 = 1 << 12;
/// Agent reports heartbeat (`0x2000`).
pub const AGENT_CAP_REPORTS_HEARTBEAT: u64 = 1 << 13;
/// Agent reports available components (`0x4000`).
pub const AGENT_CAP_REPORTS_AVAILABLE_COMPONENTS: u64 = 1 << 14;
/// Agent reports connection settings status (`0x8000`).
pub const AGENT_CAP_REPORTS_CONNECTION_SETTINGS_STATUS: u64 = 1 << 15;

// ----------------------------------------------------------------------------
// OpAMP ServerCapabilities bitmask (`opamp/v1/opamp.proto`)
// ----------------------------------------------------------------------------

/// Unspecified server capability.
pub const SERVER_CAP_UNSPECIFIED: u64 = 0;
/// Server accepts agent status reports (`0x0001`).
pub const SERVER_CAP_ACCEPTS_STATUS: u64 = 1 << 0;
/// Server offers remote configuration (`0x0002`).
pub const SERVER_CAP_OFFERS_REMOTE_CONFIG: u64 = 1 << 1;
/// Server accepts effective configuration reports (`0x0004`).
pub const SERVER_CAP_ACCEPTS_EFFECTIVE_CONFIG: u64 = 1 << 2;
/// Server offers packages (`0x0008`).
pub const SERVER_CAP_OFFERS_PACKAGES: u64 = 1 << 3;
/// Server accepts package status reports (`0x0010`).
pub const SERVER_CAP_ACCEPTS_PACKAGES_STATUS: u64 = 1 << 4;
/// Server offers connection settings (`0x0020`).
pub const SERVER_CAP_OFFERS_CONNECTION_SETTINGS: u64 = 1 << 5;
/// Server accepts connection settings requests (`0x0040`).
pub const SERVER_CAP_ACCEPTS_CONNECTION_SETTINGS_REQUEST: u64 = 1 << 6;

/// Default capability bitmask advertised by Hallow's `OpAMP` bridge (`0x07`).
pub const SERVER_CAPABILITIES_DEFAULT: u64 = SERVER_CAP_ACCEPTS_STATUS
    | SERVER_CAP_OFFERS_REMOTE_CONFIG
    | SERVER_CAP_ACCEPTS_EFFECTIVE_CONFIG;

// ----------------------------------------------------------------------------
// OpAMP Flags & Error Types (`opamp/v1/opamp.proto`)
// ----------------------------------------------------------------------------

/// Unspecified `ServerToAgentFlags`.
pub const SERVER_FLAG_UNSPECIFIED: u64 = 0;
/// Instructs the agent to report its complete state on the next message (`0x01`).
pub const SERVER_FLAG_REPORT_FULL_STATE: u64 = 1 << 0;
/// Instructs the agent to report available components (`0x02`).
pub const SERVER_FLAG_REPORT_AVAILABLE_COMPONENTS: u64 = 1 << 1;

/// Unspecified `AgentToServerFlags`.
pub const AGENT_FLAG_UNSPECIFIED: u64 = 0;
/// Agent requests a server-assigned instance UID (`0x01`).
pub const AGENT_FLAG_REQUEST_INSTANCE_UID: u64 = 1 << 0;

/// `ServerErrorResponseType_Unknown`.
pub const SERVER_ERROR_UNKNOWN: u32 = 0;
/// `ServerErrorResponseType_BadRequest`.
pub const SERVER_ERROR_BAD_REQUEST: u32 = 1;
/// `ServerErrorResponseType_Unavailable`.
pub const SERVER_ERROR_UNAVAILABLE: u32 = 2;

/// `OpAMP` `RemoteConfigStatuses` enum (`opamp/v1/opamp.proto`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RemoteConfigStatusCode {
    #[default]
    Unset,
    Applied,
    Applying,
    Failed,
    Unknown(u64),
}

impl RemoteConfigStatusCode {
    /// Decode from a Protobuf varint enum value.
    pub const fn from_wire(value: u64) -> Self {
        match value {
            0 => Self::Unset,
            1 => Self::Applied,
            2 => Self::Applying,
            3 => Self::Failed,
            other => Self::Unknown(other),
        }
    }

    /// Encode to a Protobuf varint enum value.
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::Unset => 0,
            Self::Applied => 1,
            Self::Applying => 2,
            Self::Failed => 3,
            Self::Unknown(other) => other,
        }
    }

    /// Lowercase status string used in JSON API responses.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unset => "unset",
            Self::Applied => "applied",
            Self::Applying => "applying",
            Self::Failed => "failed",
            Self::Unknown(_) => "unknown",
        }
    }
}

// ============================================================================
// 1. OpAMP Protobuf Message Models
// ============================================================================

/// Single configuration file inside an `OpAMP` `AgentConfigMap`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentConfigFile {
    pub body: Vec<u8>,
    pub content_type: String,
}

/// `OpAMP` `AgentDescription` message (field 3 of `AgentToServer`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentDescription {
    pub identifying_attributes: BTreeMap<String, String>,
    pub non_identifying_attributes: BTreeMap<String, String>,
}

/// `OpAMP` `ComponentHealth` message (field 5 of `AgentToServer`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComponentHealth {
    pub healthy: bool,
    pub start_time_unix_nano: u64,
    pub last_error: String,
    pub status: String,
    pub status_time_unix_nano: u64,
}

/// `OpAMP` `RemoteConfigStatus` message (field 7 of `AgentToServer`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteConfigStatus {
    pub last_remote_config_hash: Vec<u8>,
    pub status: RemoteConfigStatusCode,
    pub error_message: String,
}

/// `OpAMP` `AgentToServer` message (`opamp/v1/opamp.proto`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentToServer {
    pub instance_uid: Vec<u8>,
    pub sequence_num: u64,
    pub agent_description: Option<AgentDescription>,
    pub capabilities: u64,
    pub health: Option<ComponentHealth>,
    pub effective_config: Option<BTreeMap<String, AgentConfigFile>>,
    pub remote_config_status: Option<RemoteConfigStatus>,
    pub agent_disconnect: bool,
    pub flags: u64,
}

/// `OpAMP` `ServerErrorResponse` message (field 2 of `ServerToAgent`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerErrorResponse {
    pub error_type: u32,
    pub error_message: String,
}

/// `OpAMP` `AgentRemoteConfig` message (field 3 of `ServerToAgent`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentRemoteConfig {
    pub config: BTreeMap<String, AgentConfigFile>,
    pub config_hash: Vec<u8>,
}

/// `OpAMP` `ServerToAgent` message (`opamp/v1/opamp.proto`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerToAgent {
    pub instance_uid: Vec<u8>,
    pub error_response: Option<ServerErrorResponse>,
    pub remote_config: Option<AgentRemoteConfig>,
    pub flags: u64,
    pub capabilities: u64,
}

// ============================================================================
// 2. Pure-Rust Protobuf Wire Codecs (`opamp/v1/opamp.proto`)
// ============================================================================

#[inline]
fn append_varint_field(field_number: u32, value: u64, out: &mut Vec<u8>) {
    let tag = (u64::from(field_number) << 3) | u64::from(WIRE_VARINT);
    encode_varint(tag, out);
    encode_varint(value, out);
}

#[inline]
fn append_fixed64_field(field_number: u32, value: u64, out: &mut Vec<u8>) {
    let tag = (u64::from(field_number) << 3) | u64::from(WIRE_I64);
    encode_varint(tag, out);
    out.extend_from_slice(&value.to_le_bytes());
}

/// Compute the 32-byte `SHA-256` digest used as `AgentRemoteConfig.config_hash`.
pub fn compute_config_hash(body: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, body).as_ref().to_vec()
}

/// Encode a `ServerToAgent` error response carrying a [`ServerErrorResponse`].
pub fn encode_error_response(instance_uid: &[u8], error_type: u32, error_message: &str) -> Vec<u8> {
    encode_server_to_agent(&ServerToAgent {
        instance_uid: instance_uid.to_vec(),
        error_response: Some(ServerErrorResponse {
            error_type,
            error_message: error_message.to_owned(),
        }),
        remote_config: None,
        flags: 0,
        capabilities: SERVER_CAPABILITIES_DEFAULT,
    })
}

/// Decode a Protobuf-encoded `OpAMP` `AgentToServer` wire frame.
///
/// Unknown fields are cleanly skipped for forward compatibility with OpenTelemetry
/// Collectors (`opampextension` / `opampsupervisor`).
///
/// # Errors
/// Returns an error diagnostic if the Protobuf frame is malformed or if `instance_uid`
/// is empty or exceeds [`MAX_INSTANCE_UID_BYTES`].
pub fn decode_agent_to_server(wire: &[u8]) -> Result<AgentToServer, String> {
    let msg = decode_agent_to_server_wire(wire)
        .map_err(|e| format!("invalid OpAMP AgentToServer: {e}"))?;

    if msg.instance_uid.is_empty() || msg.instance_uid.len() > MAX_INSTANCE_UID_BYTES {
        return Err(format!(
            "invalid OpAMP AgentToServer.instance_uid length {} (expected 1..={MAX_INSTANCE_UID_BYTES})",
            msg.instance_uid.len()
        ));
    }

    Ok(msg)
}

fn decode_agent_to_server_wire(wire: &[u8]) -> Result<AgentToServer, WireError> {
    let mut msg = AgentToServer::default();
    let mut pos = 0;

    while pos < wire.len() {
        let (field_num, wire_type) = read_tag(wire, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => msg.instance_uid = read_len_delimited(wire, &mut pos)?.to_vec(),
            (2, WIRE_VARINT) => msg.sequence_num = read_varint(wire, &mut pos)?,
            (3, WIRE_LEN) => {
                msg.agent_description = Some(decode_agent_description(read_len_delimited(
                    wire, &mut pos,
                )?)?);
            }
            (4, WIRE_VARINT) => msg.capabilities = read_varint(wire, &mut pos)?,
            (5, WIRE_LEN) => {
                msg.health = Some(decode_component_health(read_len_delimited(
                    wire, &mut pos,
                )?)?);
            }
            (6, WIRE_LEN) => {
                msg.effective_config = Some(decode_effective_config(read_len_delimited(
                    wire, &mut pos,
                )?)?);
            }
            (7, WIRE_LEN) => {
                msg.remote_config_status = Some(decode_remote_config_status(read_len_delimited(
                    wire, &mut pos,
                )?)?);
            }
            (9, WIRE_LEN) => {
                let _ = read_len_delimited(wire, &mut pos)?;
                msg.agent_disconnect = true;
            }
            (10, WIRE_VARINT) => msg.flags = read_varint(wire, &mut pos)?,
            _ => skip_field(wire, &mut pos, wire_type)?,
        }
    }

    Ok(msg)
}

/// Encode an `OpAMP` `AgentToServer` message into Protobuf wire bytes.
pub fn encode_agent_to_server(msg: &AgentToServer) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    if !msg.instance_uid.is_empty() {
        append_len_field(1, &msg.instance_uid, &mut out);
    }
    if msg.sequence_num != 0 {
        append_varint_field(2, msg.sequence_num, &mut out);
    }
    if let Some(ref desc) = msg.agent_description {
        let mut sub = Vec::new();
        for (k, v) in &desc.identifying_attributes {
            let kv = encode_kv_string(k, v);
            append_len_field(1, &kv, &mut sub);
        }
        for (k, v) in &desc.non_identifying_attributes {
            let kv = encode_kv_string(k, v);
            append_len_field(2, &kv, &mut sub);
        }
        append_len_field(3, &sub, &mut out);
    }
    if msg.capabilities != 0 {
        append_varint_field(4, msg.capabilities, &mut out);
    }
    if let Some(ref health) = msg.health {
        let mut sub = Vec::new();
        if health.healthy {
            append_varint_field(1, 1, &mut sub);
        }
        if health.start_time_unix_nano != 0 {
            append_fixed64_field(2, health.start_time_unix_nano, &mut sub);
        }
        if !health.last_error.is_empty() {
            append_len_field(3, health.last_error.as_bytes(), &mut sub);
        }
        if !health.status.is_empty() {
            append_len_field(4, health.status.as_bytes(), &mut sub);
        }
        if health.status_time_unix_nano != 0 {
            append_fixed64_field(5, health.status_time_unix_nano, &mut sub);
        }
        append_len_field(5, &sub, &mut out);
    }
    if let Some(ref cfg_map) = msg.effective_config {
        let map_wire = encode_config_map(cfg_map);
        let mut eff = Vec::with_capacity(map_wire.len() + 8);
        if !map_wire.is_empty() {
            append_len_field(1, &map_wire, &mut eff);
        }
        append_len_field(6, &eff, &mut out);
    }
    if let Some(ref rcs) = msg.remote_config_status {
        let mut sub = Vec::new();
        if !rcs.last_remote_config_hash.is_empty() {
            append_len_field(1, &rcs.last_remote_config_hash, &mut sub);
        }
        let status_wire = rcs.status.to_wire();
        if status_wire != 0 {
            append_varint_field(2, status_wire, &mut sub);
        }
        if !rcs.error_message.is_empty() {
            append_len_field(3, rcs.error_message.as_bytes(), &mut sub);
        }
        append_len_field(7, &sub, &mut out);
    }
    if msg.agent_disconnect {
        append_len_field(9, &[], &mut out);
    }
    if msg.flags != 0 {
        append_varint_field(10, msg.flags, &mut out);
    }
    out
}

/// Encode an `OpAMP` `ServerToAgent` message into Protobuf wire bytes.
pub fn encode_server_to_agent(msg: &ServerToAgent) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    if !msg.instance_uid.is_empty() {
        append_len_field(1, &msg.instance_uid, &mut out);
    }
    if let Some(ref err) = msg.error_response {
        let mut sub = Vec::new();
        if err.error_type != 0 {
            append_varint_field(1, u64::from(err.error_type), &mut sub);
        }
        if !err.error_message.is_empty() {
            append_len_field(2, err.error_message.as_bytes(), &mut sub);
        }
        append_len_field(2, &sub, &mut out);
    }
    if let Some(ref rc) = msg.remote_config {
        let mut sub = Vec::new();
        let map_wire = encode_config_map(&rc.config);
        if !map_wire.is_empty() {
            append_len_field(1, &map_wire, &mut sub);
        }
        if !rc.config_hash.is_empty() {
            append_len_field(2, &rc.config_hash, &mut sub);
        }
        append_len_field(3, &sub, &mut out);
    }
    if msg.flags != 0 {
        append_varint_field(6, msg.flags, &mut out);
    }
    if msg.capabilities != 0 {
        append_varint_field(7, msg.capabilities, &mut out);
    }
    out
}

/// Decode a Protobuf-encoded `OpAMP` `ServerToAgent` wire frame.
///
/// # Errors
/// Returns an error diagnostic if the Protobuf frame is malformed.
pub fn decode_server_to_agent(wire: &[u8]) -> Result<ServerToAgent, String> {
    decode_server_to_agent_wire(wire).map_err(|e| format!("invalid OpAMP ServerToAgent: {e}"))
}

fn decode_server_to_agent_wire(wire: &[u8]) -> Result<ServerToAgent, WireError> {
    let mut msg = ServerToAgent::default();
    let mut pos = 0;

    while pos < wire.len() {
        let (field_num, wire_type) = read_tag(wire, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => msg.instance_uid = read_len_delimited(wire, &mut pos)?.to_vec(),
            (2, WIRE_LEN) => {
                msg.error_response = Some(decode_server_error_response(read_len_delimited(
                    wire, &mut pos,
                )?)?);
            }
            (3, WIRE_LEN) => {
                msg.remote_config = Some(decode_agent_remote_config(read_len_delimited(
                    wire, &mut pos,
                )?)?);
            }
            (6, WIRE_VARINT) => msg.flags = read_varint(wire, &mut pos)?,
            (7, WIRE_VARINT) => msg.capabilities = read_varint(wire, &mut pos)?,
            _ => skip_field(wire, &mut pos, wire_type)?,
        }
    }

    Ok(msg)
}

fn decode_agent_description(buf: &[u8]) -> Result<AgentDescription, WireError> {
    let mut desc = AgentDescription::default();
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => {
                let (k, v) = decode_kv(read_len_delimited(buf, &mut pos)?)?;
                if !k.is_empty() {
                    desc.identifying_attributes.insert(k, v);
                }
            }
            (2, WIRE_LEN) => {
                let (k, v) = decode_kv(read_len_delimited(buf, &mut pos)?)?;
                if !k.is_empty() {
                    desc.non_identifying_attributes.insert(k, v);
                }
            }
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(desc)
}

fn decode_kv(buf: &[u8]) -> Result<(String, String), WireError> {
    let mut key = String::new();
    let mut val = String::new();
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => {
                key = String::from_utf8_lossy(read_len_delimited(buf, &mut pos)?).into_owned();
            }
            (2, WIRE_LEN) => val = decode_any_value(read_len_delimited(buf, &mut pos)?)?,
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok((key, val))
}

fn decode_any_value(buf: &[u8]) -> Result<String, WireError> {
    let mut out = String::new();
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => {
                out = String::from_utf8_lossy(read_len_delimited(buf, &mut pos)?).into_owned();
            }
            (2, WIRE_VARINT) => {
                let v = read_varint(buf, &mut pos)?;
                if v != 0 { "true" } else { "false" }.clone_into(&mut out);
            }
            (3, WIRE_VARINT) => {
                #[allow(clippy::cast_possible_wrap)]
                let signed = read_varint(buf, &mut pos)? as i64;
                out = signed.to_string();
            }
            (4, WIRE_I64) => out = f64::from_bits(read_fixed64(buf, &mut pos)?).to_string(),
            (7, WIRE_LEN) => out = hex_encode(read_len_delimited(buf, &mut pos)?),
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(out)
}

fn encode_kv_string(key: &str, value: &str) -> Vec<u8> {
    let mut any = Vec::with_capacity(value.len() + 4);
    if !value.is_empty() {
        append_len_field(1, value.as_bytes(), &mut any);
    }
    let mut kv = Vec::with_capacity(key.len() + any.len() + 8);
    if !key.is_empty() {
        append_len_field(1, key.as_bytes(), &mut kv);
    }
    append_len_field(2, &any, &mut kv);
    kv
}

fn decode_component_health(buf: &[u8]) -> Result<ComponentHealth, WireError> {
    let mut health = ComponentHealth::default();
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_VARINT) => health.healthy = read_varint(buf, &mut pos)? != 0,
            (2, WIRE_I64) => health.start_time_unix_nano = read_fixed64(buf, &mut pos)?,
            (3, WIRE_LEN) => {
                health.last_error =
                    String::from_utf8_lossy(read_len_delimited(buf, &mut pos)?).into_owned();
            }
            (4, WIRE_LEN) => {
                health.status =
                    String::from_utf8_lossy(read_len_delimited(buf, &mut pos)?).into_owned();
            }
            (5, WIRE_I64) => health.status_time_unix_nano = read_fixed64(buf, &mut pos)?,
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(health)
}

fn decode_effective_config(buf: &[u8]) -> Result<BTreeMap<String, AgentConfigFile>, WireError> {
    let mut out = BTreeMap::new();
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            decode_config_map(read_len_delimited(buf, &mut pos)?, &mut out)?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(out)
}

fn decode_config_map(
    buf: &[u8],
    out: &mut BTreeMap<String, AgentConfigFile>,
) -> Result<(), WireError> {
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let (k, file) = decode_config_map_entry(read_len_delimited(buf, &mut pos)?)?;
            out.insert(k, file);
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(())
}

fn decode_config_map_entry(buf: &[u8]) -> Result<(String, AgentConfigFile), WireError> {
    let mut key = String::new();
    let mut file = AgentConfigFile::default();
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => {
                key = String::from_utf8_lossy(read_len_delimited(buf, &mut pos)?).into_owned();
            }
            (2, WIRE_LEN) => file = decode_config_file(read_len_delimited(buf, &mut pos)?)?,
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok((key, file))
}

fn decode_config_file(buf: &[u8]) -> Result<AgentConfigFile, WireError> {
    let mut file = AgentConfigFile::default();
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => file.body = read_len_delimited(buf, &mut pos)?.to_vec(),
            (2, WIRE_LEN) => {
                file.content_type =
                    String::from_utf8_lossy(read_len_delimited(buf, &mut pos)?).into_owned();
            }
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(file)
}

fn encode_config_map(map: &BTreeMap<String, AgentConfigFile>) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, file) in map {
        let mut file_buf = Vec::with_capacity(file.body.len() + file.content_type.len() + 8);
        if !file.body.is_empty() {
            append_len_field(1, &file.body, &mut file_buf);
        }
        if !file.content_type.is_empty() {
            append_len_field(2, file.content_type.as_bytes(), &mut file_buf);
        }
        let mut entry = Vec::with_capacity(name.len() + file_buf.len() + 8);
        if !name.is_empty() {
            append_len_field(1, name.as_bytes(), &mut entry);
        }
        append_len_field(2, &file_buf, &mut entry);
        append_len_field(1, &entry, &mut out);
    }
    out
}

fn decode_remote_config_status(buf: &[u8]) -> Result<RemoteConfigStatus, WireError> {
    let mut rcs = RemoteConfigStatus::default();
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => {
                rcs.last_remote_config_hash = read_len_delimited(buf, &mut pos)?.to_vec();
            }
            (2, WIRE_VARINT) => {
                rcs.status = RemoteConfigStatusCode::from_wire(read_varint(buf, &mut pos)?);
            }
            (3, WIRE_LEN) => {
                rcs.error_message =
                    String::from_utf8_lossy(read_len_delimited(buf, &mut pos)?).into_owned();
            }
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(rcs)
}

fn decode_server_error_response(buf: &[u8]) -> Result<ServerErrorResponse, WireError> {
    let mut err = ServerErrorResponse::default();
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_VARINT) => {
                err.error_type = u32::try_from(read_varint(buf, &mut pos)?).unwrap_or(0);
            }
            (2, WIRE_LEN) => {
                err.error_message =
                    String::from_utf8_lossy(read_len_delimited(buf, &mut pos)?).into_owned();
            }
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(err)
}

fn decode_agent_remote_config(buf: &[u8]) -> Result<AgentRemoteConfig, WireError> {
    let mut rc = AgentRemoteConfig::default();
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => decode_config_map(read_len_delimited(buf, &mut pos)?, &mut rc.config)?,
            (2, WIRE_LEN) => rc.config_hash = read_len_delimited(buf, &mut pos)?.to_vec(),
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(rc)
}

// ============================================================================
// 3. Prometheus Metrics & Bounded OpAMP Agent Registry
// ============================================================================

/// Atomic operational metrics for Hallow's `OpAMP` HTTP Server Bridge.
#[derive(Debug, Default)]
pub struct OpAmpMetrics {
    pub messages_total: AtomicU64,
    pub agents_connected: AtomicU64,
    pub remote_configs_pushed: AtomicU64,
    pub errors_total: AtomicU64,
}

impl OpAmpMetrics {
    /// Render `OpAMP` bridge metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "# HELP hallow_opamp_messages_total Total valid OpAMP AgentToServer messages handled.\n\
             # TYPE hallow_opamp_messages_total counter\n\
             hallow_opamp_messages_total {}\n\
             # HELP hallow_opamp_agents_connected Number of OpAMP agents currently tracked in registry.\n\
             # TYPE hallow_opamp_agents_connected gauge\n\
             hallow_opamp_agents_connected {}\n\
             # HELP hallow_opamp_remote_configs_pushed_total Total OpAMP remote config payloads pushed to agents.\n\
             # TYPE hallow_opamp_remote_configs_pushed_total counter\n\
             hallow_opamp_remote_configs_pushed_total {}\n\
             # HELP hallow_opamp_errors_total Total malformed or rejected OpAMP messages.\n\
             # TYPE hallow_opamp_errors_total counter\n\
             hallow_opamp_errors_total {}",
            self.messages_total.load(Ordering::Relaxed),
            self.agents_connected.load(Ordering::Relaxed),
            self.remote_configs_pushed.load(Ordering::Relaxed),
            self.errors_total.load(Ordering::Relaxed),
        );
    }
}

/// Snapshot of a single OpenTelemetry `OpAMP` agent tracked by [`OpAmpRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpAmpAgentRecord {
    pub instance_uid_hex: String,
    pub sequence_num: u64,
    pub service_name: String,
    pub service_version: String,
    pub host_name: String,
    pub os_type: String,
    pub host_arch: String,
    pub capabilities: u64,
    pub healthy: bool,
    pub health_status: String,
    pub last_error: String,
    pub remote_config_status: RemoteConfigStatusCode,
    pub remote_config_error: String,
    pub last_remote_config_hash_hex: String,
    pub effective_config_bytes: usize,
    pub last_seen_ns: u64,
    pub attributes: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct AgentEntry {
    record: OpAmpAgentRecord,
    has_description: bool,
    last_remote_config_hash: Vec<u8>,
}

/// Thread-safe, memory-bounded registry for OpenTelemetry `OpAMP` HTTP agents.
#[derive(Debug)]
pub struct OpAmpRegistry {
    max_agents: usize,
    agents: RwLock<BTreeMap<String, AgentEntry>>,
    metrics: Arc<OpAmpMetrics>,
}

impl Default for OpAmpRegistry {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_AGENTS)
    }
}

impl OpAmpRegistry {
    /// Create a new bounded [`OpAmpRegistry`] capping tracked agents at `max_agents.max(1)`.
    pub fn new(max_agents: usize) -> Self {
        Self {
            max_agents: max_agents.max(1),
            agents: RwLock::new(BTreeMap::new()),
            metrics: Arc::new(OpAmpMetrics::default()),
        }
    }

    /// Borrow the shared Prometheus metrics handle.
    pub fn metrics(&self) -> &Arc<OpAmpMetrics> {
        &self.metrics
    }

    /// Process a single `OpAMP` HTTP `AgentToServer` exchange and produce the binary
    /// `ServerToAgent` Protobuf response.
    ///
    /// - Rejects malformed wire payloads and increments `errors_total`.
    /// - Preserves previously reported `agent_description`, `health`, `effective_config`,
    ///   and `remote_config_status` across incremental heartbeats where fields are omitted.
    /// - Evicts the stalest agent when inserting a new agent at `max_agents` capacity.
    /// - Sets `SERVER_FLAG_REPORT_FULL_STATE` (`0x01`) until the agent has sent an
    ///   `agent_description`.
    /// - Pushes `desired_config` (`(file_name, body, content_type)`) with a 32-byte `SHA-256`
    ///   hash whenever the agent advertises `AGENT_CAP_ACCEPTS_REMOTE_CONFIG` and its last
    ///   acknowledged remote config hash differs from the desired hash.
    ///
    /// # Errors
    /// Returns a diagnostic string if `req_wire` fails Protobuf validation or if the
    /// internal registry lock is poisoned.
    pub fn handle_exchange(
        &self,
        req_wire: &[u8],
        desired_config: Option<(&str, &[u8], &str)>,
        now_ns: u64,
    ) -> Result<Vec<u8>, String> {
        let req = match decode_agent_to_server(req_wire) {
            Ok(msg) => msg,
            Err(err) => {
                self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
        };
        self.metrics.messages_total.fetch_add(1, Ordering::Relaxed);

        let uid_hex = hex_encode(&req.instance_uid);
        let (needs_full_state, agent_caps, last_hash) = {
            let Ok(mut map) = self.agents.write() else {
                self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                return Err("opamp registry lock poisoned".to_owned());
            };

            if !map.contains_key(&uid_hex) && map.len() >= self.max_agents {
                let stalest_key = map
                    .iter()
                    .min_by_key(|(k, entry)| (entry.record.last_seen_ns, k.as_str()))
                    .map(|(k, _)| k.clone());
                if let Some(key) = stalest_key {
                    map.remove(&key);
                }
            }

            let entry = map.entry(uid_hex.clone()).or_insert_with(|| AgentEntry {
                record: OpAmpAgentRecord {
                    instance_uid_hex: uid_hex,
                    sequence_num: 0,
                    service_name: String::new(),
                    service_version: String::new(),
                    host_name: String::new(),
                    os_type: String::new(),
                    host_arch: String::new(),
                    capabilities: 0,
                    healthy: true,
                    health_status: String::new(),
                    last_error: String::new(),
                    remote_config_status: RemoteConfigStatusCode::Unset,
                    remote_config_error: String::new(),
                    last_remote_config_hash_hex: String::new(),
                    effective_config_bytes: 0,
                    last_seen_ns: now_ns,
                    attributes: BTreeMap::new(),
                },
                has_description: false,
                last_remote_config_hash: Vec::new(),
            });

            apply_agent_update(entry, &req, now_ns);
            let snapshot = (
                !entry.has_description,
                entry.record.capabilities,
                entry.last_remote_config_hash.clone(),
            );
            self.metrics
                .agents_connected
                .store(map.len() as u64, Ordering::Relaxed);
            snapshot
        };

        let remote_config = if let Some((file_name, body, content_type)) = desired_config {
            let accepts_remote = (agent_caps & AGENT_CAP_ACCEPTS_REMOTE_CONFIG) != 0;
            if accepts_remote {
                let desired_hash = compute_config_hash(body);
                if last_hash == desired_hash {
                    None
                } else {
                    self.metrics
                        .remote_configs_pushed
                        .fetch_add(1, Ordering::Relaxed);
                    let mut cfg_map = BTreeMap::new();
                    cfg_map.insert(
                        file_name.to_owned(),
                        AgentConfigFile {
                            body: body.to_vec(),
                            content_type: content_type.to_owned(),
                        },
                    );
                    Some(AgentRemoteConfig {
                        config: cfg_map,
                        config_hash: desired_hash,
                    })
                }
            } else {
                None
            }
        } else {
            None
        };

        let resp = ServerToAgent {
            instance_uid: req.instance_uid,
            error_response: None,
            remote_config,
            flags: if needs_full_state {
                SERVER_FLAG_REPORT_FULL_STATE
            } else {
                SERVER_FLAG_UNSPECIFIED
            },
            capabilities: SERVER_CAPABILITIES_DEFAULT,
        };
        Ok(encode_server_to_agent(&resp))
    }

    /// Return a deterministic snapshot of all tracked agents sorted by `instance_uid_hex`.
    pub fn agents_snapshot(&self) -> Vec<OpAmpAgentRecord> {
        let Ok(map) = self.agents.read() else {
            return Vec::new();
        };
        map.values().map(|e| e.record.clone()).collect()
    }

    /// Return the current number of tracked `OpAMP` agents.
    pub fn agent_count(&self) -> usize {
        self.agents.read().map_or(0, |map| map.len())
    }

    /// Render all tracked `OpAMP` agents as compact JSON `{"agents":[...]}` with
    /// `"status":"healthy"|"stale"` and `"last_seen_age_ms"`.
    pub fn list_agents_json(&self, now_ns: u64, stale_after_ms: u64) -> String {
        let agents = self.agents_snapshot();
        let current_ms = now_ns / 1_000_000;
        let mut out = String::with_capacity(agents.len() * 256 + 16);
        out.push_str("{\"agents\":[");
        for (idx, rec) in agents.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let age_ms = current_ms.saturating_sub(rec.last_seen_ns / 1_000_000);
            let status = if age_ms <= stale_after_ms {
                "healthy"
            } else {
                "stale"
            };
            out.push_str("{\"instance_uid\":");
            push_json_str(&mut out, &rec.instance_uid_hex);
            out.push_str(",\"status\":");
            push_json_str(&mut out, status);
            let _ = write!(
                out,
                ",\"last_seen_ns\":{},\"last_seen_age_ms\":{},\"sequence_num\":{},\"service_name\":",
                rec.last_seen_ns, age_ms, rec.sequence_num
            );
            push_json_str(&mut out, &rec.service_name);
            out.push_str(",\"service_version\":");
            push_json_str(&mut out, &rec.service_version);
            out.push_str(",\"host_name\":");
            push_json_str(&mut out, &rec.host_name);
            out.push_str(",\"os_type\":");
            push_json_str(&mut out, &rec.os_type);
            out.push_str(",\"host_arch\":");
            push_json_str(&mut out, &rec.host_arch);
            let _ = write!(
                out,
                ",\"capabilities\":{},\"healthy\":{},\"health_status\":",
                rec.capabilities, rec.healthy
            );
            push_json_str(&mut out, &rec.health_status);
            out.push_str(",\"last_error\":");
            push_json_str(&mut out, &rec.last_error);
            out.push_str(",\"remote_config_status\":");
            push_json_str(&mut out, rec.remote_config_status.as_str());
            out.push_str(",\"remote_config_error\":");
            push_json_str(&mut out, &rec.remote_config_error);
            out.push_str(",\"last_remote_config_hash\":");
            push_json_str(&mut out, &rec.last_remote_config_hash_hex);
            let _ = write!(
                out,
                ",\"effective_config_bytes\":{},\"attributes\":{{",
                rec.effective_config_bytes
            );
            for (ai, (k, v)) in rec.attributes.iter().enumerate() {
                if ai > 0 {
                    out.push(',');
                }
                push_json_str(&mut out, k);
                out.push(':');
                push_json_str(&mut out, v);
            }
            out.push_str("}}");
        }
        out.push_str("]}");
        out
    }
}

fn apply_agent_update(entry: &mut AgentEntry, req: &AgentToServer, now_ns: u64) {
    entry.record.sequence_num = req.sequence_num;
    entry.record.last_seen_ns = now_ns;
    if req.capabilities != 0 {
        entry.record.capabilities = req.capabilities;
    }

    if let Some(ref desc) = req.agent_description {
        entry.has_description = true;
        let mut merged = BTreeMap::new();
        for (k, v) in &desc.non_identifying_attributes {
            merged.insert(k.clone(), v.clone());
        }
        for (k, v) in &desc.identifying_attributes {
            merged.insert(k.clone(), v.clone());
        }
        entry.record.service_name = merged.get("service.name").cloned().unwrap_or_default();
        entry.record.service_version = merged.get("service.version").cloned().unwrap_or_default();
        entry.record.host_name = merged.get("host.name").cloned().unwrap_or_default();
        entry.record.os_type = merged.get("os.type").cloned().unwrap_or_default();
        entry.record.host_arch = merged.get("host.arch").cloned().unwrap_or_default();
        entry.record.attributes = merged;
    }

    if let Some(ref health) = req.health {
        entry.record.healthy = health.healthy;
        entry.record.health_status.clone_from(&health.status);
        entry.record.last_error.clone_from(&health.last_error);
    }

    if let Some(ref eff) = req.effective_config {
        entry.record.effective_config_bytes = eff.values().map(|f| f.body.len()).sum();
    }

    if let Some(ref rcs) = req.remote_config_status {
        entry.record.remote_config_status = rcs.status;
        entry
            .record
            .remote_config_error
            .clone_from(&rcs.error_message);
        entry
            .last_remote_config_hash
            .clone_from(&rcs.last_remote_config_hash);
        entry.record.last_remote_config_hash_hex = hex_encode(&rcs.last_remote_config_hash);
    }
}

// ============================================================================
// 4. Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::mini_json;

    fn sample_uid(seed: u8) -> Vec<u8> {
        (0u8..16).map(|i| seed.wrapping_add(i)).collect()
    }

    fn sample_description() -> AgentDescription {
        let mut identifying = BTreeMap::new();
        identifying.insert("service.name".to_owned(), "otelcol-contrib".to_owned());
        identifying.insert("service.version".to_owned(), "0.114.0".to_owned());
        identifying.insert("service.instance.id".to_owned(), "edge-us-01".to_owned());

        let mut non_identifying = BTreeMap::new();
        non_identifying.insert("host.name".to_owned(), "prod-node-7".to_owned());
        non_identifying.insert("os.type".to_owned(), "linux".to_owned());
        non_identifying.insert("host.arch".to_owned(), "amd64".to_owned());
        non_identifying.insert("os.description".to_owned(), "Ubuntu 24.04".to_owned());

        AgentDescription {
            identifying_attributes: identifying,
            non_identifying_attributes: non_identifying,
        }
    }

    #[test]
    fn agent_to_server_full_protobuf_roundtrip_and_unknown_fields() {
        let mut eff = BTreeMap::new();
        eff.insert(
            String::new(),
            AgentConfigFile {
                body: b"receivers:\n  otlp:\n".to_vec(),
                content_type: "text/yaml".to_owned(),
            },
        );
        eff.insert(
            "extra.yaml".to_owned(),
            AgentConfigFile {
                body: b"exporters: {}\n".to_vec(),
                content_type: "text/yaml".to_owned(),
            },
        );

        let orig = AgentToServer {
            instance_uid: sample_uid(0x10),
            sequence_num: 42,
            agent_description: Some(sample_description()),
            capabilities: AGENT_CAP_REPORTS_STATUS
                | AGENT_CAP_ACCEPTS_REMOTE_CONFIG
                | AGENT_CAP_REPORTS_EFFECTIVE_CONFIG
                | AGENT_CAP_REPORTS_HEALTH
                | AGENT_CAP_REPORTS_REMOTE_CONFIG,
            health: Some(ComponentHealth {
                healthy: true,
                start_time_unix_nano: 1_700_000_000_123_456_789,
                last_error: "transient timeout".to_owned(),
                status: "StatusOK".to_owned(),
                status_time_unix_nano: 1_700_000_100_987_654_321,
            }),
            effective_config: Some(eff),
            remote_config_status: Some(RemoteConfigStatus {
                last_remote_config_hash: compute_config_hash(b"v1-config"),
                status: RemoteConfigStatusCode::Applied,
                error_message: String::new(),
            }),
            agent_disconnect: true,
            flags: AGENT_FLAG_REQUEST_INSTANCE_UID,
        };

        let mut wire = encode_agent_to_server(&orig);
        // Append unknown fields across varint, fixed64, length-delimited, and fixed32 wire types.
        append_varint_field(99, 123_456, &mut wire);
        append_fixed64_field(100, 0xDEAD_BEEF_CAFE_BABE, &mut wire);
        append_len_field(101, b"future-opamp-v2-payload", &mut wire);
        // Unknown fixed32 (wire type 5, field 102)
        encode_varint((102u64 << 3) | 5, &mut wire);
        wire.extend_from_slice(&0x1234_5678u32.to_le_bytes());

        let decoded = decode_agent_to_server(&wire).unwrap();
        assert_eq!(decoded, orig);
    }

    #[test]
    fn server_to_agent_full_protobuf_roundtrip_and_unknown_fields() {
        let mut cfg = BTreeMap::new();
        cfg.insert(
            "hallow.yaml".to_owned(),
            AgentConfigFile {
                body: b"pipelines:\n  enabled: true\n".to_vec(),
                content_type: "text/yaml".to_owned(),
            },
        );
        let orig = ServerToAgent {
            instance_uid: sample_uid(0xAA),
            error_response: Some(ServerErrorResponse {
                error_type: SERVER_ERROR_UNAVAILABLE,
                error_message: "leader overloaded".to_owned(),
            }),
            remote_config: Some(AgentRemoteConfig {
                config: cfg,
                config_hash: compute_config_hash(b"pipelines:\n  enabled: true\n"),
            }),
            flags: SERVER_FLAG_REPORT_FULL_STATE | SERVER_FLAG_REPORT_AVAILABLE_COMPONENTS,
            capabilities: SERVER_CAPABILITIES_DEFAULT,
        };

        let mut wire = encode_server_to_agent(&orig);
        // Unknown ServerToAgent fields (e.g. PackagesAvailable=5, AgentIdentification=8)
        append_len_field(5, b"packages-blob", &mut wire);
        append_len_field(8, b"agent-ident-blob", &mut wire);

        let decoded = decode_server_to_agent(&wire).unwrap();
        assert_eq!(decoded, orig);

        // Helper encode_error_response round-trip
        let err_wire = encode_error_response(&sample_uid(0x33), SERVER_ERROR_BAD_REQUEST, "bad");
        let err_decoded = decode_server_to_agent(&err_wire).unwrap();
        assert_eq!(err_decoded.instance_uid, sample_uid(0x33));
        assert_eq!(
            err_decoded.error_response,
            Some(ServerErrorResponse {
                error_type: SERVER_ERROR_BAD_REQUEST,
                error_message: "bad".to_owned(),
            })
        );
        assert_eq!(err_decoded.capabilities, SERVER_CAPABILITIES_DEFAULT);
    }

    fn make_raw_kv(key: &str, any_bytes: &[u8]) -> Vec<u8> {
        let mut kv = Vec::new();
        append_len_field(1, key.as_bytes(), &mut kv);
        append_len_field(2, any_bytes, &mut kv);
        append_varint_field(9, 77, &mut kv);
        kv
    }

    #[test]
    fn decode_non_string_any_values_in_agent_description() {
        let mut desc_buf = Vec::new();

        let mut any_bool_true = Vec::new();
        append_varint_field(2, 1, &mut any_bool_true);
        append_len_field(
            1,
            &make_raw_kv("is_container", &any_bool_true),
            &mut desc_buf,
        );

        let mut any_bool_false = Vec::new();
        append_varint_field(2, 0, &mut any_bool_false);
        append_len_field(1, &make_raw_kv("is_debug", &any_bool_false), &mut desc_buf);

        let mut any_int = Vec::new();
        #[allow(clippy::cast_sign_loss)]
        append_varint_field(3, (-42i64) as u64, &mut any_int);
        append_len_field(2, &make_raw_kv("cpu.offset", &any_int), &mut desc_buf);

        let mut any_double = Vec::new();
        append_fixed64_field(4, 3.25f64.to_bits(), &mut any_double);
        append_len_field(2, &make_raw_kv("sample.rate", &any_double), &mut desc_buf);

        let mut any_bytes = Vec::new();
        append_len_field(7, &[0xAB, 0xCD], &mut any_bytes);
        append_len_field(5, b"skipped-array", &mut any_bytes);
        append_len_field(2, &make_raw_kv("raw.token", &any_bytes), &mut desc_buf);

        // Empty key ignored cleanly; unknown field on AgentDescription skipped.
        append_len_field(1, &make_raw_kv("", &any_bool_true), &mut desc_buf);
        append_varint_field(99, 1, &mut desc_buf);

        let mut req = Vec::new();
        append_len_field(1, &sample_uid(0x01), &mut req);
        append_len_field(3, &desc_buf, &mut req);

        let desc = decode_agent_to_server(&req)
            .unwrap()
            .agent_description
            .unwrap();
        assert_eq!(
            desc.identifying_attributes
                .get("is_container")
                .map(String::as_str),
            Some("true")
        );
        assert_eq!(
            desc.identifying_attributes
                .get("is_debug")
                .map(String::as_str),
            Some("false")
        );
        assert_eq!(
            desc.non_identifying_attributes
                .get("cpu.offset")
                .map(String::as_str),
            Some("-42")
        );
        assert_eq!(
            desc.non_identifying_attributes
                .get("sample.rate")
                .map(String::as_str),
            Some("3.25")
        );
        assert_eq!(
            desc.non_identifying_attributes
                .get("raw.token")
                .map(String::as_str),
            Some("abcd")
        );
        assert!(!desc.identifying_attributes.contains_key(""));
    }

    #[test]
    fn decode_nested_unknown_fields_and_status_code_variants() {
        let mut health_buf = Vec::new();
        append_varint_field(1, 0, &mut health_buf);
        append_fixed64_field(2, 1000, &mut health_buf);
        append_len_field(3, b"disk full", &mut health_buf);
        append_len_field(4, b"Degraded", &mut health_buf);
        append_fixed64_field(5, 2000, &mut health_buf);
        append_len_field(6, b"subcomponent-map", &mut health_buf);

        let mut file_buf = Vec::new();
        append_len_field(1, b"abc", &mut file_buf);
        append_len_field(2, b"text/plain", &mut file_buf);
        append_len_field(3, b"main-role", &mut file_buf);
        let mut entry_buf = Vec::new();
        append_len_field(1, b"a.cfg", &mut entry_buf);
        append_len_field(2, &file_buf, &mut entry_buf);
        append_varint_field(9, 1, &mut entry_buf);
        let mut map_buf = Vec::new();
        append_len_field(1, &entry_buf, &mut map_buf);
        append_varint_field(9, 2, &mut map_buf);
        let mut eff_buf = Vec::new();
        append_len_field(1, &map_buf, &mut eff_buf);
        append_varint_field(9, 3, &mut eff_buf);

        let mut rcs_buf = Vec::new();
        append_len_field(1, &[0x01, 0x02], &mut rcs_buf);
        append_varint_field(2, 77, &mut rcs_buf);
        append_len_field(3, b"custom", &mut rcs_buf);
        append_varint_field(9, 4, &mut rcs_buf);

        let mut req = Vec::new();
        append_len_field(1, &sample_uid(0x01), &mut req);
        append_len_field(5, &health_buf, &mut req);
        append_len_field(6, &eff_buf, &mut req);
        append_len_field(7, &rcs_buf, &mut req);

        let parsed = decode_agent_to_server(&req).unwrap();
        let h = parsed.health.unwrap();
        assert!(!h.healthy);
        assert_eq!(h.start_time_unix_nano, 1000);
        assert_eq!(h.status_time_unix_nano, 2000);
        assert_eq!(h.last_error, "disk full");
        assert_eq!(h.status, "Degraded");
        assert_eq!(
            parsed.effective_config.unwrap().get("a.cfg").unwrap().body,
            b"abc"
        );

        let rcs = parsed.remote_config_status.unwrap();
        assert_eq!(rcs.status, RemoteConfigStatusCode::Unknown(77));
        assert_eq!(rcs.status.to_wire(), 77);
        assert_eq!(rcs.status.as_str(), "unknown");
        assert_eq!(RemoteConfigStatusCode::Unset.to_wire(), 0);
        assert_eq!(RemoteConfigStatusCode::Applied.to_wire(), 1);
        assert_eq!(RemoteConfigStatusCode::Applying.to_wire(), 2);
        assert_eq!(RemoteConfigStatusCode::Failed.to_wire(), 3);
        assert_eq!(RemoteConfigStatusCode::Unset.as_str(), "unset");
        assert_eq!(RemoteConfigStatusCode::Applying.as_str(), "applying");
        assert_eq!(RemoteConfigStatusCode::Applied.as_str(), "applied");
        assert_eq!(RemoteConfigStatusCode::Failed.as_str(), "failed");
        assert_eq!(
            RemoteConfigStatusCode::from_wire(0),
            RemoteConfigStatusCode::Unset
        );
        assert_eq!(
            RemoteConfigStatusCode::from_wire(1),
            RemoteConfigStatusCode::Applied
        );
        assert_eq!(
            RemoteConfigStatusCode::from_wire(2),
            RemoteConfigStatusCode::Applying
        );
        assert_eq!(
            RemoteConfigStatusCode::from_wire(3),
            RemoteConfigStatusCode::Failed
        );

        let mut serr = Vec::new();
        append_varint_field(1, 1, &mut serr);
        append_len_field(2, b"oops", &mut serr);
        append_len_field(3, b"retry-info-blob", &mut serr);
        let mut arc = Vec::new();
        append_len_field(1, &map_buf, &mut arc);
        append_len_field(2, &[9, 9], &mut arc);
        append_varint_field(9, 1, &mut arc);
        let mut s2a = Vec::new();
        append_len_field(2, &serr, &mut s2a);
        append_len_field(3, &arc, &mut s2a);
        let s2a_decoded = decode_server_to_agent(&s2a).unwrap();
        assert_eq!(s2a_decoded.error_response.unwrap().error_message, "oops");
        assert_eq!(s2a_decoded.remote_config.unwrap().config_hash, vec![9, 9]);
    }

    #[test]
    fn incremental_heartbeats_report_full_state_and_idempotent_config_push() {
        let reg = OpAmpRegistry::default();
        let uid = sample_uid(0x20);
        let desired_body = b"receivers:\n  otlp:\n    protocols:\n      grpc: {}\n";
        let desired_hash = compute_config_hash(desired_body);

        // 1. First heartbeat without agent_description -> ReportFullState + push remote_config
        let hb1 = encode_agent_to_server(&AgentToServer {
            instance_uid: uid.clone(),
            sequence_num: 1,
            capabilities: AGENT_CAP_REPORTS_STATUS | AGENT_CAP_ACCEPTS_REMOTE_CONFIG,
            ..Default::default()
        });
        let resp1 = decode_server_to_agent(
            &reg.handle_exchange(
                &hb1,
                Some(("collector.yaml", desired_body, "text/yaml")),
                10_000_000_000,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resp1.instance_uid, uid);
        assert_eq!(resp1.capabilities, SERVER_CAPABILITIES_DEFAULT);
        assert_eq!(resp1.flags, SERVER_FLAG_REPORT_FULL_STATE);
        let rc1 = resp1.remote_config.unwrap();
        assert_eq!(rc1.config_hash, desired_hash);
        assert_eq!(rc1.config.get("collector.yaml").unwrap().body, desired_body);
        assert_eq!(
            reg.metrics().remote_configs_pushed.load(Ordering::Relaxed),
            1
        );

        // 2. Full state with APPLIED status -> ReportFullState cleared & idempotent skip
        let mut eff = BTreeMap::new();
        eff.insert(
            "collector.yaml".to_owned(),
            AgentConfigFile {
                body: desired_body.to_vec(),
                content_type: "text/yaml".to_owned(),
            },
        );
        let hb2 = encode_agent_to_server(&AgentToServer {
            instance_uid: uid.clone(),
            sequence_num: 2,
            agent_description: Some(sample_description()),
            capabilities: AGENT_CAP_REPORTS_STATUS
                | AGENT_CAP_ACCEPTS_REMOTE_CONFIG
                | AGENT_CAP_REPORTS_EFFECTIVE_CONFIG
                | AGENT_CAP_REPORTS_HEALTH,
            health: Some(ComponentHealth {
                healthy: true,
                start_time_unix_nano: 1_000,
                last_error: String::new(),
                status: "StatusOK".to_owned(),
                status_time_unix_nano: 2_000,
            }),
            effective_config: Some(eff),
            remote_config_status: Some(RemoteConfigStatus {
                last_remote_config_hash: desired_hash.clone(),
                status: RemoteConfigStatusCode::Applied,
                error_message: String::new(),
            }),
            ..Default::default()
        });
        let resp2 = decode_server_to_agent(
            &reg.handle_exchange(
                &hb2,
                Some(("collector.yaml", desired_body, "text/yaml")),
                20_000_000_000,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resp2.flags, SERVER_FLAG_UNSPECIFIED);
        assert!(resp2.remote_config.is_none());

        // 3. Incremental heartbeat omitting optional fields retains all previously reported state
        let hb3 = encode_agent_to_server(&AgentToServer {
            instance_uid: uid,
            sequence_num: 3,
            ..Default::default()
        });
        let resp3 = decode_server_to_agent(
            &reg.handle_exchange(
                &hb3,
                Some(("collector.yaml", desired_body, "text/yaml")),
                30_000_000_000,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resp3.flags, SERVER_FLAG_UNSPECIFIED);
        assert!(resp3.remote_config.is_none());

        let rec = &reg.agents_snapshot()[0];
        assert_eq!(rec.sequence_num, 3);
        assert_eq!(rec.service_name, "otelcol-contrib");
        assert_eq!(rec.service_version, "0.114.0");
        assert_eq!(rec.host_name, "prod-node-7");
        assert_eq!(rec.os_type, "linux");
        assert_eq!(rec.host_arch, "amd64");
        assert!(rec.healthy);
        assert_eq!(rec.health_status, "StatusOK");
        assert_eq!(rec.effective_config_bytes, desired_body.len());
        assert_eq!(rec.remote_config_status, RemoteConfigStatusCode::Applied);
        assert_eq!(rec.last_remote_config_hash_hex, hex_encode(&desired_hash));
    }

    #[test]
    fn remote_config_failed_status_tracked_and_not_repushed_for_same_hash() {
        let reg = OpAmpRegistry::default();
        let uid = sample_uid(0x21);
        let v2_body = b"invalid: [yaml";
        let v2_hash = compute_config_hash(v2_body);

        let hb1 = encode_agent_to_server(&AgentToServer {
            instance_uid: uid.clone(),
            sequence_num: 1,
            agent_description: Some(sample_description()),
            capabilities: AGENT_CAP_REPORTS_STATUS | AGENT_CAP_ACCEPTS_REMOTE_CONFIG,
            ..Default::default()
        });
        let resp1 = decode_server_to_agent(
            &reg.handle_exchange(
                &hb1,
                Some(("collector.yaml", v2_body, "text/yaml")),
                40_000_000_000,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(resp1.remote_config.unwrap().config_hash, v2_hash);
        assert_eq!(
            reg.metrics().remote_configs_pushed.load(Ordering::Relaxed),
            1
        );

        let hb2 = encode_agent_to_server(&AgentToServer {
            instance_uid: uid,
            sequence_num: 2,
            health: Some(ComponentHealth {
                healthy: false,
                start_time_unix_nano: 1_000,
                last_error: "pipeline reload rejected".to_owned(),
                status: "StatusFailed".to_owned(),
                status_time_unix_nano: 50_000,
            }),
            remote_config_status: Some(RemoteConfigStatus {
                last_remote_config_hash: v2_hash.clone(),
                status: RemoteConfigStatusCode::Failed,
                error_message: "yaml parse error on line 1".to_owned(),
            }),
            ..Default::default()
        });
        let resp2 = decode_server_to_agent(
            &reg.handle_exchange(
                &hb2,
                Some(("collector.yaml", v2_body, "text/yaml")),
                50_000_000_000,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(resp2.remote_config.is_none());

        let rec = &reg.agents_snapshot()[0];
        assert!(!rec.healthy);
        assert_eq!(rec.last_error, "pipeline reload rejected");
        assert_eq!(rec.remote_config_status, RemoteConfigStatusCode::Failed);
        assert_eq!(rec.remote_config_error, "yaml parse error on line 1");
        assert_eq!(rec.last_remote_config_hash_hex, hex_encode(&v2_hash));
    }

    #[test]
    fn agent_without_remote_config_capability_and_none_desired_config() {
        let reg = OpAmpRegistry::new(10);
        let hb = encode_agent_to_server(&AgentToServer {
            instance_uid: sample_uid(0x50),
            sequence_num: 1,
            agent_description: Some(sample_description()),
            capabilities: AGENT_CAP_REPORTS_STATUS,
            ..Default::default()
        });

        // Agent does NOT advertise AcceptsRemoteConfig -> remote_config must be None
        let resp1 = decode_server_to_agent(
            &reg.handle_exchange(&hb, Some(("a.yaml", b"body", "text/yaml")), 1_000)
                .unwrap(),
        )
        .unwrap();
        assert!(resp1.remote_config.is_none());
        assert_eq!(
            reg.metrics().remote_configs_pushed.load(Ordering::Relaxed),
            0
        );

        // desired_config = None -> remote_config must be None even when agent accepts remote config
        let hb2 = encode_agent_to_server(&AgentToServer {
            instance_uid: sample_uid(0x51),
            sequence_num: 1,
            agent_description: Some(sample_description()),
            capabilities: AGENT_CAP_REPORTS_STATUS | AGENT_CAP_ACCEPTS_REMOTE_CONFIG,
            ..Default::default()
        });
        let resp2 =
            decode_server_to_agent(&reg.handle_exchange(&hb2, None, 2_000).unwrap()).unwrap();
        assert!(resp2.remote_config.is_none());
        assert_eq!(reg.agent_count(), 2);
    }

    #[test]
    fn bounded_max_agents_evicts_stalest_entry() {
        let reg = OpAmpRegistry::new(2);
        let uid_a = sample_uid(0x01);
        let uid_b = sample_uid(0x02);
        let uid_c = sample_uid(0x03);

        let send = |uid: &[u8], ts: u64| {
            let wire = encode_agent_to_server(&AgentToServer {
                instance_uid: uid.to_vec(),
                sequence_num: 1,
                agent_description: Some(sample_description()),
                ..Default::default()
            });
            reg.handle_exchange(&wire, None, ts).unwrap();
        };

        send(&uid_a, 1_000_000_000);
        send(&uid_b, 2_000_000_000);
        // Refresh uid_a so uid_b becomes the stalest!
        send(&uid_a, 3_000_000_000);
        assert_eq!(reg.agent_count(), 2);

        // Inserting uid_c must evict uid_b (ts=2s), keeping uid_a (ts=3s) and uid_c (ts=4s).
        send(&uid_c, 4_000_000_000);
        assert_eq!(reg.agent_count(), 2);
        let ids: Vec<String> = reg
            .agents_snapshot()
            .into_iter()
            .map(|r| r.instance_uid_hex)
            .collect();
        assert_eq!(ids, vec![hex_encode(&uid_a), hex_encode(&uid_c)]);
        assert_eq!(reg.metrics().agents_connected.load(Ordering::Relaxed), 2);

        // Zero capacity clamps safely to 1
        let min_reg = OpAmpRegistry::new(0);
        let w1 = encode_agent_to_server(&AgentToServer {
            instance_uid: uid_a,
            ..Default::default()
        });
        let w2 = encode_agent_to_server(&AgentToServer {
            instance_uid: uid_b,
            ..Default::default()
        });
        min_reg.handle_exchange(&w1, None, 10).unwrap();
        min_reg.handle_exchange(&w2, None, 20).unwrap();
        assert_eq!(min_reg.agent_count(), 1);
    }

    #[test]
    fn list_agents_json_healthy_vs_stale_and_prometheus_metrics() {
        let reg = OpAmpRegistry::new(16);
        let uid_fresh = sample_uid(0x11);
        let uid_stale = sample_uid(0x22);

        let mk = |uid: &[u8]| {
            encode_agent_to_server(&AgentToServer {
                instance_uid: uid.to_vec(),
                sequence_num: 7,
                agent_description: Some(sample_description()),
                capabilities: AGENT_CAP_REPORTS_STATUS | AGENT_CAP_ACCEPTS_REMOTE_CONFIG,
                health: Some(ComponentHealth {
                    healthy: true,
                    status: "Running".to_owned(),
                    ..Default::default()
                }),
                ..Default::default()
            })
        };

        reg.handle_exchange(&mk(&uid_stale), None, 10_000_000_000)
            .unwrap();
        reg.handle_exchange(
            &mk(&uid_fresh),
            Some(("cfg.yaml", b"ok", "text/yaml")),
            29_500_000_000,
        )
        .unwrap();

        // At now = 30s with stale_after_ms = 5_000:
        // uid_fresh age = 500ms -> healthy; uid_stale age = 20_000ms -> stale.
        let json = reg.list_agents_json(30_000_000_000, 5_000);
        let mut parsed_statuses: BTreeMap<String, (String, u64)> = BTreeMap::new();
        let ok = mini_json::for_each_object_field(json.as_bytes(), |k, v| {
            if k == "agents" {
                let _ = mini_json::for_each_array_item(v, |item| {
                    let mut id = String::new();
                    let mut st = String::new();
                    let mut age = 0u64;
                    let _ = mini_json::for_each_object_field(item, |ak, av| match ak {
                        "instance_uid" => id = mini_json::value_as_string(av),
                        "status" => st = mini_json::value_as_string(av),
                        "last_seen_age_ms" => {
                            age = std::str::from_utf8(av)
                                .ok()
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);
                        }
                        _ => {}
                    });
                    parsed_statuses.insert(id, (st, age));
                });
            }
        });
        assert!(ok);
        assert_eq!(
            parsed_statuses.get(&hex_encode(&uid_fresh)),
            Some(&("healthy".to_owned(), 500))
        );
        assert_eq!(
            parsed_statuses.get(&hex_encode(&uid_stale)),
            Some(&("stale".to_owned(), 20_000))
        );
        assert!(json.contains("\"service_name\":\"otelcol-contrib\""));
        assert!(json.contains("\"host.name\":\"prod-node-7\""));
        assert!(json.contains("\"remote_config_status\":\"unset\""));

        // Verify Prometheus rendering
        let mut prom = String::new();
        reg.metrics().render_prometheus(&mut prom);
        assert!(prom.contains("hallow_opamp_messages_total 2"));
        assert!(prom.contains("hallow_opamp_agents_connected 2"));
        assert!(prom.contains("hallow_opamp_remote_configs_pushed_total 1"));
        assert!(prom.contains("hallow_opamp_errors_total 0"));
    }

    #[test]
    fn malformed_wire_inputs_return_errors_and_increment_error_metric() {
        let reg = OpAmpRegistry::new(4);

        // 1. Empty payload -> empty instance_uid rejected
        let err = reg.handle_exchange(&[], None, 1_000).unwrap_err();
        assert!(err.contains("instance_uid"));

        // 2. Oversized instance_uid (>64 bytes) rejected
        let mut huge_uid = Vec::new();
        append_len_field(1, &[0xAB; 65], &mut huge_uid);
        let err = reg.handle_exchange(&huge_uid, None, 1_000).unwrap_err();
        assert!(err.contains("instance_uid"));

        // 3. Truncated varint / invalid tag / unsupported wire type
        assert!(reg.handle_exchange(&[0xFF, 0xFF], None, 1_000).is_err());
        assert!(reg.handle_exchange(&[0x00], None, 1_000).is_err());
        // Wire type 3 (deprecated group) on field 1
        assert!(reg.handle_exchange(&[(1 << 3) | 3], None, 1_000).is_err());

        // 4. Truncated length-delimited submessages
        let truncated_uid = vec![(1 << 3) | WIRE_LEN, 16, 1, 2, 3];
        assert!(decode_agent_to_server(&truncated_uid).is_err());

        let mut truncated_desc = Vec::new();
        append_len_field(1, &sample_uid(1), &mut truncated_desc);
        append_len_field(3, &[(1 << 3) | WIRE_LEN, 10, b'a'], &mut truncated_desc);
        assert!(decode_agent_to_server(&truncated_desc).is_err());

        let mut truncated_health = Vec::new();
        append_len_field(1, &sample_uid(1), &mut truncated_health);
        // fixed64 with only 3 bytes
        append_len_field(5, &[(2 << 3) | WIRE_I64, 1, 2, 3], &mut truncated_health);
        assert!(decode_agent_to_server(&truncated_health).is_err());

        let mut truncated_eff = Vec::new();
        append_len_field(1, &sample_uid(1), &mut truncated_eff);
        append_len_field(6, &[(1 << 3) | WIRE_LEN, 8, 1], &mut truncated_eff);
        assert!(decode_agent_to_server(&truncated_eff).is_err());

        let mut truncated_rcs = Vec::new();
        append_len_field(1, &sample_uid(1), &mut truncated_rcs);
        append_len_field(7, &[(2 << 3) | WIRE_VARINT, 0x80], &mut truncated_rcs);
        assert!(decode_agent_to_server(&truncated_rcs).is_err());

        // 5. Malformed ServerToAgent wire frames
        assert!(decode_server_to_agent(&[0x00]).is_err());
        assert!(decode_server_to_agent(&[(1 << 3) | WIRE_LEN, 10, 1]).is_err());
        let mut bad_s2a_err = Vec::new();
        append_len_field(2, &[(2 << 3) | WIRE_LEN, 10, b'x'], &mut bad_s2a_err);
        assert!(decode_server_to_agent(&bad_s2a_err).is_err());
        let mut bad_s2a_rc = Vec::new();
        append_len_field(3, &[(2 << 3) | WIRE_LEN, 10, 1], &mut bad_s2a_rc);
        assert!(decode_server_to_agent(&bad_s2a_rc).is_err());

        assert_eq!(reg.metrics().errors_total.load(Ordering::Relaxed), 5);
        assert_eq!(reg.metrics().messages_total.load(Ordering::Relaxed), 0);
        assert_eq!(reg.agent_count(), 0);
    }

    #[test]
    fn public_types_debug_clone_default_and_extra_decode_errors() {
        let reg = OpAmpRegistry::default();
        assert!(!format!("{reg:?}").is_empty());
        assert!(!format!("{:?}", reg.metrics()).is_empty());

        let file = AgentConfigFile::default();
        assert_eq!(file.clone(), file);
        assert!(!format!("{file:?}").is_empty());

        let desc = AgentDescription::default();
        assert_eq!(desc.clone(), desc);
        assert!(!format!("{desc:?}").is_empty());

        let health = ComponentHealth::default();
        assert_eq!(health.clone(), health);
        assert!(!format!("{health:?}").is_empty());

        let rcs = RemoteConfigStatus::default();
        assert_eq!(rcs.clone(), rcs);
        assert!(!format!("{rcs:?}").is_empty());

        let a2s = AgentToServer::default();
        assert_eq!(a2s.clone(), a2s);
        assert!(!format!("{a2s:?}").is_empty());

        let serr = ServerErrorResponse::default();
        assert_eq!(serr.clone(), serr);
        assert!(!format!("{serr:?}").is_empty());

        let arc = AgentRemoteConfig::default();
        assert_eq!(arc.clone(), arc);
        assert!(!format!("{arc:?}").is_empty());

        let s2a = ServerToAgent::default();
        assert_eq!(s2a.clone(), s2a);
        assert!(!format!("{s2a:?}").is_empty());

        // Exercise OpAmpAgentRecord Debug/Clone/PartialEq + empty list_agents_json
        let uid = sample_uid(0x77);
        let wire = encode_agent_to_server(&AgentToServer {
            instance_uid: uid,
            ..Default::default()
        });
        reg.handle_exchange(&wire, None, 100).unwrap();
        let snap = reg.agents_snapshot();
        assert_eq!(snap[0].clone(), snap[0]);
        assert!(!format!("{:?}", snap[0]).is_empty());

        // Exercise remaining truncated varint/fixed64 error paths cleanly
        assert!(decode_agent_to_server(&[(2 << 3) | WIRE_VARINT, 0x80]).is_err());
        assert!(decode_agent_to_server(&[(4 << 3) | WIRE_VARINT, 0x80]).is_err());
        assert!(decode_agent_to_server(&[(9 << 3) | WIRE_LEN, 5, 1]).is_err());
        assert!(decode_agent_to_server(&[(10 << 3) | WIRE_VARINT, 0x80]).is_err());
        assert!(decode_server_to_agent(&[(6 << 3) | WIRE_VARINT, 0x80]).is_err());
        assert!(decode_server_to_agent(&[(7 << 3) | WIRE_VARINT, 0x80]).is_err());
    }
}
