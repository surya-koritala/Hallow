#![forbid(unsafe_code)]
//! Pure-Rust binary Windows Event Log (`.evtx`) parser and continuous file tailer.
//!
//! Decodes native `ElfFile` / `ElfChnk` binary files and `BinXML` fragments directly
//! into structured [`EvtxRecord`] values and compact `OTLP` `ExportLogsServiceRequest`
//! wire batches with zero `unsafe` code, zero external parser crates, strict bounds
//! checks, `CRC-32` validation, recursion depth caps, and bounded output allocation.

use crate::sources::{OtlpLogBatchEncoder, SourceMetrics, SourceSink, mini_json};
use bytes::Bytes;
use flate2::Crc;
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const EVTX_FILE_MAGIC: &[u8; 8] = b"ElfFile\0";
const EVTX_CHUNK_MAGIC: &[u8; 8] = b"ElfChnk\0";
const EVTX_FILE_HEADER_SIZE: usize = 4096;
const EVTX_CHUNK_SIZE: usize = 65_536;
const EVTX_CHUNK_HEADER_SIZE: usize = 512;
const EVTX_RECORD_MAGIC: u32 = 0x0000_2a2a;
const EVTX_RECORD_MIN_SIZE: usize = 28;
const MAX_BINXML_DEPTH: usize = 32;
const MAX_XML_BYTES: usize = 128 * 1024;
const MAX_TEMPLATE_SUBS: usize = 1024;
const MAX_EVENT_DATA_ATTRS: usize = 128;

/// Number of 100-nanosecond ticks between Windows `FILETIME` epoch (`1601-01-01T00:00:00Z`)
/// and Unix epoch (`1970-01-01T00:00:00Z`).
pub const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

/// Declarative `[sources.evtx]` configuration for binary Windows `.evtx` log tailing.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EvtxSourceConfig {
    pub enabled: bool,
    /// List of `.evtx` files or directories containing `.evtx` files to tail.
    pub paths: Vec<String>,
    /// Polling cadence in milliseconds (clamped to `50..=60_000`).
    pub poll_interval_ms: u64,
    /// Default `service.name` attached to emitted `OTLP` log records.
    pub default_service: String,
    /// Maximum number of records packed per `OTLP` wire batch.
    pub batch_max_records: usize,
    /// Maximum `.evtx` file size read per file (default `128 MiB`).
    pub max_file_bytes: usize,
    /// Emit existing records on first scan (`true`) or tail only new records (`false`).
    pub read_from_beginning: bool,
    /// Optional atomic checkpoint file persisting last accepted `record_id` per `.evtx` file.
    pub checkpoint_path: String,
}

impl Default for EvtxSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            paths: Vec::new(),
            poll_interval_ms: 1000,
            default_service: "windows-evtx".to_owned(),
            batch_max_records: 256,
            max_file_bytes: 128 * 1024 * 1024,
            read_from_beginning: true,
            checkpoint_path: String::new(),
        }
    }
}

/// Decoded Windows Event Log record extracted from a binary `.evtx` chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvtxRecord {
    pub record_id: u64,
    pub timestamp_unix_ns: u64,
    pub event_id: u32,
    pub level: u8,
    pub provider: String,
    pub channel: String,
    pub computer: String,
    pub rendered_xml: String,
    pub attributes: Vec<(String, String)>,
}

/// Handle to the running binary Windows `.evtx` tailer background task.
#[derive(Debug)]
pub struct EvtxSourceHandle {
    pub task: Option<JoinHandle<()>>,
}

impl EvtxSourceHandle {
    /// Wait for the `.evtx` tailer task to exit after shutdown is signaled.
    pub async fn join(mut self) {
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

/// Convert a Windows `FILETIME` (100ns ticks since `1601-01-01T00:00:00Z`) into Unix nanoseconds.
#[inline]
pub const fn filetime_to_unix_ns(filetime: u64) -> u64 {
    match filetime.checked_sub(FILETIME_UNIX_EPOCH_TICKS) {
        Some(ticks) => ticks.saturating_mul(100),
        None => 0,
    }
}

/// Map a Windows Event Level (`1`=Critical .. `5`=Verbose) to an `OTLP` `(severity_number, text)`.
#[inline]
pub const fn windows_level_to_otlp(level: u8) -> (u8, &'static str) {
    match level {
        1 => (21, "FATAL"),
        2 => (17, "ERROR"),
        3 => (13, "WARN"),
        5 => (5, "DEBUG"),
        _ => (9, "INFO"),
    }
}

fn read_le_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let s = buf.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_le_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let s = buf.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_le_u64(buf: &[u8], offset: usize) -> Option<u64> {
    let s = buf.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn crc32_of(parts: &[&[u8]]) -> u32 {
    let mut crc = Crc::new();
    for part in parts {
        crc.update(part);
    }
    crc.sum()
}

fn push_checked(out: &mut String, text: &str) -> Result<(), String> {
    if out.len().saturating_add(text.len()) > MAX_XML_BYTES {
        return Err("BinXML output exceeds maximum size limit".to_owned());
    }
    out.push_str(text);
    Ok(())
}

fn push_xml_escaped(out: &mut String, text: &str, escape_quotes: bool) -> Result<(), String> {
    for ch in text.chars() {
        match ch {
            '&' => push_checked(out, "&amp;")?,
            '<' => push_checked(out, "&lt;")?,
            '>' => push_checked(out, "&gt;")?,
            '"' if escape_quotes => push_checked(out, "&quot;")?,
            _ => {
                let mut buf = [0u8; 4];
                push_checked(out, ch.encode_utf8(&mut buf))?;
            }
        }
    }
    Ok(())
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
    let mut s: String = char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect();
    while s.ends_with('\0') {
        s.pop();
    }
    s
}

fn format_filetime_iso(filetime: u64) -> String {
    let unix_ns = filetime_to_unix_ns(filetime);
    let total_secs = unix_ns / 1_000_000_000;
    let sub_100ns = (unix_ns % 1_000_000_000) / 100;
    let days = total_secs / 86_400;
    let rem = total_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (exact for non-negative Unix days).
    let z = days.saturating_add(719_468);
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{sub_100ns:07}Z")
}

fn format_guid(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() < 16 {
        return Err("truncated BinXML GUID".to_owned());
    }
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    Ok(format!(
        "{{{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

fn format_sid(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() < 8 {
        return Err("truncated BinXML SID".to_owned());
    }
    let rev = bytes[0];
    let sub_count = usize::from(bytes[1]);
    let needed = 8usize
        .checked_add(sub_count.saturating_mul(4))
        .ok_or_else(|| "BinXML SID length overflow".to_owned())?;
    if bytes.len() < needed {
        return Err("truncated BinXML SID sub-authorities".to_owned());
    }
    let authority = u64::from_be_bytes([
        0, 0, bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let mut out = format!("S-{rev}-{authority}");
    for i in 0..sub_count {
        let off = 8 + i * 4;
        let sub = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        let _ = write!(out, "-{sub}");
    }
    Ok(out)
}

fn format_systime(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() < 16 {
        return Err("truncated BinXML SysTime".to_owned());
    }
    let year = u16::from_le_bytes([bytes[0], bytes[1]]);
    let month = u16::from_le_bytes([bytes[2], bytes[3]]);
    let day = u16::from_le_bytes([bytes[6], bytes[7]]);
    let hour = u16::from_le_bytes([bytes[8], bytes[9]]);
    let min = u16::from_le_bytes([bytes[10], bytes[11]]);
    let sec = u16::from_le_bytes([bytes[12], bytes[13]]);
    let ms = u16::from_le_bytes([bytes[14], bytes[15]]);
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{ms:03}Z"
    ))
}

fn format_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn read_chunk_name(chunk: &[u8], offset: usize) -> Result<(String, usize), String> {
    let num_chars = usize::from(
        read_le_u16(chunk, offset.saturating_add(6))
            .ok_or_else(|| "truncated BinXML Name header".to_owned())?,
    );
    let str_start = offset
        .checked_add(8)
        .ok_or_else(|| "BinXML Name offset overflow".to_owned())?;
    let byte_len = num_chars
        .checked_mul(2)
        .ok_or_else(|| "BinXML Name length overflow".to_owned())?;
    let str_end = str_start
        .checked_add(byte_len)
        .ok_or_else(|| "BinXML Name end overflow".to_owned())?;
    let raw = chunk
        .get(str_start..str_end)
        .ok_or_else(|| "truncated BinXML Name UTF-16LE bytes".to_owned())?;
    let name = decode_utf16le(raw);
    let has_nul = chunk.get(str_end..str_end.saturating_add(2)) == Some(&[0, 0]);
    let inline_len = 8 + byte_len + if has_nul { 2 } else { 0 };
    Ok((name, inline_len))
}

#[derive(Clone, Copy)]
struct Substitution<'a> {
    value_type: u8,
    chunk_offset: usize,
    bytes: &'a [u8],
}

struct BinXmlDecoder<'a> {
    chunk: &'a [u8],
    data: &'a [u8],
    base_chunk_offset: usize,
    pos: usize,
    subs: &'a [Substitution<'a>],
    depth: usize,
}

impl<'a> BinXmlDecoder<'a> {
    const fn new(
        chunk: &'a [u8],
        base_chunk_offset: usize,
        data: &'a [u8],
        subs: &'a [Substitution<'a>],
        depth: usize,
    ) -> Self {
        Self {
            chunk,
            data,
            base_chunk_offset,
            pos: 0,
            subs,
            depth,
        }
    }

    const fn chunk_pos(&self) -> usize {
        self.base_chunk_offset.saturating_add(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        let &b = self
            .data
            .get(self.pos)
            .ok_or_else(|| "unexpected EOF in BinXML".to_owned())?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        let bytes = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "BinXML cursor overflow".to_owned())?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| "unexpected EOF reading BinXML slice".to_owned())?;
        self.pos = end;
        Ok(slice)
    }

    fn advance(&mut self, len: usize) -> Result<(), String> {
        let _ = self.read_bytes(len)?;
        Ok(())
    }

    fn read_name(&mut self) -> Result<String, String> {
        let name_offset = usize::try_from(self.read_u32()?)
            .map_err(|_| "BinXML Name offset exceeds platform usize".to_owned())?;
        let is_inline = name_offset == self.chunk_pos();
        let (name, inline_len) = read_chunk_name(self.chunk, name_offset)?;
        if is_inline {
            self.advance(inline_len)?;
        }
        Ok(name)
    }

    fn decode_fragment(&mut self, out: &mut String) -> Result<(), String> {
        if self.depth > MAX_BINXML_DEPTH {
            return Err("BinXML nesting depth limit exceeded".to_owned());
        }
        while self.pos < self.data.len() {
            let tok = self.read_u8()?;
            match tok {
                0x00 => break,
                0x0F => self.advance(3)?,
                0x01 | 0x41 => self.decode_element(tok, out)?,
                0x0C => self.decode_template_instance(out)?,
                0x05 | 0x45 => self.decode_inline_value(false, out)?,
                0x07 | 0x47 => self.decode_cdata(out)?,
                0x08 | 0x48 => self.decode_char_ref(false, out)?,
                0x09 | 0x49 => self.decode_entity_ref(out)?,
                0x0D => {
                    let _ = self.decode_substitution(false, false, out)?;
                }
                0x0E => {
                    let _ = self.decode_substitution(true, false, out)?;
                }
                other => return Err(format!("unsupported BinXML token 0x{other:02x}")),
            }
        }
        Ok(())
    }

    fn decode_element(&mut self, tok: u8, out: &mut String) -> Result<(), String> {
        if self.depth >= MAX_BINXML_DEPTH {
            return Err("BinXML element nesting depth exceeded".to_owned());
        }
        let has_attrs = (tok & 0x40) != 0;
        let _dep_id = self.read_u16()?;
        let _data_size = self.read_u32()?;
        let name = self.read_name()?;

        push_checked(out, "<")?;
        push_checked(out, &name)?;

        if has_attrs {
            let attr_list_size = usize::try_from(self.read_u32()?)
                .map_err(|_| "BinXML attribute list size overflow".to_owned())?;
            let attr_end = self
                .pos
                .checked_add(attr_list_size)
                .filter(|&e| e <= self.data.len())
                .ok_or_else(|| "truncated BinXML attribute list".to_owned())?;
            self.decode_attributes(attr_end, out)?;
        }

        let close_tok = self.read_u8()?;
        if close_tok == 0x03 {
            push_checked(out, "/>")?;
            return Ok(());
        }
        if close_tok != 0x02 {
            return Err(format!(
                "expected BinXML CloseStartElement/CloseEmptyElement, got 0x{close_tok:02x}"
            ));
        }
        push_checked(out, ">")?;

        self.depth += 1;
        while self.pos < self.data.len() {
            let child_tok = self.read_u8()?;
            match child_tok {
                0x04 | 0x00 => break,
                0x01 | 0x41 => self.decode_element(child_tok, out)?,
                0x05 | 0x45 => self.decode_inline_value(false, out)?,
                0x07 | 0x47 => self.decode_cdata(out)?,
                0x08 | 0x48 => self.decode_char_ref(false, out)?,
                0x09 | 0x49 => self.decode_entity_ref(out)?,
                0x0C => self.decode_template_instance(out)?,
                0x0D => {
                    let _ = self.decode_substitution(false, false, out)?;
                }
                0x0E => {
                    let _ = self.decode_substitution(true, false, out)?;
                }
                0x0F => self.advance(3)?,
                other => {
                    self.depth -= 1;
                    return Err(format!("unexpected BinXML child token 0x{other:02x}"));
                }
            }
        }
        self.depth -= 1;

        push_checked(out, "</")?;
        push_checked(out, &name)?;
        push_checked(out, ">")?;
        Ok(())
    }

    fn decode_attributes(&mut self, attr_end: usize, out: &mut String) -> Result<(), String> {
        let mut val_buf = String::new();
        while self.pos < attr_end {
            let attr_tok = self.read_u8()?;
            if attr_tok != 0x06 && attr_tok != 0x46 {
                return Err(format!(
                    "expected BinXML Attribute token, got 0x{attr_tok:02x}"
                ));
            }
            let attr_name = self.read_name()?;
            val_buf.clear();
            let mut omitted = false;
            loop {
                let vtok = self.read_u8()?;
                match vtok {
                    0x05 | 0x45 => self.decode_inline_value(true, &mut val_buf)?,
                    0x08 | 0x48 => self.decode_char_ref(true, &mut val_buf)?,
                    0x09 | 0x49 => self.decode_entity_ref(&mut val_buf)?,
                    0x0D => {
                        let _ = self.decode_substitution(false, true, &mut val_buf)?;
                    }
                    0x0E => {
                        if !self.decode_substitution(true, true, &mut val_buf)?
                            && val_buf.is_empty()
                        {
                            omitted = true;
                        }
                    }
                    other => {
                        return Err(format!(
                            "unexpected BinXML attribute value token 0x{other:02x}"
                        ));
                    }
                }
                if (vtok & 0x40) == 0 || self.pos >= attr_end {
                    break;
                }
            }
            if !omitted {
                push_checked(out, " ")?;
                push_checked(out, &attr_name)?;
                push_checked(out, "=\"")?;
                push_checked(out, &val_buf)?;
                push_checked(out, "\"")?;
            }
            if (attr_tok & 0x40) == 0 {
                break;
            }
        }
        self.pos = attr_end;
        Ok(())
    }

    fn decode_cdata(&mut self, out: &mut String) -> Result<(), String> {
        let chars = usize::from(self.read_u16()?);
        let raw = self.read_bytes(chars.saturating_mul(2))?;
        let text = decode_utf16le(raw);
        push_xml_escaped(out, &text, false)
    }

    fn decode_char_ref(&mut self, escape_quotes: bool, out: &mut String) -> Result<(), String> {
        let code = self.read_u16()?;
        let ch = char::from_u32(u32::from(code)).unwrap_or('\u{FFFD}');
        let mut buf = [0u8; 4];
        push_xml_escaped(out, ch.encode_utf8(&mut buf), escape_quotes)
    }

    fn decode_entity_ref(&mut self, out: &mut String) -> Result<(), String> {
        let name = self.read_name()?;
        push_checked(out, "&")?;
        push_checked(out, &name)?;
        push_checked(out, ";")
    }

    fn decode_inline_value(&mut self, escape_quotes: bool, out: &mut String) -> Result<(), String> {
        let vtype = self.read_u8()?;
        let chunk_off = self.chunk_pos();
        match vtype {
            0x00 => Ok(()),
            0x01 => {
                let chars = usize::from(self.read_u16()?);
                let raw = self.read_bytes(chars.saturating_mul(2))?;
                self.format_typed_value(0x01, chunk_off, raw, escape_quotes, out)
            }
            0x02 | 0x0E => {
                let len = usize::from(self.read_u16()?);
                let raw = self.read_bytes(len)?;
                self.format_typed_value(vtype, chunk_off, raw, escape_quotes, out)
            }
            0x03 | 0x04 => {
                let raw = self.read_bytes(1)?;
                self.format_typed_value(vtype, chunk_off, raw, escape_quotes, out)
            }
            0x05 | 0x06 => {
                let raw = self.read_bytes(2)?;
                self.format_typed_value(vtype, chunk_off, raw, escape_quotes, out)
            }
            0x07 | 0x08 | 0x0B | 0x0D | 0x14 | 0x15 => {
                let raw = self.read_bytes(4)?;
                self.format_typed_value(vtype, chunk_off, raw, escape_quotes, out)
            }
            0x09 | 0x0A | 0x0C | 0x10 | 0x11 | 0x16 => {
                let raw = self.read_bytes(8)?;
                self.format_typed_value(vtype, chunk_off, raw, escape_quotes, out)
            }
            0x0F | 0x12 => {
                let raw = self.read_bytes(16)?;
                self.format_typed_value(vtype, chunk_off, raw, escape_quotes, out)
            }
            0x13 => {
                let &sub_count = self
                    .data
                    .get(self.pos.saturating_add(1))
                    .ok_or_else(|| "truncated inline BinXML SID".to_owned())?;
                let raw = self.read_bytes(8 + usize::from(sub_count) * 4)?;
                self.format_typed_value(0x13, chunk_off, raw, escape_quotes, out)
            }
            0x21 => {
                let mut nested = BinXmlDecoder::new(
                    self.chunk,
                    chunk_off,
                    &self.data[self.pos..],
                    &[],
                    self.depth + 1,
                );
                nested.decode_fragment(out)?;
                self.pos = self.pos.saturating_add(nested.pos);
                Ok(())
            }
            other => Err(format!(
                "unsupported inline BinXML value type 0x{other:02x}"
            )),
        }
    }

    fn decode_substitution(
        &mut self,
        optional: bool,
        escape_quotes: bool,
        out: &mut String,
    ) -> Result<bool, String> {
        let sub_id = usize::from(self.read_u16()?);
        let _declared_type = self.read_u8()?;
        let Some(slot) = self.subs.get(sub_id) else {
            return if optional {
                Ok(false)
            } else {
                Err(format!("BinXML substitution index {sub_id} out of bounds"))
            };
        };
        if slot.value_type == 0x00 {
            return Ok(false);
        }
        self.format_typed_value(
            slot.value_type,
            slot.chunk_offset,
            slot.bytes,
            escape_quotes,
            out,
        )?;
        Ok(true)
    }

    fn decode_template_instance(&mut self, out: &mut String) -> Result<(), String> {
        if self.depth >= MAX_BINXML_DEPTH {
            return Err("BinXML template nesting depth exceeded".to_owned());
        }
        let _unknown = self.read_u8()?;
        let _template_id = self.read_u32()?;
        let template_offset = usize::try_from(self.read_u32()?)
            .map_err(|_| "BinXML template offset overflow".to_owned())?;
        let is_inline = template_offset == self.chunk_pos();

        let data_size_off = template_offset
            .checked_add(20)
            .ok_or_else(|| "BinXML template header overflow".to_owned())?;
        let tmpl_data_size = usize::try_from(
            read_le_u32(self.chunk, data_size_off)
                .ok_or_else(|| "truncated BinXML TemplateDefinition header".to_owned())?,
        )
        .map_err(|_| "BinXML template data size overflow".to_owned())?;
        let tmpl_body_start = template_offset
            .checked_add(24)
            .ok_or_else(|| "BinXML template body offset overflow".to_owned())?;
        let tmpl_body_end = tmpl_body_start
            .checked_add(tmpl_data_size)
            .ok_or_else(|| "BinXML template body end overflow".to_owned())?;
        let tmpl_body = self
            .chunk
            .get(tmpl_body_start..tmpl_body_end)
            .ok_or_else(|| "truncated BinXML TemplateDefinition body".to_owned())?;

        if is_inline {
            self.advance(
                24usize
                    .checked_add(tmpl_data_size)
                    .ok_or_else(|| "inline template size overflow".to_owned())?,
            )?;
        }

        let num_subs = usize::try_from(self.read_u32()?)
            .map_err(|_| "BinXML substitution count overflow".to_owned())?;
        if num_subs > MAX_TEMPLATE_SUBS {
            return Err("BinXML template substitution count exceeds limit".to_owned());
        }
        let mut descs = Vec::with_capacity(num_subs);
        for _ in 0..num_subs {
            let size = self.read_u16()?;
            let vtype = self.read_u8()?;
            let _reserved = self.read_u8()?;
            descs.push((usize::from(size), vtype));
        }
        let mut subs = Vec::with_capacity(num_subs);
        for (size, vtype) in descs {
            let chunk_offset = self.chunk_pos();
            let bytes = self.read_bytes(size)?;
            subs.push(Substitution {
                value_type: vtype,
                chunk_offset,
                bytes,
            });
        }

        let mut child = BinXmlDecoder::new(
            self.chunk,
            tmpl_body_start,
            tmpl_body,
            &subs,
            self.depth + 1,
        );
        child.decode_fragment(out)
    }

    #[allow(clippy::too_many_lines)]
    fn format_typed_value(
        &self,
        vtype: u8,
        chunk_offset: usize,
        bytes: &'a [u8],
        escape_quotes: bool,
        out: &mut String,
    ) -> Result<(), String> {
        match vtype {
            0x00 => Ok(()),
            0x01 => push_xml_escaped(out, &decode_utf16le(bytes), escape_quotes),
            0x02 => {
                let mut trimmed = bytes;
                while let Some(rest) = trimmed.strip_suffix(&[0]) {
                    trimmed = rest;
                }
                push_xml_escaped(out, &String::from_utf8_lossy(trimmed), escape_quotes)
            }
            0x03 => {
                let &b = bytes.first().ok_or_else(|| "truncated Int8".to_owned())?;
                push_checked(out, &i8::from_le_bytes([b]).to_string())
            }
            0x04 => {
                let &b = bytes.first().ok_or_else(|| "truncated UInt8".to_owned())?;
                push_checked(out, &b.to_string())
            }
            0x05 => {
                let v = read_le_u16(bytes, 0).ok_or_else(|| "truncated Int16".to_owned())?;
                push_checked(out, &i16::from_le_bytes(v.to_le_bytes()).to_string())
            }
            0x06 => {
                let v = read_le_u16(bytes, 0).ok_or_else(|| "truncated UInt16".to_owned())?;
                push_checked(out, &v.to_string())
            }
            0x07 => {
                let v = read_le_u32(bytes, 0).ok_or_else(|| "truncated Int32".to_owned())?;
                push_checked(out, &i32::from_le_bytes(v.to_le_bytes()).to_string())
            }
            0x08 => {
                let v = read_le_u32(bytes, 0).ok_or_else(|| "truncated UInt32".to_owned())?;
                push_checked(out, &v.to_string())
            }
            0x09 => {
                let v = read_le_u64(bytes, 0).ok_or_else(|| "truncated Int64".to_owned())?;
                push_checked(out, &i64::from_le_bytes(v.to_le_bytes()).to_string())
            }
            0x0A => {
                let v = read_le_u64(bytes, 0).ok_or_else(|| "truncated UInt64".to_owned())?;
                push_checked(out, &v.to_string())
            }
            0x0B => {
                let raw = read_le_u32(bytes, 0).ok_or_else(|| "truncated Real32".to_owned())?;
                push_checked(out, &f32::from_bits(raw).to_string())
            }
            0x0C => {
                let raw = read_le_u64(bytes, 0).ok_or_else(|| "truncated Real64".to_owned())?;
                push_checked(out, &f64::from_bits(raw).to_string())
            }
            0x0D => {
                let is_true = if bytes.len() >= 4 {
                    read_le_u32(bytes, 0).unwrap_or(0) != 0
                } else {
                    bytes.first().copied().unwrap_or(0) != 0
                };
                push_checked(out, if is_true { "true" } else { "false" })
            }
            0x0F => push_checked(out, &format_guid(bytes)?),
            0x10 => {
                if bytes.len() == 4 {
                    let v = read_le_u32(bytes, 0).ok_or_else(|| "truncated SizeT32".to_owned())?;
                    push_checked(out, &format!("0x{v:x}"))
                } else {
                    let v = read_le_u64(bytes, 0).ok_or_else(|| "truncated SizeT64".to_owned())?;
                    push_checked(out, &format!("0x{v:x}"))
                }
            }
            0x11 => {
                let ft = read_le_u64(bytes, 0).ok_or_else(|| "truncated FileTime".to_owned())?;
                push_checked(out, &format_filetime_iso(ft))
            }
            0x12 => push_checked(out, &format_systime(bytes)?),
            0x13 => push_checked(out, &format_sid(bytes)?),
            0x14 => {
                let v = read_le_u32(bytes, 0).ok_or_else(|| "truncated HexInt32".to_owned())?;
                push_checked(out, &format!("0x{v:x}"))
            }
            0x15 => {
                if bytes.len() >= 8 {
                    let v = read_le_u64(bytes, 0).ok_or_else(|| "truncated HexInt64".to_owned())?;
                    push_checked(out, &format!("0x{v:x}"))
                } else {
                    let v = read_le_u32(bytes, 0).ok_or_else(|| "truncated HexInt32".to_owned())?;
                    push_checked(out, &format!("0x{v:x}"))
                }
            }
            0x16 => {
                let v = read_le_u64(bytes, 0).ok_or_else(|| "truncated HexInt64".to_owned())?;
                push_checked(out, &format!("0x{v:x}"))
            }
            0x21 => {
                let mut nested =
                    BinXmlDecoder::new(self.chunk, chunk_offset, bytes, &[], self.depth + 1);
                nested.decode_fragment(out)
            }
            0x81 => {
                let units = bytes
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
                let full: String = char::decode_utf16(units)
                    .map(|r| r.unwrap_or('\u{FFFD}'))
                    .collect();
                let mut first = true;
                for part in full.split('\0').filter(|s| !s.is_empty()) {
                    if !first {
                        push_checked(out, ", ")?;
                    }
                    push_xml_escaped(out, part, escape_quotes)?;
                    first = false;
                }
                Ok(())
            }
            // `0x0E` Binary Hex and any unknown/future BinXML type render as lowercase hex.
            _ => push_checked(out, &format_hex_lower(bytes)),
        }
    }
}

/// Decode a `BinXML` payload slice located at `chunk_offset` inside `chunk` into rendered `XML`.
///
/// Enforces [`MAX_BINXML_DEPTH`] recursion limits and [`MAX_XML_BYTES`] output bounds so
/// corrupt or hostile binary payloads cannot overflow the stack or exhaust memory.
///
/// # Errors
/// Returns a descriptive error string when the `BinXML` stream is truncated, malformed,
/// or exceeds recursion or output size limits.
pub fn decode_binxml_fragment(
    chunk: &[u8],
    chunk_offset: usize,
    data: &[u8],
) -> Result<String, String> {
    let mut out = String::with_capacity(data.len().min(4096));
    let mut dec = BinXmlDecoder::new(chunk, chunk_offset, data, &[], 0);
    dec.decode_fragment(&mut out)?;
    Ok(out)
}

fn unescape_xml(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let decoded = match &after[..semi] {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn extract_xml_attr(tag_attrs: &str, name: &str) -> Option<String> {
    let mut rest = tag_attrs;
    while let Some(eq_idx) = rest.find('=') {
        let key = rest[..eq_idx].split_ascii_whitespace().next_back()?;
        let after_eq = rest[eq_idx + 1..].trim_start();
        let quote = after_eq.as_bytes().first().copied()?;
        if quote != b'"' && quote != b'\'' {
            rest = after_eq;
            continue;
        }
        let val_start = &after_eq[1..];
        let close = val_start.find(char::from(quote))?;
        let val = &val_start[..close];
        if key == name {
            return Some(unescape_xml(val));
        }
        rest = &val_start[close + 1..];
    }
    None
}

fn find_xml_element<'a>(xml: &'a str, name: &str) -> Option<(&'a str, &'a str, &'a str)> {
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find('<') {
        let lt = pos + rel;
        let after_lt = &xml[lt + 1..];
        if after_lt.starts_with('/') || after_lt.starts_with('!') || after_lt.starts_with('?') {
            pos = lt + 1;
            continue;
        }
        let name_end = after_lt
            .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
            .unwrap_or(after_lt.len());
        let tag_name = &after_lt[..name_end];
        if tag_name != name {
            pos = lt + 1;
            continue;
        }
        let tag_rest = &after_lt[name_end..];
        let gt_rel = tag_rest.find('>')?;
        let raw_attrs = &tag_rest[..gt_rel];
        let after_open = &tag_rest[gt_rel + 1..];
        if let Some(stripped) = raw_attrs.trim_end().strip_suffix('/') {
            return Some((stripped, "", after_open));
        }
        let close_tok = format!("</{tag_name}>");
        let close_idx = after_open.find(&close_tok)?;
        return Some((
            raw_attrs,
            &after_open[..close_idx],
            &after_open[close_idx + close_tok.len()..],
        ));
    }
    None
}

fn build_evtx_record(record_id: u64, timestamp_unix_ns: u64, rendered_xml: String) -> EvtxRecord {
    let provider_el = find_xml_element(&rendered_xml, "Provider");
    let provider = provider_el
        .and_then(|(attrs, _, _)| extract_xml_attr(attrs, "Name"))
        .unwrap_or_default();
    let provider_guid = provider_el.and_then(|(attrs, _, _)| extract_xml_attr(attrs, "Guid"));
    let event_id = find_xml_element(&rendered_xml, "EventID")
        .and_then(|(_, inner, _)| inner.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let level = find_xml_element(&rendered_xml, "Level")
        .and_then(|(_, inner, _)| inner.trim().parse::<u8>().ok())
        .unwrap_or(4);
    let channel = find_xml_element(&rendered_xml, "Channel")
        .map(|(_, inner, _)| unescape_xml(inner.trim()))
        .unwrap_or_default();
    let computer = find_xml_element(&rendered_xml, "Computer")
        .map(|(_, inner, _)| unescape_xml(inner.trim()))
        .unwrap_or_default();

    let mut attributes = Vec::with_capacity(8);
    attributes.push(("evtx.record_id".to_owned(), record_id.to_string()));
    attributes.push(("evtx.event_id".to_owned(), event_id.to_string()));
    attributes.push(("evtx.level".to_owned(), level.to_string()));
    if !provider.is_empty() {
        attributes.push(("evtx.provider".to_owned(), provider.clone()));
    }
    if let Some(guid) = provider_guid
        && !guid.is_empty()
    {
        attributes.push(("evtx.provider_guid".to_owned(), guid));
    }
    if !channel.is_empty() {
        attributes.push(("evtx.channel".to_owned(), channel.clone()));
    }
    if !computer.is_empty() {
        attributes.push(("evtx.computer".to_owned(), computer.clone()));
    }
    if let Some((attrs, _, _)) = find_xml_element(&rendered_xml, "Execution") {
        if let Some(pid) = extract_xml_attr(attrs, "ProcessID") {
            attributes.push(("evtx.process_id".to_owned(), pid));
        }
        if let Some(tid) = extract_xml_attr(attrs, "ThreadID") {
            attributes.push(("evtx.thread_id".to_owned(), tid));
        }
    }
    if let Some((attrs, _, _)) = find_xml_element(&rendered_xml, "Security")
        && let Some(uid) = extract_xml_attr(attrs, "UserID")
    {
        attributes.push(("evtx.security_user_id".to_owned(), uid));
    }

    if let Some((_, ed_inner, _)) = find_xml_element(&rendered_xml, "EventData") {
        let mut rem = ed_inner;
        let mut idx = 0usize;
        while let Some((attrs, inner, tail)) = find_xml_element(rem, "Data") {
            if idx >= MAX_EVENT_DATA_ATTRS {
                break;
            }
            let key = extract_xml_attr(attrs, "Name").unwrap_or_else(|| format!("data_{idx}"));
            attributes.push((key, unescape_xml(inner.trim())));
            rem = tail;
            idx += 1;
        }
    }

    EvtxRecord {
        record_id,
        timestamp_unix_ns,
        event_id,
        level,
        provider,
        channel,
        computer,
        rendered_xml,
        attributes,
    }
}

fn validate_file_header(data: &[u8]) -> Result<(), String> {
    if data.len() < EVTX_FILE_HEADER_SIZE {
        return Err("EVTX file shorter than 4096-byte header".to_owned());
    }
    if &data[0..8] != EVTX_FILE_MAGIC {
        return Err("invalid EVTX file magic".to_owned());
    }
    let header_size = read_le_u32(data, 32).unwrap_or(0);
    if header_size < 128 {
        return Err(format!("invalid EVTX header size {header_size}"));
    }
    let _minor_version = read_le_u16(data, 36).unwrap_or(0);
    let major_version = read_le_u16(data, 38).unwrap_or(0);
    if major_version != 3 {
        return Err(format!("unsupported EVTX major version {major_version}"));
    }
    let stored_crc = read_le_u32(data, 124).unwrap_or(0);
    if stored_crc != 0 {
        let computed = crc32_of(&[&data[0..120]]);
        if computed != stored_crc {
            return Err(format!(
                "EVTX file header CRC-32 mismatch: expected 0x{stored_crc:08x}, got 0x{computed:08x}"
            ));
        }
    }
    Ok(())
}

fn parse_evtx_chunk(chunk: &[u8], out: &mut Vec<EvtxRecord>) -> Result<(), String> {
    if chunk.len() < EVTX_CHUNK_HEADER_SIZE {
        return Err("truncated EVTX chunk header".to_owned());
    }
    if chunk[0..8] == [0u8; 8] {
        return Ok(());
    }
    if &chunk[0..8] != EVTX_CHUNK_MAGIC {
        return Err("invalid EVTX chunk magic".to_owned());
    }

    let raw_free = usize::try_from(read_le_u32(chunk, 48).unwrap_or(0))
        .map_err(|_| "EVTX free_space_offset overflow".to_owned())?;
    let max_end = chunk.len().min(EVTX_CHUNK_SIZE);
    let free_space_offset = raw_free.clamp(EVTX_CHUNK_HEADER_SIZE, max_end);

    let stored_data_crc = read_le_u32(chunk, 52).unwrap_or(0);
    if stored_data_crc != 0 {
        let computed = crc32_of(&[&chunk[EVTX_CHUNK_HEADER_SIZE..free_space_offset]]);
        if computed != stored_data_crc {
            return Err(format!(
                "EVTX chunk data CRC-32 mismatch: expected 0x{stored_data_crc:08x}, got 0x{computed:08x}"
            ));
        }
    }

    let stored_hdr_crc = read_le_u32(chunk, 124).unwrap_or(0);
    if stored_hdr_crc != 0 {
        let computed = crc32_of(&[&chunk[0..120], &chunk[128..EVTX_CHUNK_HEADER_SIZE]]);
        if computed != stored_hdr_crc {
            return Err(format!(
                "EVTX chunk header CRC-32 mismatch: expected 0x{stored_hdr_crc:08x}, got 0x{computed:08x}"
            ));
        }
    }

    let mut pos = EVTX_CHUNK_HEADER_SIZE;
    while pos.saturating_add(EVTX_RECORD_MIN_SIZE) <= free_space_offset {
        let sig = read_le_u32(chunk, pos).unwrap_or(0);
        if sig == 0 {
            break;
        }
        if sig != EVTX_RECORD_MAGIC {
            return Err(format!(
                "invalid EVTX record signature 0x{sig:08x} at chunk offset {pos}"
            ));
        }
        let rec_size = usize::try_from(read_le_u32(chunk, pos + 4).unwrap_or(0))
            .map_err(|_| "EVTX record size overflow".to_owned())?;
        if rec_size < EVTX_RECORD_MIN_SIZE {
            return Err(format!("EVTX record size {rec_size} below minimum"));
        }
        let rec_end = pos
            .checked_add(rec_size)
            .filter(|&e| e <= free_space_offset)
            .ok_or_else(|| "EVTX record extends past chunk free_space_offset".to_owned())?;
        let size_copy = usize::try_from(read_le_u32(chunk, rec_end - 4).unwrap_or(0))
            .map_err(|_| "EVTX trailing size overflow".to_owned())?;
        if size_copy != rec_size {
            return Err(format!(
                "EVTX record trailing size mismatch: header {rec_size} vs trailer {size_copy}"
            ));
        }

        let record_id = read_le_u64(chunk, pos + 8).unwrap_or(0);
        let filetime = read_le_u64(chunk, pos + 16).unwrap_or(0);
        let binxml_start = pos + 24;
        let binxml_end = rec_end - 4;
        let rendered_xml =
            decode_binxml_fragment(chunk, binxml_start, &chunk[binxml_start..binxml_end])?;
        out.push(build_evtx_record(
            record_id,
            filetime_to_unix_ns(filetime),
            rendered_xml,
        ));
        pos = rec_end;
    }

    Ok(())
}

/// Parse a complete binary Windows Event Log (`.evtx`) byte buffer into structured [`EvtxRecord`]s.
///
/// Validates the 4096-byte `ElfFile` header, optional `CRC-32` checksums, every 65,536-byte
/// `ElfChnk` chunk, event record framing/size copies, and `BinXML` payloads without `unsafe` code.
///
/// # Errors
/// Returns a descriptive error string on invalid headers, `CRC-32` mismatches, corrupt record
/// framing, or malformed `BinXML` fragments.
pub fn parse_evtx_file_bytes(data: &[u8]) -> Result<Vec<EvtxRecord>, String> {
    validate_file_header(data)?;
    let mut records = Vec::new();
    let mut offset = EVTX_FILE_HEADER_SIZE;
    while offset < data.len() {
        let end = offset.saturating_add(EVTX_CHUNK_SIZE).min(data.len());
        parse_evtx_chunk(&data[offset..end], &mut records)?;
        offset = offset.saturating_add(EVTX_CHUNK_SIZE);
    }
    Ok(records)
}

/// Encode a single [`EvtxRecord`] into an [`OtlpLogBatchEncoder`].
pub fn encode_evtx_record(
    record: &EvtxRecord,
    default_service: &str,
    file_path: Option<&str>,
    enc: &mut OtlpLogBatchEncoder,
) {
    let svc = if !default_service.trim().is_empty() {
        default_service.trim()
    } else if !record.channel.is_empty() {
        record.channel.as_str()
    } else {
        "windows-evtx"
    };
    let (sev_num, sev_text) = windows_level_to_otlp(record.level);
    let mut attrs: Vec<(&[u8], &[u8])> = Vec::with_capacity(record.attributes.len() + 1);
    for (k, v) in &record.attributes {
        attrs.push((k.as_bytes(), v.as_bytes()));
    }
    if let Some(fp) = file_path {
        attrs.push((b"evtx.file", fp.as_bytes()));
    }
    enc.push_record(
        svc.as_bytes(),
        record.timestamp_unix_ns,
        sev_num,
        sev_text.as_bytes(),
        record.rendered_xml.as_bytes(),
        &attrs,
    );
}

fn discover_evtx_files(paths: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for raw in paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p = Path::new(trimmed);
        if p.is_dir() {
            if let Ok(entries) = std::fs::read_dir(p) {
                for entry in entries.flatten() {
                    let ep = entry.path();
                    if ep.is_file()
                        && ep
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("evtx"))
                    {
                        out.push(ep);
                    }
                }
            }
        } else if p.is_file() {
            out.push(p.to_path_buf());
        }
    }
    out.sort();
    out.dedup();
    out
}

fn load_evtx_checkpoints(path: &str) -> HashMap<PathBuf, u64> {
    let mut map = HashMap::new();
    if path.trim().is_empty() {
        return map;
    }
    let Ok(raw) = std::fs::read(path) else {
        return map;
    };
    let _ = mini_json::for_each_object_field(&raw, |k, v| {
        if let Ok(id) = mini_json::value_as_string(v).parse::<u64>() {
            map.insert(PathBuf::from(k), id);
        }
    });
    map
}

fn save_evtx_checkpoints_atomic(path: &str, map: &HashMap<PathBuf, u64>) {
    if path.trim().is_empty() {
        return;
    }
    let mut entries: Vec<(String, u64)> = map
        .iter()
        .map(|(k, &v)| (k.to_string_lossy().into_owned(), v))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::from("{");
    for (i, (k, v)) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let esc = k.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = write!(out, "\"{esc}\":{v}");
    }
    out.push('}');
    if let Some(parent) = Path::new(path).parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = format!("{path}.tmp");
    if std::fs::write(&tmp, out.as_bytes()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

struct PendingEvtxBatch {
    payload: Bytes,
    count: u64,
    path: PathBuf,
    max_record_id: u64,
}

fn drain_pending_evtx(
    pending: &mut Option<PendingEvtxBatch>,
    last_record_ids: &mut HashMap<PathBuf, u64>,
    checkpoint_path: &str,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
) -> bool {
    let Some(ref p) = *pending else {
        return true;
    };
    if sink.send_logs(p.payload.clone()) {
        let done = pending.take().unwrap_or(PendingEvtxBatch {
            payload: Bytes::new(),
            count: 0,
            path: PathBuf::new(),
            max_record_id: 0,
        });
        metrics.wef_events.fetch_add(done.count, Ordering::Relaxed);
        last_record_ids.insert(done.path, done.max_record_id);
        save_evtx_checkpoints_atomic(checkpoint_path, last_record_ids);
        true
    } else {
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn send_or_hold_evtx_batch(
    enc: &mut OtlpLogBatchEncoder,
    path: &Path,
    batch_max_id: u64,
    pending: &mut Option<PendingEvtxBatch>,
    last_record_ids: &mut HashMap<PathBuf, u64>,
    checkpoint_path: &str,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
) -> bool {
    let Some((batch, count)) = enc.finish() else {
        return true;
    };
    let n = u64::try_from(count).unwrap_or(u64::MAX);
    if sink.send_logs(batch.clone()) {
        metrics.wef_events.fetch_add(n, Ordering::Relaxed);
        last_record_ids.insert(path.to_path_buf(), batch_max_id);
        save_evtx_checkpoints_atomic(checkpoint_path, last_record_ids);
        true
    } else {
        *pending = Some(PendingEvtxBatch {
            payload: batch,
            count: n,
            path: path.to_path_buf(),
            max_record_id: batch_max_id,
        });
        false
    }
}

fn poll_evtx_once(
    cfg: &EvtxSourceConfig,
    last_record_ids: &mut HashMap<PathBuf, u64>,
    pending: &mut Option<PendingEvtxBatch>,
    enc: &mut OtlpLogBatchEncoder,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
) -> bool {
    if !drain_pending_evtx(
        pending,
        last_record_ids,
        &cfg.checkpoint_path,
        sink,
        metrics,
    ) {
        return false;
    }

    let batch_max = cfg.batch_max_records.max(1);
    let max_bytes =
        u64::try_from(cfg.max_file_bytes.max(EVTX_FILE_HEADER_SIZE)).unwrap_or(u64::MAX);

    for path in discover_evtx_files(&cfg.paths) {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if meta.len() < u64::try_from(EVTX_FILE_HEADER_SIZE).unwrap_or(4096)
            || meta.len() > max_bytes
        {
            continue;
        }
        let Ok(raw) = std::fs::read(&path) else {
            continue;
        };
        let Ok(mut records) = parse_evtx_file_bytes(&raw) else {
            metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        records.sort_by_key(|r| r.record_id);

        let last_seen = if let Some(&seen) = last_record_ids.get(&path) {
            seen
        } else if !cfg.read_from_beginning {
            let max_id = records.iter().map(|r| r.record_id).max().unwrap_or(0);
            last_record_ids.insert(path, max_id);
            save_evtx_checkpoints_atomic(&cfg.checkpoint_path, last_record_ids);
            continue;
        } else {
            0
        };

        let fp = path.to_string_lossy();
        let mut batch_max_id = last_seen;
        for rec in &records {
            if rec.record_id > last_seen {
                encode_evtx_record(rec, &cfg.default_service, Some(&fp), enc);
                batch_max_id = batch_max_id.max(rec.record_id);
                if enc.len() >= batch_max
                    && !send_or_hold_evtx_batch(
                        enc,
                        &path,
                        batch_max_id,
                        pending,
                        last_record_ids,
                        &cfg.checkpoint_path,
                        sink,
                        metrics,
                    )
                {
                    return false;
                }
            }
        }
        if !enc.is_empty()
            && !send_or_hold_evtx_batch(
                enc,
                &path,
                batch_max_id,
                pending,
                last_record_ids,
                &cfg.checkpoint_path,
                sink,
                metrics,
            )
        {
            return false;
        }
    }
    true
}

/// Spawn the continuous binary Windows Event Log (`.evtx`) file and directory tailer.
///
/// Polls configured `.evtx` files/directories at `poll_interval_ms` (clamped `50..=60_000`),
/// tracks the highest accepted `record_id` per file (retaining refused batches and pausing reads
/// on backpressure so `last_record_ids` only advances after `sink.send_logs` succeeds),
/// and exits cleanly on `shutdown_rx`.
///
/// # Errors
/// Returns `std::io::Error` if `cfg.enabled` is `true` and `cfg.paths` is empty.
pub fn spawn_evtx_source(
    cfg: &EvtxSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<EvtxSourceHandle> {
    if !cfg.enabled {
        return Ok(EvtxSourceHandle { task: None });
    }
    if cfg.paths.is_empty() || cfg.paths.iter().all(|p| p.trim().is_empty()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sources.evtx.paths must contain at least one file or directory when enabled",
        ));
    }

    let cfg_owned = cfg.clone();
    let task = tokio::spawn(async move {
        let poll_dur = Duration::from_millis(cfg_owned.poll_interval_ms.clamp(50, 60_000));
        let retry_dur = poll_dur.min(Duration::from_millis(25));
        let mut last_record_ids = load_evtx_checkpoints(&cfg_owned.checkpoint_path);
        let mut pending: Option<PendingEvtxBatch> = None;
        let mut enc = OtlpLogBatchEncoder::new("hallow.evtx");

        while !*shutdown_rx.borrow() {
            let ok = poll_evtx_once(
                &cfg_owned,
                &mut last_record_ids,
                &mut pending,
                &mut enc,
                &sink,
                &metrics,
            );
            let wait = if ok { poll_dur } else { retry_dur };
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                () = tokio::time::sleep(wait) => {}
            }
        }

        // Bounded drain on shutdown: if still refused, count drop and leave checkpoint unadvanced.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
        while pending.is_some() && tokio::time::Instant::now() < deadline {
            if drain_pending_evtx(
                &mut pending,
                &mut last_record_ids,
                &cfg_owned.checkpoint_path,
                &sink,
                &metrics,
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if let Some(leftover) = pending.take() {
            metrics
                .backpressure_drops
                .fetch_add(leftover.count, Ordering::Relaxed);
        }
    });

    Ok(EvtxSourceHandle { task: Some(task) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::scan_export_logs_request;
    use bytes::Bytes;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    struct CaptureSink {
        logs: Mutex<Vec<Bytes>>,
        reject: AtomicBool,
    }

    impl CaptureSink {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                logs: Mutex::new(Vec::new()),
                reject: AtomicBool::new(false),
            })
        }
    }

    impl SourceSink for CaptureSink {
        fn send_logs(&self, otlp_payload: Bytes) -> bool {
            if self.reject.load(Ordering::Relaxed) {
                return false;
            }
            self.logs.lock().unwrap().push(otlp_payload);
            true
        }
        fn send_metrics(&self, _otlp_payload: Bytes) -> bool {
            true
        }
    }

    // ---- Binary EVTX & BinXML Test Fixture Builder ----

    struct ChunkBuilder {
        buf: Vec<u8>,
        strings: HashMap<String, u32>,
    }

    impl ChunkBuilder {
        fn new() -> Self {
            let mut buf = vec![0u8; EVTX_CHUNK_HEADER_SIZE];
            buf[0..8].copy_from_slice(EVTX_CHUNK_MAGIC);
            buf[40..44].copy_from_slice(&128u32.to_le_bytes());
            Self {
                buf,
                strings: HashMap::new(),
            }
        }

        fn push_name(&mut self, name: &str, buf: &mut Vec<u8>, base_offset: usize) {
            if let Some(&existing) = self.strings.get(name) {
                buf.extend_from_slice(&existing.to_le_bytes());
                return;
            }
            let inline_off = u32::try_from(base_offset + buf.len() + 4).unwrap();
            self.strings.insert(name.to_owned(), inline_off);
            buf.extend_from_slice(&inline_off.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes()); // next_offset
            buf.extend_from_slice(&0u16.to_le_bytes()); // hash
            let units: Vec<u16> = name.encode_utf16().collect();
            buf.extend_from_slice(&u16::try_from(units.len()).unwrap().to_le_bytes());
            for u in units {
                buf.extend_from_slice(&u.to_le_bytes());
            }
            buf.extend_from_slice(&0u16.to_le_bytes()); // NUL terminator
        }

        fn push_utf16_value_token(buf: &mut Vec<u8>, text: &str, more: bool) {
            buf.push(if more { 0x45 } else { 0x05 });
            buf.push(0x01); // StringType
            let units: Vec<u16> = text.encode_utf16().collect();
            buf.extend_from_slice(&u16::try_from(units.len()).unwrap().to_le_bytes());
            for u in units {
                buf.extend_from_slice(&u.to_le_bytes());
            }
        }

        fn push_open_el(
            &mut self,
            buf: &mut Vec<u8>,
            base_offset: usize,
            name: &str,
            has_attrs: bool,
        ) {
            buf.push(if has_attrs { 0x41 } else { 0x01 });
            buf.extend_from_slice(&0u16.to_le_bytes()); // dependency_id
            buf.extend_from_slice(&0u32.to_le_bytes()); // data_size (ignored by streaming decoder)
            self.push_name(name, buf, base_offset);
        }

        fn push_attr_list(
            &mut self,
            buf: &mut Vec<u8>,
            base_offset: usize,
            write_attrs: impl FnOnce(&mut Self, &mut Vec<u8>, usize),
        ) {
            let size_pos = buf.len();
            buf.extend_from_slice(&0u32.to_le_bytes());
            let attrs_start = buf.len();
            write_attrs(self, buf, base_offset);
            let attrs_len = u32::try_from(buf.len() - attrs_start).unwrap();
            buf[size_pos..size_pos + 4].copy_from_slice(&attrs_len.to_le_bytes());
        }

        fn add_record_with_payload(&mut self, record_id: u64, filetime: u64, payload: &[u8]) {
            let total_size = u32::try_from(24 + payload.len() + 4).unwrap();
            self.buf.extend_from_slice(&EVTX_RECORD_MAGIC.to_le_bytes());
            self.buf.extend_from_slice(&total_size.to_le_bytes());
            self.buf.extend_from_slice(&record_id.to_le_bytes());
            self.buf.extend_from_slice(&filetime.to_le_bytes());
            self.buf.extend_from_slice(payload);
            self.buf.extend_from_slice(&total_size.to_le_bytes());
        }

        fn build_security_template_body(&mut self, base_offset: usize) -> Vec<u8> {
            let mut t = Vec::new();
            t.extend_from_slice(&[0x0F, 0x01, 0x01, 0x00]); // FragmentHeader
            // <Event>
            self.push_open_el(&mut t, base_offset, "Event", false);
            t.push(0x02);
            // <System>
            self.push_open_el(&mut t, base_offset, "System", false);
            t.push(0x02);
            // <Provider Name=sub0 Guid=sub1/>
            self.push_open_el(&mut t, base_offset, "Provider", true);
            self.push_attr_list(&mut t, base_offset, |cb, b, base| {
                b.push(0x46);
                cb.push_name("Name", b, base);
                b.extend_from_slice(&[0x0D, 0x00, 0x00, 0x01]);
                b.push(0x06);
                cb.push_name("Guid", b, base);
                b.extend_from_slice(&[0x0E, 0x01, 0x00, 0x0F]);
            });
            t.push(0x03);
            // <EventID>sub2</EventID>
            self.push_open_el(&mut t, base_offset, "EventID", false);
            t.push(0x02);
            t.extend_from_slice(&[0x0D, 0x02, 0x00, 0x08]);
            t.push(0x04);
            // <Level>sub3</Level>
            self.push_open_el(&mut t, base_offset, "Level", false);
            t.push(0x02);
            t.extend_from_slice(&[0x0D, 0x03, 0x00, 0x04]);
            t.push(0x04);
            // <TimeCreated SystemTime=sub4/>
            self.push_open_el(&mut t, base_offset, "TimeCreated", true);
            self.push_attr_list(&mut t, base_offset, |cb, b, base| {
                b.push(0x06);
                cb.push_name("SystemTime", b, base);
                b.extend_from_slice(&[0x0D, 0x04, 0x00, 0x11]);
            });
            t.push(0x03);
            // <Execution ProcessID=sub5 ThreadID=sub6/>
            self.push_open_el(&mut t, base_offset, "Execution", true);
            self.push_attr_list(&mut t, base_offset, |cb, b, base| {
                b.push(0x46);
                cb.push_name("ProcessID", b, base);
                b.extend_from_slice(&[0x0D, 0x05, 0x00, 0x08]);
                b.push(0x06);
                cb.push_name("ThreadID", b, base);
                b.extend_from_slice(&[0x0D, 0x06, 0x00, 0x08]);
            });
            t.push(0x03);
            // <Channel>sub7</Channel>
            self.push_open_el(&mut t, base_offset, "Channel", false);
            t.push(0x02);
            t.extend_from_slice(&[0x0D, 0x07, 0x00, 0x01]);
            t.push(0x04);
            // <Computer>sub8</Computer>
            self.push_open_el(&mut t, base_offset, "Computer", false);
            t.push(0x02);
            t.extend_from_slice(&[0x0D, 0x08, 0x00, 0x01]);
            t.push(0x04);
            // <Security UserID=sub9/>
            self.push_open_el(&mut t, base_offset, "Security", true);
            self.push_attr_list(&mut t, base_offset, |cb, b, base| {
                b.push(0x06);
                cb.push_name("UserID", b, base);
                b.extend_from_slice(&[0x0E, 0x09, 0x00, 0x13]);
            });
            t.push(0x03);
            // </System>
            t.push(0x04);
            // <EventData>sub10 (nested BinXML)</EventData>
            self.push_open_el(&mut t, base_offset, "EventData", false);
            t.push(0x02);
            t.extend_from_slice(&[0x0D, 0x0A, 0x00, 0x21]);
            t.push(0x04);
            // </Event>
            t.push(0x04);
            t.push(0x00); // EOF
            t
        }

        #[allow(clippy::too_many_arguments)]
        fn add_templated_event(
            &mut self,
            record_id: u64,
            filetime: u64,
            reuse_template_offset: Option<u32>,
            provider: &str,
            guid: Option<[u8; 16]>,
            event_id: u32,
            level: u8,
            channel: &str,
            computer: &str,
            sid: Option<&[u8]>,
            extra_data: &[(&str, &str)],
        ) -> u32 {
            let rec_binxml_base = self.buf.len() + 24;
            let mut payload = Vec::new();
            payload.extend_from_slice(&[0x0F, 0x01, 0x01, 0x00]); // FragmentHeader
            payload.push(0x0C); // TemplateInstance
            payload.push(0x01);
            payload.extend_from_slice(&0x1122_3344u32.to_le_bytes()); // template_id

            let tmpl_offset = if let Some(existing_off) = reuse_template_offset {
                payload.extend_from_slice(&existing_off.to_le_bytes());
                existing_off
            } else {
                let inline_tmpl_off = u32::try_from(rec_binxml_base + payload.len() + 4).unwrap();
                payload.extend_from_slice(&inline_tmpl_off.to_le_bytes());
                // TemplateDefinition header (24 bytes)
                payload.extend_from_slice(&0u32.to_le_bytes()); // next_template_offset
                payload.extend_from_slice(&[0xAAu8; 16]); // template GUID
                let body_chunk_base = rec_binxml_base + payload.len() + 4;
                let tmpl_body = self.build_security_template_body(body_chunk_base);
                payload.extend_from_slice(&u32::try_from(tmpl_body.len()).unwrap().to_le_bytes());
                payload.extend_from_slice(&tmpl_body);
                inline_tmpl_off
            };

            let utf16_bytes = |s: &str| -> Vec<u8> {
                let mut v: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
                v.extend_from_slice(&0u16.to_le_bytes());
                v
            };

            let mut subs_data: Vec<(u8, Vec<u8>)> = vec![
                (0x01, utf16_bytes(provider)),
                guid.map_or((0x00, Vec::new()), |g| (0x0F, g.to_vec())),
                (0x08, event_id.to_le_bytes().to_vec()),
                (0x04, vec![level]),
                (0x11, filetime.to_le_bytes().to_vec()),
                (0x08, 688u32.to_le_bytes().to_vec()),
                (0x08, 712u32.to_le_bytes().to_vec()),
                (0x01, utf16_bytes(channel)),
                (0x01, utf16_bytes(computer)),
                sid.map_or((0x00, Vec::new()), |s| (0x13, s.to_vec())),
            ];

            // Compute exact chunk offset where nested BinXML sub10 will start.
            let num_subs = subs_data.len() + 1;
            let pre_sub10_len: usize = subs_data.iter().map(|(_, b)| b.len()).sum();
            let sub10_chunk_base =
                rec_binxml_base + payload.len() + 4 + num_subs * 4 + pre_sub10_len;
            let mut nested = Vec::new();
            nested.extend_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
            for &(k, v) in extra_data {
                if k.is_empty() {
                    self.push_open_el(&mut nested, sub10_chunk_base, "Data", false);
                } else {
                    self.push_open_el(&mut nested, sub10_chunk_base, "Data", true);
                    self.push_attr_list(&mut nested, sub10_chunk_base, |cb, b, base| {
                        b.push(0x06);
                        cb.push_name("Name", b, base);
                        Self::push_utf16_value_token(b, k, false);
                    });
                }
                nested.push(0x02);
                Self::push_utf16_value_token(&mut nested, v, false);
                nested.push(0x04);
            }
            nested.push(0x00);
            subs_data.push((0x21, nested));

            payload.extend_from_slice(&u32::try_from(subs_data.len()).unwrap().to_le_bytes());
            for (vt, data) in &subs_data {
                payload.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
                payload.push(*vt);
                payload.push(0);
            }
            for (_, data) in &subs_data {
                payload.extend_from_slice(data);
            }
            payload.push(0x00); // EOF

            self.add_record_with_payload(record_id, filetime, &payload);
            tmpl_offset
        }

        fn finish(mut self) -> Vec<u8> {
            let free_space = self.buf.len();
            assert!(free_space <= EVTX_CHUNK_SIZE);
            self.buf.resize(EVTX_CHUNK_SIZE, 0);
            self.buf[48..52].copy_from_slice(&u32::try_from(free_space).unwrap().to_le_bytes());
            let data_crc = crc32_of(&[&self.buf[EVTX_CHUNK_HEADER_SIZE..free_space]]);
            self.buf[52..56].copy_from_slice(&data_crc.to_le_bytes());
            let hdr_crc = crc32_of(&[&self.buf[0..120], &self.buf[128..EVTX_CHUNK_HEADER_SIZE]]);
            self.buf[124..128].copy_from_slice(&hdr_crc.to_le_bytes());
            self.buf
        }
    }

    fn build_test_evtx_bytes(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0u8; EVTX_FILE_HEADER_SIZE];
        out[0..8].copy_from_slice(EVTX_FILE_MAGIC);
        let last_chunk = u64::try_from(chunks.len().saturating_sub(1)).unwrap();
        out[16..24].copy_from_slice(&last_chunk.to_le_bytes());
        out[32..36].copy_from_slice(&128u32.to_le_bytes()); // header_size
        out[36..38].copy_from_slice(&1u16.to_le_bytes()); // minor = 1
        out[38..40].copy_from_slice(&3u16.to_le_bytes()); // major = 3
        out[40..42].copy_from_slice(&4096u16.to_le_bytes()); // header_block_size
        out[42..44].copy_from_slice(&u16::try_from(chunks.len()).unwrap().to_le_bytes());
        let hdr_crc = crc32_of(&[&out[0..120]]);
        out[124..128].copy_from_slice(&hdr_crc.to_le_bytes());
        for c in chunks {
            out.extend_from_slice(c);
        }
        out
    }

    fn sample_sid_bytes() -> Vec<u8> {
        // S-1-5-21-100-200-1001
        let mut sid = vec![1u8, 4u8, 0, 0, 0, 0, 0, 5];
        for sub in [21u32, 100, 200, 1001] {
            sid.extend_from_slice(&sub.to_le_bytes());
        }
        sid
    }

    #[test]
    fn filetime_and_severity_conversions_are_exact() {
        assert_eq!(filetime_to_unix_ns(0), 0);
        assert_eq!(filetime_to_unix_ns(FILETIME_UNIX_EPOCH_TICKS - 1), 0);
        assert_eq!(filetime_to_unix_ns(FILETIME_UNIX_EPOCH_TICKS), 0);
        // 2025-01-15T12:34:56.7890000Z = 1_736_944_496.789 s since Unix epoch
        let unix_secs = 1_736_944_496u64;
        let ft = FILETIME_UNIX_EPOCH_TICKS + unix_secs * 10_000_000 + 7_890_000;
        assert_eq!(
            filetime_to_unix_ns(ft),
            unix_secs * 1_000_000_000 + 789_000_000
        );
        assert_eq!(format_filetime_iso(ft), "2025-01-15T12:34:56.7890000Z");
        assert_eq!(
            format_filetime_iso(FILETIME_UNIX_EPOCH_TICKS),
            "1970-01-01T00:00:00.0000000Z"
        );
        // Leap day: 2024-02-29T00:00:00.0000000Z = 1_709_164_800 s
        let leap_ft = FILETIME_UNIX_EPOCH_TICKS + 1_709_164_800 * 10_000_000;
        assert_eq!(format_filetime_iso(leap_ft), "2024-02-29T00:00:00.0000000Z");

        assert_eq!(windows_level_to_otlp(1), (21, "FATAL"));
        assert_eq!(windows_level_to_otlp(2), (17, "ERROR"));
        assert_eq!(windows_level_to_otlp(3), (13, "WARN"));
        assert_eq!(windows_level_to_otlp(4), (9, "INFO"));
        assert_eq!(windows_level_to_otlp(5), (5, "DEBUG"));
        assert_eq!(windows_level_to_otlp(0), (9, "INFO"));
    }

    #[test]
    fn parse_evtx_multi_record_template_reuse_guid_sid_and_otlp_encoding() {
        let unix_secs = 1_736_944_496u64;
        let ft1 = FILETIME_UNIX_EPOCH_TICKS + unix_secs * 10_000_000;
        let ft2 = ft1 + 10_000_000;
        let guid = [
            0x25, 0x96, 0x84, 0x54, 0x78, 0x54, 0x94, 0x49, 0xa5, 0xba, 0x3e, 0x3b, 0x03, 0x28,
            0xc3, 0x0d,
        ];
        let sid = sample_sid_bytes();

        let mut cb = ChunkBuilder::new();
        let tmpl_off = cb.add_templated_event(
            101,
            ft1,
            None,
            "Microsoft-Windows-Security-Auditing",
            Some(guid),
            4624,
            2,
            "Security",
            "DC01.corp.local",
            Some(&sid),
            &[("TargetUserName", "alice&bob<1>"), ("", "unnamed_val")],
        );
        // Second record reuses the exact TemplateDefinition offset from record 1 and omits optional GUID & SID
        let _ = cb.add_templated_event(
            102,
            ft2,
            Some(tmpl_off),
            "Microsoft-Windows-Security-Auditing",
            None,
            4625,
            1,
            "Security",
            "DC02.corp.local",
            None,
            &[("FailureReason", "bad-creds")],
        );
        let chunk = cb.finish();
        // Also append an all-zero unused chunk to verify sparse chunks are skipped cleanly
        let evtx_bytes = build_test_evtx_bytes(&[chunk, vec![0u8; EVTX_CHUNK_SIZE]]);

        let records = parse_evtx_file_bytes(&evtx_bytes).unwrap();
        assert_eq!(records.len(), 2);

        let r1 = &records[0];
        assert_eq!(r1.record_id, 101);
        assert_eq!(r1.timestamp_unix_ns, unix_secs * 1_000_000_000);
        assert_eq!(r1.event_id, 4624);
        assert_eq!(r1.level, 2);
        assert_eq!(r1.provider, "Microsoft-Windows-Security-Auditing");
        assert_eq!(r1.channel, "Security");
        assert_eq!(r1.computer, "DC01.corp.local");
        assert!(
            r1.rendered_xml
                .contains("{54849625-5478-4994-a5ba-3e3b0328c30d}")
        );
        assert!(r1.rendered_xml.contains("S-1-5-21-100-200-1001"));
        assert!(r1.rendered_xml.contains("alice&amp;bob&lt;1&gt;"));
        assert!(
            r1.attributes
                .contains(&("TargetUserName".to_owned(), "alice&bob<1>".to_owned()))
        );
        assert!(
            r1.attributes
                .contains(&("data_1".to_owned(), "unnamed_val".to_owned()))
        );
        assert!(
            r1.attributes
                .contains(&("evtx.process_id".to_owned(), "688".to_owned()))
        );
        assert!(r1.attributes.contains(&(
            "evtx.security_user_id".to_owned(),
            "S-1-5-21-100-200-1001".to_owned()
        )));

        let r2 = &records[1];
        assert_eq!(r2.record_id, 102);
        assert_eq!(r2.event_id, 4625);
        assert_eq!(r2.level, 1);
        assert!(!r2.rendered_xml.contains("Guid="));
        assert!(!r2.rendered_xml.contains("UserID="));
        assert!(
            r2.attributes
                .contains(&("FailureReason".to_owned(), "bad-creds".to_owned()))
        );

        // Verify OTLP wire encoding roundtrip
        let mut enc = OtlpLogBatchEncoder::new("hallow.evtx");
        encode_evtx_record(r1, "", Some("/var/log/sec.evtx"), &mut enc);
        encode_evtx_record(r2, "custom-win", None, &mut enc);
        let (wire, count) = enc.finish().unwrap();
        assert_eq!(count, 2);
        let mut seen = Vec::new();
        let stats = scan_export_logs_request(&wire, |v| {
            seen.push((
                String::from_utf8_lossy(v.service_name).into_owned(),
                v.severity_number,
                v.time_unix_nano,
            ));
        })
        .unwrap();
        assert_eq!(stats.logs_scanned, 2);
        assert_eq!(seen[0], ("Security".to_owned(), 17, r1.timestamp_unix_ns));
        assert_eq!(seen[1], ("custom-win".to_owned(), 21, r2.timestamp_unix_ns));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn binxml_decodes_all_inline_and_substitution_value_types() {
        let mut cb = ChunkBuilder::new();
        let base = cb.buf.len() + 24;
        let mut p = Vec::new();
        p.extend_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        cb.push_open_el(&mut p, base, "Types", true);
        cb.push_attr_list(&mut p, base, |cb2, b, off| {
            // Multi-part attribute value with CharRef + EntityRef + String
            b.push(0x06);
            cb2.push_name("mixed", b, off);
            b.push(0x48); // CharRef (more)
            b.extend_from_slice(&u16::from(b'"').to_le_bytes());
            b.push(0x49); // EntityRef (more)
            cb2.push_name("amp", b, off);
            ChunkBuilder::push_utf16_value_token(b, "ok", false);
        });
        p.push(0x02);

        // Exercise every inline Value type + CDATA + CharRef + EntityRef
        let mut push_val = |vtype: u8, raw: &[u8]| {
            p.push(0x05);
            p.push(vtype);
            p.extend_from_slice(raw);
        };
        push_val(0x00, &[]); // Null
        push_val(0x02, &[4, 0, b'a', b'n', b's', b'i']); // AnsiString
        push_val(0x03, &[0xFF]); // Int8 (-1)
        push_val(0x04, &[7]); // UInt8
        push_val(0x05, &(-12i16).to_le_bytes());
        push_val(0x06, &34u16.to_le_bytes());
        push_val(0x07, &(-56i32).to_le_bytes());
        push_val(0x08, &78u32.to_le_bytes());
        push_val(0x09, &(-90i64).to_le_bytes());
        push_val(0x0A, &91u64.to_le_bytes());
        push_val(0x0B, &1.5f32.to_le_bytes());
        push_val(0x0C, &2.25f64.to_le_bytes());
        push_val(0x0D, &1u32.to_le_bytes()); // Bool true
        push_val(0x0D, &0u32.to_le_bytes()); // Bool false
        push_val(0x0E, &[2, 0, 0xDE, 0xAD]); // Binary hex
        push_val(
            0x0F,
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        ); // GUID
        push_val(0x10, &0x100u64.to_le_bytes()); // SizeT64
        push_val(0x11, &FILETIME_UNIX_EPOCH_TICKS.to_le_bytes()); // FileTime
        let systime: Vec<u8> = [2025u16, 3, 6, 15, 8, 9, 10, 123]
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect();
        push_val(0x12, &systime); // SysTime
        push_val(0x13, &sample_sid_bytes()); // SID
        push_val(0x14, &0xBEEFu32.to_le_bytes()); // HexInt32
        push_val(0x15, &0xCAFEu32.to_le_bytes()); // HexInt32 (alt code)
        push_val(0x16, &0x1234_5678_9ABCu64.to_le_bytes()); // HexInt64
        // CDATA
        p.push(0x07);
        p.extend_from_slice(&2u16.to_le_bytes());
        for u in "cd".encode_utf16() {
            p.extend_from_slice(&u.to_le_bytes());
        }
        // CharRef & EntityRef
        p.push(0x08);
        p.extend_from_slice(&u16::from(b'!').to_le_bytes());
        p.push(0x09);
        cb.push_name("lt", &mut p, base);
        // Inline nested BinXML (0x21)
        p.push(0x05);
        p.push(0x21);
        p.extend_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        cb.push_open_el(&mut p, base, "Nested", false);
        p.push(0x03);
        p.push(0x00);

        p.push(0x04); // </Types>
        p.push(0x00);

        cb.add_record_with_payload(1, FILETIME_UNIX_EPOCH_TICKS, &p);
        let chunk = cb.finish();
        let evtx = build_test_evtx_bytes(&[chunk]);
        let recs = parse_evtx_file_bytes(&evtx).unwrap();
        assert_eq!(recs.len(), 1);
        let xml = &recs[0].rendered_xml;
        assert!(xml.contains("mixed=\"&quot;&amp;ok\""));
        assert!(xml.contains("ansi"));
        assert!(xml.contains("-1"));
        assert!(xml.contains("1.5"));
        assert!(xml.contains("2.25"));
        assert!(xml.contains("true"));
        assert!(xml.contains("false"));
        assert!(xml.contains("dead"));
        assert!(xml.contains("{04030201-0605-0807-090a-0b0c0d0e0f10}"));
        assert!(xml.contains("0x100"));
        assert!(xml.contains("2025-03-15T08:09:10.123Z"));
        assert!(xml.contains("S-1-5-21-100-200-1001"));
        assert!(xml.contains("0xbeef"));
        assert!(xml.contains("0xcafe"));
        assert!(xml.contains("0x123456789abc"));
        assert!(xml.contains("cd!&lt;<Nested/>"));

        // Also test array substitution (0x81), 4-byte SizeT (0x10), 8-byte 0x15 HexInt64, and unknown fallback
        let mut arr_bytes = Vec::new();
        for u in "alpha\0beta\0".encode_utf16() {
            arr_bytes.extend_from_slice(&u.to_le_bytes());
        }
        let subs = [
            Substitution {
                value_type: 0x81,
                chunk_offset: 0,
                bytes: &arr_bytes,
            },
            Substitution {
                value_type: 0x10,
                chunk_offset: 0,
                bytes: &[0x2A, 0, 0, 0],
            },
            Substitution {
                value_type: 0x15,
                chunk_offset: 0,
                bytes: &0x1122_3344_5566_7788u64.to_le_bytes(),
            },
            Substitution {
                value_type: 0x7F,
                chunk_offset: 0,
                bytes: &[0xAB, 0xCD],
            },
        ];
        let frag = [
            0x0D, 0, 0, 0x81, 0x0D, 1, 0, 0x10, 0x0D, 2, 0, 0x15, 0x0E, 3, 0, 0x7F, 0x0E, 99, 0,
            0x01, 0x00,
        ];
        let mut out = String::new();
        let mut dec = BinXmlDecoder::new(&[], 0, &frag, &subs, 0);
        dec.decode_fragment(&mut out).unwrap();
        assert_eq!(out, "alpha, beta0x2a0x1122334455667788abcd");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn corrupt_crcs_headers_records_depth_and_fuzz_inputs_never_panic() {
        // Short / invalid file headers
        assert!(parse_evtx_file_bytes(&[0u8; 100]).is_err());
        let mut bad_magic = vec![0u8; EVTX_FILE_HEADER_SIZE];
        assert!(parse_evtx_file_bytes(&bad_magic).is_err());
        bad_magic[0..8].copy_from_slice(EVTX_FILE_MAGIC);
        assert!(parse_evtx_file_bytes(&bad_magic).is_err()); // header_size < 128
        bad_magic[32..36].copy_from_slice(&128u32.to_le_bytes());
        assert!(parse_evtx_file_bytes(&bad_magic).is_err()); // major != 3

        let mut cb = ChunkBuilder::new();
        let _ = cb.add_templated_event(
            1,
            FILETIME_UNIX_EPOCH_TICKS,
            None,
            "Prov",
            None,
            100,
            4,
            "Application",
            "HOST1",
            None,
            &[("k", "v")],
        );
        let good_chunk = cb.finish();
        let good_evtx = build_test_evtx_bytes(&[good_chunk]);

        // Corrupt file header CRC
        let mut bad_hdr_crc = good_evtx.clone();
        bad_hdr_crc[124] ^= 0xFF;
        assert!(
            parse_evtx_file_bytes(&bad_hdr_crc)
                .unwrap_err()
                .contains("CRC-32")
        );

        // Corrupt chunk magic
        let mut bad_chunk_magic = good_evtx.clone();
        bad_chunk_magic[EVTX_FILE_HEADER_SIZE] = b'X';
        assert!(parse_evtx_file_bytes(&bad_chunk_magic).is_err());

        // Corrupt chunk data CRC
        let mut bad_chunk_data_crc = good_evtx.clone();
        bad_chunk_data_crc[EVTX_FILE_HEADER_SIZE + 52] ^= 0x01;
        assert!(
            parse_evtx_file_bytes(&bad_chunk_data_crc)
                .unwrap_err()
                .contains("chunk data CRC-32")
        );

        // Corrupt chunk header CRC
        let mut bad_chunk_hdr_crc = good_evtx.clone();
        bad_chunk_hdr_crc[EVTX_FILE_HEADER_SIZE + 124] ^= 0x01;
        assert!(
            parse_evtx_file_bytes(&bad_chunk_hdr_crc)
                .unwrap_err()
                .contains("chunk header CRC-32")
        );

        // Corrupt record signature, min size, trailing size copy (with CRCs zeroed to reach record checks)
        let mut base_no_crc = good_evtx.clone();
        base_no_crc[EVTX_FILE_HEADER_SIZE + 52..EVTX_FILE_HEADER_SIZE + 56].fill(0);
        base_no_crc[EVTX_FILE_HEADER_SIZE + 124..EVTX_FILE_HEADER_SIZE + 128].fill(0);

        let mut bad_sig = base_no_crc.clone();
        bad_sig[EVTX_FILE_HEADER_SIZE + EVTX_CHUNK_HEADER_SIZE] = 0x99;
        assert!(
            parse_evtx_file_bytes(&bad_sig)
                .unwrap_err()
                .contains("signature")
        );

        let mut bad_min_size = base_no_crc.clone();
        bad_min_size[EVTX_FILE_HEADER_SIZE + EVTX_CHUNK_HEADER_SIZE + 4
            ..EVTX_FILE_HEADER_SIZE + EVTX_CHUNK_HEADER_SIZE + 8]
            .copy_from_slice(&12u32.to_le_bytes());
        assert!(
            parse_evtx_file_bytes(&bad_min_size)
                .unwrap_err()
                .contains("minimum")
        );

        let mut bad_copy = base_no_crc.clone();
        let rec_size = usize::try_from(
            read_le_u32(
                &bad_copy,
                EVTX_FILE_HEADER_SIZE + EVTX_CHUNK_HEADER_SIZE + 4,
            )
            .unwrap(),
        )
        .unwrap();
        let trailer_off = EVTX_FILE_HEADER_SIZE + EVTX_CHUNK_HEADER_SIZE + rec_size - 4;
        bad_copy[trailer_off] ^= 0xFF;
        assert!(
            parse_evtx_file_bytes(&bad_copy)
                .unwrap_err()
                .contains("trailing size")
        );

        // Cyclic template_offset triggers MAX_BINXML_DEPTH without stack overflow
        let mut cyclic_chunk = vec![0u8; 256];
        // TemplateDefinition at offset 32 whose body invokes TemplateInstance pointing back to 32!
        let mut body = vec![0x0C, 0x01];
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&32u32.to_le_bytes()); // self-reference!
        body.extend_from_slice(&0u32.to_le_bytes()); // 0 subs
        body.push(0x00);
        cyclic_chunk[52..56].copy_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
        cyclic_chunk[56..56 + body.len()].copy_from_slice(&body);
        assert!(
            decode_binxml_fragment(&cyclic_chunk, 56, &body)
                .unwrap_err()
                .contains("depth")
        );

        // Exceeding MAX_XML_BYTES triggers clean size error
        let huge = "a".repeat(MAX_XML_BYTES + 1);
        let mut big_out = String::new();
        assert!(
            push_checked(&mut big_out, &huge)
                .unwrap_err()
                .contains("maximum size")
        );

        // Prefix truncations of a valid EVTX never panic
        for step in (0..good_evtx.len()).step_by(37) {
            let _ = parse_evtx_file_bytes(&good_evtx[..step]);
        }
        // Hostile random-like BinXML bytes never panic
        for tok in 0u8..=255 {
            let hostile = [tok, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x01, 0x02];
            let _ = decode_binxml_fragment(&hostile, 0, &hostile);
        }
    }

    #[test]
    fn binxml_and_helper_error_paths_are_handled_cleanly() {
        assert!(format_guid(&[0u8; 4]).is_err());
        assert!(format_sid(&[0u8; 4]).is_err());
        assert!(format_sid(&[1, 3, 0, 0, 0, 0, 0, 5]).is_err());
        assert!(format_systime(&[0u8; 4]).is_err());
        assert_eq!(
            unescape_xml("a&quot;b&apos;c&unknown;d&"),
            "a\"b'c&unknown;d&"
        );
        assert_eq!(
            extract_xml_attr("bad=unquoted key='val'", "key").as_deref(),
            Some("val")
        );

        // Fallback service name `"windows-evtx"` when both default_service and channel are empty
        let empty_rec = build_evtx_record(1, 0, "<Event/>".to_owned());
        let mut enc = OtlpLogBatchEncoder::new("hallow.evtx");
        encode_evtx_record(&empty_rec, "", None, &mut enc);
        let (wire, n) = enc.finish().unwrap();
        assert_eq!(n, 1);
        let mut svc = String::new();
        scan_export_logs_request(&wire, |v| {
            svc = String::from_utf8_lossy(v.service_name).into_owned();
        })
        .unwrap();
        assert_eq!(svc, "windows-evtx");

        // Empty path entry is safely ignored
        assert!(discover_evtx_files(&["   ".to_owned()]).is_empty());

        // Chunk with zero-padded record tail inside free_space_offset stops cleanly
        let mut zero_tail_chunk = vec![0u8; EVTX_CHUNK_SIZE];
        zero_tail_chunk[0..8].copy_from_slice(EVTX_CHUNK_MAGIC);
        zero_tail_chunk[48..52].copy_from_slice(&1024u32.to_le_bytes());
        let evtx_zero = build_test_evtx_bytes(&[zero_tail_chunk]);
        assert!(parse_evtx_file_bytes(&evtx_zero).unwrap().is_empty());

        // Element depth cap, bad close/child/attr tokens, excessive subs, OOB normal sub, 1-byte bool
        let mut cb = ChunkBuilder::new();
        let mut deep = Vec::new();
        for _ in 0..=MAX_BINXML_DEPTH {
            cb.push_open_el(&mut deep, 0, "D", false);
            deep.push(0x02);
        }
        assert!(
            decode_binxml_fragment(&deep, 0, &deep)
                .unwrap_err()
                .contains("depth")
        );

        let mut bad_close = Vec::new();
        let mut cb2 = ChunkBuilder::new();
        cb2.push_open_el(&mut bad_close, 0, "A", false);
        bad_close.push(0x99);
        assert!(decode_binxml_fragment(&bad_close, 0, &bad_close).is_err());

        let mut bad_child = Vec::new();
        let mut cb3 = ChunkBuilder::new();
        cb3.push_open_el(&mut bad_child, 0, "A", false);
        bad_child.push(0x02);
        bad_child.extend_from_slice(&[0x0F, 1, 1, 0]); // nested FragmentHeader
        bad_child.extend_from_slice(&[0x0E, 0, 0, 0x01]); // optional sub (missing -> ok)
        bad_child.push(0x99); // unknown child token
        assert!(decode_binxml_fragment(&bad_child, 0, &bad_child).is_err());

        let mut bad_attr = Vec::new();
        let mut cb4 = ChunkBuilder::new();
        cb4.push_open_el(&mut bad_attr, 0, "A", true);
        bad_attr.extend_from_slice(&1u32.to_le_bytes());
        bad_attr.push(0x99);
        assert!(decode_binxml_fragment(&bad_attr, 0, &bad_attr).is_err());

        let mut bad_attr_val = Vec::new();
        let mut cb5 = ChunkBuilder::new();
        cb5.push_open_el(&mut bad_attr_val, 0, "A", true);
        cb5.push_attr_list(&mut bad_attr_val, 0, |c, b, off| {
            b.push(0x06);
            c.push_name("k", b, off);
            b.push(0x99);
        });
        assert!(decode_binxml_fragment(&bad_attr_val, 0, &bad_attr_val).is_err());

        // Out-of-bounds normal substitution returns Err
        let oob_sub = [0x0D, 5, 0, 0x01];
        assert!(decode_binxml_fragment(&oob_sub, 0, &oob_sub).is_err());

        // Excessive template substitution count returns Err
        let mut too_many_subs = vec![0u8; 64];
        too_many_subs[0] = 0x0C;
        too_many_subs[1] = 0x01;
        too_many_subs[6..10].copy_from_slice(&10u32.to_le_bytes()); // inline template at offset 10
        too_many_subs[30..34].copy_from_slice(&1u32.to_le_bytes()); // body len = 1 (0x00)
        too_many_subs[34] = 0x00;
        too_many_subs[35..39].copy_from_slice(&2000u32.to_le_bytes()); // > MAX_TEMPLATE_SUBS
        assert!(
            decode_binxml_fragment(&too_many_subs, 0, &too_many_subs)
                .unwrap_err()
                .contains("substitution count")
        );

        // 1-byte Bool substitution
        let bsub = [Substitution {
            value_type: 0x0D,
            chunk_offset: 0,
            bytes: &[1],
        }];
        let mut out = String::new();
        let frag = [0x0D, 0, 0, 0x0D, 0x00];
        let mut dec = BinXmlDecoder::new(&[], 0, &frag, &bsub, 0);
        dec.decode_fragment(&mut out).unwrap();
        assert_eq!(out, "true");
    }

    #[test]
    fn evtx_source_config_defaults_and_toml_deserialization() {
        let def = EvtxSourceConfig::default();
        assert!(!def.enabled);
        assert!(def.paths.is_empty());
        assert_eq!(def.poll_interval_ms, 1000);
        assert_eq!(def.default_service, "windows-evtx");
        assert_eq!(def.batch_max_records, 256);
        assert_eq!(def.max_file_bytes, 128 * 1024 * 1024);
        assert!(def.read_from_beginning);

        let parsed: EvtxSourceConfig = toml::from_str(
            r#"
            enabled = true
            paths = ["/var/log/evtx"]
            poll_interval_ms = 250
            default_service = "dc-evtx"
            batch_max_records = 64
            max_file_bytes = 1048576
            read_from_beginning = false
            "#,
        )
        .unwrap();
        assert!(parsed.enabled);
        assert_eq!(parsed.paths, vec!["/var/log/evtx"]);
        assert_eq!(parsed.poll_interval_ms, 250);
        assert_eq!(parsed.default_service, "dc-evtx");
        assert_eq!(parsed.batch_max_records, 64);
        assert_eq!(parsed.max_file_bytes, 1_048_576);
        assert!(!parsed.read_from_beginning);

        assert!(toml::from_str::<EvtxSourceConfig>("unknown_key = 1").is_err());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn spawn_evtx_source_tails_incrementally_and_handles_modes_and_errors() {
        let sink = CaptureSink::new();
        let metrics = Arc::new(SourceMetrics::default());
        let (_tx0, rx0) = watch::channel(false);

        // Disabled -> no task
        let disabled = spawn_evtx_source(
            &EvtxSourceConfig::default(),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx0.clone(),
        )
        .unwrap();
        assert!(disabled.task.is_none());
        disabled.join().await;

        // Enabled with empty paths -> InvalidInput error
        let bad = spawn_evtx_source(
            &EvtxSourceConfig {
                enabled: true,
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx0,
        );
        assert!(bad.is_err());

        // End-to-end directory discovery + incremental record append
        let dir = std::env::temp_dir().join(format!("hallow-evtx-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let evtx_path = dir.join("Security.evtx");
        std::fs::write(dir.join("ignore.txt"), b"not evtx").unwrap();

        let ft1 = FILETIME_UNIX_EPOCH_TICKS + 1_736_944_496 * 10_000_000;
        let mut c1 = ChunkBuilder::new();
        let _ = c1.add_templated_event(
            1,
            ft1,
            None,
            "WinEvent",
            None,
            4624,
            4,
            "Security",
            "WIN-01",
            None,
            &[("User", "bob")],
        );
        let chunk1 = c1.finish();
        std::fs::write(
            &evtx_path,
            build_test_evtx_bytes(std::slice::from_ref(&chunk1)),
        )
        .unwrap();

        let (tx, rx) = watch::channel(false);
        let cfg = EvtxSourceConfig {
            enabled: true,
            paths: vec![dir.to_string_lossy().into_owned()],
            poll_interval_ms: 50,
            default_service: "win-sec".to_owned(),
            batch_max_records: 1,
            max_file_bytes: 16 * 1024 * 1024,
            read_from_beginning: true,
            checkpoint_path: String::new(),
        };
        let handle = spawn_evtx_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while metrics.wef_events.load(Ordering::Relaxed) < 1
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(metrics.wef_events.load(Ordering::Relaxed), 1);

        // Append a second chunk containing record_id = 2 -> ONLY record 2 should be emitted!
        let mut c2 = ChunkBuilder::new();
        let _ = c2.add_templated_event(
            2,
            ft1 + 50_000_000,
            None,
            "WinEvent",
            None,
            4625,
            2,
            "Security",
            "WIN-01",
            None,
            &[("User", "eve")],
        );
        let chunk2 = c2.finish();
        std::fs::write(
            &evtx_path,
            build_test_evtx_bytes(&[chunk1.clone(), chunk2.clone()]),
        )
        .unwrap();

        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
        while metrics.wef_events.load(Ordering::Relaxed) < 2
            && tokio::time::Instant::now() < deadline2
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(metrics.wef_events.load(Ordering::Relaxed), 2);

        // Verify backpressure retains record 3 without dropping while running, delivers once
        // recovered, and still rejects corrupt files cleanly.
        sink.reject.store(true, Ordering::Relaxed);
        let mut c3 = ChunkBuilder::new();
        let _ = c3.add_templated_event(
            3,
            ft1 + 90_000_000,
            None,
            "WinEvent",
            None,
            4634,
            4,
            "Security",
            "WIN-01",
            None,
            &[],
        );
        let chunk3 = c3.finish();
        std::fs::write(
            &evtx_path,
            build_test_evtx_bytes(&[chunk1.clone(), chunk2.clone(), chunk3]),
        )
        .unwrap();
        let corrupt_path = dir.join("Broken.evtx");
        std::fs::write(&corrupt_path, vec![0xFFu8; EVTX_FILE_HEADER_SIZE]).unwrap();

        let deadline3 = tokio::time::Instant::now() + Duration::from_secs(3);
        while metrics.rejected_bad_payload.load(Ordering::Relaxed) < 1
            && tokio::time::Instant::now() < deadline3
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(metrics.rejected_bad_payload.load(Ordering::Relaxed) >= 1);
        // Record 3 must not be dropped while stalled
        assert_eq!(metrics.wef_events.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.backpressure_drops.load(Ordering::Relaxed), 0);
        // Unblock sink -> record 3 delivers with 0 loss!
        sink.reject.store(false, Ordering::Relaxed);
        let deadline_recover = tokio::time::Instant::now() + Duration::from_secs(3);
        while metrics.wef_events.load(Ordering::Relaxed) < 3
            && tokio::time::Instant::now() < deadline_recover
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(metrics.wef_events.load(Ordering::Relaxed), 3);
        assert_eq!(metrics.backpressure_drops.load(Ordering::Relaxed), 0);

        let _ = tx.send(true);
        handle.join().await;

        // Verify `read_from_beginning = false` skips existing records and emits only newly appended ones
        let _ = std::fs::remove_file(&corrupt_path);
        let sink2 = CaptureSink::new();
        let metrics2 = Arc::new(SourceMetrics::default());
        let (tx2, rx2) = watch::channel(false);
        let tail_only_cfg = EvtxSourceConfig {
            enabled: true,
            paths: vec![evtx_path.to_string_lossy().into_owned()],
            poll_interval_ms: 50,
            read_from_beginning: false,
            ..Default::default()
        };
        let h2 = spawn_evtx_source(
            &tail_only_cfg,
            Arc::clone(&sink2) as Arc<dyn SourceSink>,
            Arc::clone(&metrics2),
            rx2,
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(metrics2.wef_events.load(Ordering::Relaxed), 0);

        let mut c4 = ChunkBuilder::new();
        let _ = c4.add_templated_event(
            4,
            ft1 + 120_000_000,
            None,
            "WinEvent",
            None,
            4648,
            3,
            "Security",
            "WIN-01",
            None,
            &[],
        );
        std::fs::write(
            &evtx_path,
            build_test_evtx_bytes(&[chunk1, chunk2, c4.finish()]),
        )
        .unwrap();

        let deadline4 = tokio::time::Instant::now() + Duration::from_secs(3);
        while metrics2.wef_events.load(Ordering::Relaxed) < 1
            && tokio::time::Instant::now() < deadline4
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(metrics2.wef_events.load(Ordering::Relaxed), 1);

        let _ = tx2.send(true);
        h2.join().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
