# RFC-0001: Fixed-Memory Slab Arena & Zero-Copy OTLP Wire Scanner

- **Status:** Accepted
- **Date:** 2026-12-22
- **Constraints:** `unsafe_code = "forbid"`, minimal dependencies, >= 95% line coverage, >= 10M fuzz iterations on wire parser

---

## 1. Motivation & Design Goals

Go OpenTelemetry Collector's `tailsamplingprocessor` fails in production during traffic surges for two mechanical reasons:
1. It deserializes every incoming protobuf `ExportTraceServiceRequest` into heap-allocated struct trees—even when 90–95% of those spans will be dropped.
2. It buffers live traces inside unbounded Go heap maps (`map[TraceID]*TraceData`), causing GC scan times to explode and pods to OOMKill right during an outage.

Hallow eliminates both failure modes by construction:
- **Zero-Allocation Hot Scan:** Extract routing and sampling metadata directly from raw Protobuf wire bytes (`&[u8]` backed by `Bytes`) with **0 heap `String`/`Vec` allocations** per span.
- **Physically OOM-Proof Fixed Arena:** Pre-allocate 100% of trace-buffering memory once at startup from `[arena] max_trace_mem`. Zero post-init slab growth.
- **Priority Isolation:** Isolate `HAS_ERROR` and `SLOW_TAIL` traces from nominal healthy traffic so a 10x flood of `200 OK` spans can never overwrite or evict an error trace.
- **Zero `unsafe` Code:** Achieve cache-line efficiency and ABA-free circular ring addressing using pure safe Rust integer offsets (`u64` monotonic cursors) and flat boxed slices (`Box<[T]>`).

---

## 2. Exact Memory Budget Breakdown (`[arena] max_trace_mem`)

Given a validated user budget `M` (`M >= 16 MiB`, e.g., `512 MiB` or `2 GiB`), Hallow partitions `M` deterministically at startup into five fixed structures with **zero dynamic growth after initialization**:

| Component | Share of `M` | Example (`M = 512 MiB`) | Purpose |
|---|---:|---:|---|
| `TraceSlot` Table | ~8% (largest pow2 <= 8%) | `32 MiB` (`524,288` slots @ 64B) | Open-addressed active trace index (max 75% load → ~393k concurrent live traces) |
| `DecisionCache` | ~2% (largest pow2 <= 2%) | `8 MiB` (`262,144` entries @ 32B) | Fixed ring/cache of recently-decided `trace_id`s for late-arriving spans |
| `EnvelopeInternTable` | ~2% | `8 MiB` (4,096 slots + byte arena) | Deduplicated raw `Resource` + `InstrumentationScope` wire bytes |
| `PrioritySlab` | ~20% | `104 MiB` | Circular slab reserved exclusively for `HAS_ERROR` and `SLOW_TAIL` traces |
| `HealthyRingSlab` | Remainder (~68%) | `360 MiB` | Circular slab for nominal/undecided spans; fast high-watermark shedding |
| **Total Arena** | **100%** | **`512 MiB` exact** | **Hard upper bound; RSS stays flat under arbitrary traffic bursts** |

**Process RSS Ceiling Formula:**
```text
MaxProcessRSS <= M (Arena)
               + FixedChannelBuffers (ingress + hot_export + cold_tap bounded queues, ~12–24 MiB)
               + RedMetricsBoundedTable (capped by max_red_series, ~4–8 MiB)
               + Binary + Tokio runtime stacks (~8–16 MiB)
```
Under a 5x–10x outage storm, total RSS remains strictly bounded (`<= 1.15 * M` for `M >= 512 MiB`), making OOMKill structurally impossible when container `memory.limit` is provisioned >= `1.25 * M`.

---

## 3. Exact 64-Byte `TraceSlot` Layout

Every active trace occupies **exactly one 64-byte CPU cache line** (`#[repr(C, align(64))]`) inside `Box<[TraceSlot]>`:

```rust
#[repr(C, align(64))]
pub struct TraceSlot {
    pub trace_id: [u8; 16],     // Offset  0..16 (16B): 128-bit W3C trace ID
    pub first_seen_ns: u64,     // Offset 16..24 ( 8B): Monotonic ingest timestamp (immune to NTP jumps)
    pub min_start_ns: u64,      // Offset 24..32 ( 8B): Earliest span start_time_unix_nano
    pub max_end_ns: u64,        // Offset 32..40 ( 8B): Latest span end_time_unix_nano
    pub head_pos: u64,          // Offset 40..48 ( 8B): Monotonic byte cursor of first span in slab
    pub tail_pos: u64,          // Offset 48..56 ( 8B): Monotonic byte cursor of latest span in slab
    pub span_count: u32,        // Offset 56..60 ( 4B): Total spans linked to this trace
    pub flags: u16,             // Offset 60..62 ( 2B): Status/policy bitflags
    pub probe_dist: u16,        // Offset 62..64 ( 2B): Robin Hood probe distance (0 = home bucket)
}
// Compile-time invariants:
// const _: () = assert!(core::mem::size_of::<TraceSlot>() == 64);
// const _: () = assert!(core::mem::align_of::<TraceSlot>() == 64);
```

### Bitflag Layout (`flags: u16`)
| Bit | Mask | Name | Meaning |
|---:|---:|---|---|
| 0 | `0x0001` | `OCCUPIED` | Slot holds a live trace |
| 1 | `0x0002` | `HAS_ERROR` | At least one span had `StatusCode == ERROR (2)` or `http.status >= 500` |
| 2 | `0x0004` | `SLOW_TAIL` | Trace duration (`max_end_ns - min_start_ns`) >= `latency_threshold_ns` |
| 3 | `0x0008` | `PROBABILISTIC_KEEP` | Deterministic hash of `trace_id` selected for baseline keep |
| 4 | `0x0010` | `IN_PRIORITY_SLAB` | Spans reside in (or have been promoted to) `PrioritySlab` |
| 5 | `0x0020` | `TRUNCATED` | Trace exceeded `max_spans_per_trace` or single-span cap (recorded explicitly) |

### Hash Indexing & Deletion (Zero Tombstone Rot)
- Bucket index = `(ahash(trace_id) as usize) & (table_len - 1)` where `table_len` is a power of two.
- Insertion uses **Robin Hood open addressing** (`probe_dist` tracked directly in the cache line).
- Deletion uses **backward-shift deletion** (shifting subsequent displaced slots back by 1 while `probe_dist > 0`), eliminating tombstones completely so lookup latency never degrades across months of uptime.
- Hard max load factor = `75%`. If inserting a new trace would exceed `75%`, trigger synchronous healthy-trace eviction before probing.

### `DecisionCache` Entry Layout (`32 bytes`)
When a trace is decided (`KEEP` or `DROP`) and evicted from `TraceSlot`, we write a compact entry into a fixed direct-mapped / 2-way `DecisionCache` (`trace_id: [u8; 16]`, `decided_at_ns: u64`, `decision: u8`, padding) so late-arriving spans within `late_span_window` (default `5s`) obey the original decision rather than creating orphan partial traces.

---

## 4. Circular Ring Slab Allocator & Envelope Interning

### 4.1 Monotonic 64-Bit Cursor Addressing (ABA-Free, Safe Rust)
Each slab (`HealthyRingSlab` and `PrioritySlab`) owns:
- `buf: Box<[u8]>` of length `cap` (aligned to 8 bytes)
- `write_cursor: u64` (monotonically increasing next write position; starts at `8` so `0` is reserved as `NULL_POS`)
- `tail_cursor: u64` (monotonically increasing oldest valid byte position)

**Invariants:**
1. Physical offset in `buf`: `offset = (cursor % cap) as usize`.
2. Occupancy: `used = write_cursor - tail_cursor <= cap`.
3. Validity check (prevents ABA stale reads after wrap-around): a stored `pos: u64` is valid **if and only if** `pos >= tail_cursor && pos < write_cursor`.
4. **No Split Records:** Every slab record must fit contiguously before `cap`. If `cap - (write_cursor % cap) < record_total_len`, write an 8-byte `WRAP_PAD` sentinel at the end of `buf` and advance `write_cursor` to the next `0` physical boundary. This guarantees every span payload is a single contiguous `&[u8]` slice with zero gather copies.

### 4.2 Slab Record Binary Layout (8-Byte Aligned)
```text
+------------------------------------------------------------------+
| Offset  0..8  : next_pos: u64       (0 = end of trace chain)     |
| Offset  8..12 : env_id: u32         (EnvelopeInternTable handle) |
| Offset 12..16 : span_len: u32       (raw Span protobuf length)   |
| Offset 16..20 : record_meta: u32    (magic/type + flags)         |
| Offset 20..24 : trace_hash32: u32   (fast integrity check)       |
| Offset 24..N  : span_bytes[span_len] (raw OTLP Span wire slice)  |
| Padding       : 0..7 zero bytes to align total record to 8B      |
+------------------------------------------------------------------+
```
- Hard `max_single_span_bytes` (default `256 KiB`): spans larger than this cap are not slab-buffered (if error/slow, fast-forwarded directly; counter `hallow_oversized_spans_total` incremented) so one pathological span cannot thrash the ring.

### 4.3 `EnvelopeInternTable` (3x–5x Slab Efficiency)
In OTLP batches, hundreds of spans share identical `Resource` + `InstrumentationScope` wire bytes (often 500B–2KB of Kubernetes metadata). Instead of copying those bytes into every span record:
- Hash `(raw_resource_bytes, raw_scope_bytes)` into a fixed 4,096-slot intern table backed by an `8 MiB` fixed byte ring.
- Store only `env_id: u32` (with generation tag) in each slab record.
- On hot export re-framing, group kept spans by `env_id` to reconstruct compact `ResourceSpans -> ScopeSpans -> Span` wire batches.

---

## 5. Adaptive Eviction State Machine (Outage Burst Immunity)

Traces move through a deterministic 4-state lifecycle driven by monotonic ticks (e.g., every 100ms) and slab watermarks:

```text
                ┌──────────────┐
  First span ──▶│   ACTIVE     │◀── Additional spans update flags/duration
                │ (HealthySlab)│
                └──────┬───────┘
                       │
        ┌──────────────┼───────────────────────────────┐
        │              │                               │
   Error/Slow     decision_wait                  HealthySlab > 85%
   span arrives     elapsed                     (or Table > 75% load)
        │              │                               │
        ▼              ▼                               ▼
┌──────────────┐ ┌──────────────┐            ┌───────────────────┐
│   PROMOTED   │ │   DECIDED    │            │  EARLY HEALTHY    │
│(PrioritySlab)│ │ KEEP or DROP │            │     EVICTION      │
└──────┬───────┘ └──────┬───────┘            │ (Oldest healthy   │
       │                │                    │  only — NEVER     │
  decision_wait     Emit kept                │  error/slow!)     │
  or Priority>85%   to HotSink               └─────────┬─────────┘
       │            + DecisionCache                    │
       └────────────────┼──────────────────────────────┘
                        ▼
                 Reclaim TraceSlot
                 + Advance tail_cursor
```

### Strict Priority Guarantees
1. **Normal Expiry (`now - first_seen_ns >= decision_wait`):**
   - Keep if `HAS_ERROR || SLOW_TAIL || PROBABILISTIC_KEEP`.
   - Otherwise drop in O(1) (no span byte reading or decoding required).
2. **Error/Slow Promotion:**
   - The moment *any* span of a live trace sets `HAS_ERROR` or `SLOW_TAIL`, copy its previously buffered spans from `HealthyRingSlab` into `PrioritySlab` and set `IN_PRIORITY_SLAB`. Subsequent spans for that trace append directly into `PrioritySlab`.
3. **High-Watermark Shedding (`HealthyRingSlab` > `evict_watermark`, default 85%, or `TraceSlot` load > 75%):**
   - Pop oldest traces from the `healthy_fifo` time-ordered ring until occupancy drops to `target_watermark` (default 75%).
   - If a popped trace already promoted to `IN_PRIORITY_SLAB`, skip it cleanly.
   - Evicted healthy traces are recorded in `DecisionCache` as `DROP` and increment `hallow_arena_early_evicted_healthy_total`.
4. **Priority Saturation (`PrioritySlab` > 85% — only reachable if *errors alone* exceed 20% of total RAM):**
   - **Never drop silently:** Flush the oldest `PrioritySlab` error/slow traces *early* to the Hot OTLP Exporter (trading a shorter wait window for **100% error preservation**!) and advance `PrioritySlab.tail_cursor`.

---

## 6. Zero-Copy OTLP Protobuf Wire Scanner Specification

All field numbers verified against official `open-telemetry/opentelemetry-proto` (`trace_service.proto`, `trace.proto`, `resource.proto`, `common.proto`).

### 6.1 Protobuf Wire Types Handled
| Wire Type | Name | Handling |
|---:|---|---|
| `0` | `VARINT` | Decode <= 10 bytes; 10th byte MUST be `<= 0x01` (reject 64-bit overflow) |
| `1` | `I64` (`fixed64`/`double`) | Read 8 bytes little-endian (`checked_add(pos, 8)`) |
| `2` | `LEN` (length-delimited) | Decode varint `len`, bounds-check `checked_add(pos, len) <= end` |
| `5` | `I32` (`fixed32`/`float`) | Read 4 bytes little-endian (`checked_add(pos, 4)`) |
| `3, 4, 6, 7` | Group / Invalid | Immediately return `Err(WireError::UnsupportedWireType(wt))` |

**Trust-Boundary Invariants:**
- Field number `0` is illegal → `Err(WireError::InvalidFieldNumber)`.
- Max nesting depth = `16` → `Err(WireError::MaxDepthExceeded)`.
- Truncated buffers at any point → `Err(WireError::UnexpectedEof)`.
- Proto3 repeated/scalar merge semantics: if a scalar field appears multiple times, **last occurrence wins** (verified differentially against `prost::Message::decode`).

### 6.2 Verified OTLP Trace Field Map
| Message | Field # | Wire Type | Proto Field | Scanner Action |
|---|---:|---:|---|---|
| `ExportTraceServiceRequest` | `1` | `2` (LEN) | `repeated ResourceSpans resource_spans` | Recurse into each `ResourceSpans` |
| `ResourceSpans` | `1` | `2` (LEN) | `Resource resource` | Save `raw_resource_range`; scan `attributes` for `service.name` |
| `ResourceSpans` | `2` | `2` (LEN) | `repeated ScopeSpans scope_spans` | Recurse into each `ScopeSpans` |
| `ResourceSpans` | `3` | `2` (LEN) | `string schema_url` | Save `raw_schema_url_range` (skip content) |
| `Resource` | `1` | `2` (LEN) | `repeated KeyValue attributes` | Match `key == b"service.name"` → extract `AnyValue.string_value` slice |
| `ScopeSpans` | `1` | `2` (LEN) | `InstrumentationScope scope` | Save `raw_scope_range` (for envelope interning) |
| `ScopeSpans` | `2` | `2` (LEN) | `repeated Span spans` | Save `raw_span_range`; scan `Span` fields → invoke zero-alloc visitor |
| `ScopeSpans` | `3` | `2` (LEN) | `string schema_url` | Save optional scope schema URL slice |
| `Span` | `1` | `2` (LEN) | `bytes trace_id` | Require exact 16 bytes (else flag/reject invalid span) |
| `Span` | `2` | `2` (LEN) | `bytes span_id` | Require exact 8 bytes |
| `Span` | `4` | `2` (LEN) | `bytes parent_span_id` | Borrow `&[u8]` (0 or 8 bytes; used by cold Arrow tap) |
| `Span` | `5` | `2` (LEN) | `string name` | Borrow `&[u8]` (used for RED metrics operation label) |
| `Span` | `6` | `0` (VARINT) | `SpanKind kind` | Extract `u8` |
| `Span` | `7` | `1` (I64) | `fixed64 start_time_unix_nano` | Extract `u64` |
| `Span` | `8` | `1` (I64) | `fixed64 end_time_unix_nano` | Extract `u64` |
| `Span` | `9` | `2` (LEN) | `repeated KeyValue attributes` | Match `http.response.status_code` or legacy `http.status_code` → `Option<u16>` |
| `Span` | `15` | `2` (LEN) | `Status status` | Scan `Status` field `3` (VARINT) → `StatusCode` (`0=UNSET`, `1=OK`, `2=ERROR`) |
| `Span` | `3, 10..14, 16, 17, *` | any | `trace_state`, events, links, flags, future | `skip_field` in O(1) without touching bytes |
| `KeyValue` | `1` | `2` (LEN) | `string key` | Borrow `&[u8]` |
| `KeyValue` | `2` | `2` (LEN) | `AnyValue value` | Only inspect if key matched target set (`service.name`, HTTP status) |
| `AnyValue` | `1` | `2` (LEN) | `string string_value` | Borrow `&[u8]` (parse ASCII u16 if HTTP status encoded as string) |
| `AnyValue` | `3` | `0` (VARINT) | `int64 int_value` | Plain two's-complement varint (NOT zigzag); clamp/check `100..=599` for HTTP status |

### 6.3 Borrowed Output View (Zero Heap Allocations)
```rust
#[derive(Debug, Clone, Copy)]
pub struct SpanView<'a> {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent_span_id: &'a [u8],
    pub service_name: &'a [u8],
    pub span_name: &'a [u8],
    pub start_time_unix_nano: u64,
    pub end_time_unix_nano: u64,
    pub status_code: u8,         // 0 = UNSET, 1 = OK, 2 = ERROR
    pub kind: u8,
    pub http_status_code: Option<u16>,
    pub raw_resource: &'a [u8],
    pub raw_scope: &'a [u8],
    pub raw_span: &'a [u8],
}
```
Passing `SpanView<'a>` to a closure `F: FnMut(SpanView<'a>)` guarantees **zero intermediate `Vec<SpanView>` allocation** and **zero `String` allocations** across the entire wire scan.

---

## 7. Verification & Acceptance Plan

1. **Compile-time layout proofs:** `assert!(size_of::<TraceSlot>() == 64)` and `assert!(align_of::<TraceSlot>() == 64)`.
2. **Zero-allocation proof:** Custom `#[global_allocator]` counting wrapper in an integration test asserting `allocations == 0` during `scan_export_trace_request` and `arena.insert_span`.
3. **Differential `proptest` oracle:** Encode arbitrary random `ExportTraceServiceRequest`s via `opentelemetry-proto` (`dev-dependency`) and verify 100% field equality with `scan_export_trace_request`.
4. **Fuzzing (`cargo-fuzz`):** Run `fuzz_trace_wire_scanner` for >= 10,000,000 iterations with AddressSanitizer; require 0 crashes, 0 panics, 0 UB.
5. **Ring-wrap & priority isolation stress test:** Blast 10x slab capacity of mixed healthy + error spans across 100+ ring wrap-arounds; assert **100.0% error/slow-tail retention** and flat RSS.
