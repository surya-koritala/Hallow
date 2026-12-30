//! What agents do: runs, calls to models and tools, tokens, cost, and tools that are called with the
//! same input again and again.

use super::{field_of, for_each_field, int_of, lock};
use crate::destinations::name_matches;
use crate::wire::{read_fixed64, read_tag, read_varint, skip_field};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::ops::AddAssign;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_USAGE_SERIES: usize = 500;
const MAX_NAME_CHARS: usize = 120;
/// Calls with the same input count together for this long, or twice as long.
const SAME_RUN_SECS: u64 = 600;
const MAX_INPUTS: usize = 64 * 1024;

/// What a million tokens of a model cost, in US dollars.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModelPrice {
    /// The name of the model. A `*` is any text.
    pub model: String,
    pub input: f64,
    /// Input that the provider had in its cache. The same as `input` when it is not set.
    pub cached_input: Option<f64>,
    pub output: f64,
}

impl ModelPrice {
    /// The cost in billionths of a dollar, by the first price that is for the model.
    pub fn cost(prices: &[Self], model: &str, counts: &Counts) -> Option<u64> {
        let price = prices.iter().find(|p| name_matches(&p.model, model))?;
        Some(price.of(counts))
    }

    /// # Errors
    /// Returns what is wrong with a price that cannot be used.
    pub fn check(&self) -> Result<(), String> {
        if self.model.trim().is_empty() {
            return Err("prices: a price needs the name of a model".to_owned());
        }
        let prices = [Some(self.input), self.cached_input, Some(self.output)];
        if prices.iter().flatten().any(|usd| !(0.0..1e6).contains(usd)) {
            return Err(format!(
                "prices: the price of {} cannot be used",
                self.model
            ));
        }
        Ok(())
    }

    /// In billionths of a dollar.
    #[allow(clippy::cast_precision_loss)]
    fn of(&self, counts: &Counts) -> u64 {
        let cached = counts.cached.min(counts.input);
        let usd = (counts.input - cached) as f64 * self.input
            + cached as f64 * self.cached_input.unwrap_or(self.input)
            + counts.output as f64 * self.output;
        nanos(usd / 1e6)
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn nanos(usd: f64) -> u64 {
    // (negative and unknown numbers become 0)
    (usd * 1e9).round() as u64
}

/// What was called.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Called {
    /// A whole run of an agent, with all its calls.
    Agent,
    #[default]
    Model,
    Tool,
}

impl Called {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Model => "model",
            Self::Tool => "tool",
        }
    }

    pub fn of(name: &str) -> Option<Self> {
        [Self::Agent, Self::Model, Self::Tool]
            .into_iter()
            .find(|called| called.as_str() == name)
    }
}

/// What a service called.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Who {
    pub service: String,
    #[serde(rename = "kind")]
    pub called: Called,
    pub name: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Counts {
    pub calls: u64,
    pub failed: u64,
    /// Tokens, with the cached ones.
    pub input: u64,
    pub cached: u64,
    pub output: u64,
    /// In billionths of a US dollar.
    pub cost_nanos: u64,
    pub time_ms: u64,
    /// How often a tool was called with the same input again and again.
    pub loops: u64,
}

impl Counts {
    /// Each number of both, put together by `with`.
    #[must_use]
    pub fn zip(self, other: Self, with: impl Fn(u64, u64) -> u64) -> Self {
        Self {
            calls: with(self.calls, other.calls),
            failed: with(self.failed, other.failed),
            input: with(self.input, other.input),
            cached: with(self.cached, other.cached),
            output: with(self.output, other.output),
            cost_nanos: with(self.cost_nanos, other.cost_nanos),
            time_ms: with(self.time_ms, other.time_ms),
            loops: with(self.loops, other.loops),
        }
    }
}

impl AddAssign for Counts {
    fn add_assign(&mut self, more: Self) {
        *self = self.zip(more, u64::saturating_add);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentUse {
    #[serde(flatten)]
    pub who: Who,
    #[serde(flatten)]
    pub counts: Counts,
}

impl AgentUse {
    /// For the console and its API.
    #[allow(clippy::cast_precision_loss)]
    pub fn json(&self, group: &str) -> Value {
        let (who, counts) = (&self.who, &self.counts);
        json!({
            "group": group,
            "service": who.service,
            "kind": who.called,
            "name": who.name,
            "calls": counts.calls,
            "failed": counts.failed,
            "input": counts.input,
            "cached": counts.cached,
            "output": counts.output,
            "cost_usd": counts.cost_nanos as f64 / 1e9,
            "time_ms": counts.time_ms,
            "loops": counts.loops,
        })
    }
}

/// What a machine tells its leader about agents, since it started.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentsReport {
    /// `[agents]` is on.
    pub on: bool,
    /// Repeated text is left out, and not only counted.
    pub send_once: bool,
    pub bytes: u64,
    /// Of these bytes, what was sent before.
    pub repeated: u64,
    pub uses: Vec<AgentUse>,
}

impl AgentsReport {
    /// The answer of a machine without a leader.
    pub fn json(&self) -> Value {
        let uses: Vec<Value> = self.uses.iter().map(|used| used.json("")).collect();
        json!({
            "machines": 1,
            "machines_on": u8::from(self.on),
            "send_once": self.send_once,
            "bytes": self.bytes,
            "repeated": self.repeated,
            "uses": uses,
        })
    }
}

/// One run of an agent, or one call to a model or a tool.
#[derive(Debug, Default)]
pub(super) struct Call {
    pub(super) who: Who,
    pub(super) counts: Counts,
    /// Stands for the run, the tool and its input.
    pub(super) same: Option<u128>,
}

/// What the attributes of a span say. The OpenTelemetry names come first, then those of
/// `OpenInference`, `OpenLLMetry`, Langfuse and the Vercel AI SDK.
#[derive(Default)]
struct Said<'a> {
    called: Option<Called>,
    /// It is something else, such as a workflow with several agents.
    is_other: bool,
    model: &'a [u8],
    answered_by: &'a [u8],
    agent: &'a [u8],
    tool: &'a [u8],
    entity: &'a [u8],
    given: &'a [u8],
    input: Option<u64>,
    cached: Option<u64>,
    output: Option<u64>,
    cost: Option<f64>,
    failed: bool,
}

impl<'a> Said<'a> {
    fn hear(&mut self, name: &[u8], value: &'a [u8]) {
        let text = field_of(value, 1);
        match name {
            b"gen_ai.request.model" | b"llm.model_name" | b"langfuse.observation.model.name" => {
                self.model = text;
            }
            b"gen_ai.response.model" => self.answered_by = text,
            b"gen_ai.agent.name" | b"agent.name" => self.agent = text,
            b"gen_ai.tool.name" | b"tool.name" | b"ai.toolCall.name" => self.tool = text,
            b"traceloop.entity.name" => self.entity = text,
            b"gen_ai.tool.call.arguments"
            | b"input.value"
            | b"ai.toolCall.args"
            | b"traceloop.entity.input"
            | b"langfuse.observation.input" => self.given = value,
            b"gen_ai.usage.input_tokens"
            | b"gen_ai.usage.prompt_tokens"
            | b"llm.token_count.prompt" => self.input = self.input.max(int_of(value)),
            b"gen_ai.usage.cache_read.input_tokens"
            | b"gen_ai.usage.cache_read_input_tokens"
            | b"llm.token_count.prompt_details.cache_read" => {
                self.cached = self.cached.max(int_of(value));
            }
            b"gen_ai.usage.output_tokens"
            | b"gen_ai.usage.completion_tokens"
            | b"llm.token_count.completion" => self.output = self.output.max(int_of(value)),
            b"gen_ai.usage.cost" | b"operation.cost" | b"llm.cost.total" => {
                self.cost = decimal_of(value);
            }
            b"error.type" => self.failed |= !text.is_empty(),
            b"gen_ai.operation.name"
            | b"openinference.span.kind"
            | b"traceloop.span.kind"
            | b"langfuse.observation.type" => match text {
                b"invoke_agent" | b"AGENT" | b"agent" => self.called = Some(Called::Agent),
                b"execute_tool" | b"TOOL" | b"tool" => self.called = Some(Called::Tool),
                b"chat" | b"text_completion" | b"generate_content" | b"embeddings" | b"LLM"
                | b"EMBEDDING" | b"generation" | b"embedding" => {
                    self.called.get_or_insert(Called::Model);
                }
                _ => self.is_other = true,
            },
            b"ai.operationId" if text == b"ai.toolCall" => self.called = Some(Called::Tool),
            _ => {}
        }
    }

    fn called(&self) -> Option<Called> {
        let has_tokens = self.input.is_some() || self.output.is_some();
        self.called
            .or_else(|| (has_tokens && !self.is_other).then_some(Called::Model))
    }
}

impl Call {
    /// The run or call that a span is of. `same` makes the number for a tool and its input.
    pub(super) fn of(
        span: &[u8],
        service: &[u8],
        prices: &[ModelPrice],
        same: impl Fn(&[u8], &[u8]) -> u128,
    ) -> Option<Self> {
        const SERVER: u64 = 2;
        const ERROR: u64 = 2;
        let mut said = Said::default();
        for_each_field(span, |number, attribute| {
            if number == 9 {
                said.hear(field_of(attribute, 1), field_of(attribute, 2));
            }
        });
        let called = said.called()?;
        if number_of(span, 6) == SERVER {
            // The other side of a call has the same.
            return None;
        }
        let name = match called {
            Called::Model => [said.model, said.answered_by, b""],
            Called::Agent => [said.agent, said.entity, service],
            Called::Tool => [said.tool, said.entity, b""],
        };
        let name = name.into_iter().find(|name| !name.is_empty())?;
        let took = number_of(span, 8).saturating_sub(number_of(span, 7).max(1));
        let mut counts = Counts {
            calls: 1,
            failed: u64::from(said.failed || number_of(field_of(span, 15), 3) == ERROR),
            input: said.input.unwrap_or(0),
            cached: said.cached.unwrap_or(0),
            output: said.output.unwrap_or(0),
            time_ms: took / 1_000_000,
            ..Counts::default()
        };
        let who = Who {
            service: name_of(service),
            called,
            name: name_of(name),
        };
        if called == Called::Model {
            counts.cost_nanos = said
                .cost
                .map(nanos)
                .or_else(|| ModelPrice::cost(prices, &who.name, &counts))
                .unwrap_or_default();
        }
        let has_input = called == Called::Tool && !said.given.is_empty();
        Some(Self {
            who,
            counts,
            same: has_input.then(|| same(name, said.given)),
        })
    }
}

/// A name that fits in a table and in the name of a counter.
fn name_of(raw: &[u8]) -> String {
    let plain = |c: char| if c.is_control() { ' ' } else { c };
    let text = String::from_utf8_lossy(raw);
    text.chars().take(MAX_NAME_CHARS).map(plain).collect()
}

/// The first number with this field number, or 0.
fn number_of(message: &[u8], number: u32) -> u64 {
    let mut pos = 0;
    while let Ok((found, wire)) = read_tag(message, &mut pos) {
        let value = match wire {
            0 => read_varint(message, &mut pos),
            1 => read_fixed64(message, &mut pos),
            _ if skip_field(message, &mut pos, wire).is_ok() => continue,
            _ => break,
        };
        match value {
            Ok(value) if found == number => return value,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    0
}

/// The number in an `AnyValue`, with what is after the point.
#[allow(clippy::cast_precision_loss)]
fn decimal_of(value: &[u8]) -> Option<f64> {
    let mut pos = 0;
    let number = match read_tag(value, &mut pos).ok()? {
        (4, 1) => f64::from_bits(read_fixed64(value, &mut pos).ok()?),
        (1, 2) => std::str::from_utf8(field_of(value, 1)).ok()?.parse().ok()?,
        _ => int_of(value)? as f64,
    };
    (number >= 0.0 && number.is_finite()).then_some(number)
}

/// How often a tool was called with the same input in the same run.
#[derive(Debug, Default)]
pub(super) struct SameCalls {
    now: HashMap<u128, u32>,
    before: HashMap<u128, u32>,
    since: u64,
}

impl SameCalls {
    /// Count one more, and return how many there are.
    pub(super) fn add(&mut self, call: u128, now: u64) -> u32 {
        if now.saturating_sub(self.since) >= SAME_RUN_SECS || self.now.len() >= MAX_INPUTS {
            self.before = std::mem::take(&mut self.now);
            self.since = now;
        }
        let before = self.before.remove(&call).unwrap_or(0);
        let count = self.now.entry(call).or_insert(before);
        *count = count.saturating_add(1);
        *count
    }
}

/// Counters of what agents sent and did.
#[derive(Debug, Default)]
pub struct AgentMetrics {
    pub(super) spans: AtomicU64,
    pub(super) logs: AtomicU64,
    pub(super) bytes: AtomicU64,
    pub(super) repeated: AtomicU64,
    usage: Mutex<BTreeMap<Who, Counts>>,
}

impl AgentMetrics {
    pub(super) fn count(&self, calls: Vec<Call>) {
        if calls.is_empty() {
            return;
        }
        let mut usage = lock(&self.usage);
        for call in calls {
            let mut who = call.who;
            if usage.len() >= MAX_USAGE_SERIES && !usage.contains_key(&who) {
                "other".clone_into(&mut who.service);
                "other".clone_into(&mut who.name);
            }
            *usage.entry(who).or_default() += call.counts;
        }
    }

    /// Everything since the start. `on` and `send_once` are what the settings say.
    pub(crate) fn report(&self, on: bool, send_once: bool) -> AgentsReport {
        let usage = lock(&self.usage);
        let uses = usage.iter().map(|(who, counts)| AgentUse {
            who: who.clone(),
            counts: *counts,
        });
        AgentsReport {
            on,
            send_once,
            bytes: self.bytes.load(Ordering::Relaxed),
            repeated: self.repeated.load(Ordering::Relaxed),
            uses: uses.collect(),
        }
    }

    #[allow(clippy::cast_precision_loss)]
    pub(crate) fn render_prometheus(&self, out: &mut String) {
        for (name, value) in [
            ("hallow_agent_spans_total", &self.spans),
            ("hallow_agent_logs_total", &self.logs),
            ("hallow_agent_received_bytes_total", &self.bytes),
            ("hallow_agent_repeated_bytes_total", &self.repeated),
        ] {
            let _ = writeln!(out, "{name} {}", value.load(Ordering::Relaxed));
        }
        let label = |text: &str| text.replace('\\', r"\\").replace('"', r#"\""#);
        for (who, counts) in &*lock(&self.usage) {
            let (service, name) = (label(&who.service), label(&who.name));
            let kind = who.called.as_str();
            let labels = format!(r#"service="{service}",{kind}="{name}""#);
            let calls = match who.called {
                Called::Agent => "runs",
                Called::Model => "calls",
                Called::Tool => "tool_calls",
            };
            let mut line = |name: &str, more: &str, value: &dyn std::fmt::Display| {
                let _ = writeln!(out, "hallow_agent_{name}_total{{{labels}{more}}} {value}");
            };
            line(calls, "", &counts.calls);
            line(&format!("{calls}_failed"), "", &counts.failed);
            let seconds = counts.time_ms as f64 / 1e3;
            line(&format!("{calls}_seconds"), "", &seconds);
            if who.called == Called::Tool {
                line("tool_loops", "", &counts.loops);
            }
            if who.called == Called::Model {
                line("tokens", r#",kind="input""#, &counts.input);
                line("tokens", r#",kind="cached""#, &counts.cached);
                line("tokens", r#",kind="output""#, &counts.output);
                line("cost_usd", "", &(counts.cost_nanos as f64 / 1e9));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::super::tests::{int_kv, message, request, span, text_kv};
    use super::super::{AgentReducer, AgentsConfig, Signal};
    use super::*;

    fn double_kv(name: &str, number: f64) -> Vec<u8> {
        let mut value = vec![4 << 3 | 1];
        value.extend_from_slice(&number.to_le_bytes());
        message(&[(1, name.as_bytes()), (2, &value)])
    }

    /// What the spans of the service `bot` count as.
    fn count(cfg: &AgentsConfig, spans: &[Vec<u8>]) -> Vec<(&'static str, String, Counts)> {
        let (agents, metrics) = (AgentReducer::new(cfg), AgentMetrics::default());
        for span in spans {
            let request = request("bot", std::slice::from_ref(span));
            let reduced = agents.reduce(Signal::Traces, &[], request);
            agents.commit(reduced.rest, &metrics);
        }
        let uses = metrics.report(true, true).uses;
        uses.into_iter()
            .map(|u| (u.who.called.as_str(), u.who.name, u.counts))
            .collect()
    }

    #[test]
    fn runs_models_and_tools_are_known_by_the_names_of_every_library() {
        let of = |attributes: &[(&str, &str)]| {
            let attributes: Vec<_> = attributes.iter().map(|(k, v)| text_kv(k, v)).collect();
            let found = count(&AgentsConfig::default(), &[span(1, 1, &attributes)]);
            found
                .first()
                .map(|(kind, name, _)| format!("{kind} {name}"))
        };
        for (attributes, known) in [
            (
                &[
                    ("gen_ai.operation.name", "invoke_agent"),
                    ("gen_ai.agent.name", "planner"),
                ][..],
                "agent planner",
            ),
            (&[("gen_ai.operation.name", "invoke_agent")], "agent bot"),
            (
                &[
                    ("gen_ai.operation.name", "execute_tool"),
                    ("gen_ai.tool.name", "search"),
                ],
                "tool search",
            ),
            (
                &[
                    ("gen_ai.operation.name", "chat"),
                    ("gen_ai.request.model", "small"),
                ],
                "model small",
            ),
            (
                &[("openinference.span.kind", "TOOL"), ("tool.name", "search")],
                "tool search",
            ),
            (
                &[
                    ("openinference.span.kind", "LLM"),
                    ("llm.model_name", "small"),
                ],
                "model small",
            ),
            (
                &[
                    ("traceloop.span.kind", "tool"),
                    ("traceloop.entity.name", "search"),
                ],
                "tool search",
            ),
            (
                &[
                    ("ai.operationId", "ai.toolCall"),
                    ("ai.toolCall.name", "search"),
                ],
                "tool search",
            ),
            (
                &[
                    ("langfuse.observation.type", "generation"),
                    ("langfuse.observation.model.name", "small"),
                ],
                "model small",
            ),
        ] {
            assert_eq!(of(attributes).as_deref(), Some(known), "{attributes:?}");
        }
        let workflow = [
            ("traceloop.span.kind", "workflow"),
            ("traceloop.entity.name", "all"),
            ("gen_ai.usage.input_tokens", "100"),
        ];
        assert_eq!(of(&workflow), None);
        assert_eq!(of(&[("gen_ai.system", "x")]), None);
    }

    #[test]
    fn failures_time_and_cost_are_counted() {
        let prices = ["small*", "*"].map(|model| ModelPrice {
            model: model.to_owned(),
            input: if model == "*" { 100.0 } else { 2.0 },
            cached_input: Some(0.5),
            output: 10.0,
        });
        let cfg = AgentsConfig {
            prices: prices.to_vec(),
            ..AgentsConfig::default()
        };
        let chat = |more: &[Vec<u8>]| {
            let known = [
                text_kv("gen_ai.operation.name", "chat"),
                text_kv("gen_ai.request.model", "small-2"),
                int_kv("gen_ai.usage.input_tokens", 100),
                int_kv("gen_ai.usage.cache_read.input_tokens", 40),
                int_kv("gen_ai.usage.output_tokens", 7),
            ];
            span(1, 1, &[&known[..], more].concat())
        };
        // It took 1.5 seconds. (The start time of these spans is a fixed number.)
        let mut slow = chat(&[]);
        let start = number_of(&slow, 7);
        slow.push(8 << 3 | 1);
        slow.extend_from_slice(&(start + 1_500_000_000).to_le_bytes());
        let mut failed = chat(&[]);
        crate::wire::append_len_field(15, &[3 << 3, 2], &mut failed);
        let refused = chat(&[text_kv("error.type", "timeout")]);
        let known_cost = chat(&[double_kv("gen_ai.usage.cost", 0.25)]);
        let mut server = chat(&[]);
        server.extend_from_slice(&[6 << 3, 2]);

        let found = count(&cfg, &[slow, failed, refused, known_cost, server]);
        let [(_, name, counts)] = &found[..] else {
            panic!("{found:?}");
        };
        assert_eq!(name, "small-2");
        // 60 tokens for $2, 40 for $0.50 and 7 for $10 a million
        let each = 120_000 + 20_000 + 70_000;
        let expected = Counts {
            calls: 4,
            failed: 2,
            input: 400,
            cached: 160,
            output: 28,
            cost_nanos: 3 * each + 250_000_000,
            time_ms: 1_500,
            loops: 0,
        };
        assert_eq!(*counts, expected);
    }

    #[test]
    fn a_tool_that_is_called_with_the_same_input_again_and_again_is_a_loop() {
        let tool = |run: u8, input: &str| {
            let attributes = [
                text_kv("gen_ai.operation.name", "execute_tool"),
                text_kv("gen_ai.tool.name", "search"),
                text_kv("gen_ai.tool.call.arguments", input),
            ];
            span(run, 1, &attributes[..if input.is_empty() { 2 } else { 3 }])
        };
        let cfg = AgentsConfig {
            loop_calls: 3,
            ..AgentsConfig::default()
        };
        let loops = |spans: &[Vec<u8>]| count(&cfg, spans)[0].2.loops;
        let (a, b, other_run) = (tool(1, "a"), tool(1, "b"), tool(2, "a"));
        assert_eq!(loops(&[a.clone(), b.clone(), a.clone(), b, other_run]), 0);
        // Once for each input, however often it goes on.
        assert_eq!(loops(&vec![a; 7]), 1);
        // Without the input nobody can tell.
        assert_eq!(loops(&vec![tool(1, ""); 7]), 0);

        let mut calls = SameCalls::default();
        assert_eq!(calls.add(1, 0), 1);
        assert_eq!(calls.add(1, SAME_RUN_SECS), 2);
        assert_eq!(calls.add(1, SAME_RUN_SECS + 1), 3);
        assert_eq!(calls.add(2, 2 * SAME_RUN_SECS), 1);
        assert_eq!(calls.add(1, 4 * SAME_RUN_SECS), 1);
    }

    #[test]
    fn prices_that_cannot_be_used_are_refused() {
        let read = |text: &str| -> Result<(), String> {
            let cfg: AgentsConfig = toml::from_str(text).map_err(|e| e.to_string())?;
            cfg.check()
        };
        let price = |more: &str| read(&format!("[[prices]]\noutput = 1.0\n{more}"));
        assert_eq!(price("model = \"small*\"\ninput = 0.5"), Ok(()));
        assert!(
            price("input = 0.5")
                .unwrap_err()
                .contains("name of a model")
        );
        assert!(price("model = \"a\"\ninput = -1.0").is_err());
        assert!(price("model = \"a\"\ninput = nan").is_err());
        assert!(read("loop_calls = 1").is_err());
    }
}
