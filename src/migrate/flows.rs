//! Turns what is connected to what in another tool into rules and routes.
//!
//! Other tools have a graph: each source, step and destination names what it gets data from. Hallow
//! has a list of rules. A rule asks where a log came from, runs steps, and names an output, and the
//! routes send each output to its destinations.

use super::vrl::strip_outer_parens;
use super::{MigratedConfig, MigratedPipeRoute, MigratedPipeline, MigratedStep};
use super::{sanitize_ident, toml_quote};
use crate::sources::tail::glob_matches;
use std::collections::{BTreeMap, BTreeSet};

/// Settings with more ways than this from sources to destinations are cut, with a warning.
const MAX_WAYS: usize = 5_000;

/// What comes out of a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Origin {
    Logs(LogOrigin),
    Metrics,
    Traces,
}

/// Logs of one source of the other tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LogOrigin {
    /// Its name there.
    pub(super) id: String,
    /// What `hallow.source` says of its logs.
    pub(super) source: &'static str,
    pub(super) only: Only,
    /// Hallow reads more than its logs, so `only` counts always.
    pub(super) is_part: bool,
    /// What `hallow.source_name` says, when it is not the first of its kind.
    pub(super) place: Option<String>,
}

/// What tells the logs of a source from others with the same `hallow.source`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Only {
    Nothing,
    /// A field has one of these values.
    Values(&'static str, Vec<String>),
    /// A condition for a rule.
    Rule(String),
}

impl LogOrigin {
    pub(super) fn new(id: &str, source: &'static str, only: Only) -> Self {
        Self {
            id: id.to_owned(),
            source,
            only,
            is_part: false,
            place: None,
        }
    }

    /// Whether both come from one source of Hallow.
    pub(super) fn is_with(&self, other: &Self) -> bool {
        self.source == other.source && self.place == other.place
    }

    /// The condition for the logs of its source of Hallow, where `all` are there.
    pub(super) fn source_condition<'a>(&self, mut all: impl Iterator<Item = &'a Self>) -> String {
        let kind = format!("hallow.source == {}", toml_quote(self.source));
        match &self.place {
            Some(name) => format!("{kind} && hallow.source_name == {}", toml_quote(name)),
            None if all.any(|other| other.source == self.source && other.place.is_some()) => {
                format!("{kind} && is_null(hallow.source_name)")
            }
            None => kind,
        }
    }

    /// Whether Hallow sees no difference between the logs of these two.
    fn looks_like(&self, other: &Self) -> bool {
        self.is_with(other)
            && (self.only == other.only
                || self.only == Only::Nothing
                || other.only == Only::Nothing)
    }

    /// Whether one log can belong to both.
    fn overlaps(&self, other: &Self) -> bool {
        if !self.is_with(other) {
            return false;
        }
        match (&self.only, &other.only) {
            (Only::Values(field, mine), Only::Values(other_field, others)) => {
                field != other_field || mine.iter().any(|value| others.contains(value))
            }
            _ => true,
        }
    }

    pub(super) fn condition(&self) -> String {
        match &self.only {
            Only::Nothing => String::new(),
            Only::Values(field, values) => {
                let each = values
                    .iter()
                    .map(|value| format!("{field} == {}", toml_quote(value)));
                any_of(&each.collect::<Vec<_>>())
            }
            Only::Rule(rule) => rule.clone(),
        }
    }
}

/// Whether this kind of destination takes metrics.
pub(super) fn takes_metrics(kind: &str) -> bool {
    matches!(
        kind,
        "prom_remote_write" | "datadog_series" | "otlp_http" | "otlp_grpc"
    )
}

/// One condition that is true when any of these is.
fn any_of(conditions: &[String]) -> String {
    match conditions {
        [one] => one.clone(),
        _ => format!("({})", conditions.join(" || ")),
    }
}

/// The graph of another tool.
#[derive(Debug, Default)]
pub(super) struct Graph {
    nodes: BTreeMap<String, Node>,
    /// The destinations and what each gets data from.
    ends: Vec<(String, Vec<String>)>,
    /// Nodes that run the steps of another one.
    same: BTreeMap<String, String>,
}

#[derive(Debug, Default)]
struct Node {
    origins: Vec<Origin>,
    inputs: Vec<String>,
    steps: Vec<MigratedStep>,
    /// It counts logs, and what comes out of it are metrics.
    makes_metrics: bool,
}

impl Graph {
    /// The names of all nodes.
    pub(super) fn ids(&self) -> BTreeSet<String> {
        self.nodes.keys().cloned().collect()
    }

    /// The logs of all nodes that were not there `before` come from the source with this name.
    pub(super) fn set_place(&mut self, before: &BTreeSet<String>, name: &str) {
        let new = self
            .nodes
            .iter_mut()
            .filter(|(id, _)| !before.contains(*id));
        for origin in new.flat_map(|(_, node)| &mut node.origins) {
            if let Origin::Logs(logs) = origin {
                logs.place = Some(name.to_owned());
            }
        }
    }

    pub(super) fn source(&mut self, id: &str, origins: Vec<Origin>) {
        self.nodes.entry(id.to_owned()).or_default().origins = origins;
    }

    pub(super) fn step(&mut self, id: &str, inputs: &[String], steps: Vec<MigratedStep>) {
        let node = self.nodes.entry(id.to_owned()).or_default();
        inputs.clone_into(&mut node.inputs);
        node.steps = steps;
    }

    /// The steps of `id` once more under the name `own`, with other inputs.
    pub(super) fn alias(&mut self, id: &str, own: &str, inputs: &[String]) {
        let node = self.nodes.entry(own.to_owned()).or_default();
        inputs.clone_into(&mut node.inputs);
        self.same.insert(own.to_owned(), id.to_owned());
    }

    /// `steps` count the logs.
    pub(super) fn metrics_of_logs(
        &mut self,
        id: &str,
        inputs: &[String],
        mut steps: Vec<MigratedStep>,
    ) {
        steps.push(MigratedStep::DropEvent);
        self.step(id, inputs, steps);
        if let Some(node) = self.nodes.get_mut(id) {
            node.makes_metrics = true;
        }
    }

    pub(super) fn destination(&mut self, name: &str, inputs: &[String]) {
        self.ends.push((name.to_owned(), inputs.to_vec()));
    }

    /// Follow each destination back to the sources.
    pub(super) fn into_flows(self, ir: &mut MigratedConfig) -> Flows {
        let mut flows = Flows::default();
        for node in self.nodes.values() {
            for origin in &node.origins {
                if let Origin::Logs(origin) = origin {
                    flows.origins.push(origin.clone());
                }
            }
        }
        for (name, inputs) in &self.ends {
            for input in self.named(inputs) {
                self.walk(input, &mut Vec::new(), Some(name), &mut flows.ways);
            }
        }
        if flows.ways.len() >= MAX_WAYS {
            ir.warnings.push(format!(
                "there are more than {MAX_WAYS} ways from sources to destinations; the rest is missing"
            ));
        }
        let steps = self.nodes.into_iter().map(|(id, node)| (id, node.steps));
        flows.steps = steps.collect();
        flows
    }

    /// The ids that these inputs stand for, which may have a `*`.
    fn named<'a>(&'a self, inputs: &'a [String]) -> impl Iterator<Item = &'a str> {
        inputs.iter().flat_map(move |input| {
            let ids = self.nodes.keys().map(String::as_str);
            ids.filter(move |id| *id == input || input.contains('*') && glob_matches(input, id))
        })
    }

    /// `after` are the ids between here and the destination, the last one first.
    fn walk<'a>(
        &'a self,
        id: &'a str,
        after: &mut Vec<&'a str>,
        to: Option<&str>,
        ways: &mut Vec<Way>,
    ) {
        let Some(node) = self.nodes.get(id) else {
            return;
        };
        if after.contains(&id) || ways.len() >= MAX_WAYS {
            return;
        }
        after.push(id);
        let to = if node.makes_metrics {
            // The metrics go there, and the log goes no further.
            ways.push(Way::new(Origin::Metrics, Vec::new(), to));
            None
        } else {
            to
        };
        for origin in &node.origins {
            let ids = after.iter().rev();
            let ids = ids.map(|id| self.same.get(*id).map_or(*id, String::as_str));
            let steps = ids.filter(|id| self.nodes.get(*id).is_some_and(|n| !n.steps.is_empty()));
            let chain = steps.map(str::to_owned).collect();
            ways.push(Way::new(origin.clone(), chain, to));
        }
        for input in self.named(&node.inputs) {
            self.walk(input, after, to, ways);
        }
        after.pop();
    }
}

/// From one source through steps to a destination.
#[derive(Debug)]
pub(super) struct Way {
    pub(super) origin: Origin,
    pub(super) chain: Vec<String>,
    pub(super) to: Option<String>,
}

impl Way {
    pub(super) fn new(origin: Origin, chain: Vec<String>, to: Option<&str>) -> Self {
        Self {
            origin,
            chain,
            to: to.map(str::to_owned),
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Flows {
    pub(super) steps: BTreeMap<String, Vec<MigratedStep>>,
    /// All sources of logs, also those that nothing reads.
    pub(super) origins: Vec<LogOrigin>,
    pub(super) ways: Vec<Way>,
}

/// Logs that take the same steps to the same destinations.
#[derive(Debug, Clone)]
struct Group {
    origins: BTreeSet<usize>,
    /// Conditions that come before any step that changes the log.
    filters: Vec<String>,
    chain: Vec<String>,
    /// Whether steps are left that change the log.
    changes: bool,
    to: BTreeSet<String>,
}

impl Flows {
    pub(super) fn write(mut self, ir: &mut MigratedConfig) {
        let logs_only: BTreeSet<&str> = ir
            .destinations
            .iter()
            .filter(|dest| !takes_metrics(dest.kind))
            .map(|dest| dest.name.as_str())
            .collect();
        let is_taken = |way: &Way| !way.to.as_deref().is_some_and(|to| logs_only.contains(to));
        let reached = |signal: &Origin| {
            let ways = self.ways.iter().filter(|way| way.origin == *signal);
            let ways = ways.filter(|way| is_taken(way));
            ways.filter_map(|way| way.to.clone())
                .collect::<BTreeSet<_>>()
        };
        let (metrics, traces) = (reached(&Origin::Metrics), reached(&Origin::Traces));
        self.join_origins(ir);
        let groups = self.groups();
        self.tell_what_is_not_used(&groups, &metrics, &traces, ir);

        // One rule for everything, or none.
        if let [group] = &groups[..]
            && self.condition(&group.origins) == "true"
        {
            let names: Vec<&String> = group.chain.iter().collect();
            if let Some(pipeline) = self.pipeline(&names, ir) {
                ir.pipe_routes.push(MigratedPipeRoute {
                    name: pipeline.clone(),
                    filter: "true".to_owned(),
                    pipeline,
                    final_route: true,
                    ..MigratedPipeRoute::default()
                });
            }
            let same = |signal: &BTreeSet<String>| signal.is_empty() || *signal == group.to;
            if same(&metrics) && same(&traces) {
                ir.route_to("migrated_default", "", "", &group.to);
                return;
            }
            ir.route_to("logs", "logs", "", &group.to);
        } else {
            self.write_rules(&groups, ir);
        }
        ir.route_to("metrics", "metrics", "", &metrics);
        ir.route_to("traces", "traces", "", &traces);
    }

    /// Sources that Hallow cannot tell apart count as one.
    fn join_origins(&mut self, ir: &mut MigratedConfig) {
        let goes_to = |id: &str| {
            let ways = self.ways.iter();
            let mine = ways.filter(|way| matches!(&way.origin, Origin::Logs(o) if o.id == id));
            mine.map(|way| (way.chain.clone(), way.to.clone()))
                .collect::<BTreeSet<_>>()
        };
        let mut known: Vec<LogOrigin> = Vec::new();
        let mut same_as: BTreeMap<String, String> = BTreeMap::new();
        for origin in &self.origins {
            let Some(first) = known.iter_mut().find(|other| other.looks_like(origin)) else {
                known.push(origin.clone());
                continue;
            };
            if goes_to(&first.id) != goes_to(&origin.id) {
                ir.warnings.push(format!(
                    "Hallow cannot tell the logs of '{}' from those of '{}', so all of them go to the destinations of both",
                    origin.id, first.id
                ));
            }
            if origin.only == Only::Nothing {
                first.only = Only::Nothing;
            }
            first.is_part &= origin.is_part;
            same_as.insert(origin.id.clone(), first.id.clone());
        }
        for way in &mut self.ways {
            if let Origin::Logs(origin) = &mut way.origin
                && let Some(first) = same_as.get(&origin.id)
            {
                first.clone_into(&mut origin.id);
            }
        }
        self.origins = known;
    }

    fn groups(&self) -> Vec<Group> {
        let mut to: BTreeMap<(&Vec<String>, usize), BTreeSet<String>> = BTreeMap::new();
        for way in &self.ways {
            let Origin::Logs(from) = &way.origin else {
                continue;
            };
            let Some(origin) = self.origins.iter().position(|known| known.id == from.id) else {
                continue;
            };
            let ends = to.entry((&way.chain, origin)).or_default();
            ends.extend(way.to.clone());
        }
        let mut groups: BTreeMap<(&Vec<String>, BTreeSet<String>), BTreeSet<usize>> =
            BTreeMap::new();
        for ((chain, origin), ends) in to {
            groups.entry((chain, ends)).or_default().insert(origin);
        }
        let groups = groups.into_iter();
        let groups = groups.map(|((chain, to), origins)| Group {
            origins,
            filters: Vec::new(),
            chain: chain.clone(),
            changes: !chain.is_empty(),
            to,
        });
        groups.collect()
    }

    fn tell_what_is_not_used(
        &self,
        groups: &[Group],
        metrics: &BTreeSet<String>,
        traces: &BTreeSet<String>,
        ir: &mut MigratedConfig,
    ) {
        for (idx, origin) in self.origins.iter().enumerate() {
            if !groups.iter().any(|group| group.origins.contains(&idx)) {
                ir.warnings.push(format!(
                    "nothing takes the logs of '{}' in the old settings, so they go nowhere",
                    origin.id
                ));
            }
        }
        let logs = groups.iter().flat_map(|group| &group.to);
        let used: BTreeSet<&String> = logs.chain(metrics).chain(traces).collect();
        for destination in &ir.destinations {
            if !used.contains(&destination.name) {
                ir.warnings.push(format!(
                    "nothing goes to '{}': none of its inputs has a match in Hallow",
                    destination.name
                ));
            }
        }
    }

    /// The condition of a rule for the logs of these sources.
    fn condition(&self, of: &BTreeSet<usize>) -> String {
        let is_part = |idx: &usize| self.origins[*idx].is_part;
        if of.len() == self.origins.len() && !of.iter().any(is_part) {
            return "true".to_owned();
        }
        let mut by_source: BTreeMap<_, Vec<usize>> = BTreeMap::new();
        for &idx in of {
            let origin = &self.origins[idx];
            let place = (origin.source, origin.place.as_deref());
            by_source.entry(place).or_default().push(idx);
        }
        let conditions = by_source.into_values().map(|mine| {
            let origin = &self.origins[mine[0]];
            let all = self.origins.iter().filter(|other| other.is_with(origin));
            let is_source = origin.source_condition(self.origins.iter());
            if all.count() == mine.len() && !mine.iter().any(is_part) {
                return is_source;
            }
            let each = mine.iter().map(|&idx| self.origins[idx].condition());
            let each: Vec<String> = each.collect();
            if each.iter().any(String::is_empty) {
                return is_source;
            }
            format!("{is_source} && {}", any_of(&each))
        });
        let conditions: Vec<String> = conditions.collect();
        match &conditions[..] {
            [one] => one.clone(),
            _ => format!("({})", conditions.join(") || (")),
        }
    }

    fn overlap(&self, one: &Group, other: &Group) -> bool {
        one.origins.iter().any(|&mine| {
            let mut others = other.origins.iter();
            others.any(|&idx| self.origins[mine].overlaps(&self.origins[idx]))
        })
    }

    /// Groups that can take the same log stand together.
    fn components(&self, groups: &[Group]) -> Vec<Vec<Group>> {
        let mut components: Vec<Vec<Group>> = Vec::new();
        for group in groups {
            let (with, mut rest): (Vec<_>, Vec<_>) = components
                .into_iter()
                .partition(|known| known.iter().any(|other| self.overlap(group, other)));
            let mut joined: Vec<Group> = with.into_iter().flatten().collect();
            joined.push(group.clone());
            rest.push(joined);
            components = rest;
        }
        components
    }

    /// How many steps at the start all these groups have in common, so that they run once.
    fn shared_steps(&self, groups: &[Group]) -> usize {
        let [first, others @ ..] = groups else {
            return 0;
        };
        if others.is_empty() {
            return 0;
        }
        let mut shared = first.chain.len();
        for other in others {
            let pairs = first.chain.iter().zip(&other.chain);
            shared = shared.min(pairs.take_while(|(mine, theirs)| mine == theirs).count());
        }
        // The rules after them ask for fields that tell the sources apart.
        let asks_fields = groups.iter().any(|group| {
            let condition = self
                .condition(&group.origins)
                .replace("hallow.source ==", "")
                .replace("hallow.source_name ==", "");
            condition.contains("==") || condition.contains("~=")
        });
        let loses_fields = |id: &String| {
            let steps = self.steps.get(id).into_iter().flatten();
            steps.into_iter().any(|step| {
                matches!(
                    step,
                    MigratedStep::KeepFields { .. }
                        | MigratedStep::DropFields { .. }
                        | MigratedStep::Rename { .. }
                )
            })
        };
        if asks_fields && first.chain[..shared].iter().any(loses_fields) {
            return 0;
        }
        shared
    }

    fn write_rules(&self, groups: &[Group], ir: &mut MigratedConfig) {
        let mut outputs: BTreeMap<BTreeSet<String>, String> = BTreeMap::new();
        for component in self.components(groups) {
            let shared = self.shared_steps(&component);
            if shared > 0 {
                let origins = component.iter().flat_map(|group| group.origins.clone());
                let filter = self.condition(&origins.collect());
                let names: Vec<&String> = component[0].chain[..shared].iter().collect();
                if let Some(pipeline) = self.pipeline(&names, ir) {
                    let rule = MigratedPipeRoute {
                        name: ir.unique_rule_name(&pipeline),
                        filter,
                        pipeline,
                        output: "none".to_owned(),
                        ..MigratedPipeRoute::default()
                    };
                    ir.pipe_routes.push(rule);
                }
            }
            let mut rules: Vec<Group> = component;
            for group in &mut rules {
                group.chain.drain(..shared);
                self.pull_filters(group);
            }
            // Those that change the log work on a copy, and come first.
            rules.sort_by_key(|group| !group.changes);
            for (idx, group) in rules.iter().enumerate() {
                let mut later = rules[idx + 1..].iter();
                let is_shared = later.any(|other| self.overlap(group, other));
                self.write_rule(group, is_shared, &mut outputs, ir);
            }
        }
        for (targets, output) in &outputs {
            ir.route_to(output, "", output, targets);
        }
    }

    /// Move the conditions at the start of the steps into the condition of the rule.
    fn pull_filters(&self, group: &mut Group) {
        let mut first_steps = 0;
        for id in &group.chain {
            let steps = self.steps.get(id).map_or(&[][..], Vec::as_slice);
            let conditions = steps.iter().map_while(|step| match step {
                MigratedStep::Filter {
                    expr,
                    drop_on_false: true,
                } => Some(expr.clone()),
                _ => None,
            });
            let conditions: Vec<String> = conditions.collect();
            if conditions.len() < steps.len() {
                break;
            }
            group.filters.extend(conditions);
            first_steps += 1;
        }
        group.chain.drain(..first_steps);
        group.changes = !group.chain.is_empty();
    }

    fn write_rule(
        &self,
        group: &Group,
        is_shared: bool,
        outputs: &mut BTreeMap<BTreeSet<String>, String>,
        ir: &mut MigratedConfig,
    ) {
        let mut conditions = vec![self.condition(&group.origins)];
        conditions.retain(|condition| condition != "true" || group.filters.is_empty());
        conditions.extend(group.filters.iter().cloned());
        let is_one = conditions.len() == 1;
        let each = conditions.iter().map(|condition| {
            if is_one || !condition.contains("||") || strip_outer_parens(condition).is_some() {
                condition.clone()
            } else {
                format!("({condition})")
            }
        });
        let filter = each.collect::<Vec<_>>().join(" && ");
        let output = if group.to.is_empty() {
            "none".to_owned()
        } else if let Some(known) = outputs.get(&group.to) {
            known.clone()
        } else {
            let names: Vec<&str> = group.to.iter().map(String::as_str).collect();
            let name = match &names[..] {
                [first, _, _, ..] => format!("{first}_and_{}_more", names.len() - 1),
                _ => names.join("_and_"),
            };
            let taken: Vec<&String> = outputs.values().collect();
            let is_free = |name: &String| name != "none" && !taken.contains(&name);
            let more = (2..).map(|n| format!("{name}_{n}"));
            let mut candidates = std::iter::once(name.clone()).chain(more);
            let name = candidates.find(is_free).unwrap_or(name);
            outputs.insert(group.to.clone(), name.clone());
            name
        };
        let names: Vec<&String> = group.chain.iter().collect();
        let pipeline = self.pipeline(&names, ir);
        let pipeline = pipeline.unwrap_or_else(|| ir.as_it_is());
        let name = if group.to.is_empty() {
            pipeline.clone()
        } else {
            output.clone()
        };
        let rule = MigratedPipeRoute {
            name: ir.unique_rule_name(&name),
            filter,
            pipeline,
            output,
            copy: group.changes && is_shared,
            final_route: !is_shared,
        };
        ir.pipe_routes.push(rule);
    }

    /// The name of a pipeline with the steps of `ids`, which is made when it is not there yet.
    fn pipeline(&self, ids: &[&String], ir: &mut MigratedConfig) -> Option<String> {
        let steps = ids.iter().filter_map(|id| self.steps.get(*id)).flatten();
        let steps: Vec<MigratedStep> = steps.cloned().collect();
        if steps.is_empty() {
            return None;
        }
        let from = ids
            .iter()
            .map(|id| id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        if let Some(known) = ir.pipelines.iter().find(|known| known.from == from) {
            return Some(known.name.clone());
        }
        let name = match ids {
            [first, _, _, .., last] => format!("{first}_to_{last}"),
            _ => ids
                .iter()
                .map(|id| sanitize_ident(id, "step"))
                .collect::<Vec<_>>()
                .join("_"),
        };
        let name = ir.unique_pipe_name(&name);
        ir.pipelines.push(MigratedPipeline {
            name: name.clone(),
            from,
            steps,
        });
        Some(name)
    }
}
