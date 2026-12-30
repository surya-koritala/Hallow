//! What a file in `assets/log_types` says about one type of log.

use serde::{Deserialize, Serialize};

/// Portable, compact definition of one log type generated from an upstream repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogTypeDef {
    pub id: String,
    pub name: String,
    pub upstream_repo: String,
    pub upstream_commit: String,
    pub upstream_path: String,
    pub license: String,
    #[serde(default)]
    pub sources: Vec<String>,
    /// Text that logs of this type have. Less than five bytes say nothing about the type.
    #[serde(default)]
    pub detect_literals: Vec<String>,
    /// How many of them a log must have when nothing names its type.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub detect_least: u32,
    #[serde(default)]
    pub json_hint: bool,
    #[serde(default)]
    pub processors: Vec<ProcessorDef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported_processors: Vec<String>,
}

/// One processing stage inside a [`LogTypeDef`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum ProcessorDef {
    Pipeline {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        filter: Option<String>,
        #[serde(default)]
        processors: Vec<ProcessorDef>,
    },
    GrokParser {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default = "default_message")]
        source: String,
        #[serde(default)]
        support_rules: String,
        #[serde(default)]
        match_rules: String,
    },
    AttributeRemapper {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        sources: Vec<String>,
        #[serde(default = "default_attribute")]
        source_type: String,
        #[serde(default)]
        target: String,
        #[serde(default = "default_attribute")]
        target_type: String,
        #[serde(default)]
        preserve_source: bool,
        #[serde(default)]
        override_on_conflict: bool,
        #[serde(default)]
        target_format: Option<String>,
    },
    DateRemapper {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        sources: Vec<String>,
    },
    StatusRemapper {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        sources: Vec<String>,
    },
    MessageRemapper {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        sources: Vec<String>,
    },
    ServiceRemapper {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        sources: Vec<String>,
    },
    TraceIdRemapper {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        sources: Vec<String>,
    },
    SpanIdRemapper {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        sources: Vec<String>,
    },
    CategoryProcessor {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        target: String,
        #[serde(default)]
        categories: Vec<CategoryRule>,
    },
    StringBuilderProcessor {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        target: String,
        #[serde(default)]
        template: String,
        #[serde(default)]
        replace_missing: bool,
    },
    UrlParser {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        sources: Vec<String>,
        #[serde(default)]
        target: String,
        #[serde(default)]
        normalize_ending_slashes: bool,
    },
    UserAgentParser {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        sources: Vec<String>,
        #[serde(default)]
        target: String,
        #[serde(default)]
        encoded: bool,
    },
    SchemaProcessor {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        schema_type: String,
        #[serde(default)]
        version: String,
        #[serde(default)]
        class_name: String,
        #[serde(default)]
        class_uid: i64,
        #[serde(default)]
        profiles: Vec<String>,
        #[serde(default)]
        mappers: Vec<SchemaMapperDef>,
    },
    ArithmeticProcessor {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        expression: String,
        #[serde(default)]
        target: String,
        #[serde(default)]
        replace_missing: bool,
    },
    LookupProcessor {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        source: String,
        #[serde(default)]
        target: String,
        #[serde(default)]
        lookup_table: Vec<(String, String)>,
        #[serde(default)]
        default_lookup: Option<String>,
    },
    ArrayProcessor {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        operation: ArrayOp,
    },
    ArrayMapProcessor {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        source: String,
        #[serde(default)]
        target: String,
        #[serde(default = "default_true")]
        preserve_source: bool,
        #[serde(default)]
        processors: Vec<ProcessorDef>,
    },
    GeoIpParser {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        sources: Vec<String>,
        #[serde(default)]
        target: String,
    },
    ExcludeAttribute {
        #[serde(default)]
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        attribute_to_exclude: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryRule {
    pub name: String,
    pub query: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum SchemaMapperDef {
    SchemaCategoryMapper {
        #[serde(default)]
        name: String,
        target_name: String,
        target_id: String,
        #[serde(default)]
        categories: Vec<SchemaCategoryRule>,
        #[serde(default)]
        fallback_name: Option<String>,
        #[serde(default)]
        fallback_id: Option<i64>,
        #[serde(default)]
        fallback_name_sources: Vec<String>,
    },
    SchemaRemapper {
        #[serde(default)]
        name: String,
        #[serde(default)]
        sources: Vec<String>,
        #[serde(default)]
        target: String,
        #[serde(default = "default_true")]
        preserve_source: bool,
        #[serde(default = "default_true")]
        override_on_conflict: bool,
        #[serde(default)]
        target_format: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaCategoryRule {
    pub name: String,
    pub id: i64,
    pub query: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum ArrayOp {
    Append {
        source: String,
        target: String,
        #[serde(default = "default_true")]
        preserve_source: bool,
    },
    Select {
        source: String,
        target: String,
        value_to_extract: String,
    },
    Length {
        source: String,
        target: String,
    },
}

const fn default_true() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn default_message() -> String {
    "message".to_owned()
}

fn default_attribute() -> String {
    "attribute".to_owned()
}
