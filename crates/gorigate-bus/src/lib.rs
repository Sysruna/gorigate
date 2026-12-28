// SPDX-License-Identifier: Apache-2.0
//! `gorigate-bus`: lightweight event bus wrapper (`NATS JetStream` default,
//! tiered `Redis Streams` / `Kafka`), **OCSF v1.8.0** normalized findings, and
//! **OpenTelemetry GenAI** (`v1.42+`) dual-emission spans with opt-in message capture.
//!
//! Sidecar RSS budget target: **35 MB**.

use gorigate_sensor::ChainId;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Sidecar RSS memory budget target for the event bus crate (MB).
pub const BUDGET_RSS_MB: u32 = 35;
pub const OCSF_VERSION: &str = "1.8.0";
pub const OCSF_CLASS_DETECTION_FINDING: u32 = 2004;
pub const OCSF_CATEGORY_FINDINGS: u32 = 2;
pub const OTEL_GENAI_SEMCONV_VERSION: &str = "1.42.0";

/// Tiered broker configuration grounded in 2026 durability benchmarks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tier", rename_all = "snake_case")]
pub enum BrokerTier {
    /// Edge / Micro-SOC / Sidecar default (10–50 MB RSS, async fsync).
    NatsJetStream {
        sync_interval_ms: u64,
        replicas: u8,
    },
    /// Sub-10k msg/s durable stream tier.
    RedisStreams { fsync_every_sec: u64 },
    /// Enterprise security lake (100k+ msg/s with per-write fsync durability).
    EnterpriseKafka { brokers: Vec<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BusConfig {
    pub broker: BrokerTier,
    pub expected_msg_per_sec: u64,
    /// `OTEL_SEMCONV_STABILITY_OPT_IN` dual emission of legacy + v1.37+ attributes.
    pub dual_emit_legacy_semconv: bool,
    /// `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT` — defaults strictly to `false`.
    pub capture_message_content: bool,
}

impl Default for BusConfig {
    fn default() -> Self {
        Self {
            broker: BrokerTier::NatsJetStream {
                sync_interval_ms: 120_000,
                replicas: 1,
            },
            expected_msg_per_sec: 1_000,
            dual_emit_legacy_semconv: true,
            capture_message_content: false,
        }
    }
}

impl BusConfig {
    /// Fails fast when NATS JetStream per-write fsync (`sync_interval_ms == 0`)
    /// is combined with high throughput where throughput collapses (~2,100 msg/s).
    pub fn validate(&self) -> Result<(), String> {
        if let BrokerTier::NatsJetStream {
            sync_interval_ms, ..
        } = &self.broker
        {
            if *sync_interval_ms == 0 && self.expected_msg_per_sec > 2_000 {
                return Err(
                    "NATS JetStream per-write fsync (sync_interval_ms=0) collapses throughput near ~2,100 msg/s; use async fsync (e.g. 120_000ms) with replication, Redis Streams, or EnterpriseKafka".to_string(),
                );
            }
        }
        Ok(())
    }
}

/// OCSF v1.8.0 Detection Finding (class_uid 2004).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfDetectionFinding {
    pub ocsf_version: String,
    pub category_uid: u32,
    pub class_uid: u32,
    pub severity_id: u8,
    pub message: String,
    pub chain_id: ChainId,
    pub actor_urn: String,
    pub atlas_techniques: Vec<String>,
    pub owasp_asi_tags: Vec<String>,
    pub trace_id: String,
    pub timestamp_unix_ms: u64,
}

impl OcsfDetectionFinding {
    pub fn new(
        severity_id: u8,
        message: impl Into<String>,
        chain_id: ChainId,
        actor_urn: impl Into<String>,
        atlas_techniques: Vec<String>,
        owasp_asi_tags: Vec<String>,
        trace_id: impl Into<String>,
        timestamp_unix_ms: u64,
    ) -> Self {
        Self {
            ocsf_version: OCSF_VERSION.to_string(),
            category_uid: OCSF_CATEGORY_FINDINGS,
            class_uid: OCSF_CLASS_DETECTION_FINDING,
            severity_id,
            message: message.into(),
            chain_id,
            actor_urn: actor_urn.into(),
            atlas_techniques,
            owasp_asi_tags,
            trace_id: trace_id.into(),
            timestamp_unix_ms,
        }
    }
}

/// OpenTelemetry GenAI semantic convention span with dual-emission & privacy-by-default.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenAiSpanRecord {
    pub semconv_version: String,
    pub operation_name: String,
    pub provider_name: String,
    pub tool_name: Option<String>,
    pub chain_id: ChainId,
    pub trace_id: String,
    pub span_id: String,
    pub input_messages: Option<String>,
    pub output_messages: Option<String>,
}

impl GenAiSpanRecord {
    /// Serializes attributes honoring `dual_emit_legacy_semconv` and `capture_message_content`.
    pub fn to_otel_attributes(&self, cfg: &BusConfig) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("gen_ai.operation.name".into(), json!(self.operation_name));
        map.insert("gen_ai.provider.name".into(), json!(self.provider_name));
        map.insert("sysruna.chain_id".into(), json!(self.chain_id.as_u64()));
        map.insert("otel.semconv.version".into(), json!(self.semconv_version));
        if let Some(tool) = &self.tool_name {
            map.insert("gen_ai.tool.name".into(), json!(tool));
        }
        if cfg.dual_emit_legacy_semconv {
            // Dual-emission keeps legacy dashboards working during v1.37+ -> v1.42+ migration.
            map.insert("gen_ai.system".into(), json!(self.provider_name));
        }
        if cfg.capture_message_content {
            if let Some(inp) = &self.input_messages {
                map.insert("gen_ai.input.messages".into(), json!(inp));
            }
            if let Some(out) = &self.output_messages {
                map.insert("gen_ai.output.messages".into(), json!(out));
            }
        }
        Value::Object(map)
    }
}

/// Abstract event bus trait (NATS JetStream / Redis Streams / Kafka).
pub trait EventBus {
    fn publish_finding(&mut self, finding: OcsfDetectionFinding) -> Result<(), String>;
    fn publish_span(&mut self, span: GenAiSpanRecord) -> Result<(), String>;
    fn published_count(&self) -> usize;
}

/// Pure-Rust in-memory JetStream mock for non-privileged testing.
#[derive(Debug, Default)]
pub struct MockJetStreamBus {
    config: BusConfig,
    findings: Vec<OcsfDetectionFinding>,
    spans: Vec<Value>,
}

impl MockJetStreamBus {
    pub fn new(config: BusConfig) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            config,
            findings: Vec::new(),
            spans: Vec::new(),
        })
    }

    pub fn findings(&self) -> &[OcsfDetectionFinding] {
        &self.findings
    }

    pub fn spans(&self) -> &[Value] {
        &self.spans
    }
}

impl EventBus for MockJetStreamBus {
    fn publish_finding(&mut self, finding: OcsfDetectionFinding) -> Result<(), String> {
        self.findings.push(finding);
        Ok(())
    }

    fn publish_span(&mut self, span: GenAiSpanRecord) -> Result<(), String> {
        self.spans.push(span.to_otel_attributes(&self.config));
        Ok(())
    }

    fn published_count(&self) -> usize {
        self.findings.len() + self.spans.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_suppresses_message_content_and_dual_emits() {
        let cfg = BusConfig::default();
        assert!(!cfg.capture_message_content);
        assert!(cfg.dual_emit_legacy_semconv);
        let span = GenAiSpanRecord {
            semconv_version: OTEL_GENAI_SEMCONV_VERSION.to_string(),
            operation_name: "execute_tool".to_string(),
            provider_name: "sysruna-router".to_string(),
            tool_name: Some("kaged.exec".to_string()),
            chain_id: ChainId(9),
            trace_id: "tr_1".to_string(),
            span_id: "sp_1".to_string(),
            input_messages: Some("TOP SECRET PROMPT".to_string()),
            output_messages: Some("SECRET OUTPUT".to_string()),
        };
        let attrs = span.to_otel_attributes(&cfg);
        assert_eq!(attrs["gen_ai.provider.name"], "sysruna-router");
        assert_eq!(attrs["gen_ai.system"], "sysruna-router");
        assert!(attrs.get("gen_ai.input.messages").is_none());
        assert!(attrs.get("gen_ai.output.messages").is_none());

        let mut opt_in = cfg.clone();
        opt_in.capture_message_content = true;
        let attrs_opt = span.to_otel_attributes(&opt_in);
        assert_eq!(attrs_opt["gen_ai.input.messages"], "TOP SECRET PROMPT");
    }

    #[test]
    fn rejects_nats_per_write_fsync_at_high_rate() {
        let cfg = BusConfig {
            broker: BrokerTier::NatsJetStream {
                sync_interval_ms: 0,
                replicas: 1,
            },
            expected_msg_per_sec: 10_000,
            ..BusConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn mock_bus_stores_ocsf_2004_finding() {
        let mut bus = MockJetStreamBus::new(BusConfig::default()).expect("valid bus");
        let f = OcsfDetectionFinding::new(
            4,
            "blocked unknown consequential tool",
            ChainId(3),
            "urn:x-sysruna:agent:test",
            vec!["AML.T0117".into(), "AML.M0037".into()],
            vec!["ASI02".into()],
            "tr_abc",
            1_700_000_000_000,
        );
        bus.publish_finding(f).expect("publish");
        assert_eq!(bus.findings()[0].class_uid, 2004);
        assert_eq!(bus.published_count(), 1);
    }
}
