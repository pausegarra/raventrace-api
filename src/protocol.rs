//! Collector v1 mirrors the PUBLIC projection in the collector's report adapter.
use crate::Error;
use axum::http::StatusCode;
use chrono::DateTime;
use serde::{Deserialize, Deserializer, Serialize, de};
use std::{collections::HashSet, fmt};
use utoipa::ToSchema;
use uuid::Uuid;

pub(crate) const MAX_EVENTS: usize = 5000;

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    #[schema(minimum = 1, maximum = 1)]
    pub schema_version: i64,
    #[schema(min_length = 1, max_length = 64)]
    pub collector_version: String,
    pub device_id: Uuid,
    #[schema(min_length = 1, max_length = 256)]
    pub batch_id: String,
    #[schema(min_items = 1, max_items = 5000)]
    #[serde(deserialize_with = "bounded_events")]
    pub events: Vec<Event>,
}

// Bound allocations even for a request containing many small retirements.
fn bounded_events<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<Event>, D::Error> {
    // A flat map requires named fields. Serde structs otherwise also accept
    // positional arrays, including a three-element array for a retirement.
    #[derive(Deserialize)]
    struct EventObject {
        #[serde(flatten)]
        event: Event,
    }

    struct Events;
    impl<'de> de::Visitor<'de> for Events {
        type Value = Vec<Event>;

        fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt.write_str("an array of collector events")
        }

        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut events = Vec::new();
            while let Some(EventObject { event }) = seq.next_element()? {
                if events.len() == MAX_EVENTS {
                    return Err(de::Error::custom("too many events"));
                }
                events.push(event);
            }
            Ok(events)
        }
    }
    input.deserialize_seq(Events)
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(untagged)]
pub enum Event {
    Usage(Box<Usage>),
    Retirement(Retirement),
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Retirement {
    #[schema(min_length = 1, max_length = 256)]
    event_id: String,
    #[schema(minimum = 1)]
    revision: i64,
    /// Must be true. No usage or device fields are accepted on a retirement.
    deleted: bool,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum Confidence {
    High,
    Medium,
    Low,
    Unknown,
}

/// Nullable metadata may be absent on earlier v1 clients. Store missing enrichment
/// as null, just like sanitized values in the current collector's projection.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    #[schema(min_length = 1, max_length = 256)]
    event_id: String,
    #[schema(minimum = 1)]
    revision: i64,
    device_id: Uuid,
    #[schema(min_length = 1, max_length = 256)]
    provider: String,
    #[schema(min_length = 1, max_length = 256)]
    source_format: String,
    #[schema(format = DateTime)]
    occurred_at: String,
    application: Option<Metadata>,
    application_method: Option<Metadata>,
    application_confidence: Option<Confidence>,
    runtime: Option<Metadata>,
    originator: Option<Metadata>,
    turn_originator: Option<Metadata>,
    account: Option<Metadata>,
    account_method: Option<Metadata>,
    confidence: Option<Confidence>,
    /// Project label or repository slug, up to 1024 UTF-8 bytes.
    project: Option<String>,
    project_method: Option<Metadata>,
    project_confidence: Option<Confidence>,
    /// Normalized repository slug, up to 1024 UTF-8 bytes.
    repository: Option<String>,
    session_id: Option<Metadata>,
    thread_id: Option<Metadata>,
    parent_thread_id: Option<Metadata>,
    root_thread_id: Option<Metadata>,
    turn_id: Option<Metadata>,
    root_turn_id: Option<Metadata>,
    response_id: Option<Metadata>,
    depth: Option<u32>,
    #[schema(maximum = 1)]
    is_subagent: Option<u8>,
    agent_role: Option<Metadata>,
    model: Option<Metadata>,
    reasoning_effort: Option<Metadata>,
    service_tier: Option<Metadata>,
    plan_type: Option<Metadata>,
    #[schema(minimum = 0)]
    input_tokens: i64,
    #[schema(minimum = 0)]
    cached_input_tokens: i64,
    #[schema(minimum = 0)]
    uncached_input_tokens: Option<i64>,
    #[schema(minimum = 0)]
    output_tokens: i64,
    #[schema(minimum = 0)]
    reasoning_output_tokens: i64,
    #[schema(minimum = 0)]
    non_reasoning_output_tokens: Option<i64>,
    #[schema(minimum = 1)]
    total_tokens: i64,
    #[schema(minimum = 0, maximum = 1)]
    cache_hit_ratio: Option<f64>,
    /// Estimated API cost in trillionths of a currency unit.
    #[schema(minimum = 0)]
    cost_pico: Option<i64>,
    #[schema(pattern = "^[A-Z]{3}$")]
    currency: Option<String>,
    pricing_version: Option<Metadata>,
    workflow_id: Option<Metadata>,
    workflow: Option<Metadata>,
    run_id: Option<Metadata>,
    node_id: Option<Metadata>,
    node: Option<Metadata>,
    #[schema(maximum = 1)]
    repair: Option<u8>,
    timestamp_source: Option<Metadata>,
    model_source: Option<Metadata>,
}

/// Text up to 512 UTF-8 bytes subject to the collector's privacy filter.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(try_from = "String")]
struct Metadata(String);

impl TryFrom<String> for Metadata {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.len() > 512 || value.contains('/') || !safe_text(&value) {
            return Err("invalid metadata");
        }
        Ok(Self(value))
    }
}

pub(crate) fn safe_text(value: &str) -> bool {
    let lower = value.trim_start().to_ascii_lowercase();
    !value.contains(char::is_control)
        && !lower.contains(['@', '\\'])
        && !lower.starts_with(['/', '~'])
        && !lower.starts_with("sk-")
        && !lower.contains("rvt_live_")
        && !lower.contains("bearer ")
        && !lower.contains(":/")
        && !lower.contains("/users/")
        && !lower.contains("/home/")
}

// Projects and repositories alone may contain a slash, e.g. host/team/repo.
fn safe_project(value: &str) -> bool {
    value.len() <= 1024
        && safe_text(value)
        && !value
            .split('/')
            .any(|part| matches!(part.trim(), "." | ".." | "~"))
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:+".contains(&b))
        && safe_text(value)
}

fn invalid(code: &'static str) -> Error {
    Error(StatusCode::UNPROCESSABLE_ENTITY, code)
}

impl Batch {
    pub fn validate(&self) -> Result<(), Error> {
        if self.schema_version != 1 {
            return Err(invalid("schema_version"));
        }
        if self.collector_version.len() > 64 || !identifier(&self.collector_version) {
            return Err(invalid("collector_version"));
        }
        if !identifier(&self.batch_id) {
            return Err(invalid("batch_id"));
        }
        if !(1..=MAX_EVENTS).contains(&self.events.len()) {
            return Err(invalid("event_count"));
        }

        let mut seen = HashSet::with_capacity(self.events.len());
        for event in &self.events {
            if !identifier(event.id()) {
                return Err(invalid("event_id"));
            }
            if !seen.insert(event.id()) {
                return Err(invalid("duplicate_event_id"));
            }
            match event {
                Event::Usage(usage) => usage.validate(self.device_id)?,
                Event::Retirement(retired) => {
                    if !retired.deleted || retired.revision <= 0 {
                        return Err(invalid("retirement"));
                    }
                }
            }
        }
        Ok(())
    }
}

impl Event {
    pub fn id(&self) -> &str {
        match self {
            Self::Usage(event) => &event.event_id,
            Self::Retirement(event) => &event.event_id,
        }
    }
}

impl Usage {
    fn validate(&self, device: Uuid) -> Result<(), Error> {
        if self.device_id != device {
            return Err(Error(StatusCode::FORBIDDEN, "device_id"));
        }
        if self.revision <= 0 {
            return Err(invalid("revision"));
        }
        if !identifier(&self.provider) || !identifier(&self.source_format) {
            return Err(invalid("source"));
        }
        if self.occurred_at.len() > 35 || DateTime::parse_from_rfc3339(&self.occurred_at).is_err() {
            return Err(invalid("occurred_at"));
        }
        if self.project.as_deref().is_some_and(|p| !safe_project(p))
            || self.repository.as_deref().is_some_and(|p| !safe_project(p))
        {
            return Err(invalid("project"));
        }
        if self.repair.is_some_and(|flag| flag > 1)
            || self.is_subagent.is_some_and(|flag| flag > 1)
            || self
                .depth
                .zip(self.is_subagent)
                .is_some_and(|(depth, flag)| flag != u8::from(depth > 0))
        {
            return Err(invalid("flags"));
        }
        if self.cost_pico.is_some_and(|cost| cost < 0)
            || self
                .currency
                .as_ref()
                .is_some_and(|s| s.len() != 3 || !s.bytes().all(|b| b.is_ascii_uppercase()))
        {
            return Err(invalid("pricing"));
        }
        self.validate_tokens()
    }

    fn validate_tokens(&self) -> Result<(), Error> {
        // The provider total is authoritative and can differ from input + output.
        if self.input_tokens < 0
            || self.output_tokens < 0
            || self.cached_input_tokens < 0
            || self.reasoning_output_tokens < 0
            || self.total_tokens <= 0
            || self.input_tokens.checked_add(self.output_tokens).is_none()
        {
            return Err(invalid("tokens"));
        }

        // Deltas may report a larger subset than the parent counter. Mirror the
        // collector's clamped generated columns without changing measured values.
        let cached = self.cached_input_tokens.min(self.input_tokens);
        let reasoning = self.reasoning_output_tokens.min(self.output_tokens);
        if self
            .uncached_input_tokens
            .is_some_and(|n| n != self.input_tokens - cached)
            || self
                .non_reasoning_output_tokens
                .is_some_and(|n| n != self.output_tokens - reasoning)
            || self.cache_hit_ratio.is_some_and(|ratio| {
                self.input_tokens == 0
                    || !(0.0..=1.0).contains(&ratio)
                    || (ratio - cached as f64 / self.input_tokens as f64).abs() > 1e-12
            })
        {
            return Err(invalid("derived_tokens"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const DEVICE: &str = "ab30547d-634d-42b4-9c60-34099ca1b92f";

    fn usage() -> Value {
        json!({
            "event_id": format!("codex:r:{}", "a".repeat(64)),
            "revision": 1, "device_id": DEVICE, "provider": "codex",
            "source_format": "response", "occurred_at": "2026-03-20T14:15:16.123456789Z",
            "input_tokens": 4, "cached_input_tokens": 1, "output_tokens": 2,
            "reasoning_output_tokens": 0, "total_tokens": 9,
        })
    }

    fn envelope(events: Value) -> Value {
        json!({
            "schema_version": 1, "collector_version": "0.3.1", "device_id": DEVICE,
            "batch_id": "b".repeat(64), "events": events,
        })
    }

    fn parse(value: Value) -> Result<Batch, Error> {
        let batch: Batch = serde_json::from_slice(&serde_json::to_vec(&value).unwrap())
            .map_err(|_| invalid("shape"))?;
        batch.validate()?;
        Ok(batch)
    }

    #[test]
    fn current_projection_round_trips_without_losing_nulls_precision_or_evidence() {
        let mut event = usage();
        let metadata = json!({
            "application": "AI Factory", "application_method": "application_log",
            "application_confidence": "high", "runtime": "codex_exec", "originator": null,
            "turn_originator": "codex-tui", "account": "team", "account_method": "creator",
            "confidence": "medium", "project": "team/repo", "project_method": "git",
            "project_confidence": "medium", "repository": "example.test/team/repo",
            "session_id": "s1", "thread_id": "t1", "parent_thread_id": "t0",
            "root_thread_id": "t0", "turn_id": "a1", "root_turn_id": "a0",
            "response_id": "r1", "depth": 1, "is_subagent": 1, "agent_role": null,
            "model": "sample", "reasoning_effort": "high", "service_tier": "standard",
            "plan_type": null, "uncached_input_tokens": 3, "non_reasoning_output_tokens": 2,
            "cache_hit_ratio": 0.25, "cost_pico": 9007199254740993_i64, "currency": "USD",
            "pricing_version": "2026-03", "workflow_id": "w1", "workflow": "Build",
            "run_id": "run1", "node_id": "n1", "node": "A", "repair": 0,
            "timestamp_source": "event", "model_source": null,
        });
        event
            .as_object_mut()
            .unwrap()
            .extend(metadata.as_object().unwrap().clone());
        let retired = json!({"event_id": "codex:exec:b", "revision": 2, "deleted": true});
        let wire = envelope(json!([event, retired]));
        let parsed = parse(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), wire);
    }

    #[test]
    fn earlier_v1_clamps_derived_values_and_preserves_provider_total() {
        let mut event = usage();
        event["event_id"] = json!("codex:h:legacy");
        event["cached_input_tokens"] = json!(7);
        event["reasoning_output_tokens"] = json!(3);
        event["cache_hit_ratio"] = json!(1.0);
        event["uncached_input_tokens"] = json!(0);
        event["non_reasoning_output_tokens"] = json!(0);
        let batch = parse(envelope(json!([event]))).unwrap();
        let payload = serde_json::to_value(&batch.events[0]).unwrap();
        assert_eq!(payload["total_tokens"], 9);
        assert_eq!(payload["cached_input_tokens"], 7);
        assert!(payload["cost_pico"].is_null());
        assert!(!payload.as_object().unwrap().contains_key("deleted"));

        event["input_tokens"] = json!(0);
        assert!(parse(envelope(json!([event]))).is_err());
        event["cache_hit_ratio"] = Value::Null;
        assert!(parse(envelope(json!([event]))).is_ok());
    }

    #[test]
    fn rejects_bad_envelopes_duplicates_and_other_devices() {
        for (key, value) in [
            ("events", json!([])),
            ("events", json!([usage(), usage()])),
            ("schema_version", json!(2)),
            ("collector_version", json!("")),
            ("batch_id", json!("a/b")),
            ("device_id", json!("bogus")),
            ("content", Value::Null),
        ] {
            let mut wire = envelope(json!([usage()]));
            wire[key] = value;
            assert!(parse(wire).is_err(), "{key}");
        }
        let mut event = usage();
        event["device_id"] = json!(Uuid::new_v4());
        assert!(matches!(
            parse(envelope(json!([event]))),
            Err(Error(StatusCode::FORBIDDEN, _))
        ));
    }

    #[test]
    fn event_count_is_bounded_during_decode() {
        let mut events: Vec<_> = (0..MAX_EVENTS)
            .map(|n| json!({"event_id": n.to_string(), "revision": 1, "deleted": true}))
            .collect();
        assert!(parse(envelope(json!(events))).is_ok());
        events.push(usage());
        assert!(serde_json::from_value::<Batch>(envelope(json!(events))).is_err());
    }

    #[test]
    fn accepts_only_exact_retirements() {
        for event in [
            json!(["a", 1, true]),
            json!({"event_id":"a", "revision":1, "deleted":true, "model":null}),
            json!({"event_id":"a", "revision":1, "deleted":false}),
            json!({"event_id":"a", "revision":0, "deleted":true}),
            json!({"event_id":"a", "revision":1}),
        ] {
            assert!(parse(envelope(json!([event]))).is_err());
        }
    }

    #[test]
    fn rejects_invalid_values_and_private_fields() {
        for (key, value) in [
            ("deleted", json!(false)),
            ("revision", json!(-1)),
            ("event_id", json!("")),
            ("occurred_at", json!("2026-02-31T02:03:04Z")),
            ("occurred_at", json!("2026-01-02T03:04:05")),
            ("input_tokens", json!(i64::MAX)),
            ("output_tokens", json!(1.5)),
            ("cached_input_tokens", json!(-1)),
            ("reasoning_output_tokens", Value::Null),
            ("total_tokens", json!(0)),
            ("uncached_input_tokens", json!(5)),
            ("non_reasoning_output_tokens", json!(3)),
            ("cache_hit_ratio", json!(0.9)),
            ("cost_pico", json!(-1)),
            ("currency", json!("1")),
            ("repair", json!(2)),
            ("depth", json!(-1)),
            ("is_subagent", json!(true)),
            ("confidence", json!("certain")),
            ("account_id", Value::Null),
            ("prompt", Value::Null),
            ("actual_charge", Value::Null),
            ("model", json!({"other": null})),
            ("runtime", json!("a/b")),
            ("project", json!("../relative")),
            ("repository", json!("https://example.test/team/repo")),
            ("repository", json!("C:/private")),
        ] {
            let mut event = usage();
            event[key] = value;
            assert!(parse(envelope(json!([event]))).is_err(), "{key}");
        }
        for value in [
            "test@example.test",
            "Bearer value",
            "sk-fake",
            "rvt_live_fake",
            "/fake",
            "~fake",
            "a\\b",
            "a\nb",
            "a/home/example",
            "a/Users/example",
            &"x".repeat(1025),
        ] {
            for field in ["application", "project", "repository"] {
                let mut event = usage();
                event[field] = json!(value);
                assert!(parse(envelope(json!([event]))).is_err(), "{field}");
            }
        }
    }
}
