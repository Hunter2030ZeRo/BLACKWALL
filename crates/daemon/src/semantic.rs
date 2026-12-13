//! Only bounded JSON objects are inspected. Keep body values out of events.
mod contract;

use blackwall_event::Violation;
use blackwall_reflex::sequence::{Object, Shape};
use contract::Fields;
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::Value;
use std::hash::{BuildHasher, RandomState};

pub const MAX_BODY: u64 = 32 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Read,
    Write,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workflow {
    pub flow: u8,
    pub step: u8,
    key_field: String,
    pub max_in_flight: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    pub workflow: Option<Workflow>,
    operation: Option<Operation>,
    request_fields: Option<Fields>,
    response_fields: Option<Fields>,
    error_fields: Option<Fields>,
    #[serde(default)]
    pub forbid_request: Vec<String>,
    #[serde(default)]
    pub forbid_response: Vec<String>,
    pub decisions: Option<Decisions>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decisions {
    object_key: String,
    granted_key: String,
}

fn valid_key(name: &str) -> bool {
    (1..=64).contains(&name.len()) && !name.chars().any(char::is_control)
}

impl Rules {
    pub fn is_read(&self) -> bool {
        matches!(self.operation, Some(Operation::Read))
    }

    pub fn is_write(&self) -> bool {
        matches!(self.operation, Some(Operation::Write))
    }

    pub fn valid(&self) -> bool {
        let fields = self.forbid_request.iter().chain(&self.forbid_response);
        let n = fields.clone().count();
        (self.enabled(false) || self.enabled(true))
            && self.workflow.as_ref().is_none_or(|w| {
                self.is_write()
                    && w.flow < 8
                    && (w.step as usize) < blackwall_reflex::workflow::MAX_STEPS
                    && (1..=4096).contains(&w.max_in_flight)
                    && self.decisions.as_ref().is_some_and(|d| {
                        w.key_field != d.object_key && w.key_field != d.granted_key
                    })
                    && self
                        .request_fields
                        .as_ref()
                        .is_some_and(|f| f.required_string(&w.key_field))
                    && self
                        .response_fields
                        .as_ref()
                        .is_some_and(|f| f.required_string(&w.key_field))
            })
            && n <= 32
            && fields.into_iter().all(|f| valid_key(f))
            && self
                .request_fields
                .as_ref()
                .is_none_or(|s| s.valid(&self.forbid_request))
            && self
                .response_fields
                .as_ref()
                .is_none_or(|s| s.valid(&self.forbid_response))
            && self
                .error_fields
                .as_ref()
                .is_none_or(|s| self.enabled(true) && s.valid(&self.forbid_response))
            && self.decisions.as_ref().is_none_or(|d| {
                valid_key(&d.object_key)
                    && valid_key(&d.granted_key)
                    && d.object_key != d.granted_key
                    && d.compatible(self.request_fields.as_ref(), self.response_fields.as_ref())
                    && !self
                        .forbid_request
                        .iter()
                        .chain(&self.forbid_response)
                        .any(|f| f.eq_ignore_ascii_case(&d.object_key))
                    && !self
                        .forbid_response
                        .iter()
                        .any(|f| f.eq_ignore_ascii_case(&d.granted_key))
            })
    }

    // A flow describes exactly one immutable chain, not a set of aliases.
    // Require a common object representation and idempotency field across steps.
    pub fn compatible_flow(&self, other: &Self) -> bool {
        let identity = |r: &Self| {
            let key = &r.decisions.as_ref()?.object_key;
            Some(r.request_fields.as_ref()?.required_string(key))
        };
        self.workflow.as_ref().map(|w| &w.key_field)
            == other.workflow.as_ref().map(|w| &w.key_field)
            && self.decisions.as_ref().map(|d| &d.object_key)
                == other.decisions.as_ref().map(|d| &d.object_key)
            && identity(self) == identity(other)
    }

    pub fn enabled(&self, response: bool) -> bool {
        self.decisions.is_some()
            || if response {
                self.response_fields.is_some() || !self.forbid_response.is_empty()
            } else {
                self.request_fields.is_some() || !self.forbid_request.is_empty()
            }
    }

    pub fn inspect(
        &self,
        bytes: &[u8],
        response: bool,
        hash: &RandomState,
        requested: Option<&Inspection>,
        success: bool,
    ) -> Result<Inspection, Violation> {
        let Strict(doc) = serde_json::from_slice(bytes).map_err(|_| Violation::InvalidDocument)?;
        if !doc.is_object() {
            return Err(Violation::InvalidDocument);
        }
        let keys = if response {
            &self.forbid_response
        } else {
            &self.forbid_request
        };
        if !keys.is_empty() && forbidden(&doc, keys) {
            return Err(Violation::ForbiddenField);
        }
        if response
            && !success
            && let Some(fields) = &self.error_fields
        {
            fields.check(&doc)?;
            return Ok(Inspection::default());
        }
        if let Some(fields) = if response {
            &self.response_fields
        } else {
            &self.request_fields
        } {
            fields.check(&doc)?;
        }
        let Some(d) = &self.decisions else {
            return Ok(Inspection::default());
        };
        let target = match doc.get(&d.object_key) {
            Some(Value::String(s)) if (1..=256).contains(&s.len()) => Object {
                id: hash.hash_one((0_u8, s)),
                family: family(hash, s),
                shape: if s.bytes().all(|b| b.is_ascii_digit()) {
                    Shape::Digits
                } else if s.chars().all(char::is_alphabetic) {
                    Shape::Letters
                } else if s.chars().any(char::is_alphabetic)
                    && s.bytes().any(|b| b.is_ascii_digit())
                {
                    Shape::Mixed
                } else {
                    Shape::Other
                },
            },
            Some(Value::Number(n)) if n.is_i64() || n.is_u64() => Object {
                id: hash.hash_one((1_u8, n)),
                shape: Shape::Integer,
                family: None,
            },
            _ => return Err(Violation::InvalidDocument),
        };
        if response && requested.and_then(|r| r.target) != Some(target) {
            return Err(Violation::ResourceMismatch);
        }
        let granted = if response {
            Some(
                doc.get(&d.granted_key)
                    .and_then(Value::as_bool)
                    .ok_or(Violation::InvalidDocument)?,
            )
        } else {
            None
        };
        if response && !success {
            // Legacy routes still validate their paired error envelope.
            return Ok(Inspection::default());
        }
        let proof = if let Some(workflow) = &self.workflow {
            let key = doc
                .get(&workflow.key_field)
                .and_then(Value::as_str)
                .filter(|s| (1..=128).contains(&s.len()) && !s.trim().is_empty())
                .ok_or(Violation::InvalidDocument)?;
            let key = hash.hash_one((3_u8, key));
            if response {
                if requested.and_then(|r| r.proof).map(|p| p.key) != Some(key) {
                    return Err(Violation::ResourceMismatch);
                }
                None
            } else {
                // Hash the parsed JSON tree so whitespace and map order do not
                // turn an identical retry into a conflicting request.
                Some(Proof {
                    key,
                    payload: hash.hash_one((4_u8, &doc)),
                })
            }
        } else {
            None
        };
        Ok(Inspection {
            proof,
            target: Some(target),
            granted,
        })
    }
}

// A delimited numeric component can distinguish structured namespaces. Never
// infer permissions, keep the prefix, or treat arbitrary digit strings as a family.
fn family(hash: &RandomState, value: &str) -> Option<u64> {
    let prefix = value.trim_end_matches(|ch: char| ch.is_ascii_digit());
    (prefix.len() < value.len()
        && prefix.ends_with(['-', '_', '/', ':', '.'])
        && prefix.chars().any(char::is_alphabetic))
    .then(|| hash.hash_one((2_u8, prefix)))
}

#[derive(Clone, Copy)]
pub struct Proof {
    pub key: u64,
    pub payload: u64,
}

#[derive(Default)]
pub struct Inspection {
    pub proof: Option<Proof>,
    pub target: Option<Object>,
    pub granted: Option<bool>,
}

fn forbidden(value: &Value, keys: &[String]) -> bool {
    match value {
        Value::Object(m) => m
            .iter()
            .any(|(k, v)| keys.iter().any(|key| key.eq_ignore_ascii_case(k)) || forbidden(v, keys)),
        Value::Array(a) => a.iter().any(|v| forbidden(v, keys)),
        _ => false,
    }
}

// Reject duplicate keys at every level instead of guessing upstream precedence.
// Forward original bytes. The parsed document exists only during inspection.
struct Strict(Value);
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor)
    }
}
struct JsonVisitor;
impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Strict;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unique JSON keys")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Strict, A::Error> {
        let mut map = serde_json::Map::new();
        while let Some((key, Strict(value))) = input.next_entry::<String, Strict>()? {
            if map.insert(key, value).is_some() {
                return Err(de::Error::custom("duplicate key"));
            }
        }
        Ok(Strict(Value::Object(map)))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Strict, A::Error> {
        let mut values = Vec::new();
        while let Some(Strict(v)) = input.next_element()? {
            values.push(v);
        }
        Ok(Strict(Value::Array(values)))
    }
    fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_unit<E>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rules(config: Value) -> Rules {
        let rules: Rules = serde_json::from_value(config).unwrap();
        assert!(rules.valid());
        rules
    }

    #[test]
    fn closed_schema_checks_nested_names_types_and_bounds() {
        let rules = rules(json!({
            "operation": "write",
            "request_fields": {
                "name": {"type":"string","max_length":3,"required":true},
                "items": {"type":"array","max_items":1,"items":{
                    "type":"object","fields":{
                        "id":{"type":"integer","required":true},
                        "score":{"type":"number"}
                    }
                }}
            }
        }));
        assert!(rules.is_write() && !rules.is_read());
        assert!(rules.enabled(false) && !rules.enabled(true));
        let hash = RandomState::new();
        let inspect = |doc: &str| {
            rules
                .inspect(doc.as_bytes(), false, &hash, None, true)
                .map(|_| ())
        };
        assert_eq!(inspect(r#"{"name":"가"}"#), Ok(()));
        assert_eq!(
            inspect(r#"{"name":"abc","items":[{"id":2,"score":1.5}]}"#),
            Ok(())
        );
        for doc in [
            r#"{"name":"ab","extra":3}"#,
            r#"{"Name":"ab"}"#,
            r#"{"name":"a","items":[{"id":2,"extra":false}]}"#,
        ] {
            assert_eq!(inspect(doc), Err(Violation::ForbiddenField));
        }
        for doc in [
            r#"{}"#,
            r#"{"name":null}"#,
            r#"{"name":"가a"}"#,
            r#"{"name":"a","items":[{}]}"#,
            r#"{"name":"a","items":[{"id":1},{"id":2}]}"#,
            r#"{"name":"a","items":[{"id":1,"id":2}]}"#,
            r#"{"name":"a","items":[{"id":1.5}]}"#,
            r#"{"name":"a","items":[{"id":1,"score":"1"}]}"#,
            r#"{"name":"a","items":[1]}"#,
        ] {
            assert_eq!(inspect(doc), Err(Violation::InvalidDocument));
        }
    }

    #[test]
    fn only_successes_are_paired_when_errors_have_a_schema() {
        let rules = rules(json!({
            "operation":"read",
            "decisions":{"object_key":"id","granted_key":"ok"},
            "request_fields":{"id":{"type":"integer","required":true}},
            "response_fields":{"id":{"type":"integer","required":true},"ok":{"type":"boolean","required":true}},
            "error_fields":{"reason":{"type":"string","required":true}}
        }));
        assert!(rules.is_read() && !rules.is_write());
        let hash = RandomState::new();
        let target = rules
            .inspect(br#"{"id":1}"#, false, &hash, None, true)
            .unwrap();
        let response =
            |doc: &str, success| rules.inspect(doc.as_bytes(), true, &hash, Some(&target), success);
        let ok = response(r#"{"id":1,"ok":false}"#, true).unwrap();
        assert_eq!(ok.granted, Some(false));
        assert_eq!(
            response(r#"{"id":2,"ok":true}"#, true).err(),
            Some(Violation::ResourceMismatch)
        );
        assert_eq!(
            response(r#"{"id":1,"ok":true}"#, false).err(),
            Some(Violation::ForbiddenField)
        );
        assert_eq!(
            response(r#"{"reason":"busy"}"#, true).err(),
            Some(Violation::ForbiddenField)
        );
        let error = response(r#"{"reason":"busy"}"#, false).unwrap();
        assert!(error.target.is_none() && error.granted.is_none());
    }

    #[test]
    fn legacy_routes_keep_pairing_and_recursive_forbids() {
        let rules = rules(json!({
            "decisions":{"object_key":"id","granted_key":"ok"},
            "forbid_response":["internal"]
        }));
        assert!(!rules.is_read() && !rules.is_write());
        let hash = RandomState::new();
        let target = rules
            .inspect(br#"{"id":"a"}"#, false, &hash, None, true)
            .unwrap();
        let error = |doc: &str| rules.inspect(doc.as_bytes(), true, &hash, Some(&target), false);
        assert_eq!(
            error(r#"{"id":"a","ok":false,"nested":[{"Internal":1}]}"#).err(),
            Some(Violation::ForbiddenField)
        );
        assert_eq!(
            error(r#"{"id":"b","ok":false}"#).err(),
            Some(Violation::ResourceMismatch)
        );
        assert!(error(r#"{"id":"a","ok":true}"#).unwrap().granted.is_none());
    }

    #[test]
    fn invalid_schema_configuration_cannot_start() {
        assert!(
            serde_json::from_str::<Rules>(
                r#"{"request_fields":{"a":{"type":"number"},"a":{"type":"string"}}}"#
            )
            .is_err()
        );
        let decisions = json!({"object_key":"id","granted_key":"ok"});
        let mut nested = json!({"type":"number"});
        for _ in 0..8 {
            nested = json!({"type":"array","items":nested});
        }
        for config in [
            json!({"operation":"read"}),
            json!({"operation":"other","request_fields":{}}),
            json!({"request_fields":{"a":{"type":"string","max_items":1}}}),
            json!({"request_fields":{"a":{"type":"string","max_length":0}}}),
            json!({"request_fields":{"a":{"type":"array","max_items":3}}}),
            json!({"request_fields":{"a":{"type":"object"}}}),
            json!({"request_fields":{"a":nested}}),
            json!({"request_fields":{"a":{"type":"object","fields":{"b":{"type":"boolean"}}}},"forbid_request":["B"]}),
            json!({"request_fields":{"id":{"type":"string"}},"decisions":decisions}),
            json!({"response_fields":{"id":{"type":"integer","required":true}},"decisions":decisions}),
            json!({"request_fields":{"id":{"type":"string","required":true}},
                   "response_fields":{"id":{"type":"integer","required":true},"ok":{"type":"boolean","required":true}},
                   "decisions":decisions}),
        ] {
            assert!(
                !serde_json::from_value::<Rules>(config.clone()).is_ok_and(|r| r.valid()),
                "{config}"
            );
        }
    }
}
