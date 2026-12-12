//! Only bounded JSON objects are inspected. Keep body values out of events.
use blackwall_event::Violation;
use blackwall_reflex::sequence::{Object, Shape};
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::Value;
use std::hash::{BuildHasher, RandomState};

pub const MAX_BODY: u64 = 32 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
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

impl Rules {
    pub fn valid(&self) -> bool {
        let key = |v: &str| (1..=64).contains(&v.len()) && !v.chars().any(char::is_control);
        let fields = self.forbid_request.iter().chain(&self.forbid_response);
        let n = fields.clone().count();
        (n > 0 || self.decisions.is_some())
            && n <= 32
            && fields.into_iter().all(|f| key(f))
            && self.decisions.as_ref().is_none_or(|d| {
                key(&d.object_key)
                    && key(&d.granted_key)
                    && d.object_key != d.granted_key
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

    pub fn enabled(&self, response: bool) -> bool {
        self.decisions.is_some()
            || if response {
                !self.forbid_response.is_empty()
            } else {
                !self.forbid_request.is_empty()
            }
    }

    pub fn inspect(
        &self,
        bytes: &[u8],
        response: bool,
        hash: &RandomState,
        requested: Option<Object>,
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
        if forbidden(&doc, keys) {
            return Err(Violation::ForbiddenField);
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
        if response && requested != Some(target) {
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
        Ok(Inspection {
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

#[derive(Default)]
pub struct Inspection {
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
// Unused non-integer scalars are represented as null. Forward original bytes.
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
    fn visit_f64<E>(self, _: f64) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }
    fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_unit<E>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }
}
