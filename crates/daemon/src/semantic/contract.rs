//! Closed JSON schemas for explicitly configured route directions.
use super::{Decisions, MAX_BODY, valid_key};
use blackwall_event::Violation;
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, Visitor},
};
use serde_json::Value;
use std::collections::BTreeMap;

const MAX_NODES: usize = 64;
const MAX_DEPTH: usize = 8;

pub(super) struct Fields(BTreeMap<String, Field>);

// A duplicate definition must not silently replace an earlier requirement.
impl<'de> Deserialize<'de> for Fields {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FieldsVisitor;
        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = Fields;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a map of unique field definitions")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Fields, A::Error> {
                let mut fields = BTreeMap::new();
                while let Some((key, field)) = input.next_entry::<String, Field>()? {
                    if fields.len() >= MAX_NODES || !valid_key(&key) {
                        return Err(de::Error::custom("invalid field name or too many fields"));
                    }
                    if fields.insert(key, field).is_some() {
                        return Err(de::Error::custom("duplicate field definition"));
                    }
                }
                Ok(Fields(fields))
            }
        }
        deserializer.deserialize_map(FieldsVisitor)
    }
}

#[derive(Deserialize, Copy, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    String,
    Integer,
    Number,
    Boolean,
    Array,
    Object,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    #[serde(rename = "type")]
    kind: Kind,
    #[serde(default)]
    required: bool,
    max_length: Option<usize>,
    max_items: Option<usize>,
    fields: Option<Fields>,
    items: Option<Box<Field>>,
}

impl Fields {
    pub(super) fn valid(&self, forbidden: &[String]) -> bool {
        let mut remaining = MAX_NODES;
        self.validate(forbidden, 1, &mut remaining)
    }

    fn validate(&self, forbidden: &[String], depth: usize, remaining: &mut usize) -> bool {
        self.0.iter().all(|(name, field)| {
            !forbidden.iter().any(|f| f.eq_ignore_ascii_case(name))
                && field.valid(forbidden, depth, remaining)
        })
    }

    pub(super) fn required_string(&self, key: &str) -> bool {
        self.required_kind(key) == Some(Kind::String)
    }

    fn required_kind(&self, key: &str) -> Option<Kind> {
        self.0.get(key).filter(|f| f.required).map(|f| f.kind)
    }

    pub(super) fn check(&self, value: &Value) -> Result<(), Violation> {
        let map = value.as_object().ok_or(Violation::InvalidDocument)?;
        for (key, value) in map {
            let field = self.0.get(key).ok_or(Violation::ForbiddenField)?;
            field.check(value)?;
        }
        if self
            .0
            .iter()
            .any(|(name, f)| f.required && !map.contains_key(name))
        {
            return Err(Violation::InvalidDocument);
        }
        Ok(())
    }
}

impl Field {
    fn valid(&self, forbidden: &[String], depth: usize, remaining: &mut usize) -> bool {
        if depth > MAX_DEPTH || *remaining == 0 {
            return false;
        }
        *remaining -= 1;
        let bounded = |n: usize| (1..=MAX_BODY as usize).contains(&n);
        self.max_length
            .is_none_or(|n| self.kind == Kind::String && bounded(n))
            && self
                .max_items
                .is_none_or(|n| self.kind == Kind::Array && bounded(n))
            && (self.kind == Kind::Object) == self.fields.is_some()
            && (self.kind == Kind::Array) == self.items.is_some()
            && self
                .fields
                .as_ref()
                .is_none_or(|fields| fields.validate(forbidden, depth + 1, remaining))
            && self
                .items
                .as_ref()
                .is_none_or(|item| !item.required && item.valid(forbidden, depth + 1, remaining))
    }

    fn check(&self, value: &Value) -> Result<(), Violation> {
        let valid = match self.kind {
            Kind::String => value
                .as_str()
                .is_some_and(|s| self.max_length.is_none_or(|n| s.len() <= n)),
            Kind::Integer => value.is_i64() || value.is_u64(),
            Kind::Number => value.is_number(),
            Kind::Boolean => value.is_boolean(),
            Kind::Object => {
                return self
                    .fields
                    .as_ref()
                    .ok_or(Violation::InvalidDocument)?
                    .check(value);
            }
            Kind::Array => {
                let values = value.as_array().ok_or(Violation::InvalidDocument)?;
                if self.max_items.is_some_and(|n| values.len() > n) {
                    return Err(Violation::InvalidDocument);
                }
                let item = self.items.as_ref().ok_or(Violation::InvalidDocument)?;
                for value in values {
                    item.check(value)?;
                }
                true
            }
        };
        if valid {
            Ok(())
        } else {
            Err(Violation::InvalidDocument)
        }
    }
}

impl Decisions {
    pub(super) fn compatible(&self, request: Option<&Fields>, response: Option<&Fields>) -> bool {
        let object = |fields: &Fields| fields.required_kind(&self.object_key);
        let valid_object =
            |fields: &Fields| matches!(object(fields), Some(Kind::Integer | Kind::String));
        request.is_none_or(valid_object)
            && response.is_none_or(|fields| {
                valid_object(fields)
                    && fields.required_kind(&self.granted_key) == Some(Kind::Boolean)
                    && request.is_none_or(|req| object(req) == object(fields))
            })
    }
}
