use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};

use reqwest::{Client, Url, header::HeaderValue, redirect};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::{Backend, Completion, Coordinator, Failure, Prompt, Provider, Role};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    planner: Profile,
    #[serde(default)]
    workers: BTreeMap<Role, Profile>,
    pub timeout_ms: u64,
    pub interval_ms: u64,
    #[serde(default)]
    pub allow_rate_limit: bool,
    #[serde(default)]
    pub allow_containment: bool,
    #[serde(default)]
    pub allow_session_guard: bool,
    /// Keep queue and in-flight protection, disable policy extensions.
    #[serde(default)]
    pub review_only: bool,
    /// Shared by all roles for this configuration generation, including failures.
    pub max_api_calls: Option<u64>,
    /// Compatibility for the historical pressure-only experiment.
    #[serde(default)]
    pub review_pressure: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    api: Api,
    #[serde(deserialize_with = "endpoint")]
    endpoint: Url,
    model: String,
    #[serde(default)]
    api_key_env: Option<String>,
    #[serde(default)]
    api_key_secret: Option<String>,
    #[serde(default)]
    format: Format,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Api {
    ChatCompletions,
    Responses,
    Ollama,
}

fn endpoint<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Url, D::Error> {
    Url::parse(&String::deserialize(input)?).map_err(serde::de::Error::custom)
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Format {
    #[default]
    Schema,
    Json,
    Prompt,
}

#[derive(Default, Serialize)]
struct Counters {
    calls: AtomicU64,
    exhausted: AtomicU64,
    metered: AtomicU64,
    input_tokens: AtomicU64,
    cached_tokens: AtomicU64,
    output_tokens: AtomicU64,
    reasoning_tokens: AtomicU64,
}

#[derive(Default, Clone)]
pub struct ApiUsage {
    counts: Arc<Counters>,
    limit: Option<u64>,
}

impl Serialize for ApiUsage {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.counts.serialize(s)
    }
}

impl ApiUsage {
    fn reserve(&self) -> Result<(), Failure> {
        self.counts
            .calls
            .try_update(Relaxed, Relaxed, |n| {
                (n < self.limit.unwrap_or(u64::MAX)).then(|| n + 1)
            })
            .map(|_| ())
            .map_err(|_| {
                self.counts.exhausted.fetch_add(1, Relaxed);
                Failure::Unavailable
            })
    }

    fn record(&self, usage: &Value) {
        let (Some(input), Some(output)) = (
            usage["input_tokens"].as_u64(),
            usage["output_tokens"].as_u64(),
        ) else {
            return;
        };
        let c = &self.counts;
        c.input_tokens.fetch_add(input, Relaxed);
        c.output_tokens.fetch_add(output, Relaxed);
        c.cached_tokens.fetch_add(
            usage["input_tokens_details"]["cached_tokens"]
                .as_u64()
                .unwrap_or(0),
            Relaxed,
        );
        c.reasoning_tokens.fetch_add(
            usage["output_tokens_details"]["reasoning_tokens"]
                .as_u64()
                .unwrap_or(0),
            Relaxed,
        );
        c.metered.fetch_add(1, Relaxed);
    }
}

impl Coordinator {
    pub fn api_usage(&self) -> ApiUsage {
        self.usage.clone()
    }
}

struct Http {
    usage: ApiUsage,
    client: Client,
    profile: Profile,
    auth: Option<HeaderValue>,
}

impl Config {
    pub fn build(self) -> Result<Coordinator, &'static str> {
        if !(250..=300_000).contains(&self.timeout_ms)
            || !(1000..=3_600_000).contains(&self.interval_ms)
        {
            return Err("cerebral requires timeout_ms 250..300000 and interval_ms 1000..3600000");
        }
        if self.review_only
            && (!self.allow_session_guard || self.allow_rate_limit || self.allow_containment)
        {
            return Err(
                "review_only requires session guards without rate or containment authority",
            );
        }
        if self.max_api_calls == Some(0) {
            return Err("max_api_calls must be positive");
        }
        let usage = ApiUsage {
            limit: self.max_api_calls,
            ..Default::default()
        };
        let timeout = Duration::from_millis(self.timeout_ms);
        let client = Client::builder()
            .no_proxy()
            .retry(reqwest::retry::never())
            .redirect(redirect::Policy::none())
            .timeout(timeout)
            .pool_max_idle_per_host(3)
            .build()
            .map_err(|_| "cannot build inference client")?;
        let planner = self.planner.connect(&client, &usage)?;
        let workers = self
            .workers
            .into_iter()
            .map(|(role, profile)| Ok((role, profile.connect(&client, &usage)?)))
            .collect::<Result<_, &'static str>>()?;
        Ok(Coordinator {
            planner,
            workers,
            timeout,
            usage,
        })
    }
}

// A profile names one explicitly mounted Compose secret, never an arbitrary path.
fn read_secret(name: &str) -> Result<String, &'static str> {
    use std::io::Read;

    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err("invalid inference secret name");
    }
    let mut value = String::new();
    std::fs::File::open(std::path::Path::new("/run/secrets").join(name))
        .and_then(|file| file.take(8193).read_to_string(&mut value))
        .map_err(|_| "cannot read inference secret")?;
    if value.len() > 8192 {
        return Err("inference secret exceeds 8 KiB");
    }
    value.truncate(value.trim_end_matches(['\r', '\n']).len());
    Ok(value)
}

impl Profile {
    fn connect(self, client: &Client, usage: &ApiUsage) -> Result<Backend, &'static str> {
        let url = &self.endpoint;
        let local = url
            .host_str()
            .and_then(|s| s.trim_matches(['[', ']']).parse::<IpAddr>().ok())
            .is_some_and(|addr| addr.to_canonical().is_loopback());
        if !(url.scheme() == "https" || (url.scheme() == "http" && local))
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.port() == Some(0)
        {
            return Err(
                "inference requires HTTPS or numeric loopback HTTP with no URL credentials, query or fragment",
            );
        }
        if self.model.trim().is_empty()
            || self.model.len() > 160
            || self.model.chars().any(char::is_control)
        {
            return Err("invalid inference model name");
        }
        let secret = match (&self.api_key_env, &self.api_key_secret) {
            (Some(_), Some(_)) => return Err("choose either api_key_env or api_key_secret"),
            (Some(key), None) => {
                if key.is_empty() || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
                    return Err("invalid key environment name");
                }
                Some(
                    std::env::var(key)
                        .map_err(|_| "missing inference API key environment variable")?,
                )
            }
            (None, Some(name)) => Some(read_secret(name)?),
            (None, None) => None,
        };
        let auth = if let Some(secret) = secret {
            if secret.trim().is_empty() {
                return Err("empty inference API key");
            }
            let mut header = HeaderValue::from_str(&format!("Bearer {secret}"))
                .map_err(|_| "invalid inference API key")?;
            header.set_sensitive(true);
            Some(header)
        } else {
            None
        };
        Ok(Arc::new(Http {
            profile: self,
            usage: usage.clone(),
            client: client.clone(),
            auth,
        }))
    }
}

impl Provider for Http {
    fn model(&self) -> &str {
        &self.profile.model
    }
    fn generate(&self, prompt: Prompt) -> Completion<'_> {
        Box::pin(self.request(prompt))
    }
}

impl Http {
    async fn request(&self, prompt: Prompt) -> Result<String, Failure> {
        let p = &self.profile;
        let mut body = json!({"model":p.model,"stream":false,"messages":[
            {"role":"system","content":prompt.instruction},
            {"role":"user","content":prompt.context.to_string()}
        ]});
        let pointer = match p.api {
            Api::ChatCompletions => {
                body["max_tokens"] = json!(384);
                match p.format {
                    Format::Schema => {
                        body["response_format"] = json!({"type":"json_schema","json_schema":{"name":"blackwall","strict":true,"schema":prompt.schema}})
                    }
                    Format::Json => body["response_format"] = json!({"type":"json_object"}),
                    Format::Prompt => {}
                }
                "/choices/0/message/content"
            }
            Api::Responses => {
                let input = body["messages"].take();
                body = json!({"model":p.model, "input":input, "store":false,
                    "reasoning":{"effort":"low"}, "max_output_tokens":1536, "service_tier":"default"});
                match p.format {
                    Format::Schema => {
                        body["text"] = json!({"format":{"type":"json_schema","name":"blackwall","strict":true,"schema":prompt.schema}})
                    }
                    Format::Json => body["text"] = json!({"format":{"type":"json_object"}}),
                    Format::Prompt => {}
                }
                if body.to_string().len() > 12_000 {
                    return Err(Failure::Oversize);
                }
                ""
            }
            Api::Ollama => {
                body["options"] = json!({"num_predict":384});
                match p.format {
                    Format::Schema => body["format"] = prompt.schema,
                    Format::Json => body["format"] = json!("json"),
                    Format::Prompt => {}
                }
                "/message/content"
            }
        };
        let mut req = self.client.post(p.endpoint.clone()).json(&body);
        if let Some(auth) = &self.auth {
            req = req.header(reqwest::header::AUTHORIZATION, auth);
        }
        self.usage.reserve()?;
        let mut response = req.send().await.map_err(request_error)?;
        if !response.status().is_success() {
            return Err(Failure::Unavailable);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(request_error)? {
            if bytes.len() + chunk.len() > 65536 {
                return Err(Failure::Oversize);
            }
            bytes.extend_from_slice(&chunk);
        }
        let payload: Value = serde_json::from_slice(&bytes).map_err(|_| Failure::InvalidOutput)?;
        if matches!(p.api, Api::Responses) {
            self.usage.record(&payload["usage"]);
            return response_text(&payload);
        }
        payload
            .pointer(pointer)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(Failure::InvalidOutput)
    }
}

fn response_text(payload: &Value) -> Result<String, Failure> {
    if payload["status"] != "completed" {
        return Err(Failure::InvalidOutput);
    }
    let mut answer = None;
    for item in payload["output"].as_array().ok_or(Failure::InvalidOutput)? {
        if item["type"] == "reasoning" {
            continue;
        }
        if item["type"] != "message" || item["role"] != "assistant" || answer.is_some() {
            return Err(Failure::InvalidOutput);
        }
        let [part] = item["content"]
            .as_array()
            .ok_or(Failure::InvalidOutput)?
            .as_slice()
        else {
            return Err(Failure::InvalidOutput);
        };
        if part["type"] != "output_text" {
            return Err(Failure::InvalidOutput);
        }
        answer = part["text"].as_str();
        if answer.is_none() {
            return Err(Failure::InvalidOutput);
        }
    }
    answer.map(str::to_owned).ok_or(Failure::InvalidOutput)
}

fn request_error(error: reqwest::Error) -> Failure {
    if error.is_timeout() {
        Failure::Timeout
    } else {
        Failure::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_budget_is_shared_even_when_an_api_call_fails() {
        let budget = ApiUsage {
            limit: Some(2),
            ..Default::default()
        };
        let worker = budget.clone();
        budget.reserve().unwrap();
        worker.reserve().unwrap();
        assert_eq!(worker.reserve(), Err(Failure::Unavailable));
        worker.record(&json!({"input_tokens":9,"output_tokens":4,
            "input_tokens_details":{"cached_tokens":2},"output_tokens_details":{"reasoning_tokens":3}}));
        assert_eq!(
            serde_json::to_value(&budget).unwrap(),
            json!({"calls":2,"metered":1,
            "exhausted":1,"input_tokens":9,"cached_tokens":2,"output_tokens":4,"reasoning_tokens":3})
        );
    }

    #[test]
    fn responses_require_one_complete_assistant_answer() {
        let mut response = json!({"status":"completed","output":[{"type":"reasoning"},
          {"type":"message","role":"assistant","content":[{"type":"output_text","text":"{}"}]}]});
        assert_eq!(response_text(&response).unwrap(), "{}");
        response["status"] = json!("incomplete");
        assert!(response_text(&response).is_err());
        response["status"] = json!("completed");
        response["output"][1]["content"][0]["type"] = json!("refusal");
        assert!(response_text(&response).is_err());
        response["output"][1]["content"][0]["type"] = json!("output_text");
        let duplicate = response["output"][1].clone();
        response["output"].as_array_mut().unwrap().push(duplicate);
        assert!(response_text(&response).is_err());
    }

    #[test]
    fn secret_names_cannot_select_host_paths_or_override_an_environment_key() {
        for name in ["", "..", "/etc/shadow", "a/b", "x\ny"] {
            assert_eq!(
                read_secret(name).unwrap_err(),
                "invalid inference secret name"
            );
        }
        let profile: Profile = serde_json::from_value(json!({
            "api": "chat_completions", "endpoint": "https://inference.example/v1/chat/completions",
            "model": "test", "api_key_env": "TEST_KEY", "api_key_secret": "test_key"
        }))
        .unwrap();
        assert!(matches!(
            profile.connect(&Client::new(), &ApiUsage::default()),
            Err("choose either api_key_env or api_key_secret")
        ));
    }
}
