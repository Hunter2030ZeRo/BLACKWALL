use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};

use reqwest::{Client, Url, header::HeaderValue, redirect};
use serde::Deserialize;
use serde_json::{Value, json};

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
    format: Format,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Api {
    ChatCompletions,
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

struct Http {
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
        let timeout = Duration::from_millis(self.timeout_ms);
        let client = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .timeout(timeout)
            .pool_max_idle_per_host(3)
            .build()
            .map_err(|_| "cannot build inference client")?;
        let planner = self.planner.connect(&client)?;
        let workers = self
            .workers
            .into_iter()
            .map(|(role, profile)| Ok((role, profile.connect(&client)?)))
            .collect::<Result<_, &'static str>>()?;
        Ok(Coordinator::new(planner, workers, timeout))
    }
}

impl Profile {
    fn connect(self, client: &Client) -> Result<Backend, &'static str> {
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
        let auth = if let Some(key) = &self.api_key_env {
            if key.is_empty() || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
                return Err("invalid key environment name");
            }
            let secret =
                std::env::var(key).map_err(|_| "missing inference API key environment variable")?;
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
        payload
            .pointer(pointer)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(Failure::InvalidOutput)
    }
}

fn request_error(error: reqwest::Error) -> Failure {
    if error.is_timeout() {
        Failure::Timeout
    } else {
        Failure::Unavailable
    }
}
