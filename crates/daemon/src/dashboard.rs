use std::convert::Infallible;
use std::fs::File;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval_at, timeout};

use crate::engine::{Engine, Message};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DashboardConfig {
    listen: SocketAddr,
    token_file: PathBuf,
}

pub(crate) struct Dashboard {
    pub listen: SocketAddr,
    token: [u8; 64],
}

impl Dashboard {
    pub fn load(config: DashboardConfig, config_file: &Path) -> io::Result<Self> {
        if !config.listen.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "dashboard requires a loopback address",
            ));
        }
        let parent = config_file.parent().unwrap_or_else(|| Path::new("."));
        let token_file = File::open(parent.join(config.token_file))?;
        let metadata = token_file.metadata()?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "dashboard token file requires private permissions (0600)",
            ));
        }
        let mut input = Vec::with_capacity(67);
        token_file.take(67).read_to_end(&mut input)?;
        let value = input.strip_suffix(b"\n").unwrap_or(&input);
        let token = value
            .try_into()
            .ok()
            .filter(|token: &[u8; 64]| token.iter().all(u8::is_ascii_hexdigit))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "dashboard token must contain 64 hexadecimal characters",
                )
            })?;
        Ok(Self {
            listen: config.listen,
            token,
        })
    }

    pub async fn serve(
        self,
        listener: TcpListener,
        address: SocketAddr,
        engine: Arc<Engine>,
        mut shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let authority = if address.port() == 80 {
            match address {
                SocketAddr::V4(addr) => addr.ip().to_string(),
                SocketAddr::V6(addr) => format!("[{}]", addr.ip()),
            }
        } else {
            address.to_string()
        };
        let origin = format!("http://{authority}");
        let state = Arc::new(Web {
            authority,
            origin,
            token: self.token,
            engine,
        });
        let mut connections = JoinSet::new();
        let period = Duration::from_secs(5);
        let mut sampling = interval_at(Instant::now() + period, period);
        sampling.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                _ = sampling.tick() => state.engine.sample_activity(),
                _ = connections.join_next(), if !connections.is_empty() => {}
                incoming = listener.accept(), if connections.len() < 12 => {
                    let (stream, _) = incoming?;
                    let state = Arc::clone(&state);
                    connections.spawn(async move {
                        let mut http = http1::Builder::new();
                        http.keep_alive(false).timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(3)).max_buf_size(8 * 1024);
                        let handle = http.serve_connection(TokioIo::new(stream), service_fn(|request| async {
                            Ok::<_, Infallible>(state.handle(request).await)
                        }));
                        let _ = timeout(Duration::from_secs(6), handle).await;
                    });
                }
            }
        }
    }
}

struct Web {
    authority: String,
    origin: String,
    token: [u8; 64],
    engine: Arc<Engine>,
}

impl Web {
    async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let host = request.headers().get(HOST);
        if host.is_none_or(|host| host.as_bytes() != self.authority.as_bytes())
            || request.headers().get_all(HOST).iter().count() != 1
            || request.uri().authority().is_some()
        {
            return message(
                StatusCode::FORBIDDEN,
                "Dashboard requires its local address",
            );
        }
        if request.method() != Method::GET {
            let mut response = message(StatusCode::METHOD_NOT_ALLOWED, "Read-only dashboard");
            response
                .headers_mut()
                .insert("allow", hyper::header::HeaderValue::from_static("GET"));
            return response;
        }

        let (content_type, bytes) = match request.uri().path() {
            "/" => (
                "text/html; charset=utf-8",
                include_bytes!("../web/index.html").as_slice(),
            ),
            "/style.css" => (
                "text/css; charset=utf-8",
                include_bytes!("../web/style.css").as_slice(),
            ),
            "/app.js" => (
                "text/javascript; charset=utf-8",
                include_bytes!("../web/app.js").as_slice(),
            ),
            "/icon.svg" => (
                "image/svg+xml",
                include_bytes!("../web/icon.svg").as_slice(),
            ),
            "/api/status" => {
                let headers = request.headers();
                let wrong_origin = headers
                    .get(ORIGIN)
                    .is_some_and(|origin| origin.as_bytes() != self.origin.as_bytes())
                    || headers
                        .get("sec-fetch-site")
                        .is_some_and(|site| site == "cross-site" || site == "same-site");
                if wrong_origin {
                    return message(StatusCode::FORBIDDEN, "Dashboard API is same-origin");
                }
                let authorized = headers
                    .get(AUTHORIZATION)
                    .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
                    .is_some_and(|value| bool::from(value.ct_eq(self.token.as_slice())));
                if !authorized {
                    return response(
                        StatusCode::UNAUTHORIZED,
                        "application/json",
                        Bytes::from_static(br#"{"error":"dashboard token required"}"#),
                    );
                }
                let (reply, receive) = oneshot::channel();
                if self.engine.queue.try_send(Message::Snapshot(reply)).is_ok()
                    && let Ok(Ok(data)) = timeout(Duration::from_secs(2), receive).await
                {
                    return response(StatusCode::OK, "application/json", Bytes::from(data));
                }
                return response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    Bytes::from_static(br#"{"error":"status snapshot unavailable"}"#),
                );
            }
            _ => return message(StatusCode::NOT_FOUND, "Not found"),
        };
        response(StatusCode::OK, content_type, Bytes::from_static(bytes))
    }
}

fn message(status: StatusCode, text: &'static str) -> Response<Full<Bytes>> {
    response(
        status,
        "text/plain; charset=utf-8",
        Bytes::from_static(text.as_bytes()),
    )
}

fn response(status: StatusCode, content_type: &'static str, body: Bytes) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .header(CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("cross-origin-resource-policy", "same-origin")
        .header("content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        .body(Full::new(body))
        .expect("static dashboard response")
}
