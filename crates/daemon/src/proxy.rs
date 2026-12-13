use crate::semantic::{self, Inspection};
use blackwall_reflex::Flow;
use hyper::header::{AUTHORIZATION, CONTENT_ENCODING};
use std::convert::Infallible;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use blackwall_event::{ContractViolation, SystemIntegrity, Violation};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{
    CACHE_CONTROL, CONNECTION, CONTENT_TYPE, EXPECT, HOST, HeaderMap, HeaderName, HeaderValue,
    RETRY_AFTER, TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use hyper::http::uri::{Authority, PathAndQuery, Scheme};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use crate::config::Limits;
use crate::engine::Engine;
use crate::notice::{self, Evidence, Outcome};

type ProxyBody = UnsyncBoxBody<Bytes, hyper::Error>;

pub(crate) struct Proxy {
    engine: Arc<Engine>,
    authority: Authority,
    host: HeaderValue,
    client: Client<HttpConnector, ProxyBody>,
    hash: RandomState,
    upstream_timeout: Duration,
    request_timeout: Duration,
}

impl Proxy {
    pub fn new(
        engine: Arc<Engine>,
        upstream: SocketAddr,
        upstream_host: Option<Authority>,
        limits: &Limits,
    ) -> crate::Result<Self> {
        let endpoint = upstream.to_string();
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(Duration::from_secs(2)));
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(limits.max_connections.min(16))
            .http1_max_buf_size(32 * 1024)
            .build(connector);
        Ok(Self {
            engine,
            hash: RandomState::new(),
            authority: endpoint.parse()?,
            host: HeaderValue::from_str(
                upstream_host.as_ref().map_or(&endpoint, Authority::as_str),
            )?,
            client,
            upstream_timeout: limits.upstream_header_timeout(),
            request_timeout: limits.request_header_timeout(),
        })
    }

    async fn inspect(
        &self,
        route: u8,
        rules: &semantic::Rules,
        headers: &HeaderMap,
        body: Incoming,
        status: Option<StatusCode>,
        requested: Option<&Inspection>,
    ) -> Result<(ProxyBody, Inspection), Response<ProxyBody>> {
        let response = status.is_some();
        let success = status.is_none_or(|s| s.is_success());
        let enforce = self.engine.policy.reject_excess();
        let record = |violation| {
            self.engine.violation(ContractViolation {
                route,
                response,
                violation,
                blocked: enforce,
            })
        };
        let rejection = || {
            if response {
                reply(StatusCode::BAD_GATEWAY, "Invalid upstream response\n")
            } else {
                let mut denied = reply(StatusCode::BAD_REQUEST, "Invalid request document\n");
                denied
                    .headers_mut()
                    .insert(CONNECTION, HeaderValue::from_static("close"));
                denied
            }
        };
        let spec = crate::config::Contract {
            media_type: Some("application/json".into()),
            max_bytes: Some(semantic::MAX_BODY),
        };
        let invalid = if headers.contains_key(CONTENT_ENCODING) {
            Some(Violation::MediaType)
        } else {
            check(&spec, headers, body.size_hint().exact())
        };
        if let Some(v) = invalid {
            record(v);
            if enforce {
                return Err(rejection());
            }
            return Ok((DataBody(body).boxed_unsync(), Inspection::default()));
        }
        let deadline = if response {
            self.upstream_timeout
        } else {
            self.request_timeout
        };
        let Ok(Ok(collected)) = timeout(
            deadline,
            http_body_util::Limited::new(body, semantic::MAX_BODY as usize).collect(),
        )
        .await
        else {
            record(Violation::InvalidDocument);
            return Err(rejection());
        };
        let bytes = collected.to_bytes();
        let result = match rules.inspect(&bytes, response, &self.hash, requested, success) {
            Ok(info) => info,
            Err(v) => {
                record(v);
                if enforce {
                    return Err(rejection());
                }
                Inspection::default()
            }
        };
        Ok((
            Full::new(bytes)
                .map_err(|never| match never {})
                .boxed_unsync(),
            result,
        ))
    }

    async fn forward(
        &self,
        peer: IpAddr,
        flow: &Mutex<Flow>,
        mut request: Request<Incoming>,
    ) -> Response<ProxyBody> {
        let uri = request.uri();
        if request.method() == Method::CONNECT || request.headers().contains_key(UPGRADE) {
            return reply(
                StatusCode::METHOD_NOT_ALLOWED,
                "Unsupported method or upgrade\n",
            );
        }
        if uri.scheme().is_some() || uri.authority().is_some() || !uri.path().starts_with('/') {
            return reply(StatusCode::BAD_REQUEST, "An origin-form path is required\n");
        }
        let route = self.engine.route(request.method().as_str(), uri.path());
        // Validate the headers that will actually reach the next hop.
        strip_hop_headers(request.headers_mut());
        if let Some(route) = route
            && let Some(contract) = &self.engine.route_config(route).request
            && let Some(violation) = check(
                contract,
                request.headers(),
                request.body().size_hint().exact(),
            )
        {
            let blocked = self.engine.policy.reject_excess();
            self.engine.violation(ContractViolation {
                route,
                response: false,
                violation,
                blocked,
            });
            if blocked {
                let status = match violation {
                    Violation::ForbiddenField
                    | Violation::InvalidDocument
                    | Violation::ResourceMismatch => StatusCode::BAD_REQUEST,
                    Violation::MediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    Violation::UnknownLength => StatusCode::LENGTH_REQUIRED,
                    Violation::Size => StatusCode::PAYLOAD_TOO_LARGE,
                };
                return early_denial(&request, status, "Request outside service contract\n");
            }
        }
        let admission =
            self.engine
                .admit_route(peer, &mut flow.lock().expect("connection flow"), route);
        if admission.held {
            return early_denial(
                &request,
                StatusCode::SERVICE_UNAVAILABLE,
                "Temporarily unavailable\n",
            );
        }
        let hint =
            self.engine
                .notices
                .classify(peer, request.headers(), admission.suspected_automation);
        let audit = |evidence, outcome| {
            self.engine.notices.record(
                self.engine.asset,
                self.engine.now(),
                peer,
                evidence,
                outcome,
            );
        };
        if admission.rejected {
            let mut response = if let Some(evidence) = hint {
                audit(evidence, Outcome::ReflexDenied);
                let mut denied = reply(StatusCode::TOO_MANY_REQUESTS, notice::MESSAGE);
                denied
                    .headers_mut()
                    .insert(notice::HEADER, HeaderValue::from_static(notice::MESSAGE));
                denied
            } else {
                reply(StatusCode::TOO_MANY_REQUESTS, "Request rate exceeded\n")
            };
            #[cfg(feature = "soak-attribution")]
            if peer.is_loopback() && admission.model_baseline_rejected == Some(false) {
                response
                    .headers_mut()
                    .insert("x-bw-soak", HeaderValue::from_static("extra-reject"));
            }
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from_static("1"));
            return response;
        }

        if let Some(evidence) = hint
            && (evidence == Evidence::OperatorConfirmed || admission.signal.is_some())
        {
            audit(evidence, Outcome::Observed);
        }
        let (mut parts, body) = request.into_parts();
        parts.headers.remove(notice::HEADER);
        let mut upstream = hyper::http::uri::Parts::default();
        upstream.scheme = Some(Scheme::HTTP);
        upstream.authority = Some(self.authority.clone());
        upstream.path_and_query = Some(
            parts
                .uri
                .path_and_query()
                .cloned()
                .unwrap_or(PathAndQuery::from_static("/")),
        );
        parts.uri = Uri::from_parts(upstream).expect("validated origin path and fixed upstream");
        parts.version = Version::HTTP_11;
        parts.headers.remove(EXPECT);
        let forwarded: Vec<_> = parts
            .headers
            .keys()
            .filter(|name| {
                name.as_str() == "forwarded"
                    || name.as_str().starts_with("x-forwarded-")
                    || name.as_str() == "x-real-ip"
            })
            .cloned()
            .collect();
        for name in forwarded {
            parts.headers.remove(name);
        }
        parts.headers.insert(HOST, self.host.clone());
        parts.headers.insert(
            "x-forwarded-for",
            HeaderValue::from_str(&peer.to_canonical().to_string()).expect("IP address header"),
        );

        let semantic = route.and_then(|r| {
            self.engine
                .route_config(r)
                .semantic
                .as_ref()
                .map(|rules| (r, rules))
        });
        let mut auth = parts.headers.get_all(AUTHORIZATION).iter();
        let session = auth
            .next()
            .filter(|v| !v.is_empty() && auth.next().is_none())
            .map(|v| self.hash.hash_one(v.as_bytes()));
        let mut requested = None;
        let mut reservation = None;
        let mut receipt = None;
        let body = if let Some((r, rules)) = semantic
            && rules.enabled(false)
        {
            let (body, parsed) = match self
                .inspect(r, rules, &parts.headers, body, None, None)
                .await
            {
                Ok(data) => data,
                Err(response) => return response,
            };
            if let (Some(session), Some(target)) = (session, parsed.target) {
                use blackwall_reflex::sequence::Admission;
                match self.engine.admit_object(r, session, target) {
                    Admission::Forward(episode) => receipt = episode,
                    Admission::Reject(_) => {
                        self.engine.rejected();
                        return reply(StatusCode::FORBIDDEN, "Access suspended for this session\n");
                    }
                }
            }
            if let Some(spec) = &rules.workflow {
                let request = session.and_then(|session| {
                    let proof = parsed.proof?;
                    Some(blackwall_reflex::workflow::Request {
                        session,
                        object: parsed.target?.id,
                        step: spec.step,
                        key: proof.key,
                        payload: proof.payload,
                    })
                });
                match self.engine.begin_workflow(r, spec, request) {
                    Ok(guard) => reservation = Some(guard),
                    Err(reason) => {
                        use crate::engine::WorkflowRejection;
                        self.engine.rejected();
                        return match reason {
                            WorkflowRejection::Busy => reply(
                                StatusCode::TOO_MANY_REQUESTS,
                                "Workflow capacity exhausted\n",
                            ),
                            WorkflowRejection::Conflict => reply(
                                StatusCode::CONFLICT,
                                "Workflow transition conflicts with completed work\n",
                            ),
                        };
                    }
                }
            }
            requested = Some(parsed);
            body
        } else {
            DataBody(body).boxed_unsync()
        };
        let request = Request::from_parts(parts, body);
        self.engine.forwarded();
        match timeout(self.upstream_timeout, self.client.request(request)).await {
            Ok(Ok(response)) if response.status() != StatusCode::SWITCHING_PROTOCOLS => {
                let status = if response.status().is_server_error() {
                    SystemIntegrity::Degraded
                } else {
                    SystemIntegrity::Nominal
                };
                self.engine.response(
                    status,
                    route,
                    peer,
                    response.status().as_u16(),
                    hint == Some(Evidence::OperatorConfirmed),
                );
                let (mut parts, body) = response.into_parts();
                strip_hop_headers(&mut parts.headers);
                parts.headers.remove(notice::HEADER);
                if let Some(route) = route
                    && let Some(contract) = &self.engine.route_config(route).response
                    && !matches!(
                        parts.status,
                        StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
                    )
                    && let Some(violation) =
                        check(contract, &parts.headers, body.size_hint().exact())
                {
                    let blocked = self.engine.policy.reject_excess();
                    self.engine.violation(ContractViolation {
                        route,
                        response: true,
                        violation,
                        blocked,
                    });
                    if blocked {
                        return reply(StatusCode::BAD_GATEWAY, "Invalid upstream response\n");
                    }
                }
                if let Some(evidence) = hint
                    && matches!(
                        parts.status,
                        StatusCode::UNAUTHORIZED
                            | StatusCode::FORBIDDEN
                            | StatusCode::TOO_MANY_REQUESTS
                    )
                {
                    audit(evidence, Outcome::UpstreamDenied);
                    if self.engine.policy.reject_excess() {
                        parts
                            .headers
                            .insert(notice::HEADER, HeaderValue::from_static(notice::MESSAGE));
                        parts
                            .headers
                            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    }
                }
                #[cfg(feature = "soak-attribution")]
                if peer.is_loopback() {
                    parts.headers.remove("x-bw-soak");
                    if admission.model_baseline_rejected == Some(true) {
                        parts
                            .headers
                            .insert("x-bw-soak", HeaderValue::from_static("extra-allow"));
                    }
                }
                let body = if let Some((r, rules)) = semantic
                    && rules.enabled(true)
                    && !matches!(
                        parts.status,
                        StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
                    ) {
                    let (body, parsed) = match self
                        .inspect(
                            r,
                            rules,
                            &parts.headers,
                            body,
                            Some(parts.status),
                            requested.as_ref(),
                        )
                        .await
                    {
                        Ok(data) => data,
                        Err(response) => return response,
                    };
                    if parts.status.is_success()
                        && let (Some(session), Some(target), Some(granted)) =
                            (session, parsed.target, parsed.granted)
                    {
                        if let Some(guard) = &mut reservation {
                            guard.granted = Some(granted);
                        }
                        drop(reservation.take());
                        self.engine.decision(r, session, target, granted, receipt);
                    }
                    body
                } else {
                    DataBody(body).boxed_unsync()
                };
                Response::from_parts(parts, body)
            }
            Ok(_) => {
                self.engine.upstream(SystemIntegrity::Degraded);
                reply(StatusCode::BAD_GATEWAY, "Upstream unavailable\n")
            }
            Err(_) => {
                self.engine.upstream(SystemIntegrity::Degraded);
                reply(StatusCode::GATEWAY_TIMEOUT, "Upstream response timed out\n")
            }
        }
    }
}

pub(crate) async fn serve(
    listener: TcpListener,
    proxy: Arc<Proxy>,
    max_connections: usize,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept(), if connections.len() < max_connections => {
                let (stream, addr) = match accepted {
                    Ok(connection) => connection,
                    Err(error) if recoverable_accept(&error) => {
                        sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                let _ = stream.set_nodelay(true);
                let proxy = Arc::clone(&proxy);
                let mut shutdown = shutdown.clone();
                connections.spawn(async move {
                    let mut http = http1::Builder::new();
                    http.timer(TokioTimer::new())
                        .header_read_timeout(proxy.request_timeout)
                        .max_buf_size(32 * 1024);
                    let flow = Mutex::new(Flow::default());
                    let connection = http.serve_connection(TokioIo::new(stream), service_fn(|request| async {
                        Ok::<_, Infallible>(proxy.forward(addr.ip(), &flow, request).await)
                    }));
                    tokio::pin!(connection);
                    tokio::select! {
                        _ = &mut connection => {}
                        () = async { let _ = shutdown.wait_for(|stopping| *stopping).await; } => {
                            connection.as_mut().graceful_shutdown();
                            let _ = timeout(Duration::from_secs(2), &mut connection).await;
                        }
                    }
                });
            }
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
    Ok(())
}

fn check(
    contract: &crate::config::Contract,
    headers: &HeaderMap,
    length: Option<u64>,
) -> Option<Violation> {
    if let Some(limit) = contract.max_bytes {
        match length {
            None => return Some(Violation::UnknownLength),
            Some(n) if n > limit => return Some(Violation::Size),
            _ => {}
        }
    }
    if let Some(expected) = &contract.media_type {
        let mut values = headers.get_all(CONTENT_TYPE).iter();
        let actual = values
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .map(str::trim);
        if values.next().is_some() || !actual.is_some_and(|s| s.eq_ignore_ascii_case(expected)) {
            return Some(Violation::MediaType);
        }
    }
    None
}

fn recoverable_accept(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
    ) || matches!(error.raw_os_error(), Some(23 | 24)) // Linux ENFILE and EMFILE
}

fn early_denial(
    request: &Request<Incoming>,
    status: StatusCode,
    message: &'static str,
) -> Response<ProxyBody> {
    let mut response = reply(status, message);
    // Do not buffer a denied upload or promise reuse of an unread HTTP/1 body.
    if !request.body().is_end_stream() {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

fn reply(status: StatusCode, message: &'static str) -> Response<ProxyBody> {
    let body = Full::new(Bytes::from_static(message.as_bytes()))
        .map_err(|never| match never {})
        .boxed_unsync();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<_> = headers
        .get_all(CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
        .filter_map(|token| HeaderName::from_bytes(token.trim_ascii()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [CONNECTION, TE, TRAILER, TRANSFER_ENCODING, UPGRADE] {
        headers.remove(name);
    }
    for name in [
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
    ] {
        headers.remove(name);
    }
}

// Stream data frames while dropping hop-specific trailer fields.
struct DataBody(Incoming);

impl Body for DataBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        loop {
            match std::task::ready!(Pin::new(&mut self.0).poll_frame(cx)) {
                Some(Ok(frame)) if frame.is_trailers() => {}
                item => return Poll::Ready(item),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.0.size_hint()
    }
}
