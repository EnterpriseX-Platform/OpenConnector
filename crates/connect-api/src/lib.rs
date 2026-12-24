//! HTTP/JSON surface for the Connect runtime.
//!
//! A thin layer: it parses, forwards to [`connect_runtime::Runtime`], and maps
//! results to HTTP. It holds no policy and no tenant logic. The tenant comes
//! from the `Authorization` credential, never from the body or any header.
//!
//! Routes (Phase 1, read-only):
//! * `GET  /healthz`                      liveness, unauthenticated, no detail
//! * `GET  /openapi.json`                 this API's OpenAPI 3.1 document
//! * `POST /v1/read`
//! * `POST /v1/discover`
//! * `POST /v1/describe`
//! * `GET  /v1/connections/{id}/health`

use axum::body::{to_bytes, Body};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use connect_contracts::*;
use connect_runtime::{CallControl, Credentials, Runtime};
use connect_sdk::CancellationToken;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct ApiConfig {
    /// Largest accepted request body. Requests are small typed queries.
    pub max_body_bytes: usize,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: 64 * 1024,
        }
    }
}

#[derive(Clone)]
struct AppState {
    runtime: Arc<Runtime>,
    config: ApiConfig,
}

pub fn router(runtime: Arc<Runtime>) -> Router {
    router_with(runtime, ApiConfig::default())
}

pub fn router_with(runtime: Arc<Runtime>, config: ApiConfig) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/openapi.json", get(openapi))
        .route("/v1/read", post(read))
        .route("/v1/discover", post(discover))
        .route("/v1/describe", post(describe))
        .route("/v1/connections/:id/health", get(connection_health))
        .fallback(not_found)
        .with_state(AppState { runtime, config })
        .layer(middleware::from_fn(hardening_headers))
}

/// Responses carry business data: never cache, never sniff.
async fn hardening_headers(req: Request<Body>, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res
}

// ---- request plumbing ----------------------------------------------------------

static COUNTER: AtomicU64 = AtomicU64::new(0);
const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Honour a well-formed caller-supplied `X-Request-Id`, else mint one.
fn request_id(headers: &HeaderMap) -> RequestId {
    if let Some(id) = headers
        .get(&X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| RequestId::new(s).ok())
    {
        return id;
    }
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    RequestId::new(format!("req-{ms:x}-{n:x}")).expect("generated ids are valid")
}

fn credentials(headers: &HeaderMap) -> Credentials {
    Credentials {
        authorization: headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(String::from),
    }
}

/// Error with an optional HTTP status that differs from the category's.
struct ApiError {
    error: ConnectError,
    status: Option<StatusCode>,
}

impl From<ConnectError> for ApiError {
    fn from(error: ConnectError) -> Self {
        Self {
            error,
            status: None,
        }
    }
}

fn bad_body(code: &str, status: StatusCode) -> ApiError {
    // Never echo the body or the parser's message: it could contain input.
    ApiError {
        error: ConnectError::invalid_query(code, "The request body is not valid."),
        status: Some(status),
    }
}

async fn parse_body<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<T, ApiError> {
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.trim()
                .to_ascii_lowercase()
                .starts_with("application/json")
        });
    if !is_json {
        return Err(bad_body(
            "unsupported_media_type",
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ));
    }
    let bytes = to_bytes(body, limit)
        .await
        .map_err(|_| bad_body("body_too_large", StatusCode::PAYLOAD_TOO_LARGE))?;
    // `deny_unknown_fields` makes a body carrying e.g. a tenant fail here.
    serde_json::from_slice(&bytes).map_err(|_| bad_body("invalid_body", StatusCode::BAD_REQUEST))
}

/// Cancels the call if the client goes away before the response is built.
struct CancelOnDrop(Option<CancellationToken>);
impl CancelOnDrop {
    fn disarm(mut self) {
        self.0 = None;
    }
}
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(t) = self.0.take() {
            t.cancel();
        }
    }
}

/// Run the runtime call as its own task. If the client disconnects, the
/// handler is dropped and the token is cancelled, but the task still runs to
/// completion, so the request is always audited rather than silently aborted.
async fn run<T, F>(cancel: CancellationToken, fut: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: Future<Output = Result<T, ConnectError>> + Send + 'static,
{
    let guard = CancelOnDrop(Some(cancel));
    let joined = tokio::spawn(fut).await;
    guard.disarm();
    match joined {
        Ok(r) => r.map_err(ApiError::from),
        Err(_) => Err(ConnectError::internal().into()),
    }
}

fn respond<T: Serialize>(rid: &RequestId, result: Result<T, ApiError>) -> Response {
    let mut res = match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => error_response(rid, e),
    };
    if let Ok(v) = HeaderValue::from_str(rid.as_str()) {
        res.headers_mut().insert(X_REQUEST_ID, v);
    }
    res
}

fn error_response(rid: &RequestId, e: ApiError) -> Response {
    let status = e
        .status
        .or_else(|| StatusCode::from_u16(e.error.http_status()).ok())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let retry = e.error.retry_after_ms;
    let unauth = e.error.category == ErrorCategory::Unauthenticated;
    let envelope = ErrorEnvelope {
        error: e.error,
        request_id: Some(rid.to_string()),
    };
    let mut res = (status, Json(envelope)).into_response();
    if let Some(ms) = retry {
        let secs = ms.div_ceil(1000).max(1);
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    }
    if unauth {
        res.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    res
}

// ---- handlers --------------------------------------------------------------------

/// The OpenAPI document, embedded at build time. `tests/openapi.rs` keeps it
/// in step with the real types, routes and status codes.
pub const OPENAPI_JSON: &str = include_str!("../openapi.json");

async fn openapi() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/json")], OPENAPI_JSON)
}

async fn healthz() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn not_found(headers: HeaderMap) -> Response {
    error_response(&request_id(&headers), ConnectError::not_found().into())
}

async fn read(State(s): State<AppState>, headers: HeaderMap, body: Body) -> Response {
    let rid = request_id(&headers);
    let result = async {
        let req: ReadRequest = parse_body(&headers, body, s.config.max_body_bytes).await?;
        let ctl = CallControl::new(rid.clone());
        let (rt, creds, cancel) = (s.runtime.clone(), credentials(&headers), ctl.cancel.clone());
        run(cancel, async move { rt.read(&creds, req, ctl).await }).await
    }
    .await;
    respond(&rid, result)
}

async fn discover(State(s): State<AppState>, headers: HeaderMap, body: Body) -> Response {
    let rid = request_id(&headers);
    let result = async {
        let req: DiscoverRequest = parse_body(&headers, body, s.config.max_body_bytes).await?;
        let ctl = CallControl::new(rid.clone());
        let (rt, creds, cancel) = (s.runtime.clone(), credentials(&headers), ctl.cancel.clone());
        run(cancel, async move { rt.discover(&creds, req, ctl).await }).await
    }
    .await;
    respond(&rid, result)
}

async fn describe(State(s): State<AppState>, headers: HeaderMap, body: Body) -> Response {
    let rid = request_id(&headers);
    let result = async {
        let req: DescribeRequest = parse_body(&headers, body, s.config.max_body_bytes).await?;
        let ctl = CallControl::new(rid.clone());
        let (rt, creds, cancel) = (s.runtime.clone(), credentials(&headers), ctl.cancel.clone());
        run(cancel, async move { rt.describe(&creds, req, ctl).await }).await
    }
    .await;
    respond(&rid, result)
}

async fn connection_health(
    State(s): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let rid = request_id(&headers);
    let result = async {
        let id = ConnectionId::new(id).map_err(|_| {
            ApiError::from(ConnectError::invalid_query(
                "bad_connection_id",
                "Invalid connection id.",
            ))
        })?;
        let ctl = CallControl::new(rid.clone());
        let (rt, creds, cancel) = (s.runtime.clone(), credentials(&headers), ctl.cancel.clone());
        run(cancel, async move { rt.health(&creds, id, ctl).await }).await
    }
    .await;
    respond(&rid, result)
}
