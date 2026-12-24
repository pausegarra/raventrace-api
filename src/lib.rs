pub mod auth;
mod devices;
mod ingest;
mod protocol;
mod usage;

use axum::{
    Json, Router,
    http::{StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::sync::Arc;
use utoipa::{
    Modify, OpenApi,
    openapi::security::{ApiKey, ApiKeyValue, Http, HttpAuthScheme, SecurityScheme},
};

#[derive(Clone)]
pub struct App {
    db: PgPool,
    owner: Option<Arc<auth::Owner>>,
    pub limits: ingest::Limits,
    buckets: Arc<ingest::Buckets>,
}

impl App {
    pub fn new(db: PgPool, owner: Option<auth::Owner>) -> Self {
        Self {
            db,
            owner: owner.map(Arc::new),
            limits: Default::default(),
            buckets: Default::default(),
        }
    }
}
pub fn digest(value: &str) -> Vec<u8> {
    Sha256::digest(value.as_bytes()).to_vec()
}

fn secret() -> String {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[derive(Debug)]
pub struct Error(pub StatusCode, pub &'static str);
impl From<sqlx::Error> for Error {
    fn from(_: sqlx::Error) -> Self {
        Self(StatusCode::SERVICE_UNAVAILABLE, "storage_unavailable")
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let mut response = (self.0, Json(json!({"error":self.1}))).into_response();
        if matches!(
            self.0,
            StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
        ) {
            response.headers_mut().insert(
                header::RETRY_AFTER,
                if self.0 == StatusCode::TOO_MANY_REQUESTS {
                    "1"
                } else {
                    "10"
                }
                .parse()
                .unwrap(),
            );
        }
        response
    }
}

#[utoipa::path(get,path="/health",responses((status=200,description="Process is running")))]
async fn health() -> StatusCode {
    StatusCode::OK
}

pub fn router(app: App) -> Router {
    let management = devices::routes()
        .route("/api/v1/usage", get(usage::usage))
        .route_layer(middleware::from_fn_with_state(
            app.clone(),
            auth::require_owner,
        ));
    Router::new()
        .route("/health", get(health))
        .route("/api/v1/collector/events/batch", post(ingest::batch))
        .route("/api/v1/collector/whoami", get(ingest::whoami))
        .merge(auth::routes())
        .merge(management)
        .layer(middleware::map_response(
            |mut response: Response| async move {
                let h = response.headers_mut();
                h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
                h.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
                h.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
                response
            },
        ))
        .with_state(app)
}

struct Security;
impl Modify for Security {
    fn modify(&self, api: &mut utoipa::openapi::OpenApi) {
        let components = api.components.get_or_insert_default();
        components.add_security_scheme(
            "device",
            SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
        );
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new("__Host-raventrace"))),
        );
        components.add_security_scheme(
            "csrf",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::new("X-CSRF-Token"))),
        );
    }
}
#[derive(OpenApi)]
#[openapi(paths(health,ingest::batch,ingest::whoami,usage::usage),modifiers(&Security))]
pub struct ApiDoc;
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut doc = ApiDoc::openapi();
    doc.merge(auth::AuthDoc::openapi());
    doc.merge(devices::DeviceDoc::openapi());
    doc
}
