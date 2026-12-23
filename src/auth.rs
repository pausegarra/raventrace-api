//! Single-owner OIDC login. Only the two login endpoints contact the issuer.
use axum::{
    Json, Router,
    extract::{Query, Request, State, rejection::QueryRejection},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl,
    RequestTokenError, TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use utoipa::{OpenApi, ToSchema};

use crate::{App, Error, digest, secret};

#[cfg(test)]
mod tests;

pub struct Owner {
    pub origin: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub subject: String,
}

const LOGIN: &str = "__Host-raventrace-login";
const SESSION: &str = "__Host-raventrace";
const UNAVAILABLE: Error = Error(StatusCode::SERVICE_UNAVAILABLE, "oidc_unavailable");
const INVALID_LOGIN: Error = Error(StatusCode::UNAUTHORIZED, "invalid_login");
const INVALID_SESSION: Error = Error(StatusCode::UNAUTHORIZED, "invalid_session");

#[derive(OpenApi)]
#[openapi(
    paths(login, callback, session, logout),
    components(schemas(SessionStatus))
)]
pub struct AuthDoc;

pub fn routes() -> Router<App> {
    Router::new()
        .route("/auth/login", get(login))
        .route("/auth/callback", get(callback))
        .route("/auth/session", get(session))
        .route("/auth/logout", post(logout))
}

fn owner(app: &App) -> Result<&Owner, Error> {
    app.owner
        .as_deref()
        .ok_or(Error(StatusCode::SERVICE_UNAVAILABLE, "owner_disabled"))
}

fn cookie(name: &str, value: &str, lifetime: u32) -> String {
    format!("{name}={value}; Path=/; Max-Age={lifetime}; Secure; HttpOnly; SameSite=Lax")
}

// Reject ambiguous cookies even if a proxy split Cookie across header fields.
fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|field| field.to_str().ok())
        .flat_map(|field| field.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter_map(|(key, value)| (key == name && !value.is_empty()).then_some(value));
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

type OidcClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

async fn discover(owner: &Owner) -> Result<(OidcClient, reqwest::Client), Error> {
    let issuer = IssuerUrl::new(owner.issuer.clone()).map_err(|_| UNAVAILABLE)?;
    // Unit tests host a synthetic issuer on an ephemeral loopback port.
    let https_only = !(cfg!(test) && issuer.url().host_str() == Some("127.0.0.1"));
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .https_only(https_only)
        .build()
        .map_err(|_| UNAVAILABLE)?;
    let metadata = CoreProviderMetadata::discover_async(issuer, &http)
        .await
        .map_err(|_| UNAVAILABLE)?;
    if https_only && metadata.authorization_endpoint().url().scheme() != "https" {
        return Err(UNAVAILABLE);
    }
    let redirect =
        RedirectUrl::new(format!("{}/auth/callback", owner.origin)).map_err(|_| UNAVAILABLE)?;
    let client = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(owner.client_id.clone()),
        Some(ClientSecret::new(owner.client_secret.clone())),
    )
    .set_redirect_uri(redirect);
    Ok((client, http))
}

fn state_hash(state: &str, browser: &str) -> Vec<u8> {
    digest(&format!("login:{state}:{browser}"))
}

/// Start a five-minute, single-use OIDC login.
#[utoipa::path(get, path = "/auth/login", tag = "auth", responses(
    (status = 303, description = "Redirect to Keycloak with a browser-bound state"),
    (status = 503, description = "Owner access disabled or unavailable")
))]
async fn login(State(app): State<App>) -> Result<Response, Error> {
    let (client, _) = discover(owner(&app)?).await?;
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (url, state, nonce) = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .set_pkce_challenge(challenge)
        .url();
    let browser = secret();
    sqlx::query("DELETE FROM owner_logins WHERE expires_at <= now()")
        .execute(&app.db)
        .await?;
    sqlx::query("INSERT INTO owner_logins (state_hash, nonce, pkce_verifier) VALUES ($1, $2, $3)")
        .bind(state_hash(state.secret(), &browser))
        .bind(nonce.secret())
        .bind(verifier.secret())
        .execute(&app.db)
        .await?;
    Ok((
        [(header::SET_COOKIE, cookie(LOGIN, &browser, 300))],
        Redirect::to(url.as_str()),
    )
        .into_response())
}

#[derive(Deserialize)]
struct Callback {
    code: String,
    state: String,
}

/// Redeem the code and establish a local owner session.
#[utoipa::path(get, path = "/auth/callback", tag = "auth", params(
    ("code" = String, Query), ("state" = String, Query), ("__Host-raventrace-login" = String, Cookie)
), responses(
    (status = 303, description = "Owner session established, redirect to /"),
    (status = 401, description = "Invalid login or ID token"),
    (status = 403, description = "Account is not the owner"),
    (status = 503, description = "Owner access disabled or unavailable")
))]
async fn callback(
    State(app): State<App>,
    headers: HeaderMap,
    query: Result<Query<Callback>, QueryRejection>,
) -> Result<Response, Error> {
    let owner = owner(&app)?;
    let Query(params) = query.map_err(|_| INVALID_LOGIN)?;
    let browser = read_cookie(&headers, LOGIN).ok_or(INVALID_LOGIN)?;
    // Consume before contacting Keycloak so concurrent callbacks cannot both succeed.
    let (nonce, verifier): (String, String) = sqlx::query_as(
        "DELETE FROM owner_logins WHERE state_hash = $1 AND expires_at > now()
         RETURNING nonce, pkce_verifier",
    )
    .bind(state_hash(&params.state, browser))
    .fetch_optional(&app.db)
    .await?
    .ok_or(INVALID_LOGIN)?;
    let (client, http) = discover(owner).await?;
    let tokens = client
        .exchange_code(AuthorizationCode::new(params.code))
        .map_err(|_| UNAVAILABLE)?
        .set_pkce_verifier(PkceCodeVerifier::new(verifier))
        .request_async(&http)
        .await
        .map_err(|e| match e {
            RequestTokenError::ServerResponse(_) => INVALID_LOGIN,
            _ => UNAVAILABLE,
        })?;
    let claims = tokens
        .id_token()
        .ok_or(INVALID_LOGIN)?
        .claims(&client.id_token_verifier(), &Nonce::new(nonce))
        .map_err(|_| INVALID_LOGIN)?;
    if claims
        .authorized_party()
        .is_some_and(|id| id.as_str() != owner.client_id)
    {
        return Err(INVALID_LOGIN);
    }
    if claims.issuer().as_str() != owner.issuer || claims.subject().as_str() != owner.subject {
        return Err(Error(StatusCode::FORBIDDEN, "not_owner"));
    }
    let session_id = secret();
    sqlx::query("DELETE FROM owner_sessions WHERE expires_at <= now()")
        .execute(&app.db)
        .await?;
    sqlx::query("INSERT INTO owner_sessions (session_hash, issuer, subject) VALUES ($1, $2, $3)")
        .bind(digest(&session_id))
        .bind(&owner.issuer)
        .bind(&owner.subject)
        .execute(&app.db)
        .await?;
    Ok((
        axum::response::AppendHeaders([
            (header::SET_COOKIE, cookie(LOGIN, "", 0)),
            (header::SET_COOKIE, cookie(SESSION, &session_id, 8 * 3600)),
        ]),
        Redirect::to("/"),
    )
        .into_response())
}

async fn session_id<'a>(app: &App, headers: &'a HeaderMap) -> Result<Option<&'a str>, Error> {
    let owner = owner(app)?;
    let Some(value) = read_cookie(headers, SESSION) else {
        return Ok(None);
    };
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM owner_sessions
         WHERE session_hash = $1 AND issuer = $2 AND subject = $3 AND expires_at > now())",
    )
    .bind(digest(value))
    .bind(&owner.issuer)
    .bind(&owner.subject)
    .fetch_one(&app.db)
    .await?;
    Ok(valid.then_some(value))
}

// Domain separation keeps the stored session digest unusable as a CSRF token.
pub(crate) fn csrf_token(session: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest(&format!("csrf:{session}")))
}

#[derive(Serialize, ToSchema)]
struct SessionStatus {
    authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    csrf_token: Option<String>,
}

/// Check the local session and obtain its mutation token.
#[utoipa::path(get, path = "/auth/session", tag = "auth", security((), ("session" = [])), responses(
    (status = 200, body = SessionStatus),
    (status = 503, description = "Owner access disabled or unavailable")
))]
async fn session(State(app): State<App>, headers: HeaderMap) -> Result<Json<SessionStatus>, Error> {
    let session = session_id(&app, &headers).await?;
    Ok(Json(SessionStatus {
        authenticated: session.is_some(),
        csrf_token: session.map(csrf_token),
    }))
}

async fn authorize(app: &App, headers: &HeaderMap, method: &Method) -> Result<(), Error> {
    let id = session_id(app, headers).await?.ok_or(INVALID_SESSION)?;
    if !matches!(*method, Method::GET | Method::HEAD) {
        let expected = csrf_token(id);
        if !headers
            .get_all(header::ORIGIN)
            .iter()
            .eq([owner(app)?.origin.as_str()])
            || !headers
                .get_all("x-csrf-token")
                .iter()
                .eq([expected.as_str()])
        {
            return Err(Error(StatusCode::FORBIDDEN, "invalid_csrf"));
        }
    }
    Ok(())
}

pub async fn require_owner(
    State(app): State<App>,
    request: Request,
    next: Next,
) -> Result<Response, Error> {
    authorize(&app, request.headers(), request.method()).await?;
    Ok(next.run(request).await)
}

/// Invalidate the current local session.
#[utoipa::path(post, path = "/auth/logout", tag = "auth",
security(("session" = [], "csrf" = [])), params(
    ("Origin" = String, Header, description = "Configured external origin")
), responses(
    (status = 204, description = "Session invalidated"),
    (status = 401, description = "Missing or invalid session"),
    (status = 403, description = "Origin or CSRF token rejected"),
    (status = 503, description = "Owner access disabled or unavailable")
))]
async fn logout(State(app): State<App>, headers: HeaderMap) -> Result<Response, Error> {
    authorize(&app, &headers, &Method::POST).await?;
    let id = read_cookie(&headers, SESSION).ok_or(INVALID_SESSION)?;
    sqlx::query("DELETE FROM owner_sessions WHERE session_hash = $1")
        .bind(digest(id))
        .execute(&app.db)
        .await?;
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, cookie(SESSION, "", 0))],
    )
        .into_response())
}
