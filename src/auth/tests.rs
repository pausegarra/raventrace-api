//! Exercise the real discovery, signing, token exchange and browser handlers on loopback.
use super::*;
use axum::{
    Form,
    body::{Body, to_bytes},
};
use chrono::{TimeDelta, Utc};
use openidconnect::{
    Audience, EmptyAdditionalClaims, JsonWebKeyId, PrivateSigningKey, StandardClaims,
    SubjectIdentifier,
    core::{CoreIdToken, CoreIdTokenClaims, CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey},
};
use rsa::{
    RsaPrivateKey,
    pkcs1::{EncodeRsaPrivateKey, LineEnding},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::{collections::HashMap, sync::Arc};
use tower::ServiceExt;

const ORIGIN: &str = "https://trace.example";

fn config(issuer: &str) -> Owner {
    Owner {
        origin: ORIGIN.into(),
        issuer: issuer.into(),
        client_id: "client".into(),
        client_secret: "test".into(),
        subject: "owner".into(),
    }
}

struct Issuer {
    url: String,
    key: CoreRsaPrivateSigningKey,
}

async fn start_issuer() -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let pem = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048)
        .unwrap()
        .to_pkcs1_pem(LineEnding::LF)
        .unwrap();
    let key =
        CoreRsaPrivateSigningKey::from_pem(&pem, Some(JsonWebKeyId::new("test".into()))).unwrap();
    let keys = json!({"keys":[key.as_verification_key()]});
    let metadata = json!({
        "issuer":url, "authorization_endpoint":format!("{url}/authorize"),
        "token_endpoint":format!("{url}/token"), "jwks_uri":format!("{url}/keys"),
        "response_types_supported":["code"], "subject_types_supported":["public"],
        "id_token_signing_alg_values_supported":["RS256"]
    });
    let server = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || async { Json(metadata) }),
        )
        .route("/keys", get(move || async { Json(keys) }))
        .route("/token", post(token))
        .with_state(Arc::new(Issuer {
            url: url.clone(),
            key,
        }));
    let handle = tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
    (url, handle)
}

async fn token(
    State(server): State<Arc<Issuer>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Json<Value> {
    assert_eq!(headers[header::AUTHORIZATION], "Basic Y2xpZW50OnRlc3Q=");
    assert_eq!(form["redirect_uri"], format!("{ORIGIN}/auth/callback"));
    assert_eq!(form["grant_type"], "authorization_code");
    // Synthetic codes carry the challenge and nonce observed in the initial redirect.
    let [scenario, challenge, nonce]: [&str; 3] = form["code"]
        .split('.')
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    assert_eq!(
        challenge,
        URL_SAFE_NO_PAD.encode(digest(&form["code_verifier"]))
    );
    let issuer = if scenario == "issuer" {
        "https://other.example"
    } else {
        &server.url
    };
    let subject = if scenario == "stranger" {
        "other"
    } else {
        "owner"
    };
    let audience = if scenario == "audience" {
        "other"
    } else {
        "client"
    };
    let nonce = if scenario == "nonce" { "wrong" } else { nonce };
    let expiration = if scenario == "expired" { -60 } else { 60 };
    let claims = CoreIdTokenClaims::new(
        IssuerUrl::new(issuer.into()).unwrap(),
        vec![Audience::new(audience.into())],
        Utc::now() + TimeDelta::seconds(expiration),
        Utc::now(),
        StandardClaims::new(SubjectIdentifier::new(subject.into())),
        EmptyAdditionalClaims {},
    )
    .set_nonce(Some(Nonce::new(nonce.into())));
    let mut jwt = CoreIdToken::new(
        claims,
        &server.key,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        None,
        None,
    )
    .unwrap()
    .to_string();
    if scenario == "signature" {
        let start = jwt.rfind('.').unwrap() + 1;
        let replacement = if jwt[start..].starts_with('A') {
            "B"
        } else {
            "A"
        };
        jwt.replace_range(start..start + 1, replacement);
    }
    Json(json!({"access_token":"synthetic","token_type":"Bearer","id_token":jwt}))
}

async fn get_path(router: &Router, path: &str, cookie: &str) -> Response {
    let request = Request::get(path)
        .header(header::COOKIE, cookie)
        .header("x-forwarded-host", "untrusted.example")
        .body(Body::empty())
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
    assert!(
        !response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );
    response
}

fn read_set_cookie(response: &Response, name: &str, duration: u32) -> String {
    let field = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|field| field.to_str().unwrap())
        .find(|value| value.starts_with(&format!("{name}=")))
        .unwrap();
    assert!(field.contains(&format!("Max-Age={duration};")));
    assert!(!field.to_lowercase().contains("domain="));
    for part in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(field.split("; ").any(|p| p == part));
    }
    field.split_once(';').unwrap().0.to_string()
}

async fn start_login(router: &Router, scenario: &str) -> (String, String) {
    let response = get_path(router, "/auth/login", "").await;
    assert_eq!(response.status(), 303);
    let binding = read_set_cookie(&response, LOGIN, 300);
    let redirect =
        reqwest::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let query: HashMap<_, _> = redirect.query_pairs().collect();
    assert_eq!(query["redirect_uri"], format!("{ORIGIN}/auth/callback"));
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(query["scope"], "openid");
    assert_eq!(query["response_type"], "code");
    let path = format!(
        "/auth/callback?code={scenario}.{}.{}&state={}",
        query["code_challenge"], query["nonce"], query["state"]
    );
    (binding, path)
}

async fn status(router: &Router, cookie: &str) -> Value {
    let response = get_path(router, "/auth/session", cookie).await;
    assert_eq!(response.status(), 200);
    serde_json::from_slice(&to_bytes(response.into_body(), 1024).await.unwrap()).unwrap()
}

async fn post_logout(router: &Router, cookie: &str, origin: &str, csrf: &str) -> Response {
    let request = Request::post("/auth/logout")
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, origin)
        .header("X-CSRF-Token", csrf)
        .body(Body::empty())
        .unwrap();
    router.clone().oneshot(request).await.unwrap()
}

#[sqlx::test]
async fn oidc_browser_flow(db: PgPool) {
    let (url, issuer) = start_issuer().await;
    let app = crate::router(App::new(db.clone(), Some(config(&url))));
    for (scenario, expected) in [
        ("stranger", 403),
        ("nonce", 401),
        ("issuer", 401),
        ("audience", 401),
        ("signature", 401),
        ("expired", 401),
    ] {
        let (cookie, path) = start_login(&app, scenario).await;
        let denied = get_path(&app, &path, &cookie).await;
        assert_eq!(denied.status(), expected, "{scenario}");
        assert!(!denied.headers().contains_key(header::SET_COOKIE));
    }
    let (cookie, path) = start_login(&app, "owner").await;
    sqlx::query("UPDATE owner_logins SET expires_at = now()")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(get_path(&app, &path, &cookie).await.status(), 401);

    let (cookie, path) = start_login(&app, "owner").await;
    assert_eq!(
        get_path(&app, &path, &format!("{LOGIN}=wrong"))
            .await
            .status(),
        401
    );
    assert_eq!(
        get_path(&app, &format!("{path}wrong"), &cookie)
            .await
            .status(),
        401
    );
    let success = get_path(&app, &path, &cookie).await;
    assert_eq!(success.status(), 303);
    assert_eq!(success.headers()[header::LOCATION], "/");
    assert_eq!(read_set_cookie(&success, LOGIN, 0), format!("{LOGIN}="));
    let session = read_set_cookie(&success, SESSION, 28800);
    assert_eq!(get_path(&app, &path, &cookie).await.status(), 401);
    issuer.abort();
    let _ = issuer.await;
    assert_eq!(get_path(&app, "/auth/login", "").await.status(), 503);

    let (hash, lifetime): (Vec<u8>, f64) = sqlx::query_as(
        "SELECT session_hash, extract(epoch FROM expires_at - now())::float8 FROM owner_sessions",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(hash, digest(session.split_once('=').unwrap().1));
    assert!((28740.0..=28800.0).contains(&lifetime));
    let body = status(&app, &session).await;
    assert_eq!(body["authenticated"], true);
    let csrf = body["csrf_token"].as_str().unwrap();
    assert_eq!(
        post_logout(&app, &session, "https://other.example", csrf)
            .await
            .status(),
        403
    );
    assert_eq!(
        post_logout(&app, &session, ORIGIN, "wrong").await.status(),
        403
    );
    let logged_out = post_logout(&app, &session, ORIGIN, csrf).await;
    assert_eq!(logged_out.status(), 204);
    assert_eq!(
        read_set_cookie(&logged_out, SESSION, 0),
        format!("{SESSION}=")
    );
    assert_eq!(status(&app, &session).await, json!({"authenticated":false}));
    assert_eq!(
        post_logout(&app, &session, ORIGIN, csrf).await.status(),
        401
    );
}

#[sqlx::test]
async fn sessions_expire_and_follow_owner_configuration(db: PgPool) {
    let issuer = "https://issuer.example";
    let app = crate::router(App::new(db.clone(), Some(config(issuer))));
    let raw = secret();
    let session = format!("{SESSION}={raw}");
    let anonymous = json!({"authenticated":false});
    sqlx::query("INSERT INTO owner_sessions (session_hash,issuer,subject) VALUES ($1,$2,'owner')")
        .bind(digest(&raw))
        .bind(issuer)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(status(&app, &session).await["authenticated"], true);
    assert_eq!(status(&app, &format!("{session}wrong")).await, anonymous);
    assert_eq!(
        status(&app, &format!("{session}; {session}")).await,
        anonymous
    );
    let reconfigured = crate::router(App::new(
        db.clone(),
        Some(Owner {
            subject: "other".into(),
            ..config(issuer)
        }),
    ));
    assert_eq!(status(&reconfigured, &session).await, anonymous);
    let disabled = crate::router(App::new(db.clone(), None));
    for path in ["/auth/login", "/auth/session", "/api/v1/devices"] {
        assert_eq!(get_path(&disabled, path, &session).await.status(), 503);
    }
    sqlx::query("UPDATE owner_sessions SET expires_at = now()")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(status(&app, &session).await, anonymous);
    assert_eq!(
        get_path(&app, "/api/v1/devices", &session).await.status(),
        401
    );
}
