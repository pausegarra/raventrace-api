use raventrace_api::{App, auth::Owner, router};
use sqlx::postgres::PgPoolOptions;
use std::{env, time::Duration};

fn owner() -> Result<Option<Owner>, &'static str> {
    let keys = [
        "PUBLIC_ORIGIN",
        "OIDC_ISSUER",
        "OIDC_CLIENT_ID",
        "OIDC_CLIENT_SECRET",
        "OIDC_SUBJECT",
    ];
    if keys.iter().all(|k| env::var_os(k).is_none()) {
        return Ok(None);
    }
    let [origin, issuer, client_id, client_secret, subject] =
        keys.map(|k| env::var(k).unwrap_or_default());
    if [&origin, &issuer, &client_id, &client_secret, &subject]
        .iter()
        .any(|v| v.trim().is_empty())
    {
        return Ok(None);
    }
    validate_urls(&origin, &issuer)?;
    Ok(Some(Owner {
        origin,
        issuer,
        client_id,
        client_secret,
        subject,
    }))
}

fn validate_urls(origin: &str, issuer: &str) -> Result<(), &'static str> {
    let site = reqwest::Url::parse(origin).map_err(|_| "Invalid PUBLIC_ORIGIN")?;
    let local = site.scheme() == "http" && site.host_str() == Some("localhost");
    if (!local && site.scheme() != "https") || site.origin().ascii_serialization() != origin {
        return Err("Expected a canonical HTTPS origin or http://localhost with no trailing slash");
    }
    let url = reqwest::Url::parse(issuer).map_err(|_| "Invalid OIDC issuer")?;
    if url.scheme() != "https"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err("Expected an HTTPS issuer without credentials, query or fragment");
    }
    Ok(())
}

fn positive(key: &'static str, default: usize) -> Result<usize, &'static str> {
    match env::var(key) {
        Ok(value) => value
            .parse()
            .ok()
            .filter(|v| *v > 0 && *v <= 1_073_741_824)
            .ok_or(key),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(_) => Err(key),
    }
}

#[tokio::main]
async fn main() -> Result<(), &'static str> {
    let owner = owner()?;
    if owner.is_none() {
        eprintln!("Owner login and device management disabled");
    }
    let db = PgPoolOptions::new()
        .acquire_timeout(Duration::from_secs(5))
        .connect(&env::var("DATABASE_URL").map_err(|_| "Missing DATABASE_URL")?)
        .await
        .map_err(|_| "Database connection failed")?;
    sqlx::migrate!()
        .run(&db)
        .await
        .map_err(|_| "Migration failed")?;
    let mut app = App::new(db, owner);
    let l = &mut app.limits;
    let max_events = positive("MAX_EVENTS", l.events)?;
    if max_events > l.events {
        return Err("MAX_EVENTS exceeds collector v1 limit");
    }
    l.events = max_events;
    l.encoded = positive("MAX_ENCODED_BYTES", l.encoded)?;
    l.decoded = positive("MAX_DECODED_BYTES", l.decoded)?;
    l.rate = positive("DEVICE_RATE", l.rate)?;
    l.burst = positive("DEVICE_BURST", l.burst)?;
    let address = env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let tcp = tokio::net::TcpListener::bind(address)
        .await
        .map_err(|_| "Bind failed")?;
    axum::serve(tcp, router(app))
        .await
        .map_err(|_| "Server failed")
}

#[test]
fn local_browser_origin_never_relaxes_issuer_requirements() {
    let issuer = "https://identity.example/realms/personal";
    assert!(validate_urls("http://localhost:8081", issuer).is_ok());
    assert!(validate_urls("https://usage.example", issuer).is_ok());
    for origin in [
        "http://usage.example",
        "http://localhost.example:8081",
        "http://localhost:8081/",
        "http://user@localhost:8081",
        "https://usage.example/path",
    ] {
        assert!(validate_urls(origin, issuer).is_err());
    }
    assert!(validate_urls("http://localhost:8081", "http://localhost:8081").is_err());
}
