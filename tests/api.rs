use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use raventrace_api::{App, router};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

#[sqlx::test]
async fn startup(db: PgPool) {
    sqlx::migrate!().run(&db).await.unwrap();
    let app = router(App::new(db.clone(), None));
    let health = app
        .clone()
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
    let response = app
        .oneshot(Request::get("/api/v1/devices").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM effective_events")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
}

use raventrace_api::{auth::Owner, digest};
use uuid::Uuid;
const ORIGIN: &str = "https://raven.example";
const COOKIE: &str = "__Host-raventrace=synthetic-browser-session";

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    assert_eq!(res.headers()["cache-control"], "no-store");
    if status == 429 || status == 503 {
        assert!(res.headers().contains_key("retry-after"));
    }
    let bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}
async fn logged_in(db: &PgPool) -> (Router, String) {
    let owner = Owner {
        origin: ORIGIN.into(),
        issuer: "https://identity.example/realm".into(),
        client_id: "raven".into(),
        client_secret: "synthetic".into(),
        subject: "owner".into(),
    };
    sqlx::query("INSERT INTO owner_sessions (session_hash,issuer,subject) VALUES ($1,$2,$3)")
        .bind(digest("synthetic-browser-session"))
        .bind(&owner.issuer)
        .bind(&owner.subject)
        .execute(db)
        .await
        .unwrap();
    let app = router(App::new(db.clone(), Some(owner)));
    let (status, res) = call(
        &app,
        Request::get("/auth/session")
            .header("Cookie", COOKIE)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, 200);
    (app, res["csrf_token"].as_str().unwrap().to_owned())
}
fn owner_request(method: &str, path: &str, csrf: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header("cookie", COOKIE)
        .header("origin", ORIGIN)
        .header("X-CSRF-Token", csrf)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}
const DEVICES: &str = "/api/v1/devices";
async fn create(app: &Router, csrf: &str, id: Uuid) -> String {
    let (status, res) = call(
        app,
        owner_request(
            "POST",
            DEVICES,
            csrf,
            json!({"device_id":id,"name":"workstation"}),
        ),
    )
    .await;
    assert_eq!(status, 201);
    res["token"].as_str().unwrap().to_owned()
}

fn event(id: Uuid, revision: i64) -> Value {
    json!({"event_id":"codex:r:abc","revision":revision,"device_id":id,"provider":"codex","occurred_at":"2026-01-02T03:04:05Z","source_format":"response","input_tokens":4,"cached_input_tokens":1,"output_tokens":2,"reasoning_output_tokens":0,"total_tokens":6})
}
fn batch(id: Uuid, key: &str, events: Vec<Value>) -> Value {
    json!({"device_id":id,"collector_version":"0.3.1","batch_id":key,"events":events,"schema_version":1})
}
fn upload(token: &str, b: &Value, gzip: bool) -> Request<Body> {
    use std::io::Write;
    let mut req = Request::post("/api/v1/collector/events/batch")
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .header("Idempotency-Key", b["batch_id"].as_str().unwrap());
    let mut data = serde_json::to_vec(b).unwrap();
    if gzip {
        let mut writer = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
        writer.write_all(&data).unwrap();
        data = writer.finish().unwrap();
        req = req.header("content-encoding", "gzip");
    }
    req.body(Body::from(data)).unwrap()
}

#[sqlx::test]
async fn lifecycle(db: PgPool) {
    let (app, csrf) = logged_in(&db).await;
    let id = Uuid::new_v4();
    let token = create(&app, &csrf, id).await;
    let url = format!("{DEVICES}/{id}");
    let payload = batch(id, "initial", vec![event(id, 1)]);
    assert_eq!(
        call(
            &app,
            owner_request(
                "POST",
                DEVICES,
                &csrf,
                json!({"device_id":id,"name":"duplicate"})
            )
        )
        .await
        .0,
        409
    );
    assert_eq!(
        call(
            &app,
            Request::get(DEVICES)
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        )
        .await
        .0,
        401
    );
    assert_eq!(
        call(
            &app,
            owner_request("PATCH", &url, "bad", json!({"name":"renamed"}))
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(
            &app,
            owner_request("PATCH", &url, &csrf, json!({"name":"renamed"}))
        )
        .await
        .0,
        204
    );
    let list = call(&app, owner_request("GET", DEVICES, &csrf, Value::Null))
        .await
        .1;
    assert_eq!(list[0]["name"], "renamed");
    assert!(!list.to_string().contains("token_hash") && !list.to_string().contains(&token));
    let rotate = format!("{url}/rotate");
    let (old, (status, body)) = tokio::join!(
        call(&app, upload(&token, &payload, false)),
        call(&app, owner_request("POST", &rotate, &csrf, Value::Null))
    );
    assert!(matches!(old.0.as_u16(), 200 | 401));
    assert_eq!(status, 200);
    let new_token = body["token"].as_str().unwrap();
    assert_ne!(token, new_token);
    assert_eq!(call(&app, upload(&token, &payload, false)).await.0, 401);
    assert_eq!(call(&app, upload(new_token, &payload, false)).await.0, 200);
    for _ in 0..2 {
        assert_eq!(
            call(
                &app,
                owner_request("POST", &format!("{url}/revoke"), &csrf, Value::Null)
            )
            .await
            .0,
            204
        );
    }
    assert_eq!(call(&app, upload(new_token, &payload, false)).await.0, 401);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM effective_events")
            .fetch_one(&db)
            .await
            .unwrap(),
        1
    );
    let fresh = call(&app, owner_request("POST", &rotate, &csrf, Value::Null))
        .await
        .1;
    assert_eq!(
        call(
            &app,
            upload(fresh["token"].as_str().unwrap(), &payload, false)
        )
        .await
        .0,
        200
    );
    let actions = sqlx::query_scalar::<_, String>(
        "SELECT action FROM device_audit WHERE device_id=$1 ORDER BY id",
    )
    .bind(id)
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(actions, ["create", "rename", "rotate", "revoke", "rotate"]);
}

#[sqlx::test]
async fn delivery(db: PgPool) {
    let (app, csrf) = logged_in(&db).await;
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let ta = create(&app, &csrf, a).await;
    let tb = create(&app, &csrf, b).await;
    let app = router(App::new(db.clone(), None));
    let mut first = batch(a, "one", vec![event(a, 2)]);
    let (left, right) = tokio::join!(
        call(&app, upload(&ta, &first, true)),
        call(&app, upload(&ta, &first, false))
    );
    for (status, ack) in [left, right] {
        assert_eq!(status, 200);
        assert_eq!(ack, json!({"accepted_all":true}));
    }
    first["collector_version"] = json!("0.3.2");
    assert_eq!(call(&app, upload(&ta, &first, false)).await.0, 200);
    assert_eq!(call(&app, upload(&tb, &first, false)).await.0, 403);
    assert_eq!(
        call(
            &app,
            upload(&ta, &batch(a, "one", vec![event(a, 3)]), false)
        )
        .await
        .0,
        409
    );
    let mut changed = event(a, 2);
    changed["total_tokens"] = json!(7);
    let mut other = event(a, 1);
    other["event_id"] = json!("codex:r:other");
    assert_eq!(
        call(
            &app,
            upload(&ta, &batch(a, "bad", vec![other, changed]), false)
        )
        .await
        .0,
        409
    );
    for table in ["observations", "receipts"] {
        assert_eq!(
            sqlx::query_scalar::<_, i64>(&format!("SELECT count(*) FROM {table}"))
                .fetch_one(&db)
                .await
                .unwrap(),
            1
        );
    }
    let mut copy = event(b, 1);
    copy["total_tokens"] = json!(7);
    assert_eq!(
        call(&app, upload(&tb, &batch(b, "copy", vec![copy]), false))
            .await
            .0,
        200
    );
    assert_eq!(
        sqlx::query_as::<_, (Uuid, bool)>(
            "SELECT device_id,measurement_conflict FROM effective_events"
        )
        .fetch_all(&db)
        .await
        .unwrap(),
        vec![(a.min(b), true)]
    );
    let deleted = json!({"event_id":"codex:r:abc","revision":3,"deleted":true});
    for (key, e) in [("retire", deleted), ("late", event(a, 1))] {
        assert_eq!(
            call(&app, upload(&ta, &batch(a, key, vec![e]), false))
                .await
                .0,
            200
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, Uuid>("SELECT device_id FROM effective_events")
            .fetch_all(&db)
            .await
            .unwrap(),
        vec![b]
    );
}

#[sqlx::test]
async fn bounds_and_denials(db: PgPool) {
    let (app, csrf) = logged_in(&db).await;
    let id = Uuid::new_v4();
    let token = create(&app, &csrf, id).await;
    let data = batch(id, "valid", vec![event(id, 1)]);
    let mut req = upload(&token, &data, false);
    req.headers_mut().remove("authorization");
    req.headers_mut().insert("cookie", COOKIE.parse().unwrap());
    assert_eq!(call(&app, req).await.0, 401);
    for (header, value, status) in [
        ("idempotency-key", "different", 400),
        ("content-type", "text/plain", 415),
        ("content-encoding", "gzip", 400),
        ("content-encoding", "br", 415),
    ] {
        let mut req = upload(&token, &data, false);
        req.headers_mut().insert(header, value.parse().unwrap());
        assert_eq!(call(&app, req).await.0, status);
    }
    let mut invalid = data.clone();
    invalid["events"][0]["unexpected"] = json!("synthetic-hidden");
    let (status, body) = call(&app, upload(&token, &invalid, false)).await;
    assert_eq!(status, 422);
    assert!(!body.to_string().contains("synthetic-hidden"));
    let mut limited = App::new(db.clone(), None);
    limited.limits.events = 1;
    let extra = batch(
        id,
        "large",
        vec![
            event(id, 1),
            json!({"event_id":"retired","revision":2,"deleted":true}),
        ],
    );
    assert_eq!(
        call(&router(limited), upload(&token, &extra, false))
            .await
            .0,
        413
    );
    let mut limited = App::new(db.clone(), None);
    limited.limits.decoded = 128;
    assert_eq!(
        call(&router(limited), upload(&token, &data, true)).await.0,
        413
    );
    let mut limited = App::new(db.clone(), None);
    limited.limits.encoded = 128;
    assert_eq!(
        call(&router(limited), upload(&token, &data, false)).await.0,
        413
    );
    let mut limited = App::new(db.clone(), None);
    limited.limits.rate = 1;
    limited.limits.burst = 1;
    let limited = router(limited);
    assert_eq!(call(&limited, upload(&token, &data, false)).await.0, 200);
    assert_eq!(call(&limited, upload(&token, &data, false)).await.0, 429);
    db.close().await;
    assert_eq!(call(&app, upload(&token, &data, false)).await.0, 503);
}

#[sqlx::test]
async fn reject_positional_arrays(db: PgPool) {
    let (app, csrf) = logged_in(&db).await;
    let id = Uuid::new_v4();
    let token = create(&app, &csrf, id).await;
    let mut upload_req = upload(&token, &batch(id, "array", vec![event(id, 1)]), false);
    *upload_req.body_mut() =
        Body::from(json!([1, "0.3.1", id, "array", [event(id, 1)]]).to_string());
    let first = call(&app, upload_req).await.0;
    let second = call(
        &app,
        owner_request("POST", DEVICES, &csrf, json!([Uuid::new_v4(), "label"])),
    )
    .await
    .0;
    assert_eq!((first.as_u16(), second.as_u16()), (400, 400));
}

#[sqlx::test]
async fn reject_extra_device_fields(db: PgPool) {
    let (app, csrf) = logged_in(&db).await;
    let id = Uuid::new_v4();
    create(&app, &csrf, id).await;
    let path = format!("{DEVICES}/{id}");
    let post = call(
        &app,
        owner_request(
            "POST",
            DEVICES,
            &csrf,
            json!({"device_id":Uuid::new_v4(),"name":"test","token":"bogus"}),
        ),
    )
    .await
    .0;
    let patch = call(
        &app,
        owner_request(
            "PATCH",
            &path,
            &csrf,
            json!({"name":"test","state":"active"}),
        ),
    )
    .await
    .0;
    assert_eq!((post.as_u16(), patch.as_u16()), (400, 400));
}

#[sqlx::test]
async fn dashboard_is_owner_only_and_counts_shared_usage_once(db: PgPool) {
    let (app, csrf) = logged_in(&db).await;
    let url = "/api/v1/usage?days=7";
    let mut ids = [Uuid::new_v4(), Uuid::new_v4()];
    ids.sort();
    for id in ids {
        let token = create(&app, &csrf, id).await;
        assert_eq!(
            call(
                &app,
                Request::get(url)
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .0,
            401
        );
        let mut sample = event(id, 1);
        sample["occurred_at"] = json!(chrono::Utc::now().to_rfc3339());
        sample["model"] = json!("sample");
        sample["cost_pico"] = json!(250000000000_i64);
        sample["currency"] = json!("USD");
        let mut old = event(id, 1);
        old["event_id"] = json!("old");
        old["occurred_at"] = json!("2000-01-01T00:00:00Z");
        let mut unknown = sample.clone();
        unknown["event_id"] = json!("unknown");
        unknown["cost_pico"] = Value::Null;
        let payload = batch(id, "dashboard", vec![sample, old, unknown]);
        assert_eq!(call(&app, upload(&token, &payload, false)).await.0, 200);
    }
    let (status, result) = call(&app, owner_request("GET", url, &csrf, Value::Null)).await;
    assert_eq!(status, 200);
    assert_eq!(result["rows"].as_array().unwrap().len(), 1);
    let row = &result["rows"][0];
    assert_eq!(row["total"], "12");
    assert_eq!(row["events"], 2);
    assert_eq!(row["priced"], 1);
    assert_eq!(row["cost_pico"], "250000000000");
    assert_eq!(row["model"], "sample");
    assert_eq!(row["device_id"], json!(ids[0]));
    assert_eq!(
        call(
            &app,
            owner_request("GET", "/api/v1/usage?days=366", &csrf, Value::Null)
        )
        .await
        .0,
        400
    );
}

#[sqlx::test]
async fn collector_identity_is_read_only_and_requires_the_device_token(db: PgPool) {
    let (app, csrf) = logged_in(&db).await;
    let id = Uuid::new_v4();
    let token = create(&app, &csrf, id).await;
    let path = "/api/v1/collector/whoami";
    let identity = || {
        Request::get(path)
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(
        call(&app, owner_request("GET", path, &csrf, Value::Null))
            .await
            .0,
        401
    );
    let (status, response) = call(&app, identity()).await;
    assert_eq!(status, 200);
    assert_eq!(response, json!({"device_id":id}));
    assert!(
        call(&app, owner_request("GET", DEVICES, &csrf, Value::Null))
            .await
            .1[0]["last_sync"]
            .is_null()
    );
    assert_eq!(
        call(
            &app,
            owner_request(
                "POST",
                &format!("{DEVICES}/{id}/revoke"),
                &csrf,
                Value::Null
            )
        )
        .await
        .0,
        204
    );
    assert_eq!(call(&app, identity()).await.0, 401);
}
