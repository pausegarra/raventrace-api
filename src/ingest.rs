use crate::{App, Error, digest, protocol::Batch};
use axum::{
    Json,
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderMap, StatusCode as S, header},
};
use flate2::read::MultiGzDecoder;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::Read,
    sync::Mutex,
    time::{Duration, Instant},
};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Clone, Copy)]
pub struct Limits {
    pub events: usize,
    pub encoded: usize,
    pub decoded: usize,
    pub rate: usize,
    pub burst: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            events: crate::protocol::MAX_EVENTS,
            encoded: 16 << 20,
            decoded: 32 << 20,
            rate: 10,
            burst: 20,
        }
    }
}

#[derive(Default)]
pub struct Buckets(Mutex<HashMap<Uuid, (Instant, f64)>>);
impl Buckets {
    fn check(&self, id: Uuid, l: Limits) -> Result<(), Error> {
        let mut map = self.0.lock().unwrap();
        let now = Instant::now();
        let (last, tokens) = map.entry(id).or_insert((now, l.burst as f64));
        *tokens =
            (*tokens + now.duration_since(*last).as_secs_f64() * l.rate as f64).min(l.burst as f64);
        *last = now;
        if *tokens < 1.0 {
            return Err(Error(S::TOO_MANY_REQUESTS, "rate_limited"));
        }
        *tokens -= 1.0;
        Ok(())
    }
}

const INVALID: Error = Error(S::UNAUTHORIZED, "invalid_device_token");
const BAD: Error = Error(S::BAD_REQUEST, "invalid_batch");
const LARGE: Error = Error(S::PAYLOAD_TOO_LARGE, "batch_too_large");
const MEDIA: Error = Error(S::UNSUPPORTED_MEDIA_TYPE, "unsupported_format");
const BUSY: Error = Error(S::SERVICE_UNAVAILABLE, "unavailable");

fn single<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = h.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

async fn authenticate(app: &App, h: &HeaderMap) -> Result<(Uuid, Vec<u8>), Error> {
    let (scheme, token) = single(h, "authorization")
        .and_then(|v| v.split_once(' '))
        .ok_or(INVALID)?;
    if !scheme.eq_ignore_ascii_case("bearer") || !token.starts_with("rvt_live_") {
        return Err(INVALID);
    }
    let hash = digest(token);
    let id: Uuid =
        sqlx::query_scalar("SELECT id FROM devices WHERE token_hash=$1 AND revoked_at IS NULL")
            .bind(&hash)
            .fetch_optional(&app.db)
            .await?
            .ok_or(INVALID)?;
    app.buckets.check(id, app.limits)?;
    Ok((id, hash))
}

#[derive(Serialize, ToSchema)]
pub struct Identity {
    device_id: Uuid,
}

#[utoipa::path(get,path="/api/v1/collector/whoami",security(("device"=[])),
    responses((status=200,body=Identity,description="Authenticated installation"),
    (status=401,description="Invalid or revoked credential"),
    (status=429,description="Retry later"),(status=503,description="Unavailable")))]
pub async fn whoami(State(app): State<App>, headers: HeaderMap) -> Result<Json<Identity>, Error> {
    let (device_id, _) = authenticate(&app, &headers).await?;
    Ok(Json(Identity { device_id }))
}

#[derive(Serialize, ToSchema)]
pub struct Ack {
    accepted_all: bool,
}

#[utoipa::path(post,path="/api/v1/collector/events/batch",
    security(("device"=[])),params(("Idempotency-Key"=String,Header,description="Same as batch_id")),
    request_body(content=Batch,description="Collector v1 JSON, optionally gzip encoded"),
    responses((status=200,body=Ack,description="Durably accepted"),
     (status=400,description="Invalid batch or idempotency key"),(status=401,description="Invalid device credential"),
     (status=403,description="Device mismatch"),(status=409,description="Conflicting batch or revision"),
     (status=413,description="Body limit"),(status=415,description="Unsupported format"),
     (status=422,description="Invalid event"),(status=429,description="Retry later"),(status=503,description="Unavailable")))]
pub async fn batch(State(app): State<App>, req: Request) -> Result<Json<Ack>, Error> {
    let h = req.headers();
    let (id, hash) = authenticate(&app, h).await?;
    let limits = app.limits;
    if !single(h, "content-type").is_some_and(|v| {
        v.split(';')
            .next()
            .unwrap()
            .trim()
            .eq_ignore_ascii_case("application/json")
    }) {
        return Err(MEDIA);
    }
    let gzip = if h.contains_key(header::CONTENT_ENCODING) {
        match single(h, "content-encoding") {
            Some(v) if v.eq_ignore_ascii_case("gzip") => true,
            Some(v) if v.eq_ignore_ascii_case("identity") => false,
            _ => return Err(MEDIA),
        }
    } else {
        false
    };
    let key = single(h, "idempotency-key").ok_or(BAD)?.to_owned();
    let data = tokio::time::timeout(
        Duration::from_secs(30),
        to_bytes(req.into_body(), limits.encoded),
    )
    .await
    .map_err(|_| Error(S::REQUEST_TIMEOUT, "timeout"))?
    .map_err(|_| LARGE)?;
    let (batch, events) = tokio::task::spawn_blocking(move || {
        let mut unpacked = Vec::new();
        let raw = if gzip {
            MultiGzDecoder::new(&data[..])
                .take(limits.decoded as u64 + 1)
                .read_to_end(&mut unpacked)
                .map_err(|_| BAD)?;
            &unpacked[..]
        } else {
            &data[..]
        };
        if raw.len() > limits.decoded {
            return Err(LARGE);
        }
        // Serde also accepts positional arrays for structs. The v1 envelope is a named object.
        if raw.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
            return Err(BAD);
        }
        let batch: Batch = serde_json::from_slice(raw).map_err(|e| {
            if e.is_data() {
                Error(S::UNPROCESSABLE_ENTITY, "invalid_fields")
            } else {
                BAD
            }
        })?;
        if batch.device_id != id {
            return Err(Error(S::FORBIDDEN, "wrong_device"));
        }
        if key != batch.batch_id {
            return Err(BAD);
        }
        if batch.events.len() > limits.events {
            return Err(LARGE);
        }
        batch.validate()?;
        let events = serde_json::to_string(&batch.events).map_err(|_| BAD)?;
        Ok((batch, events))
    })
    .await
    .map_err(|_| BUSY)??;
    persist(&app, &hash, &batch, &events).await?;
    Ok(Json(Ack { accepted_all: true }))
}

async fn persist(app: &App, hash: &[u8], batch: &Batch, events: &str) -> Result<(), Error> {
    let mut tx = app.db.begin().await?;
    // Serialize writes per installation and check for revocation during decoding.
    let id = batch.device_id;
    sqlx::query(
        "SELECT id FROM devices WHERE id=$1 AND token_hash=$2 AND revoked_at IS NULL FOR UPDATE",
    )
    .bind(id)
    .bind(hash)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(INVALID)?;
    let prior: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT payload_hash FROM receipts WHERE device_id=$1 AND batch_id=$2")
            .bind(id)
            .bind(&batch.batch_id)
            .fetch_optional(&mut *tx)
            .await?;
    let payload_hash = Sha256::digest(events.as_bytes()).to_vec();
    if let Some(old) = prior {
        if old != payload_hash {
            return Err(Error(S::CONFLICT, "batch_conflict"));
        }
    } else {
        sqlx::query("INSERT INTO receipts (device_id,batch_id,payload_hash,collector_version) VALUES ($1,$2,$3,$4)")
            .bind(id).bind(&batch.batch_id).bind(payload_hash).bind(&batch.collector_version).execute(&mut *tx).await?;
        // The row lock makes the existing set stable. No observation is ever overwritten.
        let conflict: bool = sqlx::query_scalar(
            r#"
            WITH incoming AS (
                SELECT item->>'event_id' AS event_id, (item->>'revision')::bigint AS revision, item
                FROM jsonb_array_elements($3::jsonb) AS item
            ), inserted AS (
                INSERT INTO observations (device_id,batch_id,event_id,revision,payload)
                SELECT $1,$2,event_id,revision,item FROM incoming ON CONFLICT DO NOTHING
            )
            SELECT EXISTS (
                SELECT FROM incoming i JOIN observations o USING(event_id,revision)
                WHERE o.device_id=$1 AND i.item <> o.payload
            )
        "#,
        )
        .bind(id)
        .bind(&batch.batch_id)
        .bind(events)
        .fetch_one(&mut *tx)
        .await?;
        if conflict {
            return Err(Error(S::CONFLICT, "revision_conflict"));
        }
    }
    sqlx::query("UPDATE devices SET last_sync=clock_timestamp() WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}
