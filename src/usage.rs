//! Owner-only aggregates. Only the canonical installation contributes to each event.
use crate::{App, Error};
use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::StatusCode,
};
use chrono::{Days, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Range {
    days: Option<u16>,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct Row {
    day: NaiveDate,
    device_id: Uuid,
    application: Option<String>,
    account: Option<String>,
    project: Option<String>,
    model: Option<String>,
    provider: Option<String>,
    runtime: Option<String>,
    currency: Option<String>,
    // Decimal strings preserve aggregate integers across the JavaScript boundary.
    total: String,
    input: String,
    cached: String,
    output: String,
    reasoning: String,
    cost_pico: Option<String>,
    events: i64,
    priced: i64,
    conflicts: i64,
}

#[derive(Serialize, ToSchema)]
pub struct Usage {
    start: NaiveDate,
    end: NaiveDate,
    rows: Vec<Row>,
}

#[utoipa::path(get,path="/api/v1/usage",tag="usage",security(("session"=[])),
 params(("days"=Option<u16>,Query,description="UTC calendar days including today, 1–365, defaults to 30")),
 responses((status=200,body=Usage,description="Daily effective consumption, both dates inclusive"),
 (status=400,description="Invalid window"),(status=401,description="Owner session required"),
 (status=503,description="Storage or owner settings unavailable")))]
pub async fn usage(
    State(app): State<App>,
    query: Result<Query<Range>, QueryRejection>,
) -> Result<Json<Usage>, Error> {
    let invalid = Error(StatusCode::BAD_REQUEST, "invalid_days");
    let days = query.map_err(|_| invalid)?.days.unwrap_or(30);
    if !(1..=365).contains(&days) {
        return Err(Error(StatusCode::BAD_REQUEST, "invalid_days"));
    }
    let end = Utc::now().date_naive();
    let start = end - Days::new(u64::from(days - 1));
    let rows=sqlx::query_as::<_,Row>(r#"
        WITH usage AS (
            SELECT ((payload->>'occurred_at')::timestamptz AT TIME ZONE 'UTC')::date AS day,
                   device_id, payload AS p, measurement_conflict
            FROM effective_events
        )
        SELECT day, device_id, p->>'application' AS application, p->>'account' AS account,
               p->>'project' AS project, p->>'model' AS model, p->>'provider' AS provider,
               p->>'runtime' AS runtime, p->>'currency' AS currency,
               sum((p->>'total_tokens')::bigint)::text AS total,
               sum((p->>'input_tokens')::bigint)::text AS input,
               sum((p->>'cached_input_tokens')::bigint)::text AS cached,
               sum((p->>'output_tokens')::bigint)::text AS output,
               sum((p->>'reasoning_output_tokens')::bigint)::text AS reasoning,
               (sum((p->>'cost_pico')::bigint) FILTER (WHERE p->>'currency' IS NOT NULL))::text AS cost_pico,
               count(*) AS events,
               count(*) FILTER (WHERE p->>'cost_pico' IS NOT NULL AND p->>'currency' IS NOT NULL) AS priced,
               count(*) FILTER (WHERE measurement_conflict) AS conflicts
        FROM usage WHERE day BETWEEN $1 AND $2
        GROUP BY 1,2,3,4,5,6,7,8,9 ORDER BY 1,2,3,4,5,6,7,8,9
    "#).bind(start).bind(end).fetch_all(&app.db).await?;
    Ok(Json(Usage { start, end, rows }))
}
