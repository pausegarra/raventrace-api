use crate::{App, Error, digest, secret};
use axum::{
    Json, Router,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::StatusCode,
    routing::{get, patch, post},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

#[derive(OpenApi)]
#[openapi(
    paths(
        list_devices,
        create_device,
        rename_device,
        rotate_device,
        revoke_device
    ),
    components(schemas(RegisterDevice, RenameDevice, IssuedToken, Device, DeviceState))
)]
pub struct DeviceDoc;

pub fn routes() -> Router<App> {
    Router::new()
        .route("/api/v1/devices", get(list_devices).post(create_device))
        .route("/api/v1/devices/{id}", patch(rename_device))
        .route("/api/v1/devices/{id}/rotate", post(rotate_device))
        .route("/api/v1/devices/{id}/revoke", post(revoke_device))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct RegisterDevice {
    /// Existing installation UUID from collector status.
    device_id: Uuid,
    /// Nonblank display name without control characters.
    #[schema(min_length = 1, max_length = 128)]
    name: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct RenameDevice {
    /// Nonblank display name without control characters.
    #[schema(min_length = 1, max_length = 128)]
    name: String,
}

#[derive(Serialize, ToSchema)]
struct IssuedToken {
    device_id: Uuid,
    /// Shown only once. Rotate the device token if this response is lost.
    token: String,
}

impl IssuedToken {
    fn new(device_id: Uuid) -> Self {
        Self {
            device_id,
            token: format!("rvt_live_{}", secret()),
        }
    }
}

#[derive(Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "text", rename_all = "lowercase")]
enum DeviceState {
    Active,
    Revoked,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct Device {
    device_id: Uuid,
    name: String,
    state: DeviceState,
    created_at: DateTime<Utc>,
    issued_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    last_sync: Option<DateTime<Utc>>,
}

fn validate_name(name: &str) -> Result<(), Error> {
    if name.trim().is_empty() || name.chars().count() > 128 || !crate::protocol::safe_text(name) {
        return Err(Error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_device_name",
        ));
    }
    Ok(())
}

// Enforce a named object at the boundary, retaining duplicate and unknown field errors.
struct Object<T> {
    fields: T,
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct Named<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Named<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> Result<Self::Value, M::Error> {
                let fields = T::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(Object { fields })
            }
        }
        input.deserialize_map(Named(std::marker::PhantomData))
    }
}

fn invalid_body(rejection: JsonRejection) -> Error {
    match rejection.status() {
        StatusCode::UNSUPPORTED_MEDIA_TYPE => {
            Error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "expected_json")
        }
        StatusCode::PAYLOAD_TOO_LARGE => Error(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"),
        _ => Error(StatusCode::BAD_REQUEST, "invalid_device_body"),
    }
}

fn invalid_id(_: PathRejection) -> Error {
    Error(StatusCode::BAD_REQUEST, "invalid_device_id")
}

async fn audit_and_commit(
    mut tx: Transaction<'_, Postgres>,
    id: Uuid,
    action: &'static str,
) -> Result<(), Error> {
    sqlx::query("INSERT INTO device_audit (device_id, action) VALUES ($1, $2)")
        .bind(id)
        .bind(action)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

#[utoipa::path(
    get, path = "/api/v1/devices", tag = "devices",
    security(("session" = [])),
    responses(
        (status = 200, description = "All devices, including revoked devices", body = [Device]),
        (status = 401, description = "Owner session required"),
        (status = 503, description = "Management or storage unavailable")
    )
)]
async fn list_devices(State(app): State<App>) -> Result<Json<Vec<Device>>, Error> {
    let rows = sqlx::query_as(
        "SELECT id AS device_id, name, created_at, issued_at, revoked_at, last_sync,
                CASE WHEN revoked_at IS NULL THEN 'active' ELSE 'revoked' END AS state
         FROM devices ORDER BY created_at, id",
    )
    .fetch_all(&app.db)
    .await?;
    Ok(Json(rows))
}

#[utoipa::path(
    post, path = "/api/v1/devices", tag = "devices",
    security(("session" = [], "csrf" = [])),
    params(("Origin" = String, Header, description = "Configured external origin")),
    request_body = RegisterDevice,
    responses(
        (status = 201, description = "Device registered", body = IssuedToken),
        (status = 400, description = "Malformed registration"),
        (status = 401, description = "Owner session required"),
        (status = 403, description = "Invalid origin or CSRF token"),
        (status = 409, description = "Device already registered"),
        (status = 413, description = "Request too large"),
        (status = 415, description = "Expected JSON"),
        (status = 422, description = "Invalid display name"),
        (status = 503, description = "Management or storage unavailable")
    )
)]
async fn create_device(
    State(app): State<App>,
    body: Result<Json<Object<RegisterDevice>>, JsonRejection>,
) -> Result<(StatusCode, Json<IssuedToken>), Error> {
    let Json(Object {
        fields: RegisterDevice { device_id, name },
    }) = body.map_err(invalid_body)?;
    validate_name(&name)?;
    let issued = IssuedToken::new(device_id);
    let mut tx = app.db.begin().await?;
    let result = sqlx::query(
        "INSERT INTO devices (id, name, token_hash) VALUES ($1, $2, $3)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(device_id)
    .bind(name)
    .bind(digest(&issued.token))
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() == 0 {
        return Err(Error(StatusCode::CONFLICT, "device_exists"));
    }
    audit_and_commit(tx, device_id, "create").await?;
    Ok((StatusCode::CREATED, Json(issued)))
}

#[utoipa::path(
    patch, path = "/api/v1/devices/{id}", tag = "devices",
    security(("session" = [], "csrf" = [])),
    params(("id" = Uuid, Path), ("Origin" = String, Header, description = "Configured external origin")),
    request_body = RenameDevice,
    responses(
        (status = 204, description = "Device renamed"),
        (status = 400, description = "Malformed request"),
        (status = 401, description = "Owner session required"),
        (status = 403, description = "Invalid origin or CSRF token"),
        (status = 404, description = "Unknown device"),
        (status = 413, description = "Request too large"),
        (status = 415, description = "Expected JSON"),
        (status = 422, description = "Invalid display name"),
        (status = 503, description = "Management or storage unavailable")
    )
)]
async fn rename_device(
    State(app): State<App>,
    id: Result<Path<Uuid>, PathRejection>,
    body: Result<Json<Object<RenameDevice>>, JsonRejection>,
) -> Result<StatusCode, Error> {
    let Path(id) = id.map_err(invalid_id)?;
    let Json(Object {
        fields: RenameDevice { name },
    }) = body.map_err(invalid_body)?;
    validate_name(&name)?;
    let mut tx = app.db.begin().await?;
    let result = sqlx::query("UPDATE devices SET name = $2 WHERE id = $1")
        .bind(id)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    if result.rows_affected() == 0 {
        return Err(Error(StatusCode::NOT_FOUND, "device_not_found"));
    }
    audit_and_commit(tx, id, "rename").await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post, path = "/api/v1/devices/{id}/rotate", tag = "devices",
    security(("session" = [], "csrf" = [])),
    params(("id" = Uuid, Path), ("Origin" = String, Header, description = "Configured external origin")),
    responses(
        (status = 200, description = "Token replaced and device activated", body = IssuedToken),
        (status = 400, description = "Malformed device ID"),
        (status = 401, description = "Owner session required"),
        (status = 403, description = "Invalid origin or CSRF token"),
        (status = 404, description = "Unknown device"),
        (status = 503, description = "Management or storage unavailable")
    )
)]
async fn rotate_device(
    State(app): State<App>,
    id: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<IssuedToken>, Error> {
    let Path(id) = id.map_err(invalid_id)?;
    let issued = IssuedToken::new(id);
    let mut tx = app.db.begin().await?;
    let result = sqlx::query(
        "UPDATE devices SET token_hash = $2, issued_at = clock_timestamp(), revoked_at = NULL
         WHERE id = $1",
    )
    .bind(id)
    .bind(digest(&issued.token))
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() == 0 {
        return Err(Error(StatusCode::NOT_FOUND, "device_not_found"));
    }
    audit_and_commit(tx, id, "rotate").await?;
    Ok(Json(issued))
}

#[utoipa::path(
    post, path = "/api/v1/devices/{id}/revoke", tag = "devices",
    security(("session" = [], "csrf" = [])),
    params(("id" = Uuid, Path), ("Origin" = String, Header, description = "Configured external origin")),
    responses(
        (status = 204, description = "Device revoked or already inactive"),
        (status = 400, description = "Malformed device ID"),
        (status = 401, description = "Owner session required"),
        (status = 403, description = "Invalid origin or CSRF token"),
        (status = 404, description = "Unknown device"),
        (status = 503, description = "Management or storage unavailable")
    )
)]
async fn revoke_device(
    State(app): State<App>,
    id: Result<Path<Uuid>, PathRejection>,
) -> Result<StatusCode, Error> {
    let Path(id) = id.map_err(invalid_id)?;
    let mut tx = app.db.begin().await?;
    // Serialize the decision with ingestion and rotation. Retries preserve the
    // original revocation time and do not duplicate the audit entry.
    let revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM devices WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(Error(StatusCode::NOT_FOUND, "device_not_found"))?;
    if !revoked {
        sqlx::query(
            "UPDATE devices SET token_hash = NULL, revoked_at = clock_timestamp() WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        audit_and_commit(tx, id, "revoke").await?;
    } else {
        tx.commit().await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_reject_empty_control_and_overlong_labels() {
        for name in [
            "",
            "  ",
            "rvt_live_fake",
            "Bearer value",
            "station\0one",
            "lab\n",
            &"a".repeat(129),
        ] {
            assert!(validate_name(name).is_err());
        }
        assert!(validate_name("Estación de trabajo").is_ok());
        assert!(validate_name(&"á".repeat(128)).is_ok());
    }

    #[test]
    fn management_input_cannot_assign_credentials_or_state() {
        let body = serde_json::json!({"device_id": Uuid::nil(), "name": "Test", "token": "test"});
        assert!(serde_json::from_value::<RegisterDevice>(body).is_err());
        let body = serde_json::json!({"name": "Test", "state": "active"});
        assert!(serde_json::from_value::<RenameDevice>(body).is_err());
    }

    #[test]
    fn token_has_a_prefix_and_32_bytes_of_url_safe_data() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let issued = IssuedToken::new(Uuid::nil());
        let encoded = issued.token.strip_prefix("rvt_live_").unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(encoded).unwrap().len(), 32);
    }

    #[test]
    fn contract_requires_both_session_and_csrf_for_every_mutation() {
        let doc = serde_json::to_value(DeviceDoc::openapi()).unwrap();
        for (path, method) in [
            ("/api/v1/devices", "post"),
            ("/api/v1/devices/{id}", "patch"),
            ("/api/v1/devices/{id}/rotate", "post"),
            ("/api/v1/devices/{id}/revoke", "post"),
        ] {
            let operation = &doc["paths"][path][method];
            assert_eq!(
                operation["security"],
                serde_json::json!([{"session": [], "csrf": []}])
            );
            assert!(
                operation["parameters"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|param| {
                        param["name"] == "Origin"
                            && param["in"] == "header"
                            && param["required"] == true
                    })
            );
        }
    }

    #[test]
    fn listed_fields_exclude_credentials() {
        let now = Utc::now();
        let row = Device {
            device_id: Uuid::nil(),
            name: "Test".into(),
            state: DeviceState::Revoked,
            created_at: now,
            issued_at: now,
            revoked_at: Some(now),
            last_sync: None,
        };
        assert_eq!(
            serde_json::to_value(row).unwrap(),
            serde_json::json!({
                "device_id": Uuid::nil(), "name": "Test", "state": "revoked",
                "created_at": now, "issued_at": now, "revoked_at": now, "last_sync": null
            })
        );
    }
}
