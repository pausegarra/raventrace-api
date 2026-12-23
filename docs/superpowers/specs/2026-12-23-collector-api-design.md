# RavenTrace collector API

## Scope

Build one Rust service in the independent api repository for a single owner and multiple devices. Ship the ingestion endpoint, device-management HTTP endpoints and the server side of Keycloak login for a future same-origin UI. Exclude the UI itself, dashboard queries, CLI administration, public enrollment, collector changes and deployment. Until the UI exists, use synthetic integration tests to exercise enrollment. A fresh production installation has zero authorized devices.

Use Axum, Tokio, Tower, SQLx with PostgreSQL migrations, and Utoipa for a versioned OpenAPI document. Keep HTTP, OIDC and database adapters separate from device lifecycle and ingestion rules. Ship a Dockerfile and a Compose example with persistent PostgreSQL storage. Bind the service to loopback on the host by default. Terminate HTTPS at the operator's reverse proxy, keep PostgreSQL private and configure an explicit external origin. Never derive redirects from arbitrary forwarded headers.

## Owner access and future UI

Use a confidential [Keycloak client](https://www.keycloak.org/docs/latest/server_admin/index.html) with authorization code flow and PKCE S256. GET /auth/login starts a short-lived, browser-bound, single-use state and nonce exchange. GET /auth/callback verifies state, redeems the code and validates the ID token signature, issuer, audience, expiry and nonce using an established OIDC library. Only the configured [issuer and subject pair](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability) can open a session. Google and GitHub remain upstream of Keycloak. Neither email nor first login grants ownership.

Store opaque session identifiers as digests in PostgreSQL with an absolute eight-hour expiry. Set a fresh Secure, HttpOnly, SameSite=Lax host-only cookie at path / after login. Redirect to a fixed same-origin path. Keep OIDC credentials out of browser storage. GET /auth/session returns session status and a CSRF token for the UI. Require the exact configured Origin and a session-bound CSRF header for all authenticated mutations, including POST /auth/logout, which invalidates the local session and clears the cookie. Disable cross-origin access. Missing owner configuration disables login and management. Keycloak unavailability must not block ingestion with existing device credentials.

## Device management

All routes below require the owner's session. A device bearer token never grants management rights. Use the existing installation UUID shown by collector status. Display names are editable labels independent of OS, hostname and usage account.

| Method | Path | Behavior |
| --- | --- | --- |
| GET | /api/v1/devices | List UUID, name, state, creation, token issue, revocation and last successful ingestion times |
| POST | /api/v1/devices | Register an existing collector UUID and display name, issue its first token, return 201 or 409 for a duplicate UUID |
| PATCH | /api/v1/devices/{id} | Rename the device |
| POST | /api/v1/devices/{id}/rotate | Atomically replace the active token, or explicitly reactivate a revoked device with a new token |
| POST | /api/v1/devices/{id}/revoke | Idempotently invalidate the token and preserve usage history |

Generate 32 random bytes with the OS CSPRNG and encode as a URL-safe opaque bearer token with a RavenTrace prefix. Return the secret only in the creation or rotation response with Cache-Control no-store. Store only a unique SHA-256 digest. If the response is lost, the owner can list devices and rotate again. Record lifecycle actions without credentials. Serialize credential changes with ingestion on the device row and recheck token validity before accepting writes.

The macOS collector already reads a bearer token from Keychain for the endpoint hostname. Future Windows support can use Credential Manager under the collecting user's account. Neither OS requires a change to the wire format.

## Collector protocol v1

Accept POST /api/v1/collector/events/batch over HTTPS with Authorization Bearer, application/json, optional gzip and Idempotency-Key equal to batch_id. Require device authentication independent of browser sessions. Document source rate limits for the proxy. Use a configurable per-device token bucket in the service, initially 10 requests per second with a burst of 20. Authenticate before decompression. Start with configurable limits of 16 MiB encoded, 32 MiB decoded and 1–5000 events. Bound decompression while streaming. Document reducing collector batch size after a 413.

Follow collector 0.3.1 DESIGN.md, src/adapters/http.rs and the PUBLIC projection and sanitize rules in src/adapters/report.rs. Require schema_version 1, collector_version, device_id, batch_id and events. Check the authenticated UUID against the envelope and each full event. Accept event_id, positive revision and deleted=true alone for retirements. Reject duplicate event IDs within a batch. Validate explicit fields, types and bounds before persistence. Preserve sanitized nulls, original identifiers, attribution confidence, timestamps and independent provider, app, runtime, account, project and device dimensions. Accept earlier v1 records missing optional enrichment fields. Reject unknown schema versions and unrecognized fields without echoing input. Never store raw bodies, private paths, content or secrets. Preserve measured counters and provider totals as integers and nullable estimated cost, currency and pricing version separately from actual charges.

## Durable ingestion and audit

Use one database transaction per batch. Link each new observation to its first receipt, including collector version and server receipt time. Record a receipt keyed by device UUID and batch ID with a digest of the ordered validated events. Exclude collector version from the digest, since the same batch can be retried after an upgrade. Identical retries succeed without another write to usage history. Conflicting reuse returns 409. Serialize concurrent attempts for the same device.

Keep immutable observations keyed by device, event ID and revision with receipt provenance. Store previously unseen stale revisions for audit and ignore them for current state. Identical known revisions are safe to acknowledge even if regrouped. Reject changed content for the same device, event and revision with 409. A retirement remains the latest state for that device until a higher revision arrives. Device revocation never retires events.

Expose an internal SQL view of the latest observation per device and event, then select one active observation per shared event ID. Prefer the lowest device UUID as a stable tie-breaker, flag conflicting measurements and retain every source for inspection. Revisions are local to a device. Retiring one copy leaves other active copies eligible. Keep the chosen record intact to avoid mixing attribution and counts from different observations.

Return HTTP 200 with `{"accepted_all":true}` only after commit or verification of an already committed receipt. Roll back the entire batch on failure. Return sanitized errors for malformed requests (400), absent or invalid credentials (401), wrong device or owner (403), conflicts (409), size (413), unsupported encoding or media (415) and invalid events (422). Supply Retry-After on throttling (429) and temporary storage failure (503). The existing collector retains unacknowledged events and retries. A permanently invalid event may block its batch until corrected. Include a safe field code and event index where useful.

## Verification

- Run formatting, Clippy with warnings denied, locked tests and a locked release build. Verify migrations on empty PostgreSQL and on restart, Compose configuration, container build and minimal public GET /health.
- Use isolated PostgreSQL, a test OIDC issuer and synthetic collector fixtures. Exercise account denial, forged and expired sessions, state and nonce errors, CSRF, logout, disabled management, and separation of bearer and session routes.
- Exercise UI-equivalent HTTP creation, listing, rename, rotation, revocation, reactivation and simultaneous rotation and upload. Verify one-time secret display and sanitized logs including proxy callback URLs.
- Check plain JSON and gzip, older optional fields, envelope mismatch, malformed input, size limits, throttling, duplicate and reordered deliveries, cross-device duplicates, late revisions, retirements, rollback, lost acknowledgements and retries during Keycloak downtime.
- Never touch installed collectors, live sync settings, real usage data or the owner's Keycloak instance during local validation.
