# RavenTrace API

A single-owner Rust service that receives RavenTrace collector v1 events from multiple installations. Axum serves HTTP, PostgreSQL keeps immutable observations, and SQLx applies embedded migrations on startup. The raventrace web application uses the same origin as the API.

A new database starts with **zero authorized devices**. There is no administrative CLI, first-user registration or shared bootstrap credential. Use the sibling frontend project to serve the dashboard at `/`. Its Compose file includes this service and proxies both API and authentication routes.

## Local startup

Use Docker Compose with BuildKit. Copy `.env.example` to a private `.env` and set two independent URL-safe passwords (for example, generate each with `openssl rand -hex 32`). Compose initializes the PostgreSQL administrator and a separate application login that owns the RavenTrace database. Initialization runs once per volume. Changing environment values alone does not rotate existing database passwords.

```sh
docker compose up -d --build
curl -i http://127.0.0.1:8080/health
docker compose down
```

The example binds to host loopback on `API_PORT` (default 8080). PostgreSQL has no host port. The volume survives shutdown. The public health check returns 200 with an empty body if the process is running. To run the binary directly, set `DATABASE_URL` to a dedicated PostgreSQL database with migration privileges and run `cargo run --locked`. The default `BIND_ADDR` outside Docker is `127.0.0.1:8080`.

### Public HTTPS boundary

Terminate TLS at a trusted reverse proxy. Forward `/auth/*` and `/api/v1/*` to the service on the private network, preserve the original Origin and Authorization headers, and serve the UI on the same origin. Keep the upstream port private. Disable caching, request/response body logging, credential header logging and callback query logging there. Limit concurrent connections, body sizes and timeouts. Set source IP rate limits before forwarding, especially for login and failed bearer requests. The application never relies on forwarded host headers to choose a redirect. It does not enable cross-origin browser access.

Protect database access, storage and backups. Usage labels and repository identifiers can be sensitive. Never enter private paths, secrets or conversation content as labels. Only the v1 field projection is accepted. Logs and errors should never contain request bodies or raw credentials.

## Owner authentication

Create a confidential Keycloak client with the standard authorization code flow and PKCE S256. Register exactly `https://usage.example.org/auth/callback` for the example origin. Google and GitHub can stay upstream of Keycloak. Supply the following settings together from private configuration.

| Setting | Meaning |
| --- | --- |
| PUBLIC_ORIGIN | Canonical HTTPS origin without a trailing slash, or http://localhost:8081 for local browser testing |
| OIDC_ISSUER | Exact realm issuer, e.g. `https://identity.example.org/realms/personal` |
| OIDC_CLIENT_ID | Client ID, e.g. `raventrace` |
| OIDC_CLIENT_SECRET | Confidential client secret held by the service |
| OIDC_SUBJECT | The owner's exact Keycloak `sub` claim for this client |

Missing settings disable login, session checks and management with HTTP 503. Existing device uploads remain available. Fully specified but malformed URLs fail startup. The application verifies the issuer and subject independently of email and upstream provider.

1. Navigate to `GET /auth/login`. The browser-bound state expires in five minutes and can be consumed once.
2. Keycloak redirects to `GET /auth/callback`. The server validates the ID token and nonce, issues an eight-hour Secure, HttpOnly, SameSite=Lax session cookie and redirects to `/`.
3. Read `GET /auth/session` for `authenticated` and the session's `csrf_token`. Send the browser cookie, the exact Origin and `X-CSRF-Token` with every mutation.
4. `POST /auth/logout` ends the current local session. Keycloak's SSO session is separate. Existing local sessions expire independently of issuer availability.

## Usage dashboard

`GET /api/v1/usage?days=30` requires the same owner session as the device list. The accepted window is 1–365 UTC calendar days including today. The response includes inclusive `start` and `end` dates plus `rows`. Each row groups canonical observations by UTC date, installation, application, account, project, model, provider, runtime and currency. Separate currencies must never be added together.

Token counts and non-null estimated cost in pico-units are decimal strings to preserve integer precision. The `events`, `priced` and `conflicts` counts describe coverage. A null price stays unknown. Device filters operate after cross-device deduplication. Replayed copies therefore contribute to only one installation. This read-only extension leaves the v1 collector payload, retries and stored data unchanged.

## Device management for the UI

| Method | Route | Success |
| --- | --- | --- |
| GET | /api/v1/devices | 200 with names, states, UUIDs and timestamps |
| POST | /api/v1/devices | 201 with device ID and one-time token |
| PATCH | /api/v1/devices/{id} | 204 after renaming |
| POST | /api/v1/devices/{id}/rotate | 200 with a replacement token, including for a revoked device |
| POST | /api/v1/devices/{id}/revoke | 204, safe to repeat |

Submit `{"device_id":"60aed68c-c049-4938-871e-406b55f956af","name":"Workstation"}` using the UUID from the installation's `raventrace-collector status --json`. A rename takes only `name`. Device names allow 1–128 characters and must pass metadata privacy checks. Duplicate UUIDs return 409. Creation and rotation return the raw bearer credential once. The database retains its SHA-256 digest. If delivery fails, list the devices and rotate. Old tokens stop working after rotation or revocation. Neither operation removes history.

On macOS or Windows, run `raventrace-collector login --endpoint <origin>` and enter the token at the hidden prompt. The collector saves it in the OS credential store after verification. Each installation requires its own UUID and credential.

`GET /api/v1/collector/whoami` accepts a device bearer token and returns only `{"device_id":"60aed68c-c049-4938-871e-406b55f956af"}`. It shares the upload rate limit and returns 401 for a missing, invalid or revoked token. A browser session alone is insufficient. Verification leaves receipts, usage and the last sync time unchanged. Deploy this endpoint before using collector 0.4 login. Older clients can continue posting batches.

## Ingestion and retries

`POST /api/v1/collector/events/batch` requires a device bearer token, `Content-Type: application/json` and `Idempotency-Key` matching `batch_id`. Optional gzip is supported. The device UUID on the envelope and on each full event must match the credential. Retirements contain only `event_id`, a positive `revision` and `deleted: true`.

A 200 response with `{"accepted_all":true}` follows durable commit or verification of a previously committed receipt. Retries with the same device, batch ID and ordered normalized events are safe across collector upgrades. Missing optional v1 metadata becomes null. An incompatible schema or unknown field is rejected. Conflicts on previously observed revisions or batch IDs return 409. The entire batch rolls back on failure. Invalid events can block a batch until corrected. HTTP 429 and 503 include Retry-After.

| Setting | Default | Scope |
| --- | --- | --- |
| MAX_ENCODED_BYTES | 16777216 | Wire size |
| MAX_DECODED_BYTES | 33554432 | Size after decompression |
| MAX_EVENTS | 5000 | Per request, range 1–5000 |
| DEVICE_RATE | 10 | Requests per second per authenticated installation per process |
| DEVICE_BURST | 20 | Token bucket capacity |

Reduce the collector's `sync.batch_size` after a 413. No upload requires a live connection to Keycloak. A browser session alone cannot upload data.

`receipts` records each accepted batch. `observations` links every distinct revision to the first receipt that introduced it. `current_observations` includes the latest retirement per installation. `effective_events` selects one active observation per shared event ID by lowest device UUID, flagging conflicting token measurements. The original source rows remain available for audit. Cached and reasoning counts are subsets. The provider total is preserved. Nullable `cost_pico` is an estimate in trillionths of a currency unit, separate from actual charges.

## Development

Use stable Rust, Docker and OpenSSL. The test script starts a disposable loopback PostgreSQL instance and runs synthetic HTTP and OIDC tests. Direct `cargo test --locked` requires an isolated `DATABASE_URL` with permission to create test databases.

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
./scripts/test.sh
cargo build --release --locked
cargo run --locked --example openapi > target/openapi.json
```

The generated OpenAPI document describes the HTTP contract. The [design](docs/superpowers/specs/2026-12-23-collector-api-design.md) explains the trust boundaries and reconciliation policy.

For local browser tests, use `PUBLIC_ORIGIN=http://localhost:8081` with the exact Keycloak redirect URI `http://localhost:8081/auth/callback`. Use a browser that supports Secure cookies on localhost. The issuer always requires HTTPS. Public origins must use HTTPS.

## Deploy to K3s

The workflow checks formatting, Clippy, tests against a temporary PostgreSQL 17 container, the image build and the shared Helm chart. Push a numeric tag such as `0.1.0` to publish `ghcr.io/pausegarra/raventrace-api:<tag>` and deploy it using `pausegarra/helm-charts/charts/workload`. Pull requests and pushes to main only verify the project. Build and deploy the API before the frontend.

1. Provision a dedicated PostgreSQL database and login with migration privileges. The API runs migrations at startup. Set a URL-encoded application connection string as the GitHub Actions secret `DATABASE_URL`. Back up the database before applying schema changes. Helm rollback covers the workload only.
2. Configure the confidential Keycloak client for the exact redirect URI `https://raventrace.pausegarra.com/auth/callback`. Set the Actions variable `OIDC_ISSUER` to the complete realm issuer and optionally `OIDC_CLIENT_ID` (defaults to `raventrace`). Set the Actions secrets `OIDC_CLIENT_SECRET` and `OIDC_SUBJECT` for the owner.
3. Set `KUBECONFIG_B64` as a repository secret. Ensure the namespace has `ghcr-secret` for private packages. The deployment applies the application settings as a separate `raventrace-api-secret` Kubernetes Secret. The chart sets `PUBLIC_ORIGIN` to `https://raventrace.pausegarra.com`. Secret changes require a new rollout.
4. Keep API and frontend in the same namespace. The default `HELM_NAMESPACE` is `main`. Optional variables `HELM_RELEASE`, `HELM_CHART_PATH` and `HELM_VALUES_FILE` default to `raventrace-api`, `helm-charts/charts/workload` and `k3s/values.yaml`. The ClusterIP is `raventrace-api-svc:8080`. Only the frontend owns the public Ingress.
