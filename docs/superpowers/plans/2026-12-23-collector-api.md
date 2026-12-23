# Collector API Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Accept durable collector batches from registered devices and authorize only the owner to provision credentials via HTTP.

**Architecture:** Axum routes share a PostgreSQL pool. Browser authorization and collector ingestion use separate credentials and adapters.

**Tech Stack:** Rust, Tokio, Axum, SQLx, PostgreSQL, OpenID Connect, Utoipa, Docker Compose.

## Global Constraints

Single owner, same-origin HTTPS, no UI, public registration or admin CLI. No real data or deployment. Preserve collector v1 and do not modify the collector.
Follow docs/superpowers/specs/2026-12-23-collector-api-design.md for limits, error codes, routes and exact security and persistence rules.

---

### Task 1. Server and persistence

- [x] In Cargo.toml, src/main.rs, src/lib.rs and migrations/0001_init.sql define startup, shared errors, devices, audit, login attempts, sessions, receipts and observations.
- [x] Test migrations and restart with an isolated PostgreSQL container. Require `assert_eq!(health.status(), 200)` and inspect the effective view in tests/api.rs.
- [x] Run `cargo check` and commit the shared service once the router compiles.

### Task 2. Owner authentication

- [x] Test denied sessions, CSRF, bad state and wrong users with a synthetic issuer in src/auth.rs. Run `cargo test auth` before and after adding validation.
- [x] Implement `pub fn routes() -> Router<App>` and owner middleware in src/auth.rs using PKCE, hashed cookies and PostgreSQL expiries. Assert callback replay fails. Commit the adapter.

### Task 3. Device lifecycle

- [x] In tests/api.rs use an isolated session to assert `assert_eq!(create.status(), 201)` and denial with a bearer credential alone.
- [x] Implement owner-only `pub fn routes() -> Router<App>` in src/devices.rs with atomic create, rename, rotate, revoke and list operations, audit rows and no-store secrets. Run `cargo test --test api` and commit.

### Task 4. Ingestion

- [x] Exercise synthetic v1 gzip and plain uploads, lost ACKs, stale and conflicting revisions, tombstones, shared IDs and failure cases in tests/api.rs.
- [x] Implement bounded decoding and allowlisted validation in src/ingest.rs and src/protocol.rs. Store receipts and observations in one transaction using the locked device row. Require `assert_eq!(ack["accepted_all"], true)` and one effective row per shared ID.
- [x] Run `cargo test --locked` with the isolated database and commit.

### Task 5. Packaging and verification

- [x] Export the Utoipa contract, document owner setup and proxy boundaries in README.md, and package Dockerfile and compose.yaml.
- [x] Run `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, `cargo build --release --locked`, `docker compose config -q` and `docker compose build`. Expect zero exit status. Check health and unauthenticated denials, remove test containers, and commit packaging.

## Execution notes

Server, auth, device management and ingestion shipped in one atomic commit so that every committed router builds. Owner session tables live in migrations/0002_auth.sql. Local verification used a disposable PostgreSQL 17 container, an ephemeral OIDC issuer and isolated synthetic collector exports. Public TLS, the owner's Keycloak instance and the future UI were outside the test environment.
