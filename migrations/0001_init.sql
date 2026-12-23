CREATE TABLE devices (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    token_hash bytea UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    issued_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    last_sync timestamptz,
    CHECK ((token_hash IS NULL) = (revoked_at IS NOT NULL))
);

CREATE TABLE device_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES devices,
    action text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE receipts (
    device_id uuid NOT NULL REFERENCES devices,
    batch_id text NOT NULL,
    payload_hash bytea NOT NULL,
    collector_version text NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (device_id, batch_id)
);

CREATE TABLE observations (
    device_id uuid NOT NULL,
    batch_id text NOT NULL,
    event_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    payload jsonb NOT NULL,
    PRIMARY KEY (device_id, event_id, revision),
    FOREIGN KEY (device_id, batch_id) REFERENCES receipts
);

-- Retire only the reporting installation's copy. Never compare revisions across devices.
CREATE VIEW current_observations AS
SELECT DISTINCT ON (event_id, device_id) *
FROM observations ORDER BY event_id, device_id, revision DESC;

CREATE VIEW effective_events AS
WITH active AS (
    SELECT *, jsonb_build_array(
        payload->'input_tokens', payload->'cached_input_tokens', payload->'output_tokens',
        payload->'reasoning_output_tokens', payload->'total_tokens'
    ) AS measurement
    FROM current_observations WHERE NOT (payload ? 'deleted')
), ranked AS (
    SELECT *, first_value(measurement) OVER (PARTITION BY event_id ORDER BY device_id) AS chosen
    FROM active
)
SELECT DISTINCT ON (event_id) device_id, batch_id, event_id, revision, payload,
    bool_or(measurement <> chosen) OVER (PARTITION BY event_id) AS measurement_conflict
FROM ranked ORDER BY event_id, device_id;
