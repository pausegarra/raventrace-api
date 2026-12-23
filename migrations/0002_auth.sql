CREATE TABLE owner_logins (
    state_hash bytea PRIMARY KEY,
    nonce text NOT NULL,
    pkce_verifier text NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT now() + interval '5 minutes'
);

CREATE INDEX owner_logins_expiry ON owner_logins (expires_at);

CREATE TABLE owner_sessions (
    session_hash bytea PRIMARY KEY,
    issuer text NOT NULL,
    subject text NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT now() + interval '8 hours'
);

CREATE INDEX owner_sessions_expiry ON owner_sessions (expires_at);
