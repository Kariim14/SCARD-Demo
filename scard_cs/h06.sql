CREATE TABLE scard_human_account (
    user_id text PRIMARY KEY,
    enabled boolean NOT NULL DEFAULT true
);

CREATE TABLE scard_human_run_role (
    user_id text REFERENCES scard_human_account,
    run_id text REFERENCES scard_run,
    role text CHECK (role IN ('viewer', 'operator', 'approver', 'evaluator')),
    PRIMARY KEY (user_id, run_id, role)
);

CREATE TABLE scard_human_session (
    session_digest bytea PRIMARY KEY CHECK (octet_length(session_digest) = 32),
    user_id text NOT NULL REFERENCES scard_human_account,
    created_at timestamptz NOT NULL,
    last_seen timestamptz NOT NULL CHECK (last_seen >= created_at),
    absolute_expires_at timestamptz NOT NULL CHECK (
        absolute_expires_at > created_at AND absolute_expires_at <= created_at + interval '8 hours'
    ),
    revoked_at timestamptz,
    authentication_context_reference text NOT NULL
);
