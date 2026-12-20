CREATE TABLE scard_run (
    run_id text PRIMARY KEY
);

CREATE TABLE scard_credential (
    token_digest bytea PRIMARY KEY,
    principal_id text NOT NULL,
    audience text NOT NULL,
    scope text NOT NULL CHECK (scope IN ('observation:submit', 'state:read')),
    active_from timestamptz NOT NULL,
    active_until timestamptz NOT NULL CHECK (active_until > active_from),
    revoked boolean NOT NULL DEFAULT false
);

CREATE TABLE scard_state_reader (
    run_id text REFERENCES scard_run,
    principal_id text,
    PRIMARY KEY (run_id, principal_id)
);

CREATE TABLE scard_run_asset (
    run_id text REFERENCES scard_run,
    asset_id text,
    PRIMARY KEY (run_id, asset_id)
);

CREATE TABLE scard_source (
    run_id text REFERENCES scard_run,
    source_id text,
    principal_id text NOT NULL,
    source_type text NOT NULL CHECK (source_type IN ('monitoring', 'decoy')),
    origin text NOT NULL,
    bindings jsonb NOT NULL CHECK (jsonb_typeof(bindings) = 'array'),
    freshness_policy_version text NOT NULL,
    max_age_seconds integer NOT NULL DEFAULT 60 CHECK (max_age_seconds >= 0),
    max_skew_seconds integer NOT NULL DEFAULT 5 CHECK (max_skew_seconds >= 0),
    PRIMARY KEY (run_id, source_id)
);

CREATE TABLE scard_evidence_reference (
    run_id text,
    source_id text,
    evidence_reference text,
    PRIMARY KEY (run_id, source_id, evidence_reference),
    FOREIGN KEY (run_id, source_id) REFERENCES scard_source
);

CREATE TABLE scard_observation (
    run_id text,
    source_id text,
    event_id text,
    canonical_input jsonb NOT NULL,
    incident jsonb NOT NULL,
    receipt jsonb NOT NULL,
    received_at timestamptz NOT NULL,
    freshness_policy_version text NOT NULL,
    evidence_reference text NOT NULL,
    max_age_seconds integer NOT NULL,
    max_skew_seconds integer NOT NULL,
    PRIMARY KEY (run_id, source_id, event_id),
    FOREIGN KEY (run_id, source_id, evidence_reference) REFERENCES scard_evidence_reference
);

CREATE TABLE scard_snapshot (
    state_id text PRIMARY KEY,
    run_id text NOT NULL REFERENCES scard_run,
    revision bigint NOT NULL CHECK (revision > 0),
    snapshot jsonb NOT NULL,
    UNIQUE (run_id, revision),
    UNIQUE (run_id, state_id)
);

CREATE TABLE scard_processing (
    run_id text,
    source_id text,
    event_id text,
    applied_state_id text,
    retry_count integer NOT NULL DEFAULT 0 CHECK (retry_count BETWEEN 0 AND 5),
    next_retry_at timestamptz NOT NULL,
    review_required boolean NOT NULL DEFAULT false,
    last_error text,
    PRIMARY KEY (run_id, source_id, event_id),
    FOREIGN KEY (run_id, source_id, event_id) REFERENCES scard_observation,
    FOREIGN KEY (run_id, applied_state_id) REFERENCES scard_snapshot (run_id, state_id),
    CHECK (applied_state_id IS NULL OR NOT review_required)
);

CREATE INDEX scard_pending
    ON scard_processing (run_id, next_retry_at)
    WHERE applied_state_id IS NULL AND NOT review_required;

CREATE TABLE scard_audit (
    audit_id uuid PRIMARY KEY,
    record jsonb NOT NULL
);

CREATE FUNCTION scard_refuse_history_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'SCARD history is append-only';
END;
$$;

CREATE TRIGGER scard_snapshot_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_snapshot
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();
CREATE TRIGGER scard_observation_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_observation
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();
CREATE TRIGGER scard_audit_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_audit
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();


