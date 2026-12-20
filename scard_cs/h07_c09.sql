-- H07 / C09 independent verification job and authenticated feedback persistence.
-- Additive extension to H02-H06 schemas; all tables are strictly append-only.

ALTER TABLE scard_credential DROP CONSTRAINT scard_credential_scope_check;
ALTER TABLE scard_credential ADD CONSTRAINT scard_credential_scope_check
    CHECK (scope IN (
        'observation:submit', 'state:read', 'proposal:submit',
        'proposal:read', 'proposal:lifecycle', 'verification:submit'
    ));

CREATE TABLE scard_verification_job (
    authorization_id uuid PRIMARY KEY REFERENCES scard_execution_receipt,
    job_id text NOT NULL UNIQUE,
    run_id text NOT NULL,
    action_id text NOT NULL,
    attempt_id text NOT NULL,
    execution_id text NOT NULL,
    request_bytes bytea NOT NULL,
    response_bytes bytea NOT NULL,
    recorded_at timestamptz NOT NULL,
    UNIQUE (run_id, action_id, attempt_id)
);

CREATE TABLE scard_verification_cycle (
    cycle_id text PRIMARY KEY,
    authorization_id uuid NOT NULL REFERENCES scard_verification_job,
    run_id text NOT NULL,
    action_id text NOT NULL,
    attempt_id text NOT NULL,
    probe_cycle_number integer NOT NULL CHECK (probe_cycle_number >= 1),
    probe_timestamp_utc text NOT NULL,
    cycle_bytes bytea NOT NULL,
    recorded_at timestamptz NOT NULL,
    UNIQUE (authorization_id, probe_cycle_number)
);

CREATE TABLE scard_verification_result (
    authorization_id uuid PRIMARY KEY REFERENCES scard_verification_job,
    verification_id text NOT NULL UNIQUE,
    run_id text NOT NULL,
    action_id text NOT NULL,
    attempt_id text NOT NULL,
    final_classification text NOT NULL CHECK (
        final_classification IN ('verified_effective', 'ineffective', 'unknown')
    ),
    result_bytes bytea NOT NULL,
    recorded_at timestamptz NOT NULL
);

CREATE TRIGGER scard_verification_job_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_verification_job
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();
CREATE TRIGGER scard_verification_cycle_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_verification_cycle
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();
CREATE TRIGGER scard_verification_result_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_verification_result
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();
