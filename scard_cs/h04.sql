ALTER TABLE scard_proposal ADD CONSTRAINT scard_proposal_state_identity
    UNIQUE (run_id, action_id, state_id);

CREATE TABLE scard_governor_decision (
    decision_id text PRIMARY KEY,
    evaluation_sequence bigint GENERATED ALWAYS AS IDENTITY,
    run_id text NOT NULL,
    action_id text NOT NULL,
    state_id text NOT NULL,
    evaluated_at timestamptz NOT NULL,
    decision jsonb NOT NULL,
    action_bytes bytea NOT NULL,
    reviewed_context_bytes bytea NOT NULL,
    UNIQUE (run_id, action_id, decision_id),
    FOREIGN KEY (run_id, action_id, state_id) REFERENCES scard_proposal (run_id, action_id, state_id)
);

CREATE INDEX scard_governor_latest ON scard_governor_decision
    (run_id, action_id, evaluated_at DESC, evaluation_sequence DESC);

-- Internal reservation identities. This table has no grant, signature or dispatch fields.
CREATE TABLE scard_authorization_reservation (
    authorization_id uuid PRIMARY KEY,
    attempt_id uuid NOT NULL UNIQUE,
    decision_id text NOT NULL UNIQUE,
    run_id text NOT NULL,
    action_id text NOT NULL,
    reserved_at timestamptz NOT NULL,
    UNIQUE (run_id, action_id),
    FOREIGN KEY (run_id, action_id, decision_id)
        REFERENCES scard_governor_decision (run_id, action_id, decision_id)
);

CREATE TRIGGER scard_governor_decision_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_governor_decision
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();
CREATE TRIGGER scard_authorization_reservation_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_authorization_reservation
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();
