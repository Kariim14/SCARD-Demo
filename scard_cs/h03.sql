ALTER TABLE scard_credential DROP CONSTRAINT scard_credential_scope_check;
ALTER TABLE scard_credential ADD CONSTRAINT scard_credential_scope_check
    CHECK (scope IN (
        'observation:submit', 'state:read', 'proposal:submit', 'proposal:read', 'proposal:lifecycle'
    ));

CREATE TABLE scard_proposal_access (
    run_id text REFERENCES scard_run,
    principal_id text,
    scope text CHECK (scope IN ('proposal:submit', 'proposal:read', 'proposal:lifecycle')),
    PRIMARY KEY (run_id, principal_id, scope)
);

-- Correlation to a producer's exact inputs and candidate. H03 seeds these bindings in F0 only.
CREATE TABLE scard_proposal_input (
    run_id text,
    state_id text,
    prediction_id text,
    plan_id text,
    candidate_action_id text,
    estimate_id text,
    model_version text NOT NULL,
    catalog_version text NOT NULL,
    policy_reference text NOT NULL,
    target_id text NOT NULL,
    action_type text NOT NULL,
    parameters jsonb NOT NULL,
    PRIMARY KEY (run_id, state_id, prediction_id, plan_id, candidate_action_id, estimate_id),
    FOREIGN KEY (run_id, state_id) REFERENCES scard_snapshot (run_id, state_id),
    FOREIGN KEY (run_id, target_id) REFERENCES scard_run_asset (run_id, asset_id)
);

CREATE TABLE scard_proposal (
    run_id text,
    action_id text,
    state_id text NOT NULL,
    prediction_id text NOT NULL,
    plan_id text NOT NULL,
    candidate_action_id text NOT NULL,
    estimate_id text NOT NULL,
    producer_id text NOT NULL,
    proposal jsonb NOT NULL,
    received_at timestamptz NOT NULL,
    PRIMARY KEY (run_id, action_id),
    FOREIGN KEY (run_id, state_id, prediction_id, plan_id, candidate_action_id, estimate_id)
        REFERENCES scard_proposal_input
);

CREATE TRIGGER scard_proposal_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_proposal
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();
CREATE TRIGGER scard_proposal_input_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_proposal_input
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();
