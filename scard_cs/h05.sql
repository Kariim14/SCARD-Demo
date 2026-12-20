CREATE TABLE scard_signing_request (
    authorization_id uuid PRIMARY KEY REFERENCES scard_authorization_reservation,
    payload jsonb NOT NULL
);

CREATE TABLE scard_signed_grant (
    authorization_id uuid PRIMARY KEY REFERENCES scard_signing_request,
    envelope_bytes bytea NOT NULL,
    signed_bytes bytea NOT NULL,
    recorded_at timestamptz NOT NULL
);

CREATE TABLE scard_dispatch_intent (
    authorization_id uuid PRIMARY KEY REFERENCES scard_signed_grant,
    request_bytes bytea NOT NULL,
    recorded_at timestamptz NOT NULL
);

CREATE TABLE scard_execution_receipt (
    authorization_id uuid PRIMARY KEY REFERENCES scard_dispatch_intent,
    execution_id text NOT NULL UNIQUE,
    receipt_bytes bytea NOT NULL,
    recorded_at timestamptz NOT NULL
);

CREATE TRIGGER scard_signing_request_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_signing_request
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();
CREATE TRIGGER scard_signed_grant_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_signed_grant
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();
CREATE TRIGGER scard_dispatch_intent_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_dispatch_intent
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();
CREATE TRIGGER scard_execution_receipt_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON scard_execution_receipt
    FOR EACH STATEMENT EXECUTE FUNCTION scard_refuse_history_change();
