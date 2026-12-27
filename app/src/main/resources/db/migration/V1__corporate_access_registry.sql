CREATE SCHEMA IF NOT EXISTS corporate_access;

CREATE TABLE corporate_access.memberships (
    profile_id uuid PRIMARY KEY,
    user_id uuid NOT NULL,
    legal_entity_id uuid NOT NULL,
    status varchar(16) NOT NULL CHECK (status IN ('ACTIVE', 'BLOCKED', 'REVOKED')),
    policy bytea NOT NULL,
    valid_from timestamptz,
    valid_until timestamptz,
    lock_version bigint NOT NULL DEFAULT 0 CHECK (lock_version >= 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT membership_user_company_unique UNIQUE (user_id, legal_entity_id),
    CONSTRAINT membership_valid_interval CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from < valid_until)
);
CREATE INDEX membership_user_active_page ON corporate_access.memberships (user_id, profile_id)
    WHERE status = 'ACTIVE';

CREATE TABLE corporate_access.idempotency_records (
    id uuid PRIMARY KEY,
    caller varchar(512) NOT NULL,
    idempotency_key varchar(128) NOT NULL,
    fingerprint varchar(64) NOT NULL,
    response bytea NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT idempotency_caller_key_unique UNIQUE (caller, idempotency_key)
);

CREATE TABLE corporate_access.audit_events (
    id uuid PRIMARY KEY,
    caller varchar(512) NOT NULL,
    operation varchar(32) NOT NULL,
    profile_id uuid NOT NULL REFERENCES corporate_access.memberships(profile_id),
    previous_revision bigint,
    resulting_revision bigint NOT NULL CHECK (resulting_revision >= 1),
    request_fingerprint varchar(64) NOT NULL,
    created_at timestamptz NOT NULL
);
CREATE INDEX audit_profile_history ON corporate_access.audit_events (profile_id, created_at, id);
