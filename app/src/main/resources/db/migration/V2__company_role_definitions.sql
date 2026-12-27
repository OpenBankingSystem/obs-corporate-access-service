CREATE TABLE corporate_access.role_catalogs (
    legal_entity_id uuid PRIMARY KEY,
    provisioned_at timestamptz NOT NULL
);
CREATE TABLE corporate_access.role_definitions (
    legal_entity_id uuid NOT NULL REFERENCES corporate_access.role_catalogs(legal_entity_id),
    role_name varchar(64) NOT NULL CHECK (role_name ~ '^[A-Z][A-Z0-9_]*$'),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (legal_entity_id, role_name)
);
CREATE TABLE corporate_access.role_permissions (
    legal_entity_id uuid NOT NULL,
    role_name varchar(64) NOT NULL,
    feature_code varchar(100) NOT NULL,
    action varchar(32) NOT NULL,
    PRIMARY KEY (legal_entity_id, role_name, feature_code, action),
    FOREIGN KEY (legal_entity_id, role_name) REFERENCES corporate_access.role_definitions(legal_entity_id, role_name)
);
CREATE TABLE corporate_access.role_idempotency_records (
    caller varchar(512) NOT NULL,
    request_key varchar(128) NOT NULL,
    operation varchar(32) NOT NULL,
    fingerprint char(64) NOT NULL,
    response bytea NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (caller, request_key)
);
CREATE TABLE corporate_access.role_audit_events (
    id uuid PRIMARY KEY,
    legal_entity_id uuid NOT NULL,
    role_name varchar(64) NOT NULL,
    caller varchar(512) NOT NULL,
    operation varchar(32) NOT NULL,
    previous_revision bigint,
    resulting_revision bigint NOT NULL CHECK (resulting_revision > 0),
    request_fingerprint char(64) NOT NULL,
    created_at timestamptz NOT NULL
);
CREATE INDEX role_audit_history ON corporate_access.role_audit_events(legal_entity_id, role_name, created_at, id);

-- Templates are data provisioned once. Edits are never overwritten by later grants.
CREATE FUNCTION corporate_access.provision_role_catalog(company_id uuid) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE created boolean;
BEGIN
    INSERT INTO corporate_access.role_catalogs(legal_entity_id,provisioned_at)
    VALUES (company_id,CURRENT_TIMESTAMP) ON CONFLICT DO NOTHING RETURNING true INTO created;
    IF created IS DISTINCT FROM true THEN RETURN; END IF;
INSERT INTO corporate_access.role_definitions(legal_entity_id, role_name, created_at, updated_at)
SELECT company_id, r.role_name, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
FROM (VALUES ('VIEWER'), ('OPERATOR'), ('APPROVER'), ('OWNER')) r(role_name);
INSERT INTO corporate_access.role_permissions(legal_entity_id, role_name, feature_code, action)
SELECT r.legal_entity_id, r.role_name, p.feature_code, p.action
FROM corporate_access.role_definitions r
CROSS JOIN (VALUES
    ('CORPORATE_DETAILS_READ','READ'), ('ACCOUNTS_READ','READ'),
    ('PAYMENTS_READ','READ'), ('DOCUMENTS_READ','READ'), ('SIGNATURE_MATRIX_READ','READ'),
    ('PAYMENTS_CREATE','CREATE'), ('PAYMENTS_UPDATE','UPDATE'), ('DOCUMENTS_CREATE','CREATE'),
    ('PAYMENTS_APPROVE','APPROVE'), ('ACCESS_MANAGE','MANAGE'),
    ('SIGNATURE_GROUPS_MANAGE','MANAGE'), ('SIGNATURE_GROUP_MEMBERS_MANAGE','MANAGE'),
    ('SIGNATURE_ORDER_MANAGE','MANAGE'), ('SIGNATURE_APPROVAL_RULES_MANAGE','MANAGE'), ('SIGNATURE_OTP_MANAGE','MANAGE')
) p(feature_code,action)
WHERE r.legal_entity_id = company_id AND (p.feature_code IN ('CORPORATE_DETAILS_READ','ACCOUNTS_READ','PAYMENTS_READ','DOCUMENTS_READ','SIGNATURE_MATRIX_READ')
   OR (r.role_name IN ('OPERATOR','OWNER') AND p.feature_code IN ('PAYMENTS_CREATE','PAYMENTS_UPDATE','DOCUMENTS_CREATE'))
   OR (r.role_name IN ('APPROVER','OWNER') AND p.feature_code = 'PAYMENTS_APPROVE')
   OR (r.role_name = 'OWNER' AND p.feature_code IN ('ACCESS_MANAGE','SIGNATURE_GROUPS_MANAGE','SIGNATURE_GROUP_MEMBERS_MANAGE',
       'SIGNATURE_ORDER_MANAGE','SIGNATURE_APPROVAL_RULES_MANAGE','SIGNATURE_OTP_MANAGE')));
END;
$$;

-- Existing memberships keep their IDs, role names, policies and revisions.
SELECT corporate_access.provision_role_catalog(legal_entity_id)
FROM (SELECT DISTINCT legal_entity_id FROM corporate_access.memberships) existing_companies;
