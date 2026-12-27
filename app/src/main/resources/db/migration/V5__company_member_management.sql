-- Dismissal closes a profile but lets the person join the same company again under a new profile_id.
-- REVOKED stays the permanent ban: it remains the current membership of the pair forever and blocks re-entry.
ALTER TABLE corporate_access.memberships DROP CONSTRAINT membership_user_company_unique;
ALTER TABLE corporate_access.memberships DROP CONSTRAINT memberships_status_check;
ALTER TABLE corporate_access.memberships ADD CONSTRAINT memberships_status_check
    CHECK (status IN ('ACTIVE', 'BLOCKED', 'REVOKED', 'DISMISSED'));
CREATE UNIQUE INDEX membership_user_company_current ON corporate_access.memberships (user_id, legal_entity_id)
    WHERE status <> 'DISMISSED';

-- A vacation removes access for [vacation_from, vacation_until); access returns by itself afterwards.
ALTER TABLE corporate_access.memberships ADD COLUMN vacation_from timestamptz, ADD COLUMN vacation_until timestamptz,
    ADD CONSTRAINT membership_vacation_interval CHECK ((vacation_from IS NULL) = (vacation_until IS NULL)
        AND (vacation_from IS NULL OR vacation_from < vacation_until));

-- Changes made by a corporate user record that person next to the calling workload.
ALTER TABLE corporate_access.audit_events ADD COLUMN actor_profile_id uuid;

-- New companies give OWNER the people-management permissions. Existing role definitions are never rewritten:
-- a company that already has its roles adds MEMBERS_* through ReplaceRole like any other new capability.
CREATE OR REPLACE FUNCTION corporate_access.provision_role_catalog(company_id uuid) RETURNS void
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
    ('SIGNATURE_ORDER_MANAGE','MANAGE'), ('SIGNATURE_APPROVAL_RULES_MANAGE','MANAGE'), ('SIGNATURE_OTP_MANAGE','MANAGE'),
    ('MEMBERS_READ','READ'), ('MEMBERS_ADD','CREATE'), ('MEMBERS_EDIT','UPDATE'), ('MEMBERS_UPDATE','UPDATE'),
    ('MEMBERS_BLOCK','MANAGE'), ('MEMBERS_UNBLOCK','MANAGE'), ('MEMBERS_BAN','MANAGE'), ('MEMBERS_DISMISS','MANAGE'),
    ('MEMBERS_VACATION','MANAGE')
) p(feature_code,action)
WHERE r.legal_entity_id = company_id AND (p.feature_code IN ('CORPORATE_DETAILS_READ','ACCOUNTS_READ','PAYMENTS_READ','DOCUMENTS_READ','SIGNATURE_MATRIX_READ')
   OR (r.role_name IN ('OPERATOR','OWNER') AND p.feature_code IN ('PAYMENTS_CREATE','PAYMENTS_UPDATE','DOCUMENTS_CREATE'))
   OR (r.role_name IN ('APPROVER','OWNER') AND p.feature_code = 'PAYMENTS_APPROVE')
   OR (r.role_name = 'OWNER' AND p.feature_code IN ('ACCESS_MANAGE','SIGNATURE_GROUPS_MANAGE','SIGNATURE_GROUP_MEMBERS_MANAGE',
       'SIGNATURE_ORDER_MANAGE','SIGNATURE_APPROVAL_RULES_MANAGE','SIGNATURE_OTP_MANAGE'))
   OR (r.role_name = 'OWNER' AND p.feature_code LIKE 'MEMBERS\_%'));
END;
$$;
