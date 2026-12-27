-- Decided by the business on 2026-10-12, as an explicit exception to "a new capability never enters existing roles":
-- every existing OWNER gets all people-management permissions at once, and the four default roles get messaging,
-- because the ticket service now checks MESSAGES_* and members must keep the correspondence they had before.
-- Grants a company removed later are not touched again; changed roles move to a new revision.
WITH added AS (
    INSERT INTO corporate_access.role_permissions(legal_entity_id, role_name, feature_code, action)
    SELECT d.legal_entity_id, d.role_name, p.feature_code, p.action
    FROM corporate_access.role_definitions d
    CROSS JOIN (VALUES
        ('MEMBERS_READ','READ'), ('MEMBERS_ADD','CREATE'), ('MEMBERS_EDIT','UPDATE'), ('MEMBERS_UPDATE','UPDATE'),
        ('MEMBERS_BLOCK','MANAGE'), ('MEMBERS_UNBLOCK','MANAGE'), ('MEMBERS_BAN','MANAGE'), ('MEMBERS_DISMISS','MANAGE'),
        ('MEMBERS_VACATION','MANAGE'), ('MEMBERS_PERMISSIONS','MANAGE'),
        ('MESSAGES_READ','READ'), ('MESSAGES_SEND','SEND')
    ) p(feature_code, action)
    WHERE (d.role_name = 'OWNER' AND p.feature_code LIKE 'MEMBERS\_%')
       OR (d.role_name IN ('VIEWER','OPERATOR','APPROVER','OWNER') AND p.feature_code LIKE 'MESSAGES\_%')
    ON CONFLICT DO NOTHING
    RETURNING legal_entity_id, role_name
)
UPDATE corporate_access.role_definitions d
SET revision = d.revision + 1, updated_at = CURRENT_TIMESTAMP
FROM (SELECT DISTINCT legal_entity_id, role_name FROM added) changed
WHERE d.legal_entity_id = changed.legal_entity_id AND d.role_name = changed.role_name;

-- Companies provisioned from now on start with the same grants.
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
    ('MEMBERS_VACATION','MANAGE'), ('MEMBERS_PERMISSIONS','MANAGE'),
    ('MESSAGES_READ','READ'), ('MESSAGES_SEND','SEND')
) p(feature_code,action)
WHERE r.legal_entity_id = company_id AND (p.feature_code IN ('CORPORATE_DETAILS_READ','ACCOUNTS_READ','PAYMENTS_READ','DOCUMENTS_READ','SIGNATURE_MATRIX_READ')
   OR p.feature_code LIKE 'MESSAGES\_%'
   OR (r.role_name IN ('OPERATOR','OWNER') AND p.feature_code IN ('PAYMENTS_CREATE','PAYMENTS_UPDATE','DOCUMENTS_CREATE'))
   OR (r.role_name IN ('APPROVER','OWNER') AND p.feature_code = 'PAYMENTS_APPROVE')
   OR (r.role_name = 'OWNER' AND p.feature_code IN ('ACCESS_MANAGE','SIGNATURE_GROUPS_MANAGE','SIGNATURE_GROUP_MEMBERS_MANAGE',
       'SIGNATURE_ORDER_MANAGE','SIGNATURE_APPROVAL_RULES_MANAGE','SIGNATURE_OTP_MANAGE'))
   OR (r.role_name = 'OWNER' AND p.feature_code LIKE 'MEMBERS\_%'));
END;
$$;
