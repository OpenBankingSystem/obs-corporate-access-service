-- Card acceptance: whoever sees payments sees sales, whoever sends payments prepares refunds, and the owner connects shops
-- and issues their keys. A role the company has narrowed gets only what follows from the rights it kept.
WITH added AS (
    INSERT INTO corporate_access.role_permissions(legal_entity_id, role_name, feature_code, action)
    SELECT held.legal_entity_id, held.role_name, p.feature_code, p.action
    FROM corporate_access.role_permissions held
    JOIN (VALUES ('PAYMENTS_READ','ACQUIRING_READ','READ'), ('PAYMENTS_SEND','ACQUIRING_REFUND','CREATE'), ('ACCESS_MANAGE','ACQUIRING_MANAGE','MANAGE'))
        p(basis, feature_code, action) ON p.basis = held.feature_code
    WHERE held.role_name IN ('VIEWER','OPERATOR','APPROVER','OWNER')
    ON CONFLICT DO NOTHING
    RETURNING legal_entity_id, role_name
)
UPDATE corporate_access.role_definitions d
SET revision = d.revision + 1, updated_at = CURRENT_TIMESTAMP
FROM (SELECT DISTINCT legal_entity_id, role_name FROM added) changed
WHERE d.legal_entity_id = changed.legal_entity_id AND d.role_name = changed.role_name;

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
    ('LOANS_READ','READ'), ('LOANS_CREATE','CREATE'), ('LOANS_SIGN','APPROVE'), ('LOANS_SUBMIT','SEND'),
    ('PAYMENTS_CREATE','CREATE'), ('PAYMENTS_UPDATE','UPDATE'), ('PAYMENTS_SEND','SEND'), ('PAYMENTS_CANCEL','CANCEL'),
    ('DOCUMENTS_CREATE','CREATE'),
    ('PAYMENTS_APPROVE','APPROVE'), ('ACCESS_MANAGE','MANAGE'),
    ('SIGNATURE_GROUPS_MANAGE','MANAGE'), ('SIGNATURE_GROUP_MEMBERS_MANAGE','MANAGE'),
    ('SIGNATURE_ORDER_MANAGE','MANAGE'), ('SIGNATURE_APPROVAL_RULES_MANAGE','MANAGE'), ('SIGNATURE_OTP_MANAGE','MANAGE'),
    ('MEMBERS_READ','READ'), ('MEMBERS_ADD','CREATE'), ('MEMBERS_EDIT','UPDATE'), ('MEMBERS_UPDATE','UPDATE'),
    ('MEMBERS_BLOCK','MANAGE'), ('MEMBERS_UNBLOCK','MANAGE'), ('MEMBERS_BAN','MANAGE'), ('MEMBERS_DISMISS','MANAGE'),
    ('MEMBERS_VACATION','MANAGE'), ('MEMBERS_PERMISSIONS','MANAGE'),
    ('MESSAGES_READ','READ'), ('MESSAGES_SEND','SEND'),
    ('BUDGETS_READ','READ'), ('BUDGETS_MANAGE','MANAGE'),
    ('ACQUIRING_READ','READ'), ('ACQUIRING_REFUND','CREATE'), ('ACQUIRING_MANAGE','MANAGE')
) p(feature_code,action)
WHERE r.legal_entity_id = company_id AND (p.feature_code IN ('CORPORATE_DETAILS_READ','ACCOUNTS_READ','PAYMENTS_READ','DOCUMENTS_READ','SIGNATURE_MATRIX_READ','LOANS_READ','ACQUIRING_READ')
   OR p.feature_code LIKE 'MESSAGES\_%'
   OR (r.role_name IN ('OPERATOR','OWNER') AND p.feature_code IN ('PAYMENTS_CREATE','PAYMENTS_UPDATE','PAYMENTS_SEND','PAYMENTS_CANCEL','DOCUMENTS_CREATE','LOANS_CREATE','LOANS_SUBMIT','ACQUIRING_REFUND'))
   OR (r.role_name IN ('APPROVER','OWNER') AND p.feature_code IN ('PAYMENTS_APPROVE','LOANS_SIGN'))
   OR (r.role_name = 'OWNER' AND p.feature_code IN ('ACCESS_MANAGE','SIGNATURE_GROUPS_MANAGE','SIGNATURE_GROUP_MEMBERS_MANAGE',
       'SIGNATURE_ORDER_MANAGE','SIGNATURE_APPROVAL_RULES_MANAGE','SIGNATURE_OTP_MANAGE'))
   OR (r.role_name = 'OWNER' AND p.feature_code LIKE 'MEMBERS\_%')
   OR (r.role_name = 'OWNER' AND p.feature_code LIKE 'BUDGETS\_%')
   OR (r.role_name = 'OWNER' AND p.feature_code = 'ACQUIRING_MANAGE'));
END;
$$;
