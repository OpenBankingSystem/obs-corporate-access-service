package ua.obs.access.domain;

import static ua.obs.access.AccessValidation.instant;
import static ua.obs.access.AccessValidation.invalid;
import static ua.obs.access.AccessValidation.required;
import static ua.obs.access.AccessValidation.timestamp;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import ua.obs.access.api.v1.MembershipPolicy;
import ua.obs.access.api.v1.PermissionEffect;
import ua.obs.access.api.v1.PermissionRule;

/** Immutable policy only: current membership/company status is never cached. */
record PolicySnapshot(MembershipPolicy policy, Set<Permission> rolePermissions, List<PermissionRule> overrides,
                      Instant validFrom, Instant validUntil) {
    private static final Set<String> ACTIONS = Set.of("READ", "CREATE", "UPDATE", "DELETE", "APPROVE", "MANAGE", "ISSUE", "TOKENIZE", "CALCULATE", "CREATE_PAYMENTS", "SEND", "CANCEL");
    // Supported permissions are a business catalogue, independent of any role template.
    // An ALLOW override may grant one of these to any membership, including VIEWER.
    private static final Set<Permission> ALL_SUPPORTED_PERMISSIONS = Set.of(
            new Permission("CORPORATE_DETAILS_READ", "READ"), new Permission("ACCOUNTS_READ", "READ"),
            new Permission("PAYMENTS_READ", "READ"), new Permission("DOCUMENTS_READ", "READ"),
            new Permission("LOANS_READ", "READ"), new Permission("LOANS_CREATE", "CREATE"),
            new Permission("LOANS_SIGN", "APPROVE"), new Permission("LOANS_SUBMIT", "SEND"),
            new Permission("PAYMENTS_CREATE", "CREATE"), new Permission("PAYMENTS_UPDATE", "UPDATE"),
            new Permission("PAYMENTS_SEND", "SEND"), new Permission("PAYMENTS_CANCEL", "CANCEL"),
            new Permission("DOCUMENTS_CREATE", "CREATE"), new Permission("PAYMENTS_APPROVE", "APPROVE"),
            new Permission("ACCESS_MANAGE", "MANAGE"), new Permission("SIGNATURE_MATRIX_READ", "READ"),
            new Permission("SIGNATURE_GROUPS_MANAGE", "MANAGE"),
            new Permission("SIGNATURE_GROUP_MEMBERS_MANAGE", "MANAGE"),
            new Permission("SIGNATURE_ORDER_MANAGE", "MANAGE"),
            new Permission("SIGNATURE_APPROVAL_RULES_MANAGE", "MANAGE"),
            new Permission("SIGNATURE_OTP_MANAGE", "MANAGE"),
            new Permission("BUDGETS_READ", "READ"), new Permission("BUDGETS_MANAGE", "MANAGE"),
            new Permission("ACQUIRING_READ", "READ"), new Permission("ACQUIRING_REFUND", "CREATE"), new Permission("ACQUIRING_MANAGE", "MANAGE"),
            new Permission("CARDS", "READ"), new Permission("CARDS", "ISSUE"),
            new Permission("CARDS", "MANAGE"), new Permission("CARDS", "TOKENIZE"),
            new Permission("PAYROLL", "READ"), new Permission("PAYROLL", "MANAGE"),
            new Permission("PAYROLL", "CALCULATE"), new Permission("PAYROLL", "CREATE_PAYMENTS"),
            // People of the company, managed by its own corporate users through CompanyMemberService.
            new Permission("MEMBERS_READ", "READ"), new Permission("MEMBERS_ADD", "CREATE"),
            new Permission("MEMBERS_EDIT", "UPDATE"), new Permission("MEMBERS_UPDATE", "UPDATE"),
            new Permission("MEMBERS_BLOCK", "MANAGE"), new Permission("MEMBERS_UNBLOCK", "MANAGE"),
            new Permission("MEMBERS_BAN", "MANAGE"), new Permission("MEMBERS_DISMISS", "MANAGE"),
            new Permission("MEMBERS_VACATION", "MANAGE"), new Permission("MEMBERS_PERMISSIONS", "MANAGE"),
            // Correspondence of the company with the bank, owned by the ticket service.
            new Permission("MESSAGES_READ", "READ"), new Permission("MESSAGES_SEND", "SEND"));
    static PolicySnapshot validate(MembershipPolicy policy) {
        if (policy.getRolesCount() > 100 || policy.getOverridesCount() > 512
                || policy.getPositionDisplayName().length() > 255
                || policy.getPositionDisplayName().codePoints().anyMatch(Character::isISOControl)) {
            throw invalid();
        }
        var roles = new HashSet<String>();
        for (String role : policy.getRolesList()) {
            roleName(role);
            if (!roles.add(role)) throw invalid();
        }
        var rules = new HashSet<PermissionRule>();
        for (PermissionRule rule : policy.getOverridesList()) {
            feature(rule.getFeatureCode());
            action(rule.getAction());
            if (!ALL_SUPPORTED_PERMISSIONS.contains(new Permission(rule.getFeatureCode(), rule.getAction()))) throw invalid();
            resource(rule.getResourceType(), rule.getResourceId());
            if ((rule.getEffect() != PermissionEffect.PERMISSION_EFFECT_ALLOW
                    && rule.getEffect() != PermissionEffect.PERMISSION_EFFECT_DENY) || !rules.add(rule)) {
                throw invalid();
            }
        }
        Instant from = policy.hasValidFrom() ? instant(policy.getValidFrom()).truncatedTo(ChronoUnit.MICROS) : null;
        Instant until = policy.hasValidUntil() ? instant(policy.getValidUntil()).truncatedTo(ChronoUnit.MICROS) : null;
        if (from != null && until != null && !from.isBefore(until)) throw invalid();
        var canonical = policy.toBuilder();
        if (from != null) canonical.setValidFrom(timestamp(from));
        if (until != null) canonical.setValidUntil(timestamp(until));
        policy = canonical.build();
        return new PolicySnapshot(policy, Set.of(), List.copyOf(policy.getOverridesList()), from, until);
    }

    PolicySnapshot withRolePermissions(Set<Permission> permissions) {
        return new PolicySnapshot(policy, Set.copyOf(permissions), overrides, validFrom, validUntil);
    }

    static Set<Permission> supportedPermissions() { return ALL_SUPPORTED_PERMISSIONS; }

    static Permission permission(String feature, String action) {
        feature(feature); action(action);
        var permission = new Permission(feature, action);
        if (!ALL_SUPPORTED_PERMISSIONS.contains(permission)) throw invalid();
        return permission;
    }

    static String roleName(String value) { return code(value, 64); }

    boolean permits(String feature, String action, String resourceType, String resourceId) {
        if (!ALL_SUPPORTED_PERMISSIONS.contains(new Permission(feature, action))) return false;
        boolean granted = rolePermissions.contains(new Permission(feature, action));
        for (PermissionRule rule : overrides) {
            if (!rule.getFeatureCode().equals(feature) || !rule.getAction().equals(action)) continue;
            if (!rule.getResourceType().isEmpty()
                    && (!rule.getResourceType().equals(resourceType) || !rule.getResourceId().equals(resourceId))) continue;
            if (rule.getEffect() == PermissionEffect.PERMISSION_EFFECT_DENY) return false;
            granted = true;
        }
        return granted;
    }

    /**
     * Whether this policy holds everything {@code other} holds: each catalogue pair at company scope and each resource
     * its ALLOW overrides open. A delegated manager must cover a colleague both before and after a change.
     */
    boolean covers(PolicySnapshot other) {
        for (Permission permission : ALL_SUPPORTED_PERMISSIONS) {
            if (other.permits(permission.feature(), permission.action(), "", "") && !permits(permission.feature(), permission.action(), "", "")) return false;
        }
        for (PermissionRule rule : other.overrides) {
            if (rule.getEffect() == PermissionEffect.PERMISSION_EFFECT_ALLOW && !rule.getResourceType().isEmpty()
                    && !permits(rule.getFeatureCode(), rule.getAction(), rule.getResourceType(), rule.getResourceId())) return false;
        }
        return true;
    }

    static String feature(String value) { return code(value, 100); }

    static String queryAction(String value) { return code(value, 32); }

    static String action(String value) {
        if (!ACTIONS.contains(value)) throw invalid();
        return value;
    }

    static void resource(String type, String id) {
        if (type.isEmpty() != id.isEmpty()) throw invalid();
        if (!type.isEmpty()) {
            code(type, 100);
            required(id, 255);
            if (id.contains("*") || id.codePoints().anyMatch(Character::isISOControl)) throw invalid();
        }
    }

    private static String code(String value, int max) {
        required(value, max);
        if (!value.matches("[A-Z][A-Z0-9_]*")) throw invalid();
        return value;
    }

    record Permission(String feature, String action) {}
}
