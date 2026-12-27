package ua.obs.access.audit;

import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/** Failure boundary outside transaction advice; successes are inserted at explicit mutation hooks. */
@Aspect
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 40)
public class MutationAuditAspect {
    private final AuditTrail trail;
    public MutationAuditAspect(AuditTrail trail) { this.trail = trail; }
    @Around("execution(* ua.obs.access.domain.AccessRegistry.grant(..)) || execution(* ua.obs.access.domain.AccessRegistry.replace(..)) || execution(* ua.obs.access.domain.RoleRegistry.register(..)) || execution(* ua.obs.access.domain.RoleRegistry.replace(..))"
            + " || execution(* ua.obs.access.domain.MemberManagement.add(..)) || execution(* ua.obs.access.domain.MemberManagement.edit(..))"
            + " || execution(* ua.obs.access.domain.MemberManagement.updateRoles(..)) || execution(* ua.obs.access.domain.MemberManagement.changeStatus(..))"
            + " || execution(* ua.obs.access.domain.MemberManagement.setVacation(..))"
            + " || execution(* ua.obs.access.domain.MemberManagement.replacePermissions(..))")
    public Object attempt(ProceedingJoinPoint join) throws Throwable {
        Object[] args = join.getArgs();
        String method = join.getSignature().getName();
        Spec spec = specification(method, args);
        try { return join.proceed(); }
        catch (RuntimeException error) {
            
            if (!(error instanceof org.springframework.transaction.TransactionSystemException)
                    && !(error instanceof org.springframework.transaction.HeuristicCompletionException)) record(spec, error);
            else AuditAttemptMarker.uncertainCompletion();
            throw error;
        }
    }
    private Spec specification(String method, Object[] args) {
        if (args[1] instanceof com.google.protobuf.Message request && request.getDescriptorForType().findFieldByName("actor") != null) {
            return memberSpecification(method, request);
        }
        boolean role = args[1].getClass().getSimpleName().contains("Role");
        String resource = field(args[1], role ? "getName" : "getProfileId");
        String action = role ? (method.equals("register") ? "ROLE_CREATED" : "ROLE_PERMISSIONS_REPLACED")
                : (method.equals("grant") ? "MEMBERSHIP_CREATED" : "MEMBERSHIP_UPDATED");
        AuditContext context = caller(args[0]);
        String company = field(args[1], "getLegalEntityId");
        if (company != null) context = context.withClient(java.util.UUID.fromString(company));
        return new Spec(context, action, method.equals("register") || method.equals("grant") ? "CREATE" : "UPDATE",
                resource == null ? null : role ? "ROLE" : "MEMBERSHIP", resource);
    }
    /** A corporate user acting through CompanyMemberService is the actor, inside the company they claim. */
    private Spec memberSpecification(String method, com.google.protobuf.Message request) {
        var actor = (ua.obs.access.api.v1.MemberActor) request.getField(request.getDescriptorForType().findFieldByName("actor"));
        AuditContext context;
        try {
            context = AuditContext.customer(java.util.UUID.fromString(actor.getUserId()), java.util.UUID.fromString(actor.getProfileId()),
                    java.util.UUID.fromString(actor.getLegalEntityId()), null, "API");
        } catch (IllegalArgumentException invalid) { context = AuditContext.anonymous("API"); }
        String action = switch (method) {
            case "add" -> "MEMBER_ADDED";
            case "edit" -> "MEMBER_EDITED";
            case "updateRoles" -> "MEMBER_ROLES_UPDATED";
            case "replacePermissions" -> "MEMBER_PERMISSIONS_REPLACED";
            case "changeStatus" -> "MEMBER_STATUS_CHANGED";
            default -> "MEMBER_VACATION_CHANGED";
        };
        String resource = method.equals("add") ? null : field(request, "getProfileId");
        return new Spec(context, action, method.equals("add") ? "CREATE" : "UPDATE", resource == null ? null : "MEMBERSHIP", resource);
    }
    private void record(Spec spec, RuntimeException error) {
        String reason = reason(error);
        AuditAttemptMarker.mark();
        try { trail.failure(spec.context(), spec.action(), spec.operation(), spec.type(), spec.id(), reason, denied(error)); }
        catch (RuntimeException auditError) { error.addSuppressed(auditError); }
    }
    private static String reason(Throwable error) {
        var status = io.grpc.protobuf.StatusProto.fromThrowable(error);
        if (status != null) for (var detail : status.getDetailsList()) {
            if (detail.is(com.google.rpc.ErrorInfo.class)) try {
                String reason = detail.unpack(com.google.rpc.ErrorInfo.class).getReason();
                if (reason.matches("[A-Z][A-Z0-9_]{1,63}")) return reason;
            } catch (com.google.protobuf.InvalidProtocolBufferException ignored) { }
        }
        for (String getter : new String[] {"reason", "code"}) try {
            var method = error.getClass().getDeclaredMethod(getter); method.setAccessible(true);
            Object value = method.invoke(error);
            if (value instanceof String code && code.matches("[A-Z][A-Z0-9_]{1,63}")) return code;
        } catch (ReflectiveOperationException ignored) { }
        String domainReason = switch (error.getClass().getSimpleName()) {
            case "LoginRejectedException" -> "AUTHENTICATION_REJECTED";
            case "AuthenticationRejectedException" -> "AUTHENTICATION_REQUIRED";
            case "EmployeeConflictException" -> "EMPLOYEE_CONFLICT";
            case "EmployeeNotFoundException" -> "EMPLOYEE_NOT_FOUND";
            case "ProvisioningConflict" -> "IDEMPOTENCY_CONFLICT";
            default -> null;
        };
        if (domainReason != null) return domainReason;
        if (error instanceof org.springframework.security.access.AccessDeniedException) return "ACCESS_DENIED";
        if (error instanceof IllegalArgumentException) return "INVALID_ARGUMENT";
        var grpc = io.grpc.Status.fromThrowable(error).getCode();
        if (grpc != io.grpc.Status.Code.UNKNOWN) return grpc.name();
        return "BUSINESS_OPERATION_FAILED";
    }
    private static boolean denied(Throwable error) {
        for (String getter : new String[] {"status", "statusCode"}) try {
            var method = error.getClass().getDeclaredMethod(getter); method.setAccessible(true);
            Object value = method.invoke(error);
            if (value instanceof Integer status) return status >= 400 && status < 500;
        } catch (ReflectiveOperationException ignored) { }

        if (error instanceof IllegalArgumentException || error instanceof org.springframework.security.access.AccessDeniedException) return true;
        String reason = reason(error);
        if (!reason.equals("BUSINESS_OPERATION_FAILED") && !reason.contains("UNAVAILABLE") && !reason.contains("INTERNAL")) return true;
        return switch (io.grpc.Status.fromThrowable(error).getCode()) {
            case UNAUTHENTICATED, PERMISSION_DENIED, INVALID_ARGUMENT, FAILED_PRECONDITION, ALREADY_EXISTS, NOT_FOUND, ABORTED, RESOURCE_EXHAUSTED -> true;
            default -> false;
        };
    }
    private static String field(Object value, String getter) {
        if (value == null) return null;
        try {
            Object result = value.getClass().getMethod(getter).invoke(value);
            if (getter.equals("getName")) {
                return result instanceof String name && name.matches("[A-Z][A-Z0-9_]{0,63}") ? name : null;
            }
            if (result instanceof java.util.UUID uuid) return uuid.toString();
            if (result instanceof String text) try {
                var uuid = java.util.UUID.fromString(text);
                return uuid.toString().equals(text) && uuid.variant() == 2 ? text : null;
            } catch (IllegalArgumentException invalid) { return null; }
            return null;
        } catch (ReflectiveOperationException ignored) { return null; }
    }
    private static String id(Object value) {
        String result = value == null ? null : value.toString();
        return result != null && result.matches("[A-Za-z0-9._:-]{1,128}") ? result : null;
    }
    private static AuditContext caller(Object value) {
        if (value instanceof String name && name.startsWith("spiffe://")) {
            try { return AuditContext.workload(name); } catch (IllegalArgumentException ignored) { }
        }
        return AuditContext.anonymous("API");
    }
    private record Spec(AuditContext context, String action, String operation, String type, String id) { }
}
