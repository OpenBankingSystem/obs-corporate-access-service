package ua.obs.access;

import com.google.protobuf.InvalidProtocolBufferException;
import io.grpc.StatusRuntimeException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;
import ua.obs.access.api.v1.GrantMembershipRequest;
import ua.obs.access.domain.AccessRegistry;
import ua.obs.messaging.MessageHandler;
import ua.obs.messaging.MessageResult;
import ua.obs.messaging.ReliableMessage;

/** Kafka administration has the same workload gate and durable receipts as gRPC. */
@Component
@ConditionalOnProperty(name = "obs.messaging.enabled", havingValue = "true")
public class AccessCommandHandler implements MessageHandler {
    private final AccessRegistry access;
    private final String caller;
    public AccessCommandHandler(AccessRegistry access, WorkloadPermissions permissions,
            @Value("${access.kafka-caller}") String caller) {
        this.access = access;
        this.caller = AccessValidation.required(caller, 512);
        if (!permissions.administrators().contains(caller))
            throw new IllegalArgumentException("Kafka onboarding caller must be an authorized access administrator");
    }
    @Override public MessageResult handle(ReliableMessage message, byte[] body) {
        if (!message.operation().equals("ACCESS_GRANT")) return MessageResult.rejected("UNSUPPORTED_OPERATION");
        final GrantMembershipRequest request;
        try { request = GrantMembershipRequest.parseFrom(body); }
        catch (InvalidProtocolBufferException failure) { return MessageResult.rejected("ACCESS_INVALID_REQUEST"); }
        // Stable command identity anchors Access's transactional idempotency receipt.
        if (!message.commandId().equals(request.getIdempotencyKey()))
            return MessageResult.rejected("ACCESS_COMMAND_ID_MISMATCH");
        try { return MessageResult.success(access.grant(caller, request).toByteArray()); }
        catch (StatusRuntimeException failure) {
            return switch (failure.getStatus().getCode()) {
                case INVALID_ARGUMENT -> MessageResult.rejected("ACCESS_INVALID_REQUEST");
                case ALREADY_EXISTS -> MessageResult.rejected("ACCESS_MEMBERSHIP_EXISTS");
                case NOT_FOUND -> MessageResult.rejected("ACCESS_SUBJECT_NOT_FOUND");
                case FAILED_PRECONDITION -> MessageResult.rejected("ACCESS_PRECONDITION_FAILED");
                case PERMISSION_DENIED, UNAUTHENTICATED -> MessageResult.rejected("ACCESS_FORBIDDEN");
                // Infrastructure and revision contention stay durable and retryable.
                default -> throw failure;
            };
        }
    }
}
