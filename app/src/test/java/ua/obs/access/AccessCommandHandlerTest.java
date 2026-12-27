package ua.obs.access;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import io.grpc.Status;
import org.junit.jupiter.api.Test;
import ua.obs.access.api.v1.AccessMembership;
import ua.obs.access.api.v1.GrantMembershipRequest;
import ua.obs.access.api.v1.MembershipPolicy;
import ua.obs.access.domain.AccessRegistry;
import ua.obs.messaging.ReliableMessage;

class AccessCommandHandlerTest {
    static final String COMMAND = "01900000-0000-7000-8000-000000000091";
    static final String CALLER = "spiffe://obs.test/onboarding";
    final AccessRegistry registry = mock(AccessRegistry.class);
    final WorkloadPermissions permissions = new WorkloadPermissions(Set.of(), Set.of(), Set.of(CALLER));
    final AccessCommandHandler handler = new AccessCommandHandler(registry, permissions, CALLER);
    ReliableMessage message(String operation) {
        return new ReliableMessage(COMMAND, "01900000-0000-7000-8000-000000000090", COMMAND,
                "onboarding", "access", operation, "COMMAND", "encrypted");
    }
    GrantMembershipRequest request(String id) {
        return GrantMembershipRequest.newBuilder().setIdempotencyKey(id).setUserId("01900000-0000-7000-8000-000000000001")
                .setLegalEntityId("01900000-0000-7000-8000-000000000011").setPolicy(MembershipPolicy.newBuilder().setPositionDisplayName("Viewer")).build();
    }
    @Test void trustedCommandUsesStableDomainReceiptAndReturnsSerializedMembership() throws Exception {
        var request = request(COMMAND);
        var membership = AccessMembership.newBuilder().setProfileId("01900000-0000-7000-8000-000000000092").build();
        when(registry.grant(CALLER, request)).thenReturn(membership);
        var result = handler.handle(message("ACCESS_GRANT"), request.toByteArray());
        assertThat(result.outcome()).isEqualTo("SUCCESS");
        assertThat(AccessMembership.parseFrom(result.body())).isEqualTo(membership);
        verify(registry).grant(CALLER, request);
    }
    @Test void mismatchedOrMalformedCommandsCannotWriteAccess() {
        var mismatch = handler.handle(message("ACCESS_GRANT"), request("wrong-key").toByteArray());
        assertThat(new String(mismatch.body(), StandardCharsets.UTF_8)).isEqualTo("ACCESS_COMMAND_ID_MISMATCH");
        assertThat(handler.handle(message("ACCESS_GRANT"), new byte[]{(byte)255}).outcome()).isEqualTo("REJECTED");
        assertThat(handler.handle(message("DELETE_ACCESS"), request(COMMAND).toByteArray()).outcome()).isEqualTo("REJECTED");
        verifyNoInteractions(registry);
    }
    @Test void infrastructureFailuresRetryButBusinessConflictsAreDurableRejections() {
        var request = request(COMMAND);
        when(registry.grant(CALLER, request)).thenThrow(Status.UNAVAILABLE.withDescription("sensitive internal details").asRuntimeException());
        assertThatThrownBy(() -> handler.handle(message("ACCESS_GRANT"), request.toByteArray())).isInstanceOf(io.grpc.StatusRuntimeException.class);
        doThrow(Status.ALREADY_EXISTS.withDescription("sensitive internal details").asRuntimeException()).when(registry).grant(CALLER, request);
        var result = handler.handle(message("ACCESS_GRANT"), request.toByteArray());
        assertThat(result.outcome()).isEqualTo("REJECTED");
        assertThat(new String(result.body(), StandardCharsets.UTF_8)).isEqualTo("ACCESS_MEMBERSHIP_EXISTS");
    }
    @Test void kafkaCallerMustBeExplicitlyAllowedAsAdministrator() {
        assertThatThrownBy(() -> new AccessCommandHandler(registry, permissions, "foreign"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
