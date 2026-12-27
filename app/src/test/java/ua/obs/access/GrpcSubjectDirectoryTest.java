package ua.obs.access;

import static org.assertj.core.api.Assertions.*;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.StreamObserver;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import ua.obs.auth.api.v1.*;
import ua.obs.access.corporatewire.v1.*;

class GrpcSubjectDirectoryTest {
    @Test void validatesDependencyBindingsAndFailsClosedForUnknownStatusesAndOutages() throws Exception {
        String id = "01900000-0000-7000-8000-000000000001";
        UUID uuid = UUID.fromString(id);
        var user = new AtomicReference<>(GetIdentityStatusResponse.newBuilder().setUserId(id)
                .setStatus(IdentityStatus.IDENTITY_STATUS_ACTIVE).build());
        var company = new AtomicReference<>(CorporateClient.newBuilder().setClientId(id).setRevision(1)
                .setDetails(ClientDetails.newBuilder().setLegalName("Тестова компанія"))
                .setState(ClientState.CLIENT_STATE_ACTIVE).build());
        var identityFailure = new AtomicReference<Status>();
        var companyFailure = new AtomicReference<Status>();
        String name = InProcessServerBuilder.generateName();
        var server = InProcessServerBuilder.forName(name).directExecutor()
                .addService(new CustomerIdentityServiceGrpc.CustomerIdentityServiceImplBase() {
                    @Override public void getIdentityStatus(GetIdentityStatusRequest request, StreamObserver<GetIdentityStatusResponse> out) {
                        if (identityFailure.get() != null) { out.onError(identityFailure.get().asRuntimeException()); return; }
                        out.onNext(user.get()); out.onCompleted();
                    }
                }).addService(new CorporateClientServiceGrpc.CorporateClientServiceImplBase() {
                    @Override public void readClient(ReadClientRequest request, StreamObserver<CorporateClient> out) {
                        if (companyFailure.get() != null) { out.onError(companyFailure.get().asRuntimeException()); return; }
                        out.onNext(company.get()); out.onCompleted();
                    }
                }).build().start();
        var channel = InProcessChannelBuilder.forName(name).directExecutor().build();
        try {
            var source = new GrpcSubjectDirectory(CustomerIdentityServiceGrpc.newBlockingStub(channel),
                    CorporateClientServiceGrpc.newBlockingStub(channel));
            source.requireUser(uuid);
            assertThat(source.company(uuid)).isEqualTo(new SubjectDirectory.Company(uuid, true, "Тестова компанія", 1));
            user.set(user.get().toBuilder().setUserId("01900000-0000-7000-8000-000000000002").build());
            failure(() -> source.requireUser(uuid), Status.Code.UNAVAILABLE);
            user.set(user.get().toBuilder().setUserId(id).setStatus(IdentityStatus.IDENTITY_STATUS_CLOSED).build());
            failure(() -> source.requireUser(uuid), Status.Code.FAILED_PRECONDITION);
            user.set(user.get().toBuilder().setStatusValue(999).build());
            failure(() -> source.requireUser(uuid), Status.Code.UNAVAILABLE);
            identityFailure.set(Status.NOT_FOUND);
            failure(() -> source.requireUser(uuid), Status.Code.NOT_FOUND);
            identityFailure.set(Status.UNAVAILABLE);
            failure(() -> source.requireUser(uuid), Status.Code.UNAVAILABLE);
            company.set(company.get().toBuilder().setState(ClientState.CLIENT_STATE_SUSPENDED).build());
            assertThat(source.company(uuid).active()).isFalse();
            company.set(company.get().toBuilder().setStateValue(999).build());
            failure(() -> source.company(uuid), Status.Code.UNAVAILABLE);
            company.set(company.get().toBuilder().setState(ClientState.CLIENT_STATE_ACTIVE).setClientId("01900000-0000-7000-8000-000000000002").build());
            failure(() -> source.company(uuid), Status.Code.UNAVAILABLE);
            company.set(company.get().toBuilder().setClientId(id).setRevision(0).build());
            failure(() -> source.company(uuid), Status.Code.UNAVAILABLE);
            companyFailure.set(Status.NOT_FOUND);
            failure(() -> source.company(uuid), Status.Code.NOT_FOUND);
            companyFailure.set(Status.UNAVAILABLE);
            failure(() -> source.company(uuid), Status.Code.UNAVAILABLE);
        } finally {
            channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
            server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        }
    }
    private static void failure(Runnable action, Status.Code code) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(StatusRuntimeException.class,
                ex -> assertThat(ex.getStatus().getCode()).isEqualTo(code));
    }
}
