package ua.obs.access;

import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.springframework.stereotype.Component;
import ua.obs.auth.api.v1.*;
import ua.obs.access.corporatewire.v1.*;

@Component
public class GrpcSubjectDirectory implements SubjectDirectory {
    private final CustomerIdentityServiceGrpc.CustomerIdentityServiceBlockingStub identities;
    private final CorporateClientServiceGrpc.CorporateClientServiceBlockingStub companies;
    public GrpcSubjectDirectory(CustomerIdentityServiceGrpc.CustomerIdentityServiceBlockingStub identities,
            CorporateClientServiceGrpc.CorporateClientServiceBlockingStub companies) {
        this.identities = identities; this.companies = companies;
    }
    @Override public void requireUser(UUID id) {
        GetIdentityStatusResponse result;
        try {
            result = identities.withDeadlineAfter(1500, TimeUnit.MILLISECONDS).getIdentityStatus(
                    GetIdentityStatusRequest.newBuilder().setUserId(id.toString()).build());
        } catch (StatusRuntimeException ex) {
            if (ex.getStatus().getCode() == Status.Code.NOT_FOUND) throw AccessValidation.failure(Status.NOT_FOUND, "USER_NOT_FOUND");
            throw AccessValidation.failure(Status.UNAVAILABLE, "AUTH_UNAVAILABLE");
        }
        if (!id.toString().equals(result.getUserId()) || result.getStatus() == IdentityStatus.UNRECOGNIZED
                || result.getStatus() == IdentityStatus.IDENTITY_STATUS_UNSPECIFIED)
            throw AccessValidation.failure(Status.UNAVAILABLE, "INVALID_IDENTITY_RESPONSE");
        if (result.getStatus() != IdentityStatus.IDENTITY_STATUS_ACTIVE
                && result.getStatus() != IdentityStatus.IDENTITY_STATUS_PENDING_ACTIVATION)
            throw AccessValidation.failure(Status.FAILED_PRECONDITION, "IDENTITY_INACTIVE");
    }
    @Override public Company company(UUID id) {
        CorporateClient result;
        try {
            result = companies.withDeadlineAfter(1500, TimeUnit.MILLISECONDS).readClient(
                    ReadClientRequest.newBuilder().setClientId(id.toString()).build());
        } catch (StatusRuntimeException ex) {
            if (ex.getStatus().getCode() == Status.Code.NOT_FOUND) throw AccessValidation.failure(Status.NOT_FOUND, "COMPANY_NOT_FOUND");
            throw AccessValidation.failure(Status.UNAVAILABLE, "CORPORATE_UNAVAILABLE");
        }
        if (!id.toString().equals(result.getClientId()) || result.getRevision() < 1 || !result.hasDetails()
                || result.getDetails().getLegalName().isBlank() || result.getDetails().getLegalName().length() > 255
                || result.getState() == ClientState.CLIENT_STATE_UNSPECIFIED || result.getState() == ClientState.UNRECOGNIZED)
            throw AccessValidation.failure(Status.UNAVAILABLE, "INVALID_CORPORATE_RESPONSE");
        return new Company(id, result.getState() == ClientState.CLIENT_STATE_ACTIVE,
                result.getDetails().getLegalName(), result.getRevision());
    }
}
