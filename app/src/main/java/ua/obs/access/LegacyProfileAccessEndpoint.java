package ua.obs.access;

import io.grpc.stub.StreamObserver;
import org.springframework.stereotype.Service;
import ua.obs.access.legacy.v1.*;
import ua.obs.access.domain.AccessRegistry;

/**
 * Wire adapter for existing Corporate consumers; all policies remain in AccessRegistry.
 */
@Service
public class LegacyProfileAccessEndpoint extends CorporateProfileAccessServiceGrpc.CorporateProfileAccessServiceImplBase {
    private final AccessRegistry registry;

    public LegacyProfileAccessEndpoint(AccessRegistry registry) {
        this.registry = registry;
    }

    @Override
    public void listAccessibleProfiles(ListAccessibleProfilesRequest r, StreamObserver<ListAccessibleProfilesResponse> o) {
        GrpcResponses.complete(o, () -> ListAccessibleProfilesResponse.parseFrom(registry.list(
                ua.obs.access.api.v1.ListAccessibleProfilesRequest.parseFrom(r.toByteArray())).toByteArray()));
    }

    @Override
    public void resolveProfileAccess(ResolveProfileAccessRequest r, StreamObserver<ResolveProfileAccessResponse> o) {
        GrpcResponses.complete(o, () -> ResolveProfileAccessResponse.parseFrom(registry.resolve(
                ua.obs.access.api.v1.ResolveProfileAccessRequest.parseFrom(r.toByteArray())).toByteArray()));
    }

    @Override
    public void checkProfilePermission(CheckProfilePermissionRequest r, StreamObserver<CheckProfilePermissionResponse> o) {
        GrpcResponses.complete(o, () -> CheckProfilePermissionResponse.parseFrom(registry.check(
                ua.obs.access.api.v1.CheckProfilePermissionRequest.parseFrom(r.toByteArray())).toByteArray()));
    }
}
