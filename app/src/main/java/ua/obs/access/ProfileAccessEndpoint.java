package ua.obs.access;
import io.grpc.stub.StreamObserver;
import org.springframework.stereotype.Service;
import ua.obs.access.api.v1.*;
import ua.obs.access.domain.AccessRegistry;
@Service
public class ProfileAccessEndpoint extends CorporateProfileAccessServiceGrpc.CorporateProfileAccessServiceImplBase {
    private final AccessRegistry registry;
    public ProfileAccessEndpoint(AccessRegistry registry) { this.registry = registry; }
    @Override public void listAccessibleProfiles(ListAccessibleProfilesRequest r, StreamObserver<ListAccessibleProfilesResponse> o) {
        GrpcResponses.complete(o, () -> registry.list(r));
    }
    @Override public void resolveProfileAccess(ResolveProfileAccessRequest r, StreamObserver<ResolveProfileAccessResponse> o) {
        GrpcResponses.complete(o, () -> registry.resolve(r));
    }
    @Override public void checkProfilePermission(CheckProfilePermissionRequest r, StreamObserver<CheckProfilePermissionResponse> o) {
        GrpcResponses.complete(o, () -> registry.check(r));
    }
    @Override public void listEffectivePermissions(ListEffectivePermissionsRequest r, StreamObserver<ListEffectivePermissionsResponse> o) {
        GrpcResponses.complete(o, () -> registry.effectivePermissions(r));
    }
}
