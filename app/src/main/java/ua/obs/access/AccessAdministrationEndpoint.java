package ua.obs.access;
import io.grpc.stub.StreamObserver;
import org.springframework.stereotype.Service;
import ua.obs.access.api.v1.*;
import ua.obs.access.domain.AccessRegistry;
import ua.obs.access.domain.RoleRegistry;
@Service
public class AccessAdministrationEndpoint extends AccessAdministrationServiceGrpc.AccessAdministrationServiceImplBase {
    private final AccessRegistry registry;
    private final RoleRegistry roles;
    public AccessAdministrationEndpoint(AccessRegistry registry, RoleRegistry roles) {
        this.registry = registry;
        this.roles = roles;
    }
    @Override public void grantMembership(GrantMembershipRequest r, StreamObserver<AccessMembership> o) {
        GrpcResponses.complete(o, () -> registry.grant(GrpcResponses.caller(), r));
    }
    @Override public void replaceMembership(ReplaceMembershipRequest r, StreamObserver<AccessMembership> o) {
        GrpcResponses.complete(o, () -> registry.replace(GrpcResponses.caller(), r));
    }
    @Override public void listMemberships(ListMembershipsRequest r, StreamObserver<ListMembershipsResponse> o) {
        GrpcResponses.complete(o, () -> registry.listAdministrative(r));
    }
    @Override public void getMembership(GetMembershipRequest r, StreamObserver<AccessMembership> o) {
        GrpcResponses.complete(o, () -> registry.get(r.getProfileId()));
    }
    @Override public void registerRole(RegisterRoleRequest r, StreamObserver<AccessRole> o) {
        GrpcResponses.complete(o, () -> roles.register(GrpcResponses.caller(), r));
    }
    @Override public void replaceRole(ReplaceRoleRequest r, StreamObserver<AccessRole> o) {
        GrpcResponses.complete(o, () -> roles.replace(GrpcResponses.caller(), r));
    }
    @Override public void getRole(GetRoleRequest r, StreamObserver<AccessRole> o) {
        GrpcResponses.complete(o, () -> roles.get(r));
    }
    @Override public void listRoles(ListRolesRequest r, StreamObserver<ListRolesResponse> o) {
        GrpcResponses.complete(o, () -> roles.list(r));
    }
    @Override public void listPermissionDefinitions(ListPermissionDefinitionsRequest r,
            StreamObserver<ListPermissionDefinitionsResponse> o) {
        GrpcResponses.complete(o, roles::catalogue);
    }
}
