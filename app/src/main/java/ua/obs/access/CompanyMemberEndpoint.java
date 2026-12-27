package ua.obs.access;

import io.grpc.stub.StreamObserver;
import org.springframework.stereotype.Service;
import ua.obs.access.api.v1.*;
import ua.obs.access.domain.MemberManagement;

/** People management by corporate users; the workload passes the actor from a validated token. */
@Service
public class CompanyMemberEndpoint extends CompanyMemberServiceGrpc.CompanyMemberServiceImplBase {
    private final MemberManagement members;

    public CompanyMemberEndpoint(MemberManagement members) {
        this.members = members;
    }

    @Override public void listCompanyMembers(ListCompanyMembersRequest r, StreamObserver<ListCompanyMembersResponse> o) {
        GrpcResponses.complete(o, () -> members.list(r));
    }

    @Override public void addMember(AddMemberRequest r, StreamObserver<CompanyMember> o) {
        GrpcResponses.complete(o, () -> members.add(GrpcResponses.caller(), r));
    }

    @Override public void editMember(EditMemberRequest r, StreamObserver<CompanyMember> o) {
        GrpcResponses.complete(o, () -> members.edit(GrpcResponses.caller(), r));
    }

    @Override public void updateMemberRoles(UpdateMemberRolesRequest r, StreamObserver<CompanyMember> o) {
        GrpcResponses.complete(o, () -> members.updateRoles(GrpcResponses.caller(), r));
    }

    @Override public void replaceMemberPermissions(ReplaceMemberPermissionsRequest r, StreamObserver<CompanyMember> o) {
        GrpcResponses.complete(o, () -> members.replacePermissions(GrpcResponses.caller(), r));
    }

    @Override public void changeMemberStatus(ChangeMemberStatusRequest r, StreamObserver<CompanyMember> o) {
        GrpcResponses.complete(o, () -> members.changeStatus(GrpcResponses.caller(), r));
    }

    @Override public void setMemberVacation(SetMemberVacationRequest r, StreamObserver<CompanyMember> o) {
        GrpcResponses.complete(o, () -> members.setVacation(GrpcResponses.caller(), r));
    }
}
