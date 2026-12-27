package ua.obs.access.persistence;

import ua.obs.access.api.v1.MembershipStatus;

/** REVOKED is a permanent ban that keeps the person out; DISMISSED closes only this profile. */
public enum MembershipState {
    ACTIVE, BLOCKED, REVOKED, DISMISSED;

    /** A closed profile never becomes active again. */
    public boolean closed() {
        return this == REVOKED || this == DISMISSED;
    }

    public MembershipStatus toProtocol() {
        return switch (this) {
            case ACTIVE -> MembershipStatus.MEMBERSHIP_STATUS_ACTIVE;
            case BLOCKED -> MembershipStatus.MEMBERSHIP_STATUS_BLOCKED;
            case REVOKED -> MembershipStatus.MEMBERSHIP_STATUS_REVOKED;
            case DISMISSED -> MembershipStatus.MEMBERSHIP_STATUS_DISMISSED;
        };
    }

    public static MembershipState fromProtocol(MembershipStatus status) {
        return switch (status) {
            case MEMBERSHIP_STATUS_ACTIVE -> ACTIVE;
            case MEMBERSHIP_STATUS_BLOCKED -> BLOCKED;
            case MEMBERSHIP_STATUS_REVOKED -> REVOKED;
            case MEMBERSHIP_STATUS_DISMISSED -> DISMISSED;
            default -> throw ua.obs.access.AccessValidation.invalid();
        };
    }
}
