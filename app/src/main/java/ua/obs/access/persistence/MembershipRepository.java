package ua.obs.access.persistence;

import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface MembershipRepository extends JpaRepository<MembershipEntity, UUID> {
    /** The current membership of a pair: any not DISMISSED one. A partial unique index allows at most one. */
    Optional<MembershipEntity> findFirstByUserIdAndLegalEntityIdAndStatusNot(UUID userId, UUID legalEntityId, MembershipState status);
    List<MembershipEntity> findByUserIdOrderByProfileId(UUID userId, Pageable page);
    List<MembershipEntity> findByUserIdAndProfileIdGreaterThanOrderByProfileId(UUID userId, UUID after, Pageable page);
    List<MembershipEntity> findByLegalEntityIdOrderByProfileId(UUID legalEntityId, Pageable page);
    List<MembershipEntity> findByLegalEntityIdAndProfileIdGreaterThanOrderByProfileId(UUID legalEntityId, UUID after, Pageable page);
    List<MembershipEntity> findByUserIdAndLegalEntityIdOrderByProfileId(UUID userId, UUID legalEntityId, Pageable page);
    List<MembershipEntity> findByUserIdAndLegalEntityIdAndProfileIdGreaterThanOrderByProfileId(UUID userId, UUID legalEntityId, UUID after, Pageable page);


    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select m from MembershipEntity m where m.profileId = :id")
    Optional<MembershipEntity> lockById(@Param("id") UUID id);

    /** Keeps the membership unchanged until the transaction ends while others may read it too. */
    @Lock(LockModeType.PESSIMISTIC_READ)
    @Query("select m from MembershipEntity m where m.profileId = :id")
    Optional<MembershipEntity> lockSharedById(@Param("id") UUID id);

    @Query("select m from MembershipEntity m where m.userId = :user and m.status = ua.obs.access.persistence.MembershipState.ACTIVE "
            + "and (m.validFrom is null or m.validFrom <= :now) and (m.validUntil is null or m.validUntil > :now) "
            + "and (m.vacationFrom is null or m.vacationFrom > :now or m.vacationUntil <= :now) order by m.profileId")
    List<MembershipEntity> firstAccessibleCandidates(@Param("user") UUID user, @Param("now") Instant now, Pageable page);

    @Query("select m from MembershipEntity m where m.userId = :user and m.profileId > :after "
            + "and m.status = ua.obs.access.persistence.MembershipState.ACTIVE and (m.validFrom is null or m.validFrom <= :now) "
            + "and (m.validUntil is null or m.validUntil > :now) "
            + "and (m.vacationFrom is null or m.vacationFrom > :now or m.vacationUntil <= :now) order by m.profileId")
    List<MembershipEntity> accessibleCandidatesAfter(@Param("user") UUID user, @Param("after") UUID after,
                                                    @Param("now") Instant now, Pageable page);
}
