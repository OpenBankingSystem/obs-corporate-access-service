package ua.obs.access;
import java.util.Set;
import java.util.Collections;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
@ConfigurationProperties("access.workloads")
/**
 * memberManagers call CompanyMemberService for corporate users; like resource callers they act for a verified person,
 * so none of them may also be a bank administrator. profileReaders may additionally list all companies of that person.
 */
public record WorkloadPermissions(Set<String> authCallers, Set<String> resourceCallers, Set<String> administrators,
                                  Set<String> memberManagers, Set<String> profileReaders) {
    public WorkloadPermissions(Set<String> authCallers, Set<String> resourceCallers, Set<String> administrators) {
        this(authCallers, resourceCallers, administrators, null, null);
    }

    @ConstructorBinding
    public WorkloadPermissions {
        authCallers = authCallers == null ? Set.of() : Set.copyOf(authCallers);
        resourceCallers = resourceCallers == null ? Set.of() : Set.copyOf(resourceCallers);
        administrators = administrators == null ? Set.of() : Set.copyOf(administrators);
        memberManagers = memberManagers == null ? Set.of() : Set.copyOf(memberManagers);
        profileReaders = profileReaders == null ? Set.of() : Set.copyOf(profileReaders);
        if (!Collections.disjoint(administrators, authCallers) || !Collections.disjoint(administrators, resourceCallers)
                || !Collections.disjoint(administrators, memberManagers) || !Collections.disjoint(administrators, profileReaders))
            throw new IllegalArgumentException("Administration workloads must be separate from user query workloads");
    }
}
