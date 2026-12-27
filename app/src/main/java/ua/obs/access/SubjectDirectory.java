package ua.obs.access;
import java.util.UUID;
public interface SubjectDirectory {
    void requireUser(UUID id);
    Company company(UUID id);
    record Company(UUID id, boolean active, String displayName, long revision) { }
}
