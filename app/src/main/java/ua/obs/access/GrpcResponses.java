package ua.obs.access;

import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;
import java.util.concurrent.Callable;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.OptimisticLockingFailureException;

final class GrpcResponses {
    private GrpcResponses() { }
    static String caller() {
        String caller = WorkloadAuthorizationInterceptor.CALLER.get();
        if (caller == null) throw AccessValidation.failure(Status.UNAUTHENTICATED, "WORKLOAD_REQUIRED");
        return caller;
    }
    static <T> void complete(StreamObserver<T> observer, Callable<T> work) {
        T result;
        try { caller(); result = work.call(); }
        catch (StatusRuntimeException ex) { observer.onError(ex); return; }
        catch (OptimisticLockingFailureException ex) {
            observer.onError(AccessValidation.failure(Status.ABORTED, "REVISION_CONFLICT")); return;
        } catch (DataIntegrityViolationException ex) {
            observer.onError(AccessValidation.failure(Status.FAILED_PRECONDITION, "MEMBERSHIP_CONFLICT")); return;
        } catch (DataAccessException ex) {
            observer.onError(AccessValidation.failure(Status.UNAVAILABLE, "ACCESS_STORE_UNAVAILABLE")); return;
        } catch (Exception ex) {
            observer.onError(AccessValidation.failure(Status.INTERNAL, "ACCESS_OPERATION_FAILED")); return;
        }
        observer.onNext(result); observer.onCompleted();
    }
}
