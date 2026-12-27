package ua.obs.access.domain;

import org.junit.jupiter.api.Test;
import ua.obs.access.api.v1.*;
import static org.assertj.core.api.Assertions.*;

class LoanPermissionCatalogueTest {
    @Test void loanCapabilitiesNeedExplicitGrantsAndRespectResourceDenials() {
        for (var pair:java.util.Map.of("LOANS_READ","READ","LOANS_CREATE","CREATE","LOANS_SIGN","APPROVE","LOANS_SUBMIT","SEND").entrySet()) {
            var empty=PolicySnapshot.validate(MembershipPolicy.getDefaultInstance());
            assertThat(empty.permits(pair.getKey(),pair.getValue(),"LOAN_APPLICATION","loan-1")).isFalse();
            var policy=MembershipPolicy.newBuilder()
                    .addOverrides(PermissionRule.newBuilder().setFeatureCode(pair.getKey()).setAction(pair.getValue()).setEffect(PermissionEffect.PERMISSION_EFFECT_ALLOW))
                    .addOverrides(PermissionRule.newBuilder().setFeatureCode(pair.getKey()).setAction(pair.getValue()).setResourceType("LOAN_APPLICATION").setResourceId("loan-1").setEffect(PermissionEffect.PERMISSION_EFFECT_DENY)).build();
            var snapshot=PolicySnapshot.validate(policy);
            assertThat(snapshot.permits(pair.getKey(),pair.getValue(),"LOAN_APPLICATION","loan-2")).isTrue();
            assertThat(snapshot.permits(pair.getKey(),pair.getValue(),"LOAN_APPLICATION","loan-1")).isFalse();
        }
    }
}
