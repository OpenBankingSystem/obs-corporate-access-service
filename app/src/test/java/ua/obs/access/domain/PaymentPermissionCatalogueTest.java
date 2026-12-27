package ua.obs.access.domain;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import ua.obs.access.api.v1.MembershipPolicy;
import ua.obs.access.api.v1.PermissionEffect;
import ua.obs.access.api.v1.PermissionRule;

class PaymentPermissionCatalogueTest {
    @Test
    void supportedSendAndCancelPermissionsRequireAnExplicitGrant() {
        var empty = PolicySnapshot.validate(MembershipPolicy.getDefaultInstance());
        assertThat(empty.permits("PAYMENTS_SEND", "SEND", "PAYMENT", "payment-id")).isFalse();
        assertThat(empty.permits("PAYMENTS_CANCEL", "CANCEL", "PAYMENT", "payment-id")).isFalse();
        var granted = PolicySnapshot.validate(MembershipPolicy.newBuilder()
                .addOverrides(PermissionRule.newBuilder().setFeatureCode("PAYMENTS_SEND").setAction("SEND")
                        .setEffect(PermissionEffect.PERMISSION_EFFECT_ALLOW))
                .addOverrides(PermissionRule.newBuilder().setFeatureCode("PAYMENTS_CANCEL").setAction("CANCEL")
                        .setEffect(PermissionEffect.PERMISSION_EFFECT_ALLOW)).build());
        assertThat(granted.permits("PAYMENTS_SEND", "SEND", "PAYMENT", "payment-id")).isTrue();
        assertThat(granted.permits("PAYMENTS_CANCEL", "CANCEL", "PAYMENT", "payment-id")).isTrue();
        assertThat(granted.permits("PAYMENTS_APPROVE", "APPROVE", "PAYMENT", "payment-id")).isFalse();
    }
}
