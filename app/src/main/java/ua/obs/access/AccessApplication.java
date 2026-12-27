package ua.obs.access;

import java.time.Clock;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import ua.obs.messaging.MessagingConfiguration;
import org.springframework.grpc.client.GrpcChannelFactory;
import ua.obs.auth.api.v1.CustomerIdentityServiceGrpc;
import ua.obs.access.corporatewire.v1.CorporateClientServiceGrpc;
import ua.obs.tls.HybridTls;

@SpringBootApplication
@Import(MessagingConfiguration.class)
@EnableConfigurationProperties(WorkloadPermissions.class)
public class AccessApplication {
    public static void main(String[] args) {
        HybridTls.require();
        SpringApplication.run(AccessApplication.class, args);
    }
    @Bean Clock clock() { return Clock.systemUTC(); }
    @Bean CustomerIdentityServiceGrpc.CustomerIdentityServiceBlockingStub identityClient(GrpcChannelFactory channels) {
        return CustomerIdentityServiceGrpc.newBlockingStub(channels.createChannel("auth"));
    }
    @Bean CorporateClientServiceGrpc.CorporateClientServiceBlockingStub corporateClient(GrpcChannelFactory channels) {
        return CorporateClientServiceGrpc.newBlockingStub(channels.createChannel("corporate"));
    }
}
