package uys.syu_utm;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import uys.syu_utm.controller.FirewallAgentApiController;

@SpringBootTest
@Transactional
class FirewallAgentApiTests {

    @Autowired
    private FirewallAgentApiController controller;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void requiresAgentToken() {
        assertThatThrownBy(() -> controller.activePolicies("wrong-token"))
                .isInstanceOf(ResponseStatusException.class)
                .satisfies(error -> assertThat(((ResponseStatusException) error).getStatusCode())
                        .isEqualTo(HttpStatus.UNAUTHORIZED));
    }

    @Test
    void returnsActivePoliciesAndStoresPacketEvent() {
        List<Map<String, Object>> policies = controller.activePolicies("dev-firewall-token");
        assertThat(policies).isNotEmpty();

        String policyCode = String.valueOf(policies.get(0).get("id"));
        Integer before = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM firewall_packet", Integer.class);
        controller.event("dev-firewall-token", new FirewallAgentApiController.PacketEvent(
                "127.0.0.1", policyCode, "TCP", "198.51.100.10", 45123,
                "192.0.2.20", 443, "DROP", "SYUUTM test packet"));
        Integer after = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM firewall_packet", Integer.class);

        assertThat(after).isEqualTo(before + 1);
    }

    @Test
    void returnsOnlyCurrentEndpointFieldsAndPreservesWildcardPositions() {
        jdbcTemplate.update("""
                UPDATE firewall_policy SET source_ip = '198.51.100.1,198.51.100.2',
                    source_port_values = '*,443' WHERE policy_code = 'FW-001'
                """);
        assertThat(controller.activePolicies("dev-firewall-token")).anySatisfy(policy -> {
            assertThat(policy).containsEntry("id", "FW-001")
                    .containsEntry("sourceIps", List.of("198.51.100.1", "198.51.100.2"))
                    .containsEntry("sourcePortValues", java.util.Arrays.asList(null, "443"))
                    .containsEntry("sourcePortFrom", null);
        });
    }
}
