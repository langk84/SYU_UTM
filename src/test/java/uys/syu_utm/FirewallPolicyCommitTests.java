package uys.syu_utm;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import uys.syu_utm.controller.FirewallApiController;
import uys.syu_utm.controller.FirewallApiController.FirewallPolicyBatchRequest;
import uys.syu_utm.controller.FirewallApiController.FirewallPolicyDraftRequest;

@SpringBootTest
@Transactional
class FirewallPolicyCommitTests {

    @Autowired
    private FirewallApiController controller;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void stagesNewPolicyAndPersistsOnlyWhenCommitted() {
        List<Map<String, Object>> before = controller.policies();
        List<FirewallPolicyDraftRequest> desired = drafts(before);
        desired.add(new FirewallPolicyDraftRequest("DRAFT-1", "commit test", "blacklist", 99,
                "192.0.2.10", "443", "198.51.100.20", "8443"));

        assertThat(controller.policies()).hasSize(before.size());
        List<Map<String, Object>> saved = controller.commitPolicies(new FirewallPolicyBatchRequest(revision(), desired));

        assertThat(saved).hasSize(before.size() + 1);
        assertThat(saved).anySatisfy(policy -> {
            assertThat(policy.get("name")).isEqualTo("commit test");
            assertThat(policy.get("active")).isEqualTo(false);
        });
    }

    @Test
    void rejectsCommitWithStaleRevision() {
        long revision = revision();
        controller.createPolicy(new FirewallApiController.FirewallPolicyRequest(
                "revision change", "blacklist", 998, "203.0.113.11", "443",
                "198.51.100.11", "8443"));

        assertThatThrownBy(() -> controller.commitPolicies(new FirewallPolicyBatchRequest(revision, drafts(controller.policies()))))
                .isInstanceOfSatisfying(ResponseStatusException.class,
                        exception -> assertThat(exception.getStatusCode()).isEqualTo(HttpStatus.CONFLICT));
    }

    @Test
    void deletesDirectlyWithoutRowVersion() {
        Map<String, Object> policy = controller.createPolicy(
                new FirewallApiController.FirewallPolicyRequest(
                        "stale delete", "blacklist", 990, "203.0.113.10", "443",
                        "198.51.100.10", "8443"));
        String code = String.valueOf(policy.get("id"));
        controller.deletePolicy(code);
        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM firewall_policy WHERE policy_code = ?", Integer.class, code)).isZero();
    }

    @Test
    void activationDoesNotUseRowVersion() {
        Map<String, Object> policy = controller.policies().get(0);
        String code = String.valueOf(policy.get("id"));
        controller.changeState(code, new FirewallApiController.PolicyStateRequest(true));
    }

    @Test
    void commitUsesAndAdvancesOnlyTheFirewallRevision() {
        long revision = revision();
        List<Map<String, Object>> before = controller.policies();

        controller.commitPolicies(new FirewallPolicyBatchRequest(revision, drafts(before)));

        assertThat(revision()).isEqualTo(revision + 1);
    }

    @Test
    void activationDoesNotAdvanceTheFirewallRevision() {
        long revision = revision();
        Map<String, Object> policy = controller.policies().get(0);

        controller.changeState(String.valueOf(policy.get("id")),
                new FirewallApiController.PolicyStateRequest(true));

        assertThat(revision()).isEqualTo(revision);
    }

    @Test
    void updatesExistingPolicyTypeWhenCommitted() {
        List<Map<String, Object>> before = controller.policies();
        List<FirewallPolicyDraftRequest> desired = drafts(before);
        FirewallPolicyDraftRequest original = desired.get(0);
        desired.set(0, new FirewallPolicyDraftRequest(
                original.id(), original.name(), "whitelist", original.priority(),
                original.sourceIp(), original.sourcePort(), original.destinationIp(), original.destinationPort()));

        List<Map<String, Object>> saved = controller.commitPolicies(
                new FirewallPolicyBatchRequest(revision(), desired));

        assertThat(saved).filteredOn(policy -> policy.get("id").equals(original.id()))
                .singleElement().satisfies(policy ->
                        assertThat(policy.get("type")).isEqualTo("whitelist"));
    }

    private long revision() {
        return ((Number) controller.revision().get("revision")).longValue();
    }

    private List<FirewallPolicyDraftRequest> drafts(List<Map<String, Object>> policies) {
        List<FirewallPolicyDraftRequest> result = new ArrayList<>();
        for (Map<String, Object> policy : policies) {
            result.add(new FirewallPolicyDraftRequest(
                    String.valueOf(policy.get("id")), String.valueOf(policy.get("name")),
                    String.valueOf(policy.get("type")), ((Number) policy.get("priority")).intValue(),
                    String.valueOf(policy.get("sourceIp")), String.valueOf(policy.get("sourcePort")),
                    String.valueOf(policy.get("destinationIp")), String.valueOf(policy.get("destinationPort"))));
        }
        return result;
    }
}
