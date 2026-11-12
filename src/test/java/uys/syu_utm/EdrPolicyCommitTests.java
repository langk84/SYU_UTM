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

import uys.syu_utm.controller.EdrApiController;
import uys.syu_utm.controller.EdrApiController.EdrPolicyBatchRequest;
import uys.syu_utm.controller.EdrApiController.EdrPolicyDraftRequest;

@SpringBootTest
@Transactional
class EdrPolicyCommitTests {

    @Autowired
    private EdrApiController controller;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void stagesNewPolicyAndPersistsOnlyWhenCommitted() {
        List<Map<String, Object>> before = controller.policies();
        List<EdrPolicyDraftRequest> desired = drafts(before);
        desired.add(new EdrPolicyDraftRequest("DRAFT-1", "commit test", "file", "", "",
                "C:\\Temp\\commit-test.exe", "test-hash", "exact", false,
                "", "", "", "report"));

        assertThat(controller.policies()).hasSize(before.size());
        List<Map<String, Object>> saved = controller.commitPolicies(new EdrPolicyBatchRequest(revision(), desired));

        assertThat(saved).hasSize(before.size() + 1);
        assertThat(saved).anySatisfy(policy -> {
            assertThat(policy.get("name")).isEqualTo("commit test");
            assertThat(policy.get("active")).isEqualTo(false);
        });
    }

    @Test
    void rejectsCommitWithStaleRevision() {
        long revision = revision();
        controller.create(new EdrApiController.EdrPolicyRequest(
                "revision change", "file", "", "", "C:\\Temp\\revision.exe", "", "exact",
                false, "", "", "", "report"));

        assertThatThrownBy(() -> controller.commitPolicies(new EdrPolicyBatchRequest(revision, drafts(controller.policies()))))
                .isInstanceOfSatisfying(ResponseStatusException.class,
                        exception -> assertThat(exception.getStatusCode()).isEqualTo(HttpStatus.CONFLICT));
    }

    @Test
    void createsProcessTerminationPolicyAndRejectsProtectedProcess() {
        List<Map<String, Object>> before = controller.policies();
        List<EdrPolicyDraftRequest> desired = drafts(before);
        desired.add(new EdrPolicyDraftRequest("DRAFT-PROCESS", "capture tool stop", "process",
                "", "", "", "", "exact", false,
                "dumpcap.exe", "C:\\Program Files\\Wireshark\\dumpcap.exe", "", "terminate"));

        List<Map<String, Object>> saved = controller.commitPolicies(
                new EdrPolicyBatchRequest(revision(), desired));

        assertThat(saved).anySatisfy(policy -> {
            assertThat(policy.get("type")).isEqualTo("process");
            assertThat(policy.get("processName")).isEqualTo("dumpcap.exe");
            assertThat(policy.get("responseAction")).isEqualTo("terminate");
        });

        List<Map<String, Object>> current = controller.policies();
        List<EdrPolicyDraftRequest> unsafe = drafts(current);
        unsafe.add(new EdrPolicyDraftRequest("DRAFT-SYSTEM", "unsafe", "process",
                "", "", "", "", "exact", false,
                "lsass.exe", "", "", "terminate"));
        assertThatThrownBy(() -> controller.commitPolicies(
                new EdrPolicyBatchRequest(revision(), unsafe)))
                .isInstanceOfSatisfying(ResponseStatusException.class,
                        exception -> assertThat(exception.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST));
    }

    @Test
    void createsEndpointSecurityChecksWithoutAdditionalInput() {
        for (String type : List.of("startup", "firewall", "share", "clipboard")) {
            Map<String, Object> policy = controller.create(new EdrApiController.EdrPolicyRequest(
                    "endpoint check " + type, type, "", "", "", type.equals("startup") ? "Updater.exe" : "", "exact",
                    false, "", "", "", "report"));
            assertThat(policy.get("type")).isEqualTo(type);
            assertThat(policy.get("active")).isEqualTo(false);
        }
    }

    @Test
    void deletesDirectlyWithoutRowVersion() {
        Map<String, Object> policy = controller.create(new EdrApiController.EdrPolicyRequest(
                "stale delete", "file", "", "", "C:\\Temp\\stale.exe", "", "exact",
                false, "", "", "", "report"));
        String code = String.valueOf(policy.get("id"));
        controller.delete(code);
        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM edr_policy WHERE policy_code = ?", Integer.class, code)).isZero();
    }

    @Test
    void activationDoesNotUseRowVersion() {
        Map<String, Object> policy = controller.policies().get(0);
        String code = String.valueOf(policy.get("id"));
        controller.state(code, new EdrApiController.StateRequest(true));
    }

    @Test
    void commitUsesAndAdvancesOnlyTheEdrRevision() {
        long revision = revision();
        List<Map<String, Object>> before = controller.policies();

        controller.commitPolicies(new EdrPolicyBatchRequest(revision, drafts(before)));

        assertThat(revision()).isEqualTo(revision + 1);
    }

    @Test
    void activationDoesNotAdvanceTheEdrRevision() {
        long revision = revision();
        Map<String, Object> policy = controller.policies().get(0);

        controller.state(String.valueOf(policy.get("id")),
                new EdrApiController.StateRequest(true));

        assertThat(revision()).isEqualTo(revision);
    }

    @Test
    void updatesRetainedPolicyWhenCommitted() {
        List<Map<String, Object>> before = controller.policies();
        Map<String, Object> original = before.get(0);
        List<EdrPolicyDraftRequest> desired = drafts(before);
        EdrPolicyDraftRequest draft = desired.get(0);
        desired.set(0, new EdrPolicyDraftRequest(
                draft.id(), "updated policy name", draft.type(), draft.regPath(),
                draft.valueName(), draft.filePath(), draft.inspectionValue(),
                draft.comparisonMode(), draft.existsOnly(), draft.processName(),
                draft.processPath(), draft.processSha256(), draft.responseAction()));

        List<Map<String, Object>> saved = controller.commitPolicies(
                new EdrPolicyBatchRequest(revision(), desired));

        assertThat(saved).filteredOn(policy -> policy.get("id").equals(original.get("id")))
                .singleElement().satisfies(policy -> {
                    assertThat(policy.get("name")).isEqualTo("updated policy name");
                    assertThat(policy).doesNotContainKey("version");
                });
    }

    @Test
    void deletesLinkedAutomaticFirewallPoliciesWithEdrPolicy() {
        Map<String, Object> policy = controller.create(new EdrApiController.EdrPolicyRequest(
                "cleanup policy", "file", "", "", "C:\\Temp\\cleanup.exe", "", "exact",
                false, "", "", "", "report"));
        String code = String.valueOf(policy.get("id"));
        Long edrId = jdbcTemplate.queryForObject(
                "SELECT id FROM edr_policy WHERE policy_code = ?", Long.class, code);
        jdbcTemplate.update("""
                INSERT INTO firewall_policy
                    (policy_code, policy_name, list_type, priority, source_ip,
                     protocol, managed_by, edr_policy_id)
                VALUES ('FW-EDR-CLEANUP', 'automatic', 'BLACKLIST', 1,
                        '203.0.113.200', 'ANY', 'EDR', ?)
                """, edrId);

        controller.delete(code);

        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM firewall_policy WHERE edr_policy_id = ?",
                Integer.class, edrId)).isZero();
    }

    private long revision() {
        return ((Number) controller.revision().get("revision")).longValue();
    }

    private List<EdrPolicyDraftRequest> drafts(List<Map<String, Object>> policies) {
        List<EdrPolicyDraftRequest> result = new ArrayList<>();
        for (Map<String, Object> policy : policies) {
            result.add(new EdrPolicyDraftRequest(
                    String.valueOf(policy.get("id")), String.valueOf(policy.get("name")),
                    String.valueOf(policy.get("type")), String.valueOf(policy.get("regPath")),
                    String.valueOf(policy.get("valueName")), String.valueOf(policy.get("filePath")),
                    String.valueOf(policy.get("inspectionValue")), String.valueOf(policy.get("comparisonMode")),
                    Boolean.TRUE.equals(policy.get("existsOnly")), String.valueOf(policy.get("processName")),
                    String.valueOf(policy.get("processPath")), String.valueOf(policy.get("processSha256")),
                    String.valueOf(policy.get("responseAction"))));
        }
        return result;
    }
}
