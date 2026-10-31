package uys.syu_utm;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import uys.syu_utm.controller.EdrAgentApiController;
import uys.syu_utm.controller.EdrApiController;

@SpringBootTest
@Transactional
class EdrEnrollmentTests {

    @Autowired
    private EdrAgentApiController agentController;

    @Autowired
    private EdrApiController adminController;

    @Test
    void requiresApprovalBeforeCredentialAndPolicyAccess() {
        Map<String, Object> created = agentController.createEnrollmentRequest(
                new EdrAgentApiController.EnrollmentRequestCreate("EDR-TEST-NEW", "198.51.100.20"), null);
        String requestId = (String) created.get("requestId");
        String requestSecret = (String) created.get("requestSecret");

        assertThat(agentController.enrollmentRequestStatus(
                new EdrAgentApiController.EnrollmentStatusRequest(requestId, requestSecret)))
                .containsEntry("status", "PENDING");
        assertThatThrownBy(() -> agentController.activePolicies("not-issued"))
                .isInstanceOf(ResponseStatusException.class)
                .satisfies(error -> assertThat(((ResponseStatusException) error).getStatusCode())
                        .isEqualTo(HttpStatus.UNAUTHORIZED));

        adminController.approveEnrollmentRequest(requestId);
        Map<String, Object> status = agentController.enrollmentRequestStatus(
                new EdrAgentApiController.EnrollmentStatusRequest(requestId, requestSecret));
        String credential = (String) status.get("credential");
        assertThat(credential).isNotBlank();
        assertThat(agentController.activePolicies(credential)).isNotEmpty();
        assertThat(agentController.enrollmentRequestStatus(
                new EdrAgentApiController.EnrollmentStatusRequest(requestId, requestSecret)))
                .doesNotContainKey("credential");
        adminController.revokeCredential("EDR-TEST-NEW");
        assertThatThrownBy(() -> agentController.activePolicies(credential))
                .isInstanceOfSatisfying(ResponseStatusException.class,
                        error -> assertThat(error.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED));
    }

    @Test
    void rejectsDuplicatePendingRequests() {
        agentController.createEnrollmentRequest(
                new EdrAgentApiController.EnrollmentRequestCreate("EDR-TEST-DUP", "198.51.100.21"), null);
        assertThatThrownBy(() -> agentController.createEnrollmentRequest(
                new EdrAgentApiController.EnrollmentRequestCreate("EDR-TEST-DUP", "198.51.100.21"), null))
                .isInstanceOf(ResponseStatusException.class)
                .satisfies(error -> assertThat(((ResponseStatusException) error).getStatusCode())
                        .isEqualTo(HttpStatus.CONFLICT));
    }

    @Test
    void sharedTokenNoLongerGrantsAccess() throws Exception {
        var mvc = standaloneSetup(agentController).build();
        mvc.perform(get("/api/edr/agent/policies").header("X-EDR-Agent-Token", "dev-edr-token"))
                .andExpect(status().isUnauthorized());
    }
}
