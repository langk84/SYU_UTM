package uys.syu_utm.controller;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import uys.syu_utm.config.PolicyCodeService;

@RestController
@RequestMapping("/api/edr")
public class EdrApiController {

    private static final Set<String> PROTECTED_PROCESS_NAMES = Set.of(
            "system", "idle", "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
            "lsass.exe", "winlogon.exe", "svchost.exe");

    private final JdbcTemplate jdbcTemplate;
    private final PolicyCodeService policyCodeService;

    public EdrApiController(JdbcTemplate jdbcTemplate, PolicyCodeService policyCodeService) {
        this.jdbcTemplate = jdbcTemplate;
        this.policyCodeService = policyCodeService;
    }

    @DeleteMapping("/credentials/{agentName}")
    public void revokeCredential(@PathVariable String agentName) {
        if (jdbcTemplate.update("""
                UPDATE edr_agent_credential SET revoked_at = CURRENT_TIMESTAMP
                WHERE agent_name = ? AND revoked_at IS NULL
                """, agentName) == 0) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "활성 EDR 자격증명을 찾을 수 없습니다.");
        }

    }

    @GetMapping("/enrollment-requests")
    public List<Map<String, Object>> enrollmentRequests() {
        jdbcTemplate.update("""
                UPDATE edr_enrollment_request SET status = 'EXPIRED'
                WHERE status = 'PENDING' AND expires_at <= CURRENT_TIMESTAMP
                """);
        return jdbcTemplate.query("""
                SELECT id, agent_name, endpoint_ip, status, created_at, expires_at
                FROM edr_enrollment_request WHERE status = 'PENDING' ORDER BY created_at
                """, (rs, rowNum) -> {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("requestId", rs.getString("id"));
            item.put("agentName", rs.getString("agent_name"));
            item.put("endpointIp", rs.getString("endpoint_ip"));
            item.put("status", rs.getString("status"));
            item.put("createdAt", rs.getObject("created_at").toString());
            item.put("expiresAt", rs.getObject("expires_at").toString());
            return item;
        });
    }

    @PostMapping("/enrollment-requests/{requestId}/approve")
    @Transactional
    public Map<String, Object> approveEnrollmentRequest(@PathVariable String requestId) {
        List<Map<String, Object>> requests = jdbcTemplate.query("""
                SELECT agent_name, endpoint_ip FROM edr_enrollment_request
                WHERE id = ? AND status = 'PENDING' AND expires_at > CURRENT_TIMESTAMP FOR UPDATE
                """, (rs, rowNum) -> Map.of("agentName", rs.getString("agent_name"),
                "endpointIp", rs.getString("endpoint_ip")), requestId);
        if (requests.isEmpty()) throw new ResponseStatusException(HttpStatus.CONFLICT, "대기 중인 등록 요청이 아니거나 만료되었습니다.");
        Map<String, Object> request = requests.get(0);
        jdbcTemplate.update("UPDATE edr_enrollment_request SET status = 'APPROVED', approved_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'PENDING'", requestId);
        jdbcTemplate.update("""
                MERGE INTO managed_device(name, ip_address, device_type, status, last_seen_at)
                KEY(name) VALUES (?, ?, 'EDR_AGENT', 'OFFLINE', NULL)
                """, request.get("agentName"), request.get("endpointIp"));
        return Map.of("requestId", requestId, "status", "APPROVED");
    }

    @PostMapping("/enrollment-requests/{requestId}/reject")
    @Transactional
    public Map<String, Object> rejectEnrollmentRequest(@PathVariable String requestId) {
        int changed = jdbcTemplate.update("""
                UPDATE edr_enrollment_request SET status = 'REJECTED', rejected_at = CURRENT_TIMESTAMP
                WHERE id = ? AND status = 'PENDING' AND expires_at > CURRENT_TIMESTAMP
                """, requestId);
        if (changed != 1) throw new ResponseStatusException(HttpStatus.CONFLICT, "대기 중인 등록 요청이 아니거나 만료되었습니다.");
        return Map.of("requestId", requestId, "status", "REJECTED");
    }

    @GetMapping("/credentials")
    public List<Map<String, Object>> credentials() {
        return jdbcTemplate.query("""
                SELECT agent_name, created_at, last_seen_at, revoked_at
                FROM edr_agent_credential ORDER BY agent_name
                """, (rs, rowNum) -> {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("agentName", rs.getString("agent_name"));
            item.put("createdAt", rs.getObject("created_at").toString());
            item.put("lastSeenAt", rs.getObject("last_seen_at") == null ? null : rs.getObject("last_seen_at").toString());
            item.put("revoked", rs.getObject("revoked_at") != null);
            return item;
        });
    }

    public record EdrPolicyRequest(String name, String type, String regPath, String valueName,
                                   String filePath, String inspectionValue, String comparisonMode,
                                   boolean existsOnly, String processName, String processPath,
                                   String processSha256, String responseAction) {}
    public record StateRequest(boolean active) {}
    public record EdrPolicyDraftRequest(String id, String name, String type, String regPath,
                                        String valueName, String filePath, String inspectionValue,
                                        String comparisonMode, boolean existsOnly, String processName,
                                        String processPath, String processSha256, String responseAction) {}
    public record EdrPolicyBatchRequest(Long revision, List<EdrPolicyDraftRequest> policies) {}
}
