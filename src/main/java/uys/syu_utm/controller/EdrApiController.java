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

    @GetMapping("/policies")
    public List<Map<String, Object>> policies() {
        return jdbcTemplate.query("""
                SELECT policy_code, policy_name, policy_type, registry_path, registry_value_name,
                       file_path, inspection_value, comparison_mode, file_exists_only,
                       process_name, process_path, process_sha256, response_action,
                       active, updated_at
                FROM edr_policy ORDER BY id
                """, this::mapPolicy);
    }

    @GetMapping("/policies/revision")
    public Map<String, Object> revision() {
        return Map.of("revision", currentRevision(false));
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

    @PostMapping("/policies")
    @Transactional
    public synchronized Map<String, Object> create(@RequestBody EdrPolicyRequest request) {
        String code = insertPolicy(new EdrPolicyDraftRequest(
                null, request.name(), request.type(), request.regPath(), request.valueName(),
                request.filePath(), request.inspectionValue(), request.comparisonMode(), request.existsOnly(),
                request.processName(), request.processPath(), request.processSha256(), request.responseAction()));
        incrementRevision();
        return findPolicy(code);
    }

    @DeleteMapping("/policies/{code}")
    @Transactional
    public synchronized void delete(@PathVariable String code) {
        deletePolicy(code);
    }


    @PatchMapping("/policies/{code}/state")
    @Transactional
    public synchronized Map<String, Object> state(@PathVariable String code, @RequestBody StateRequest request) {
        int changed = jdbcTemplate.update("""
                UPDATE edr_policy SET active = ?, updated_at = CURRENT_TIMESTAMP, updated_by = 1
                WHERE policy_code = ?
                """, request.active(), code);
        if (changed == 0) throw new ResponseStatusException(HttpStatus.CONFLICT, "정책이 변경되었습니다.");
        if (!request.active()) {
            jdbcTemplate.update("""
                    UPDATE firewall_policy
                    SET active = FALSE, updated_at = CURRENT_TIMESTAMP
                    WHERE managed_by = 'EDR'
                      AND edr_policy_id = (SELECT id FROM edr_policy WHERE policy_code = ?)
                      AND active = TRUE
                    """, code);
        }
        return findPolicy(code);
    }

    @PostMapping("/policies/commit")
    @Transactional
    public synchronized List<Map<String, Object>> commitPolicies(@RequestBody EdrPolicyBatchRequest request) {
        if (request.policies() == null) throw policyConflict();
        lockAndVerifyRevision(request.revision());

        Set<String> currentIds = new java.util.HashSet<>(jdbcTemplate.queryForList(
                "SELECT policy_code FROM edr_policy", String.class));
        Set<String> retainedIds = new java.util.HashSet<>();
        for (EdrPolicyDraftRequest policy : request.policies()) {
            if (currentIds.contains(policy.id())) {
                retainedIds.add(policy.id());
                updatePolicy(policy);
            } else {
                insertPolicy(policy);
            }
        }
        for (String deletedId : currentIds) {
            if (!retainedIds.contains(deletedId)) deletePolicy(deletedId);
        }
        incrementRevision();
        return policies();
    }

    private void lockAndVerifyRevision(Long requestedRevision) {
        if (requestedRevision == null || requestedRevision < 0) throw policyConflict();
        long current = currentRevision(true);
        if (current != requestedRevision) throw policyConflict();
    }

    private void deletePolicy(String code) {
        Long policyId = jdbcTemplate.query(
                "SELECT id FROM edr_policy WHERE policy_code = ? FOR UPDATE",
                (rs, rowNum) -> rs.getLong("id"), code)
                .stream().findFirst().orElse(null);
        if (policyId == null) {
            if (jdbcTemplate.queryForObject(
                    "SELECT COUNT(*) FROM edr_policy WHERE policy_code = ?",
                    Integer.class, code) == 0) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            }
            throw policyConflict();
        }
        jdbcTemplate.update("""
                DELETE FROM firewall_policy
                WHERE managed_by = 'EDR' AND edr_policy_id = ?
                """, policyId);
        if (jdbcTemplate.update("DELETE FROM edr_policy WHERE policy_code = ?", code) == 0) {
            throw policyConflict();
        }
    }

    private void updatePolicy(EdrPolicyDraftRequest request) {
        boolean registry = "registry".equalsIgnoreCase(request.type());
        boolean file = "file".equalsIgnoreCase(request.type());
        boolean process = "process".equalsIgnoreCase(request.type());
        boolean endpointCheck = isEndpointCheck(request.type());
        if (!registry && !file && !process && !endpointCheck) throw badRequest("지원하지 않는 EDR 정책 유형입니다.");
        requireStartupInspectionValue(request.type(), request.inspectionValue());
        String processName = process ? normalizeProcessName(request.processName(), request.responseAction()) : null;
        int changed = jdbcTemplate.update("""
                UPDATE edr_policy
                SET policy_name = ?, policy_type = ?, registry_path = ?, registry_value_name = ?,
                    file_path = ?, inspection_value = ?, comparison_mode = ?, file_exists_only = ?,
                    process_name = ?, process_path = ?, process_sha256 = ?, response_action = ?,
                    updated_at = CURRENT_TIMESTAMP, updated_by = 1
                WHERE policy_code = ?
                """, request.name(), request.type().toUpperCase(),
                registry ? request.regPath() : null, registry ? request.valueName() : null,
                file ? request.filePath() : null, process ? null : request.inspectionValue(),
                normalizeComparisonMode(request.comparisonMode()), file && request.existsOnly(),
                processName, process ? nullable(request.processPath()) : null,
                process ? normalizeSha256(request.processSha256()) : null,
                process ? normalizeResponseAction(request.responseAction()) : "REPORT",
                request.id());
        if (changed == 0) throw policyConflict();
    }

    private String insertPolicy(EdrPolicyDraftRequest request) {
        String code = policyCodeService.nextEdrCode();
        boolean registry = "registry".equalsIgnoreCase(request.type());
        boolean file = "file".equalsIgnoreCase(request.type());
        boolean process = "process".equalsIgnoreCase(request.type());
        boolean endpointCheck = isEndpointCheck(request.type());
        if (!registry && !file && !process && !endpointCheck) throw badRequest("지원하지 않는 EDR 정책 유형입니다.");
        requireStartupInspectionValue(request.type(), request.inspectionValue());
        String processName = process ? normalizeProcessName(request.processName(), request.responseAction()) : null;
        jdbcTemplate.update("""
                INSERT INTO edr_policy
                    (policy_code, policy_name, policy_type, registry_path, registry_value_name,
                     file_path, inspection_value, comparison_mode, file_exists_only,
                     process_name, process_path, process_sha256, response_action,
                     active, created_by, updated_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, FALSE, 1, 1)
                """, code, request.name(), request.type().toUpperCase(),
                registry ? request.regPath() : null, registry ? request.valueName() : null,
                file ? request.filePath() : null, process ? null : request.inspectionValue(),
                normalizeComparisonMode(request.comparisonMode()), file && request.existsOnly(),
                processName, process ? nullable(request.processPath()) : null,
                process ? normalizeSha256(request.processSha256()) : null,
                process ? normalizeResponseAction(request.responseAction()) : "REPORT");
        return code;
    }

    private ResponseStatusException policyConflict() {
        return new ResponseStatusException(HttpStatus.CONFLICT,
                "EDR 정책이 다른 사용자에 의해 변경되었습니다. 다시 조회하세요.");
    }

    private long currentRevision(boolean forUpdate) {
        String sql = "SELECT revision FROM policy_revision WHERE domain = 'EDR'"
                + (forUpdate ? " FOR UPDATE" : "");
        Long revision = jdbcTemplate.queryForObject(sql, Long.class);
        if (revision == null) throw new IllegalStateException("EDR 정책 revision이 없습니다.");
        return revision;
    }

    private void incrementRevision() {
        if (jdbcTemplate.update(
                "UPDATE policy_revision SET revision = revision + 1 WHERE domain = 'EDR'") != 1) {
            throw new IllegalStateException("EDR 정책 revision을 갱신할 수 없습니다.");
        }
    }

    @GetMapping("/sessions")
    public Map<String, Object> sessions(
            @RequestParam(defaultValue = "1") int page,
            @RequestParam(defaultValue = "50") int size,
            @RequestParam(defaultValue = "1") int hours) {
        if (page < 1) throw badRequest("페이지는 1 이상이어야 합니다.");
        if (size != 50) throw badRequest("페이지 크기는 50으로 고정됩니다.");
        if (hours != 1 && hours != 24 && hours != 168) {
            throw badRequest("조회 기간은 1시간, 1일 또는 7일이어야 합니다.");
        }
        long offset = ((long) page - 1) * size;
        Integer total = jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                FROM edr_block_session s
                WHERE s.collected_at >= DATEADD('HOUR', ?, CURRENT_TIMESTAMP)
                """, Integer.class, -hours);
        List<Map<String, Object>> items = jdbcTemplate.query("""
                SELECT s.collected_at, s.endpoint_ip, s.related_policy_code, s.related_policy_name
                FROM edr_block_session s
                WHERE s.collected_at >= DATEADD('HOUR', ?, CURRENT_TIMESTAMP)
                ORDER BY s.collected_at DESC, s.id DESC
                LIMIT ? OFFSET ?
                """, (rs, rowNum) -> Map.of(
                "collectedAt", rs.getObject("collected_at").toString(),
                "ip", rs.getString("endpoint_ip"),
                "relatedPolicy", rs.getString("related_policy_code") + " " + rs.getString("related_policy_name")),
                -hours, size, offset);
        return Map.of("items", items, "total", total == null ? 0 : total, "page", page, "size", size);
    }

    private Map<String, Object> findPolicy(String code) {
        return jdbcTemplate.query("""
                SELECT policy_code, policy_name, policy_type, registry_path, registry_value_name,
                       file_path, inspection_value, comparison_mode, file_exists_only,
                       process_name, process_path, process_sha256, response_action,
                       active, updated_at
                FROM edr_policy WHERE policy_code = ?
                """, this::mapPolicy, code).stream().findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    private Map<String, Object> mapPolicy(ResultSet rs, int rowNum) throws SQLException {
        Map<String, Object> policy = new LinkedHashMap<>();
        policy.put("id", rs.getString("policy_code"));
        policy.put("name", rs.getString("policy_name"));
        policy.put("type", rs.getString("policy_type").toLowerCase());
        policy.put("regPath", value(rs.getString("registry_path")));
        policy.put("valueName", value(rs.getString("registry_value_name")));
        policy.put("filePath", value(rs.getString("file_path")));
        policy.put("inspectionValue", value(rs.getString("inspection_value")));
        policy.put("comparisonMode", rs.getString("comparison_mode").toLowerCase());
        policy.put("existsOnly", rs.getBoolean("file_exists_only"));
        policy.put("processName", value(rs.getString("process_name")));
        policy.put("processPath", value(rs.getString("process_path")));
        policy.put("processSha256", value(rs.getString("process_sha256")));
        policy.put("responseAction", rs.getString("response_action").toLowerCase());
        policy.put("active", rs.getBoolean("active"));
        policy.put("updatedAt", rs.getObject("updated_at").toString());
        return policy;
    }

    private String value(String value) {
        return value == null ? "" : value;
    }

    private String normalizeComparisonMode(String mode) {
        return "contains".equalsIgnoreCase(mode) ? "CONTAINS" : "EXACT";
    }

    private boolean isEndpointCheck(String type) {
        return Set.of("startup", "firewall", "share", "clipboard").contains(
                type == null ? "" : type.toLowerCase());
    }

    private void requireStartupInspectionValue(String type, String inspectionValue) {
        if ("startup".equalsIgnoreCase(type)) {
            String value = nullable(inspectionValue);
            if (value == null || !value.toLowerCase().endsWith(".exe") || value.contains("\\") || value.contains("/")) {
                throw badRequest("부팅 항목 정책에는 경로가 아닌 프로세스 .exe 파일명을 입력하세요.");
            }
        }
    }

    private String normalizeProcessName(String value, String responseAction) {
        String name = nullable(value);
        if (name == null || name.contains("\\") || name.contains("/")
                || !name.toLowerCase().endsWith(".exe")) {
            throw badRequest("프로세스 이름은 경로가 아닌 .exe 파일명으로 입력하세요.");
        }
        if ("TERMINATE".equals(normalizeResponseAction(responseAction))
                && PROTECTED_PROCESS_NAMES.contains(name.toLowerCase())) {
            throw badRequest("Windows 핵심 프로세스는 종료 정책으로 등록할 수 없습니다.");
        }
        return name;
    }

    private String normalizeResponseAction(String value) {
        return "terminate".equalsIgnoreCase(value) ? "TERMINATE" : "REPORT";
    }

    private String normalizeSha256(String value) {
        String hash = nullable(value);
        if (hash == null) return null;
        hash = hash.replaceFirst("(?i)^SHA256:", "").trim().toUpperCase();
        if (!hash.matches("[0-9A-F]{64}")) throw badRequest("SHA-256은 64자리 16진수여야 합니다.");
        return hash;
    }

    private String nullable(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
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
