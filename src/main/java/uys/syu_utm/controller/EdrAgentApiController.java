package uys.syu_utm.controller;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import jakarta.servlet.http.HttpServletRequest;
import uys.syu_utm.config.PolicyCodeService;

/**
 * Agent-facing API. It deliberately exposes policy polling and detection
 * ingestion only; the server never executes an arbitrary command on an agent.
 */
@RestController
@RequestMapping("/api/edr/agent")
public class EdrAgentApiController {

    private static final String CREDENTIAL_HEADER = "X-EDR-Agent-Credential";

    private final JdbcTemplate jdbcTemplate;
    private final PolicyCodeService policyCodeService;
    private final int eventDedupSeconds;
    private final int recoverySeconds;
    private static final int ENROLLMENT_TTL_MINUTES = 15;

    public EdrAgentApiController(JdbcTemplate jdbcTemplate,
                                 PolicyCodeService policyCodeService,
                                 @Value("${utm.edr.event-dedup-seconds:60}") int eventDedupSeconds,
                                 @Value("${utm.edr.recovery-seconds:30}") int recoverySeconds) {
        this.jdbcTemplate = jdbcTemplate;
        this.policyCodeService = policyCodeService;
        this.eventDedupSeconds = Math.max(1, eventDedupSeconds);
        this.recoverySeconds = Math.max(0, recoverySeconds);
    }

    @GetMapping(value = "/policies", produces = "application/json;charset=UTF-8")
    public List<Map<String, Object>> activePolicies(
            @RequestHeader(value = CREDENTIAL_HEADER, required = false) String credential) {
        requireAgent(credential);
        return jdbcTemplate.query("""
                SELECT policy_code, policy_name, policy_type, registry_path, registry_value_name,
                       file_path, inspection_value, comparison_mode, file_exists_only,
                       process_name, process_path, process_sha256, response_action
                FROM edr_policy
                WHERE active = TRUE AND policy_type IN ('REGISTRY', 'FILE', 'PROCESS', 'STARTUP', 'FIREWALL')
                ORDER BY id
                """, this::mapPolicy);
    }

    @PostMapping("/enrollment-requests")
    @Transactional
    public synchronized Map<String, Object> createEnrollmentRequest(
            @RequestBody EnrollmentRequestCreate request, HttpServletRequest servletRequest) {
        if (request == null || request.agentName() == null || request.agentName().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "에이전트 이름이 필요합니다.");
        }
        String agentName = clean(request.agentName(), 100);
        String endpointIp = clean(request.endpointIp(), 45);
        if (!isUsableIpv4(endpointIp)) endpointIp = resolveEndpointIp(servletRequest, endpointIp);
        expireEnrollmentRequests();
        Integer pending = jdbcTemplate.queryForObject("""
                SELECT COUNT(*) FROM edr_enrollment_request
                WHERE agent_name = ? AND status = 'PENDING' AND expires_at > CURRENT_TIMESTAMP
                """, Integer.class, agentName);
        if (pending != null && pending > 0) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "이 장비의 등록 요청이 이미 대기 중입니다.");
        }
        String requestId = UUID.randomUUID().toString();
        String secret = randomSecret();
        jdbcTemplate.update("""
                INSERT INTO edr_enrollment_request
                    (id, agent_name, endpoint_ip, request_secret_hash, expires_at)
                VALUES (?, ?, ?, ?, DATEADD('MINUTE', ?, CURRENT_TIMESTAMP))
                """, requestId, agentName, endpointIp, sha256(secret), ENROLLMENT_TTL_MINUTES);
        return Map.of("requestId", requestId, "requestSecret", secret,
                "expiresInMinutes", ENROLLMENT_TTL_MINUTES);
    }

    @PostMapping("/enrollment-requests/status")
    @Transactional
    public synchronized Map<String, Object> enrollmentRequestStatus(
            @RequestBody EnrollmentStatusRequest request) {
        if (request == null || request.requestId() == null || request.requestSecret() == null
                || request.requestId().isBlank() || request.requestSecret().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "등록 요청 식별자가 필요합니다.");
        }
        expireEnrollmentRequests();
        List<Map<String, Object>> rows = jdbcTemplate.query("""
                SELECT agent_name, endpoint_ip, status, expires_at, credential_delivered_at
                FROM edr_enrollment_request
                WHERE id = ? AND request_secret_hash = ?
                """, (rs, rowNum) -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("agentName", rs.getString("agent_name"));
            row.put("endpointIp", rs.getString("endpoint_ip"));
            row.put("status", rs.getString("status"));
            row.put("expiresAt", rs.getObject("expires_at").toString());
            row.put("credentialDelivered", rs.getObject("credential_delivered_at") != null);
            return row;
        }, request.requestId(), sha256(request.requestSecret()));
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "유효하지 않은 등록 요청입니다.");
        }
        Map<String, Object> row = rows.get(0);
        if ("APPROVED".equals(row.get("status")) && !Boolean.TRUE.equals(row.get("credentialDelivered"))) {
            String credential = randomSecret();
            String agentName = (String) row.get("agentName");
            jdbcTemplate.update("""
                    MERGE INTO edr_agent_credential(agent_name, credential_hash, created_at, revoked_at)
                    KEY(agent_name) VALUES (?, ?, CURRENT_TIMESTAMP, NULL)
                    """, agentName, sha256(credential));
            jdbcTemplate.update("""
                    UPDATE edr_enrollment_request
                    SET credential_delivered_at = CURRENT_TIMESTAMP
                    WHERE id = ? AND status = 'APPROVED' AND credential_delivered_at IS NULL
                    """, request.requestId());
            row.put("credential", credential);
            row.put("credentialDelivered", true);
        }
        return row;
    }

    private void expireEnrollmentRequests() {
        jdbcTemplate.update("""
                UPDATE edr_enrollment_request SET status = 'EXPIRED'
                WHERE status = 'PENDING' AND expires_at <= CURRENT_TIMESTAMP
                """);
    }

    @PostMapping("/heartbeat")
    public Map<String, Object> heartbeat(@RequestHeader(value = CREDENTIAL_HEADER, required = false) String credential,
                                         @RequestBody HeartbeatRequest request,
                                         HttpServletRequest servletRequest) {
        String authenticatedAgent = requireAgent(credential);
        if (request == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "에이전트 heartbeat 본문이 필요합니다.");
        }
        String reportedEndpointIp = clean(request.endpointIp(), 45);
        String agentName = clean(request.agentName(), 100);
        if (agentName.isBlank() || reportedEndpointIp.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "에이전트 이름과 IP가 필요합니다.");
        }
        if (!authenticatedAgent.equals(agentName)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "자격증명이 다른 장비에 바인딩되어 있습니다.");
        }
        String endpointIp = resolveEndpointIp(servletRequest, reportedEndpointIp);

        int updated = jdbcTemplate.update("""
                UPDATE managed_device
                SET ip_address = ?, status = 'ONLINE', last_seen_at = CURRENT_TIMESTAMP
                WHERE name = ? AND device_type = 'EDR_AGENT'
                """, endpointIp, agentName);
        return Map.of("accepted", true, "knownDevice", updated > 0, "endpointIp", endpointIp,
                "serverTime", java.time.OffsetDateTime.now().toString());
    }

    @PostMapping("/states")
    @Transactional
    public synchronized Map<String, Object> state(
            @RequestHeader(value = CREDENTIAL_HEADER, required = false) String credential,
            @RequestBody DetectionStateRequest request,
            HttpServletRequest servletRequest) {
        String authenticatedAgent = requireAgent(credential);
        if (request == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "EDR 상태 본문이 필요합니다.");
        }
        String reportedEndpointIp = clean(request.endpointIp(), 45);
        String policyCode = clean(request.policyCode(), 30);
        String agentName = clean(request.agentName(), 100);
        if (reportedEndpointIp.isBlank() || policyCode.isBlank() || agentName.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "에이전트 이름, IP와 정책 코드가 필요합니다.");
        }
        if (!authenticatedAgent.equals(agentName)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "자격증명이 다른 장비에 바인딩되어 있습니다.");
        }
        String endpointIp = resolveEndpointIp(servletRequest, reportedEndpointIp);
        Map<String, Object> policy = jdbcTemplate.query("""
                SELECT id, policy_name FROM edr_policy
                WHERE policy_code = ? AND active = TRUE
                """, (rs, rowNum) -> Map.<String, Object>of(
                "id", rs.getLong("id"), "name", rs.getString("policy_name")), policyCode)
                .stream().findFirst()
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND, "활성 EDR 정책을 찾을 수 없습니다."));
        long policyId = (long) policy.get("id");

        if (!request.detected()) {
            boolean blocked = recoverAutomaticFirewallPolicy(policyId, agentName);
            return Map.of("accepted", true, "detected", false, "firewallBlocked", blocked);
        }

        ensureFirewallPolicy(endpointIp, policyId, policyCode, (String) policy.get("name"), agentName);
        boolean recorded = recordDetection(endpointIp, policyCode, (String) policy.get("name"),
                clean(request.detail(), 1000));
        return Map.of("accepted", true, "detected", true,
                "firewallBlocked", true, "deduplicated", !recorded);
    }

    private void ensureFirewallPolicy(String sourceIp, long edrPolicyId, String edrPolicyCode,
                                      String edrPolicyName, String agentName) {
        Integer whitelisted = jdbcTemplate.queryForObject("""
                SELECT COUNT(*) FROM firewall_policy
                WHERE source_ip = ? AND list_type = 'WHITELIST' AND active = TRUE
                """, Integer.class, sourceIp);
        if (whitelisted != null && whitelisted > 0) {
            deactivateAutomaticFirewallPolicy(edrPolicyId, agentName);
            return;
        }

        List<Long> automaticPolicies = jdbcTemplate.query("""
                SELECT id FROM firewall_policy
                WHERE managed_by = 'EDR' AND edr_policy_id = ?
                ORDER BY id
                """, (rs, rowNum) -> rs.getLong("id"), edrPolicyId);
        if (!automaticPolicies.isEmpty()) {
            long policyId = automaticPolicies.get(0);
            jdbcTemplate.update("""
                    MERGE INTO edr_firewall_block (firewall_policy_id, agent_name, source_ip, recovery_started_at)
                    KEY (firewall_policy_id, agent_name) VALUES (?, ?, ?, NULL)
                    """, policyId, agentName, sourceIp);
            refreshAutomaticFirewallPolicy(policyId);
            return;
        }

        Integer manuallyBlocked = jdbcTemplate.queryForObject("""
                SELECT COUNT(*) FROM firewall_policy
                WHERE source_ip = ? AND list_type = 'BLACKLIST' AND active = TRUE
                  AND managed_by = 'MANUAL'
                """, Integer.class, sourceIp);
        if (manuallyBlocked != null && manuallyBlocked > 0) return;

        jdbcTemplate.update("""
                UPDATE firewall_policy
                SET priority = priority + 1,
                    updated_at = CURRENT_TIMESTAMP
                """);
        String code = policyCodeService.nextFirewallCode();
        String name = ("EDR 자동 차단 - " + edrPolicyCode + " " + edrPolicyName).trim();
        if (name.length() > 100) name = name.substring(0, 100);
        jdbcTemplate.update("""
                INSERT INTO firewall_policy
                    (policy_code, policy_name, list_type, priority, source_ip,
                     protocol, active, created_by, updated_by,
                     managed_by, edr_policy_id)
                VALUES (?, ?, 'BLACKLIST', 1, ?, 'ANY', TRUE, NULL, NULL,
                        'EDR', ?)
                """, code, name, sourceIp, edrPolicyId);
        Long policyId = jdbcTemplate.queryForObject(
                "SELECT id FROM firewall_policy WHERE policy_code = ?", Long.class, code);
        jdbcTemplate.update("""
                MERGE INTO edr_firewall_block (firewall_policy_id, agent_name, source_ip)
                KEY (firewall_policy_id, agent_name) VALUES (?, ?, ?)
                """, policyId, agentName, sourceIp);
    }

    private void deactivateAutomaticFirewallPolicy(long edrPolicyId, String agentName) {
        List<Long> ids = automaticPolicyIds(edrPolicyId);
        for (Long id : ids) {
            jdbcTemplate.update("DELETE FROM edr_firewall_block WHERE firewall_policy_id = ? AND agent_name = ?",
                    id, agentName);
            refreshAutomaticFirewallPolicy(id);
        }
    }

    private boolean recoverAutomaticFirewallPolicy(long edrPolicyId, String agentName) {
        List<Long> ids = automaticPolicyIds(edrPolicyId);
        for (Long id : ids) {
            jdbcTemplate.update("""
                    UPDATE edr_firewall_block
                    SET recovery_started_at = COALESCE(recovery_started_at, CURRENT_TIMESTAMP)
                    WHERE firewall_policy_id = ? AND agent_name = ?
                    """, id, agentName);
            jdbcTemplate.update("""
                    DELETE FROM edr_firewall_block
                    WHERE firewall_policy_id = ? AND agent_name = ?
                      AND recovery_started_at <= DATEADD('SECOND', ?, CURRENT_TIMESTAMP)
                    """, id, agentName, -recoverySeconds);
            refreshAutomaticFirewallPolicy(id);
        }
        Integer active = jdbcTemplate.queryForObject("""
                SELECT COUNT(*) FROM firewall_policy
                WHERE managed_by = 'EDR' AND edr_policy_id = ?
                  AND active = TRUE
                """, Integer.class, edrPolicyId);
        return active != null && active > 0;
    }

    private List<Long> automaticPolicyIds(long edrPolicyId) {
        return jdbcTemplate.query("SELECT id FROM firewall_policy WHERE managed_by = 'EDR' AND edr_policy_id = ?",
                (rs, rowNum) -> rs.getLong("id"), edrPolicyId);
    }

    private void refreshAutomaticFirewallPolicy(long policyId) {
        List<String> ips = jdbcTemplate.query("""
                SELECT source_ip FROM edr_firewall_block
                WHERE firewall_policy_id = ?
                ORDER BY source_ip
                """, (rs, rowNum) -> rs.getString("source_ip"), policyId);
        if (ips.isEmpty()) {
            // Keep the last endpoint value as an audit trail for an inactive
            // automatic policy; it is not sent to the active firewall agent.
            jdbcTemplate.update("UPDATE firewall_policy SET active = FALSE, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                    policyId);
        } else {
            jdbcTemplate.update("""
                    UPDATE firewall_policy SET source_ip = ?, active = TRUE, updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """, String.join(",", ips), policyId);
        }
    }

    private boolean recordDetection(String endpointIp, String policyCode, String policyName, String detail) {
        Integer recent = jdbcTemplate.queryForObject("""
                SELECT COUNT(*) FROM edr_block_session
                WHERE endpoint_ip = ? AND related_policy_code = ?
                  AND collected_at > DATEADD('SECOND', ?, CURRENT_TIMESTAMP)
                """, Integer.class, endpointIp, policyCode, -eventDedupSeconds);
        if (recent != null && recent > 0) return false;

        Long deviceId = jdbcTemplate.query("""
                SELECT id FROM managed_device
                WHERE ip_address = ? AND device_type = 'EDR_AGENT'
                """, (rs, rowNum) -> rs.getLong("id"), endpointIp).stream().findFirst().orElse(null);
        jdbcTemplate.update("""
                INSERT INTO edr_block_session(collected_at, device_id, endpoint_ip,
                                               related_policy_code, related_policy_name, detail)
                VALUES (CURRENT_TIMESTAMP, ?, ?, ?, ?, ?)
                """, deviceId, endpointIp, policyCode, policyName,
                detail.isBlank() ? "정책 위반이 탐지되었습니다." : detail);
        return true;
    }

    private String resolveEndpointIp(HttpServletRequest request, String reportedEndpointIp) {
        String remoteIp = request == null ? null : request.getRemoteAddr();
        if (isLoopbackIp(remoteIp) && request != null) {
            String forwardedFor = request.getHeader("X-Forwarded-For");
            if (forwardedFor != null) {
                String forwardedIp = forwardedFor.split(",", 2)[0].trim();
                if (isUsableIpv4(forwardedIp)) return forwardedIp;
            }
        }
        if (isUsableIpv4(remoteIp)) return remoteIp;
        if (isUsableIpv4(reportedEndpointIp)) return reportedEndpointIp;
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "방화벽에 등록할 IPv4 주소가 필요합니다.");
    }

    private boolean isLoopbackIp(String value) {
        if (value == null || value.isBlank()) return false;
        try {
            return InetAddress.getByName(value.trim()).isLoopbackAddress();
        } catch (Exception ignored) {
            return false;
        }
    }

    private boolean isUsableIpv4(String value) {
        if (value == null || value.isBlank()) return false;
        try {
            InetAddress address = InetAddress.getByName(value.trim());
            return address instanceof Inet4Address && !address.isAnyLocalAddress()
                    && !address.isLoopbackAddress();
        } catch (Exception ignored) {
            return false;
        }
    }

    private String requireAgent(String credential) {
        if (credential != null && !credential.isBlank()) {
            String hash = sha256(credential);
            List<String> names = jdbcTemplate.query(
                    "SELECT agent_name FROM edr_agent_credential WHERE credential_hash = ? AND revoked_at IS NULL",
                    (rs, rowNum) -> rs.getString("agent_name"), hash);
            jdbcTemplate.update("""
                    UPDATE edr_agent_credential SET last_seen_at = CURRENT_TIMESTAMP
                    WHERE credential_hash = ? AND revoked_at IS NULL
                    """, hash);
            if (!names.isEmpty()) return names.get(0);
        }
        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "EDR 에이전트 인증에 실패했습니다.");
    }

    private String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(digest);
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256을 사용할 수 없습니다.", ex);
        }
    }

    public record EnrollmentRequestCreate(String agentName, String endpointIp) {}
    public record EnrollmentStatusRequest(String requestId, String requestSecret) {}

    private String randomSecret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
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
        return policy;
    }

    private String value(String value) {
        return value == null ? "" : value;
    }

    private String clean(String value, int maxLength) {
        if (value == null) return "";
        return value.trim().substring(0, Math.min(value.trim().length(), maxLength));
    }

    public record HeartbeatRequest(String agentName, String endpointIp) {}
    public record DetectionStateRequest(String agentName, String endpointIp, String policyCode,
                                        boolean detected, String detail) {}
}
