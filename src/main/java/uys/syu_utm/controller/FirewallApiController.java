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
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import uys.syu_utm.config.PolicyCodeService;

@RestController
@RequestMapping("/api/firewall")
public class FirewallApiController {

    private final JdbcTemplate jdbcTemplate;
    private final PolicyCodeService policyCodeService;

    public FirewallApiController(JdbcTemplate jdbcTemplate, PolicyCodeService policyCodeService) {
        this.jdbcTemplate = jdbcTemplate;
        this.policyCodeService = policyCodeService;
    }

    @GetMapping("/policies")
    public List<Map<String, Object>> policies() {
        return jdbcTemplate.query("""
                SELECT policy_code, policy_name, list_type, priority, source_ip,
                       source_port_values, destination_ip, destination_port_values,
                       protocol, active, updated_at
                FROM firewall_policy ORDER BY priority, id
                """, this::mapPolicy);
    }

    @GetMapping("/policies/revision")
    public Map<String, Object> revision() {
        return Map.of("revision", currentRevision(false));
    }

    @PostMapping("/policies")
    @Transactional
    public synchronized Map<String, Object> createPolicy(@RequestBody FirewallPolicyRequest request) {
        String code = insertPolicy(new FirewallPolicyDraftRequest(
                null, request.name(), request.type(), request.priority(),
                request.sourceIp(), request.sourcePort(), request.destinationIp(), request.destinationPort()));
        incrementRevision();
        return findPolicy(code);
    }

    @DeleteMapping("/policies/{code}")
    @Transactional
    public synchronized void deletePolicy(@PathVariable String code) {
        jdbcTemplate.queryForList(
                "SELECT id FROM firewall_policy WHERE policy_code = ? FOR UPDATE", code);
        int deleted = jdbcTemplate.update("DELETE FROM firewall_policy WHERE policy_code = ?", code);
        if (deleted == 0) {
            if (jdbcTemplate.queryForObject(
                    "SELECT COUNT(*) FROM firewall_policy WHERE policy_code = ?",
                    Integer.class, code) == 0) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "정책을 찾을 수 없습니다.");
            }

            throw conflict();
        }
        incrementRevision();
    }


    @PatchMapping("/policies/{code}/state")
    @Transactional
    public synchronized Map<String, Object> changeState(@PathVariable String code, @RequestBody PolicyStateRequest request) {
        int changed = jdbcTemplate.update("""
                UPDATE firewall_policy SET active = ?, updated_at = CURRENT_TIMESTAMP, updated_by = 1
                WHERE policy_code = ?
                """, request.active(), code);
        if (changed == 0) throw conflict();
        return findPolicy(code);
    }

    @PutMapping("/policies/order")
    @Transactional
    public synchronized List<Map<String, Object>> reorder(@RequestBody List<PolicyOrderRequest> requests) {
        jdbcTemplate.update("UPDATE firewall_policy SET priority = priority + 10000");
        for (PolicyOrderRequest request : requests) {
            int changed = jdbcTemplate.update("""
                    UPDATE firewall_policy SET priority = ?, updated_at = CURRENT_TIMESTAMP, updated_by = 1
                    WHERE policy_code = ?
                    """, request.priority(), request.id());
            if (changed == 0) throw conflict();
        }
        incrementRevision();
        return policies();
    }

    @PostMapping("/policies/commit")
    @Transactional
    public synchronized List<Map<String, Object>> commitPolicies(@RequestBody FirewallPolicyBatchRequest request) {
        if (request.policies() == null) throw conflict();
        lockAndVerifyRevision(request.revision());

        Set<String> baseIds = new java.util.HashSet<>(jdbcTemplate.queryForList(
                "SELECT policy_code FROM firewall_policy", String.class));
        Set<String> retainedIds = new java.util.HashSet<>();
        for (FirewallPolicyDraftRequest policy : request.policies()) {
            if (baseIds.contains(policy.id())) retainedIds.add(policy.id());
        }

        for (String deletedId : baseIds) {
            if (!retainedIds.contains(deletedId)) {
                int deleted = jdbcTemplate.update(
                        "DELETE FROM firewall_policy WHERE policy_code = ?", deletedId);
                if (deleted == 0) throw conflict();
            }
        }

        for (FirewallPolicyDraftRequest policy : request.policies()) {
            if (baseIds.contains(policy.id())) {
                updatePolicy(policy);
            } else {
                insertPolicy(policy);
            }
        }
        incrementRevision();
        return policies();
    }

    private void updatePolicy(FirewallPolicyDraftRequest request) {
        int changed = jdbcTemplate.update("""
                UPDATE firewall_policy
                SET policy_name = ?, list_type = ?, priority = ?, source_ip = ?,
                    source_port_values = ?, destination_ip = ?,
                    destination_port_values = ?,
                    updated_at = CURRENT_TIMESTAMP, updated_by = 1
                WHERE policy_code = ?
                """, request.name(), request.type().toUpperCase(), request.priority(),
                nullableIp(request.sourceIp()), portValues(request.sourcePort()),
                nullableIp(request.destinationIp()), portValues(request.destinationPort()),
                request.id());
        if (changed == 0) throw conflict();
    }

    private void lockAndVerifyRevision(Long requestedRevision) {
        if (requestedRevision == null || requestedRevision < 0) throw conflict();
        if (currentRevision(true) != requestedRevision) throw conflict();
    }

    private String insertPolicy(FirewallPolicyDraftRequest request) {
        String code = policyCodeService.nextFirewallCode();
        jdbcTemplate.update("""
                INSERT INTO firewall_policy
                    (policy_code, policy_name, list_type, priority, source_ip, source_port_values,
                     destination_ip, destination_port_values,
                     protocol, active, created_by, updated_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ANY', FALSE, 1, 1)
                """, code, request.name(), request.type().toUpperCase(), request.priority(),
                nullableIp(request.sourceIp()), portValues(request.sourcePort()),
                nullableIp(request.destinationIp()), portValues(request.destinationPort()));
        return code;
    }

    private long currentRevision(boolean forUpdate) {
        String sql = "SELECT revision FROM policy_revision WHERE domain = 'FIREWALL'"
                + (forUpdate ? " FOR UPDATE" : "");
        Long revision = jdbcTemplate.queryForObject(sql, Long.class);
        if (revision == null) throw new IllegalStateException("FIREWALL 정책 revision이 없습니다.");
        return revision;
    }

    private void incrementRevision() {
        if (jdbcTemplate.update(
                "UPDATE policy_revision SET revision = revision + 1 WHERE domain = 'FIREWALL'") != 1) {
            throw new IllegalStateException("FIREWALL 정책 revision을 갱신할 수 없습니다.");
        }
    }

    @GetMapping("/policies/report")
    public List<Map<String, Object>> policyReport() {
        List<Map<String, Object>> policies = policies();
        List<Map<String, Object>> packets = allPackets();
        for (Map<String, Object> policy : policies) {
            long matches = packets.stream().filter(packet -> matches(policy, packet)).count();
            policy.put("matchedPacketCount", matches);
        }
        return policies;
    }

    @GetMapping("/packets")
    public Map<String, Object> packets(
            @RequestParam(defaultValue = "1") int page,
            @RequestParam(defaultValue = "50") int size,
            @RequestParam(defaultValue = "1") int hours,
            @RequestParam(defaultValue = "") String sourceIp,
            @RequestParam(defaultValue = "") String sourcePort,
            @RequestParam(defaultValue = "") String destinationIp,
            @RequestParam(defaultValue = "") String destinationPort,
            @RequestParam(defaultValue = "") String action) {
        validatePaging(page, size);
        if (hours != 1 && hours != 24 && hours != 168) throw badRequest("조회 기간이 올바르지 않습니다.");
        long offset = (long) (page - 1) * size;
        String where = """
                WHERE p.collected_at >= DATEADD('HOUR', ?, CURRENT_TIMESTAMP)
                  AND (? = '' OR p.source_ip LIKE '%' || ? || '%')
                  AND (? = '' OR CAST(p.source_port AS VARCHAR) LIKE '%' || ? || '%')
                  AND (? = '' OR p.destination_ip LIKE '%' || ? || '%')
                  AND (? = '' OR CAST(p.destination_port AS VARCHAR) LIKE '%' || ? || '%')
                  AND (? = '' OR p.action = ?)
                """;
        Integer total = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM firewall_packet p " + where,
                Integer.class, -hours, sourceIp, sourceIp, sourcePort, sourcePort, destinationIp, destinationIp,
                destinationPort, destinationPort, action, action);
        List<Map<String, Object>> items = jdbcTemplate.query("""
                SELECT p.collected_at, p.protocol, p.source_ip, p.source_port,
                       p.destination_ip, p.destination_port, p.action,
                       COALESCE(p.related_policy_code || ' ' || p.related_policy_name, '-') AS related_policy
                FROM firewall_packet p
                """ + where + """
                ORDER BY p.collected_at DESC
                LIMIT ? OFFSET ?
                """, this::mapPacket, -hours, sourceIp, sourceIp, sourcePort, sourcePort, destinationIp, destinationIp,
                destinationPort, destinationPort, action, action, size, offset);
        return Map.of("items", items, "total", total == null ? 0 : total, "page", page, "size", size);
    }

    public List<Map<String, Object>> packets() {
        return allPackets();
    }

    private List<Map<String, Object>> allPackets() {
        return jdbcTemplate.query("""
                SELECT p.collected_at, p.protocol, p.source_ip, p.source_port,
                       p.destination_ip, p.destination_port, p.action,
                       COALESCE(p.related_policy_code || ' ' || p.related_policy_name, '-') AS related_policy
                FROM firewall_packet p ORDER BY p.collected_at DESC
                """, this::mapPacket);
    }

    private Map<String, Object> mapPacket(ResultSet rs, int rowNum) throws SQLException {
        Map<String, Object> packet = new LinkedHashMap<>();
        packet.put("collectedAt", timestamp(rs, "collected_at"));
        packet.put("protocol", rs.getString("protocol"));
        packet.put("sourceIp", rs.getString("source_ip"));
        packet.put("sourcePort", valueOrDash(rs.getObject("source_port")));
        packet.put("destinationIp", rs.getString("destination_ip"));
        packet.put("destinationPort", valueOrDash(rs.getObject("destination_port")));
        packet.put("action", rs.getString("action"));
        packet.put("relatedPolicy", rs.getString("related_policy"));
        return packet;
    }

    private void validatePaging(int page, int size) {
        if (page < 1 || size != 50) throw badRequest("페이지는 1 이상이고 페이지 크기는 50으로 고정됩니다.");
    }

    private ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }

    private Map<String, Object> findPolicy(String code) {
        return jdbcTemplate.query("""
                SELECT policy_code, policy_name, list_type, priority, source_ip,
                       source_port_values, destination_ip, destination_port_values,
                       protocol, active, updated_at
                FROM firewall_policy WHERE policy_code = ?
                """, this::mapPolicy, code).stream().findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    private Map<String, Object> mapPolicy(ResultSet rs, int rowNum) throws SQLException {
        Map<String, Object> policy = new LinkedHashMap<>();
        policy.put("id", rs.getString("policy_code"));
        policy.put("name", rs.getString("policy_name"));
        policy.put("type", rs.getString("list_type").toLowerCase());
        policy.put("priority", rs.getInt("priority"));
        policy.put("sourceIp", valueOrWildcard(rs.getString("source_ip")));
        policy.put("sourcePort", valueOrWildcard(rs.getString("source_port_values")));
        policy.put("destinationIp", valueOrWildcard(rs.getString("destination_ip")));
        policy.put("destinationPort", valueOrWildcard(rs.getString("destination_port_values")));
        policy.put("protocol", rs.getString("protocol"));
        policy.put("active", rs.getBoolean("active"));
        policy.put("updatedAt", timestamp(rs, "updated_at"));
        return policy;
    }

    private boolean matches(Map<String, Object> policy, Map<String, Object> packet) {
        return matchesValue(policy.get("sourceIp"), packet.get("sourceIp"))
                && matchesValue(policy.get("sourcePort"), packet.get("sourcePort"))
                && matchesValue(policy.get("destinationIp"), packet.get("destinationIp"))
                && matchesValue(policy.get("destinationPort"), packet.get("destinationPort"));
    }

    private boolean matchesValue(Object policyValue, Object packetValue) {
        return "*".equals(String.valueOf(policyValue)) || String.valueOf(policyValue).equals(String.valueOf(packetValue));
    }

    private String nullableIp(String value) {
        return value == null || value.isBlank() || "*".equals(value) ? null : value.trim();
    }

    private String portValues(String value) {
        if (value == null || value.isBlank() || "*".equals(value)) return null;
        for (String port : value.split(",", -1)) {
            if (port.isBlank() || "*".equals(port.trim())) continue;
            try {
                int number = Integer.parseInt(port.trim());
                if (number < 0 || number > 65535) throw new NumberFormatException();
            } catch (NumberFormatException error) {
                throw badRequest("포트는 0~65535 사이의 숫자여야 합니다.");
            }
        }
        return value.trim();
    }

    private String valueOrWildcard(Object value) {
        return value == null ? "*" : String.valueOf(value);
    }

    private String valueOrDash(Object value) {
        return value == null ? "-" : String.valueOf(value);
    }

    private String timestamp(ResultSet rs, String column) throws SQLException {
        Object value = rs.getObject(column);
        return value == null ? null : value.toString();
    }

    private ResponseStatusException conflict() {
        return new ResponseStatusException(HttpStatus.CONFLICT, "정책이 다른 화면에서 변경되었습니다. 다시 조회하세요.");
    }

    public record FirewallPolicyRequest(String name, String type, int priority, String sourceIp,
                                        String sourcePort, String destinationIp, String destinationPort) {}
    public record PolicyStateRequest(boolean active) {}
    public record PolicyOrderRequest(String id, int priority) {}
    public record FirewallPolicyDraftRequest(String id, String name, String type, int priority,
                                              String sourceIp, String sourcePort,
                                              String destinationIp, String destinationPort) {}
    public record FirewallPolicyBatchRequest(Long revision, List<FirewallPolicyDraftRequest> policies) {}
}
