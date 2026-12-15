package uys.syu_utm.controller;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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

/**
 * Local Linux firewall collector API. The privileged collector is the only
 * component that changes iptables; this Spring process remains unprivileged.
 */
@RestController
@RequestMapping("/api/firewall/agent")
public class FirewallAgentApiController {

    private static final Pattern TCP_FLAG_PATTERN = Pattern.compile("(?:^|\\s)(SYN|ACK|FIN|RST|PSH|URG)(?=\\s|$)");

    private static final String TOKEN_HEADER = "X-Firewall-Agent-Token";
    private static final List<String> PROTOCOLS = List.of("TCP", "UDP", "ICMP", "OTHER");
    private static final List<String> ACTIONS = List.of("ACCEPT", "DROP", "REJECT");
    private final JdbcTemplate jdbcTemplate;
    private final String agentToken;

    public FirewallAgentApiController(JdbcTemplate jdbcTemplate,
                                      @Value("${utm.firewall.agent-token:dev-firewall-token}") String agentToken) {
        this.jdbcTemplate = jdbcTemplate;
        this.agentToken = agentToken;
    }

    @GetMapping(value = "/policies", produces = "application/json;charset=UTF-8")
    public List<Map<String, Object>> activePolicies(
            @RequestHeader(value = TOKEN_HEADER, required = false) String token) {
        requireToken(token);
        return jdbcTemplate.query("""
                SELECT policy_code, policy_name, list_type, priority, source_ip,
                       source_port_values, destination_ip,
                       destination_port_values, protocol,
                       managed_by
                FROM firewall_policy
                WHERE active = TRUE
                ORDER BY
                """ + uys.syu_utm.service.FirewallPriorityService.EVALUATION_ORDER, (rs, rowNum) -> {
            Map<String, Object> policy = new LinkedHashMap<>();
            policy.put("id", rs.getString("policy_code"));
            policy.put("name", rs.getString("policy_name"));
            policy.put("type", rs.getString("list_type"));
            policy.put("priority", rs.getInt("priority"));
            policy.put("sourceIps", splitValues(rs.getString("source_ip")));
            policy.put("sourcePortValues", splitValues(rs.getString("source_port_values")));
            policy.put("sourceIp", value(rs.getString("source_ip")));
            policy.put("sourcePortFrom", firstPort(rs.getString("source_port_values")));
            policy.put("destinationIps", splitValues(rs.getString("destination_ip")));
            policy.put("destinationPortValues", splitValues(rs.getString("destination_port_values")));
            policy.put("destinationIp", value(rs.getString("destination_ip")));
            policy.put("destinationPortFrom", firstPort(rs.getString("destination_port_values")));
            policy.put("protocol", rs.getString("protocol"));
            policy.put("managedBy", rs.getString("managed_by"));
            return policy;
        });
    }

    @PostMapping("/heartbeat")
    public Map<String, Object> heartbeat(
            @RequestHeader(value = TOKEN_HEADER, required = false) String token,
            @RequestBody HeartbeatRequest request) {
        requireToken(token);
        String deviceName = clean(request == null ? null : request.deviceName(), 100);
        String deviceIp = clean(request == null ? null : request.deviceIp(), 45);
        if (deviceName.isBlank() || deviceIp.isBlank()) {
            throw badRequest("방화벽 장비 이름과 IP가 필요합니다.");
        }
        int updated = jdbcTemplate.update("""
                UPDATE managed_device SET status = 'ONLINE', last_seen_at = CURRENT_TIMESTAMP
                WHERE name = ? OR ip_address = ?
                """, deviceName, deviceIp);
        return Map.of("accepted", true, "knownDevice", updated > 0,
                "serverTime", java.time.OffsetDateTime.now().toString());
    }

    @PostMapping("/events")
    @Transactional
    public Map<String, Object> event(
            @RequestHeader(value = TOKEN_HEADER, required = false) String token,
            @RequestBody PacketEvent request) {
        requireToken(token);
        if (request == null) throw badRequest("패킷 이벤트 본문이 필요합니다.");

        String protocol = clean(request.protocol(), 10).toUpperCase();
        String action = clean(request.action(), 10).toUpperCase();
        String sourceIp = clean(request.sourceIp(), 45);
        String destinationIp = clean(request.destinationIp(), 45);
        if (!PROTOCOLS.contains(protocol) || !ACTIONS.contains(action)
                || sourceIp.isBlank() || destinationIp.isBlank()) {
            throw badRequest("프로토콜, 처리 결과, 출발지 IP, 도착지 IP를 확인하세요.");
        }

        Integer sourcePort = port(request.sourcePort());
        Integer destinationPort = port(request.destinationPort());
        String policyCode = clean(request.policyCode(), 30);
        Map<String, String> policy = policyCode.isBlank() ? Map.of("code", "", "name", "") : jdbcTemplate.query(
                "SELECT policy_code, policy_name FROM firewall_policy WHERE policy_code = ?",
                (rs, rowNum) -> Map.of("code", rs.getString("policy_code"), "name", rs.getString("policy_name")),
                policyCode).stream().findFirst().orElse(Map.of("code", policyCode, "name", ""));
        String deviceIp = clean(request.deviceIp(), 45);
        Long deviceId = deviceIp.isBlank() ? null : jdbcTemplate.query(
                "SELECT id FROM managed_device WHERE ip_address = ? ORDER BY id LIMIT 1",
                (rs, rowNum) -> rs.getLong("id"), deviceIp).stream().findFirst().orElse(null);

        String rawLog = clean(request.rawLog(), 4000);
        jdbcTemplate.update("""
                INSERT INTO firewall_packet
                    (collected_at, device_id, protocol, source_ip, source_port,
                     destination_ip, destination_port, action, related_policy_code, related_policy_name, tcp_flags, raw_log)
                VALUES (CURRENT_TIMESTAMP, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, deviceId, protocol, sourceIp, sourcePort, destinationIp, destinationPort,
                action, policy.get("code").isBlank() ? null : policy.get("code"),
                policy.get("name").isBlank() ? null : policy.get("name"), tcpFlags(protocol, rawLog), rawLog);
        return Map.of("accepted", true);
    }

    private void requireToken(String token) {
        if (agentToken == null || agentToken.isBlank() || token == null
                || !MessageDigest.isEqual(agentToken.getBytes(StandardCharsets.UTF_8),
                token.getBytes(StandardCharsets.UTF_8))) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "방화벽 collector 인증에 실패했습니다.");
        }
    }

    private Integer port(Integer value) {
        if (value == null) return null;
        if (value < 0 || value > 65535) throw badRequest("포트 범위가 올바르지 않습니다.");
        return value;
    }

    private String clean(String value, int maxLength) {
        if (value == null) return "";
        String cleaned = value.trim();
        return cleaned.substring(0, Math.min(cleaned.length(), maxLength));
    }

    private String value(String value) {
        return value == null ? "" : value;
    }

    private List<String> splitValues(String value) {
        if (value == null || value.isBlank()) return List.of();
        return java.util.Arrays.stream(value.split(",", -1))
                .map(String::trim).map(port -> port.isEmpty() || "*".equals(port) ? null : port).toList();
    }

    private Integer firstPort(String value) {
        if (value == null || value.isBlank() || "*".equals(value.trim())) return null;
        String first = value.split(",", -1)[0].trim();
        if (first.isBlank() || "*".equals(first)) return null;
        return Integer.valueOf(first);
    }

    private String tcpFlags(String protocol, String rawLog) {
        if (!"TCP".equals(protocol)) return null;
        Matcher matcher = TCP_FLAG_PATTERN.matcher(rawLog);
        StringBuilder flags = new StringBuilder();
        while (matcher.find()) {
            if (flags.length() > 0) flags.append(' ');
            flags.append(matcher.group(1));
        }
        return flags.toString();
    }

    private ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }

    public record HeartbeatRequest(String deviceName, String deviceIp) {}
    public record PacketEvent(String deviceIp, String policyCode, String protocol,
                              String sourceIp, Integer sourcePort, String destinationIp,
                              Integer destinationPort, String action, String rawLog) {}
}
