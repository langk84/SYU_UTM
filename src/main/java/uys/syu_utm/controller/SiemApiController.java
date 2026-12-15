package uys.syu_utm.controller;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/siem")
public class SiemApiController {
    private static final List<String> DETECTIONS = List.of(
            "LAND", "PORT_SCAN", "SYN_FLOOD", "XMAS_SCAN", "NULL_SCAN", "SMURF",
            "DNS_AMPLIFICATION", "MARTIAN", "DROP", "NORMAL", "EDR");
    private static final String LOGS_SQL = """
            SELECT p.id AS log_id, p.collected_at, p.source_ip AS ip,
                   p.source_ip || ':' || COALESCE(CAST(p.source_port AS VARCHAR), '-') AS from_value,
                   p.destination_ip || ':' || COALESCE(CAST(p.destination_port AS VARCHAR), '-') AS to_value,
                   p.source_ip || ' ' || p.destination_ip AS searchable_ips, 'FIREWALL' AS source,
                   CASE
                       WHEN p.source_ip = p.destination_ip THEN 'LAND'
                       WHEN p.source_ip IN ('0.0.0.0', '255.255.255.255')
                           OR p.source_ip LIKE '127.%' OR p.source_ip LIKE '224.%'
                           OR p.source_ip LIKE '239.%' THEN 'MARTIAN'
                       WHEN p.protocol = 'ICMP' AND p.destination_ip = '255.255.255.255' THEN 'SMURF'
                       WHEN p.protocol = 'UDP' AND p.source_port = 53
                           AND p.destination_port >= 1024 THEN 'DNS_AMPLIFICATION'
                       WHEN p.protocol = 'TCP' AND COALESCE(p.tcp_flags, '') LIKE '%SYN%'
                           AND COALESCE(p.tcp_flags, '') NOT LIKE '%ACK%'
                           AND (SELECT COUNT(*) FROM firewall_packet f
                                WHERE f.source_ip = p.source_ip AND f.destination_ip = p.destination_ip
                                  AND f.protocol = 'TCP' AND COALESCE(f.tcp_flags, '') LIKE '%SYN%'
                                  AND COALESCE(f.tcp_flags, '') NOT LIKE '%ACK%'
                                  AND f.collected_at BETWEEN DATEADD('SECOND', -60, p.collected_at)
                                                         AND p.collected_at) >= 100 THEN 'SYN_FLOOD'
                       WHEN p.protocol = 'TCP' AND COALESCE(p.tcp_flags, '') LIKE '%FIN%'
                           AND COALESCE(p.tcp_flags, '') LIKE '%PSH%'
                           AND COALESCE(p.tcp_flags, '') LIKE '%URG%' THEN 'XMAS_SCAN'
                       WHEN p.protocol = 'TCP' AND COALESCE(p.tcp_flags, '') = '' THEN 'NULL_SCAN'
                       WHEN (SELECT COUNT(DISTINCT f.destination_port) FROM firewall_packet f
                             WHERE f.source_ip = p.source_ip
                               AND f.collected_at BETWEEN DATEADD('SECOND', -60, p.collected_at)
                                                      AND p.collected_at) >= 10 THEN 'PORT_SCAN'
                       WHEN p.action IN ('DROP', 'REJECT') THEN 'DROP'
                       ELSE 'NORMAL'
                   END AS detection,
                   p.action, COALESCE(p.related_policy_code || ' ' || p.related_policy_name, p.related_policy_code, p.related_policy_name, '-') AS related_policy
            FROM firewall_packet p WHERE p.collected_at >= DATEADD('HOUR', ?, CURRENT_TIMESTAMP)
            UNION ALL
            SELECT s.id AS log_id, s.collected_at, s.endpoint_ip AS ip, s.endpoint_ip AS from_value,
                   '-' AS to_value, s.endpoint_ip AS searchable_ips, 'EDR' AS source,
                   'EDR' AS detection, 'BLOCK' AS action,
                   COALESCE(s.related_policy_code || ' ' || s.related_policy_name, '-') AS related_policy
            FROM edr_block_session s WHERE s.collected_at >= DATEADD('HOUR', ?, CURRENT_TIMESTAMP)
            """;

    private final JdbcTemplate jdbcTemplate;

    public SiemApiController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/logs")
    public Map<String, Object> logs(
            @RequestParam(defaultValue = "1") int page,
            @RequestParam(defaultValue = "50") int size,
            @RequestParam(defaultValue = "1") int hours,
            @RequestParam(defaultValue = "") String ip,
            @RequestParam(defaultValue = "") String source,
            @RequestParam(defaultValue = "") String detection) {
        validateFilters(page, size, hours, source, detection);
        List<IpRange> ranges = parseIpRanges(ip);
        List<LogRow> matched = findLogs(hours, source, detection).stream()
                .filter(log -> matchesIpFilter(log.searchableIps(), ranges))
                .toList();
        int from = (int) Math.min((long) (page - 1) * size, matched.size());
        int to = (int) Math.min((long) from + size, matched.size());
        List<Map<String, Object>> items = matched.subList(from, to).stream()
                .map(LogRow::fields)
                .toList();
        return Map.of("items", items, "total", matched.size(), "page", page, "size", size);
    }

    private List<LogRow> findLogs(int hours, String source, String detection) {
        String sql = """
                SELECT collected_at, ip, source, detection, from_value, to_value,
                       action, related_policy, searchable_ips
                FROM (
                """ + LOGS_SQL + """
                ) logs
                WHERE (? = '' OR source = ?) AND (? = '' OR detection = ?)
                ORDER BY collected_at DESC, log_id DESC
                """;
        return jdbcTemplate.query(sql, this::mapLog, -hours, -hours, source, source, detection, detection);
    }

    private LogRow mapLog(ResultSet rs, int rowNum) throws SQLException {
        Map<String, Object> fields = Map.of(
                "collectedAt", rs.getObject("collected_at").toString(),
                "ip", rs.getString("ip"),
                "source", rs.getString("source"),
                "detection", rs.getString("detection"),
                "from", rs.getString("from_value"),
                "to", rs.getString("to_value"),
                "action", rs.getString("action"),
                "relatedPolicy", rs.getString("related_policy"));
        return new LogRow(fields, rs.getString("searchable_ips"));
    }

    private void validateFilters(int page, int size, int hours, String source, String detection) {
        if (page < 1 || size != 50) {
            throw badRequest("페이지는 1 이상이고 페이지 크기는 50으로 고정됩니다.");
        }
        if (hours != 1 && hours != 24 && hours != 168) {
            throw badRequest("조회 기간은 1시간, 1일 또는 7일이어야 합니다.");
        }
        if (!source.isEmpty() && !List.of("FIREWALL", "EDR").contains(source)) {
            throw badRequest("로그 구분이 올바르지 않습니다.");
        }
        if (!detection.isEmpty() && !DETECTIONS.contains(detection)) {
            throw badRequest("탐지 조건이 올바르지 않습니다.");
        }
    }

    private List<IpRange> parseIpRanges(String value) {
        if (value == null || value.isBlank()) return List.of();
        List<IpRange> ranges = new ArrayList<>();
        for (String token : value.trim().split("[,\\s]+")) {
            String[] parts = token.split("/", -1);
            try {
                byte[] address = InetAddress.getByName(parts[0]).getAddress();
                int prefix = parts.length == 1 ? address.length * 8 : Integer.parseInt(parts[1]);
                if (parts.length > 2 || prefix < 0 || prefix > address.length * 8) {
                    throw badRequest("IP 또는 CIDR 형식이 올바르지 않습니다.");
                }
                ranges.add(new IpRange(address, prefix));
            } catch (UnknownHostException | NumberFormatException error) {
                throw badRequest("IP 또는 CIDR 형식이 올바르지 않습니다.");
            }
        }
        return ranges;
    }

    private boolean matchesIpFilter(String searchableIps, List<IpRange> ranges) {
        if (ranges.isEmpty()) return true;
        for (String candidate : searchableIps.split(" ")) {
            try {
                byte[] address = InetAddress.getByName(candidate).getAddress();
                for (IpRange range : ranges) {
                    if (range.matches(address)) return true;
                }
            } catch (UnknownHostException ignored) {
                // A malformed stored address cannot match an IP filter.
            }
        }
        return false;
    }

    private ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }

    private record LogRow(Map<String, Object> fields, String searchableIps) {}

    private record IpRange(byte[] network, int prefix) {
        boolean matches(byte[] address) {
            if (network.length != address.length) return false;
            for (int bit = 0; bit < prefix; bit++) {
                int index = bit / 8;
                int mask = 1 << (7 - bit % 8);
                if ((network[index] & mask) != (address[index] & mask)) return false;
            }
            return true;
        }
    }
}
