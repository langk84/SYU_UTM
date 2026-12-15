package uys.syu_utm.controller;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import uys.syu_utm.service.SystemMetricCollector;

@RestController
@RequestMapping("/api/dashboard")
public class DashboardApiController {

    private final JdbcTemplate jdbcTemplate;
    private final SystemMetricCollector metricCollector;

    public DashboardApiController(JdbcTemplate jdbcTemplate, SystemMetricCollector metricCollector) {
        this.jdbcTemplate = jdbcTemplate;
        this.metricCollector = metricCollector;
    }

    @GetMapping
    public Map<String, Object> dashboard() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("accounts", jdbcTemplate.query("""
                SELECT username, active FROM administrator_account ORDER BY id LIMIT 4
                """, (rs, rowNum) -> Map.of("username", rs.getString("username"), "active", rs.getBoolean("active"))));
        result.put("latestFirewallPolicy", latestPolicy("firewall_policy"));
        result.put("latestEdrPolicy", latestPolicy("edr_policy"));
        result.put("blockedSessions", jdbcTemplate.query("""
                SELECT occurred_at, label, source FROM (
                    SELECT collected_at AS occurred_at, source_ip AS label, '방화벽' AS source
                    FROM firewall_packet WHERE action IN ('DROP', 'REJECT')
                    UNION ALL
                    SELECT collected_at, endpoint_ip, 'EDR' FROM edr_block_session
                ) blocked ORDER BY occurred_at DESC LIMIT 3
                """, (rs, rowNum) -> Map.of("label", rs.getString("label"), "source", rs.getString("source"), "time", rs.getObject("occurred_at").toString())));
        result.put("loginHistory", jdbcTemplate.query("""
                SELECT attempted_username, success, accessed_at FROM login_history ORDER BY accessed_at DESC LIMIT 3
                """, (rs, rowNum) -> Map.of("username", rs.getString("attempted_username"), "success", rs.getBoolean("success"), "time", rs.getObject("accessed_at").toString())));
        result.putAll(live());
        result.put("validSessionCount", jdbcTemplate.queryForObject("""
                SELECT COUNT(*) FROM administrator_session WHERE revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP
                """, Integer.class));
        return result;
    }

    @GetMapping("/live")
    public Map<String, Object> live() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("packetSeries", packetSeries());
        result.put("deviceSummary", jdbcTemplate.queryForMap("""
                SELECT COUNT(*) AS total,
                       COALESCE(SUM(CASE WHEN status <> 'ONLINE' THEN 1 ELSE 0 END), 0) AS warning
                FROM managed_device
                """));
        result.put("resource", jdbcTemplate.query("""
                SELECT r.cpu_percent, r.memory_percent, r.disk_percent,
                       r.network_in_bytes, r.network_out_bytes, r.collected_at
                FROM resource_metric r
                JOIN managed_device d ON d.id = r.device_id
                WHERE d.device_type = 'SERVER'
                ORDER BY r.collected_at DESC LIMIT 1
                """, (rs, rowNum) -> {
                    Map<String, Object> resource = new LinkedHashMap<>();
                    resource.put("cpu", rs.getBigDecimal("cpu_percent"));
                    resource.put("memory", rs.getBigDecimal("memory_percent"));
                    resource.put("disk", rs.getBigDecimal("disk_percent"));
                    resource.put("networkInBytes", rs.getLong("network_in_bytes"));
                    resource.put("networkOutBytes", rs.getLong("network_out_bytes"));
                    resource.put("collectedAt", rs.getObject("collected_at").toString());
                    return resource;
                }).stream().findFirst().orElse(Map.of()));
        return result;
    }

    private List<Map<String, Object>> packetSeries() {
        return metricCollector.packetRates().stream()
                .map(rate -> Map.<String, Object>of("time", rate.time().toString(), "pps", rate.pps()))
                .toList();
    }

    private Map<String, Object> latestPolicy(String table) {
        String codeColumn = table.equals("firewall_policy") ? "policy_code" : "policy_code";
        List<Map<String, Object>> rows = jdbcTemplate.query("SELECT " + codeColumn + ", policy_name, active, updated_at FROM " + table + " ORDER BY updated_at DESC, id DESC LIMIT 1",
                (rs, rowNum) -> Map.of("id", rs.getString("policy_code"), "name", rs.getString("policy_name"), "active", rs.getBoolean("active"), "updatedAt", rs.getObject("updated_at").toString()));
        return rows.isEmpty() ? Map.of() : rows.get(0);
    }
}
