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
        result.putAll(live());
        return result;
    }

    @GetMapping("/live")
    public Map<String, Object> live() {
        Map<String, Object> result = new LinkedHashMap<>();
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

}
