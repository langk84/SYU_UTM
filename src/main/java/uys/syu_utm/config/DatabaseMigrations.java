package uys.syu_utm.config;

import java.util.List;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import uys.syu_utm.service.FirewallPriorityService;

/**
 * In-place fixes for databases created by an older schema.sql. schema.sql only uses
 * CREATE ... IF NOT EXISTS, so constraint changes must be applied here.
 */
@Component
@Order(0)
public class DatabaseMigrations implements ApplicationRunner {

    private final JdbcTemplate jdbcTemplate;
    private final FirewallPriorityService firewallPriorityService;

    public DatabaseMigrations(JdbcTemplate jdbcTemplate, FirewallPriorityService firewallPriorityService) {
        this.jdbcTemplate = jdbcTemplate;
        this.firewallPriorityService = firewallPriorityService;
    }

    @Override
    public void run(ApplicationArguments args) {
        dropManagedDeviceIpUniqueness();
        // Older builds allowed duplicate priorities; resolve them before the collector syncs.
        if (firewallPriorityService.normalize() > 0) {
            jdbcTemplate.update("UPDATE policy_revision SET revision = revision + 1 WHERE domain = 'FIREWALL'");
        }
    }

    /** EDR agents behind one NAT share a public IP, so the device IP cannot be unique. */
    public void dropManagedDeviceIpUniqueness() {
        List<String> constraints = jdbcTemplate.queryForList("""
                SELECT tc.constraint_name
                FROM information_schema.table_constraints tc
                JOIN information_schema.key_column_usage k
                  ON k.constraint_schema = tc.constraint_schema AND k.constraint_name = tc.constraint_name
                WHERE LOWER(tc.table_name) = 'managed_device' AND tc.constraint_type = 'UNIQUE'
                GROUP BY tc.constraint_name
                HAVING COUNT(*) = 1 AND MAX(LOWER(k.column_name)) = 'ip_address'
                """, String.class);
        for (String constraint : constraints) {
            jdbcTemplate.execute("ALTER TABLE managed_device DROP CONSTRAINT \""
                    + constraint.replace("\"", "\"\"") + "\"");
        }
    }
}
